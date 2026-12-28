"""The endpoint settings of one Tyk API as conditional Ferrum plugins.

Tyk checks a request in two steps (``gateway/api_definition.go`` and ``gateway/model_urlspec.go``, 5.8 and 5.17):

* ``URLAllowedAndIgnored`` decides, before authentication, whether it is answered at once, passes without
  authentication, passes or is refused: internal endpoints first, then the first match in the order mock, ignored,
  black list, white list. With a white list everything else is refused.
* Every other setting (headers, timeouts, rewrites, rate limits, ...) looks up its own first match.

Ferrum runs all plugins of a proxy, so each setting becomes an instance whose ``trigger`` states exactly the requests
Tyk would pick it for. An endpoint whose setting has no Ferrum equivalent answers 503 on its own; the API's other
endpoints keep working.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .. import util
from ..ferrum import validate_termination_config
from ..model import PluginSpec, RouteSpec
from ..redact import safe_label
from ..report import Report
from . import tyk_fields as fields
from .common import (RATE_LIMIT_CAPPED_ACTION, RATE_LIMIT_SYNC_ACTION, STREAMING_BODY_LIMIT_ACTION,
                     apply_termination_response_headers, header_value_ok, literal_value, mapping,
                     rate_limit_capped_message, request_header_rule, response_header_rule, seq, str_list)
from .tyk_endpoints import (Matcher, PathReader, PathSet, PatternProblem, all_of, any_of, condition, condition_problem,
                            covers, dispatch_matches, may_overlap, not_)
from .tyk_oas import Definition, seconds

FORBIDDEN = {"status_code": 403, "content_type": "application/json",
             "body": '{"error":"This endpoint is not available"}'}
REFUSED_ENDPOINT = {"status_code": 503, "content_type": "application/json",
                    "body": '{"error":"This endpoint was not migrated"}'}
#: Ferrum's longest rate-limit window (Edge docs/plugins.md, ``rate_limiting``).
MAX_WINDOW_SECONDS = 2_678_400
#: Ferrum's largest ``response_mock`` body, header value and number of headers (Edge ``src/plugins/response_mock.rs``).
MAX_MOCK_BODY_BYTES = 256 * 1024
MAX_MOCK_HEADER_BYTES = 8192
MAX_MOCK_HEADERS = 64
_METHOD = re.compile(r"[A-Z0-9!#$%&'*+.^_`|~-]+")
#: Methods Tyk applies no request size limit to (``gateway/mw_request_size_limit.go``).
_UNLIMITED_METHODS = frozenset({"GET", "DELETE", "TRACE", "OPTIONS", "HEAD"})
#: Values Tyk fills in per request or from a secret store (``gateway/mw_url_rewrite.go`` ReplaceTykVariables and
#: ``gateway/api_definition.go`` resolveSecrets).
_VARIABLE = re.compile(r"\$tyk_(?:meta|context)\.|\$secret_[a-z]+\.")
_REFERENCE = re.compile(r"(?:env|secrets|consul|vault|file|kv)://|\$kv\{")

#: Endpoint lists without a Ferrum equivalent, by what an entry does.
REFUSED_LISTS = {
    "transform": "a request body transform", "transform_response": "a response body transform",
    "transform_jq": "a request body transform", "transform_jq_response": "a response body transform",
    "virtual": "a virtual endpoint", "method_transforms": "a request method transform",
    "validate_json": "request validation", "validate_request": "request validation",
    "go_plugin": "a custom plugin", "persist_graphql": "a persisted GraphQL query",
}
_LISTED = frozenset("path method disabled ignore_case method_actions parameters".split())
_ENTRY_FIELDS = {
    "ignored": _LISTED, "white_list": _LISTED, "black_list": _LISTED,
    "mock_response": _LISTED | {"code", "body", "headers"},
    "internal": _LISTED,
    "transform_headers": _LISTED | {"delete_headers", "add_headers", "act_on"},
    "transform_response_headers": _LISTED | {"delete_headers", "add_headers", "act_on"},
    "hard_timeouts": _LISTED | {"timeout", "duration"},
    "url_rewrites": _LISTED | {"match_pattern", "rewrite_to", "triggers"},
    "rate_limit": _LISTED | {"rate", "per"},
    "size_limits": _LISTED | {"size_limit"},
}


def value_problem(value: Any) -> str | None:
    """Why a configured text cannot be copied: Tyk fills it in at run time."""
    if isinstance(value, str) and (_VARIABLE.search(value) or _REFERENCE.search(value)):
        return "a value Tyk fills in per request or from a secret store"
    return None


def has_reference(value: Any) -> bool:
    """Whether a value, or anything in it, comes from a secret store: Tyk fills it in when it loads the API."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, (dict, list)):
            stack.extend(item.values() if isinstance(item, dict) else item)
        elif isinstance(item, str) and _REFERENCE.search(item):
            return True
    return False


@dataclass
class _Entry:
    matcher: Matcher
    data: dict
    outcome: str = ""


@dataclass
class _Union:
    """The requests of several entries, as one condition."""

    plain: list[Matcher] = field(default_factory=list)
    nodes: list[dict] = field(default_factory=list)

    def add(self, entries: list[_Entry], index: int, competes: Callable[[_Entry], bool] = lambda _entry: True) -> None:
        """Add the requests for which entry ``index`` comes before every competing one."""
        matcher = entries[index].matcher
        earlier = [entry.matcher for entry in entries[:index] if competes(entry)
                   and may_overlap(entry.matcher, matcher)]
        if any(covers(other, matcher) for other in earlier):
            return
        node, excluded = condition([matcher]), condition(earlier)
        if node is None:
            return
        if excluded is None:
            self.plain.append(matcher)
        else:
            self.nodes.append(all_of([node, not_(excluded)]))

    def node(self) -> dict | None:
        plain = condition(self.plain)
        nodes = ([] if plain is None else [plain]) + self.nodes
        return any_of(nodes) if nodes else None


@dataclass
class GatewaySettings:
    """What tyk.conf adds to every API's own endpoint settings."""

    ignore_case: bool = False
    max_body: int = 0
    rewrite_strips_listen_path: bool = False
    unsafe_oas_matching: bool = False
    virtual_endpoints: bool = False


class Middleware:
    """Compiles the settings of one API; ``problems`` are the reasons to refuse it as a whole."""

    def __init__(self, definition: Definition, version: dict, reader: PathReader, gateway: GatewaySettings,
                 report: Report, ref: str) -> None:
        self.definition = definition
        self.data = definition.data
        self.version = version
        self.reader = reader
        self.gateway = gateway
        self.report = report
        self.ref = ref
        self.problems: list[str] = []
        self.plugins: list[PluginSpec] = []
        self.dispatch_rules: list[dict] = []
        self.refused: list[tuple[str, Matcher]] = []
        self.extended = version.get("use_extended_paths") is True
        self.exact_grants = definition.is_oas and not gateway.unsafe_oas_matching
        self.lists = mapping(version.get("extended_paths")) if self.extended else {
            name: [{"path": path} for path in seq(mapping(version.get("paths")).get(name))]
            for name in ("ignored", "black_list", "white_list")}
        unknown = fields.EXTENDED_PATHS.unknown(self.lists, "extended_paths.")
        if unknown:
            self.problems.append(f"it uses endpoint lists this tool does not know ({fields.field_names(unknown)})")
        self.allow_mode = False
        self.items = self._list_items()
        self.auth_trigger: dict | None = None

    @property
    def has_endpoints(self) -> bool:
        """Whether any setting depends on how Tyk matches endpoint paths."""
        return bool(self.definition.mocks or self.definition.refused_endpoints
                    or any(self._active(name) for name in fields.EXTENDED_PATHS.read))

    def compile(self) -> None:
        ignored = condition([item.matcher for item in self.items if item.outcome == "ignore"])
        self.auth_trigger = None if ignored is None else {"when": not_(ignored)}
        problem = condition_problem(self.auth_trigger["when"]) if self.auth_trigger else None
        if problem:
            self._problem(problem)
        self._mocks()
        self._request_headers()
        global_response = self._global_response_rules()
        self._dispatch(global_response)
        self._rate_limits()
        self._size_limits()
        for name, label in REFUSED_LISTS.items():
            if name == "virtual" and not self.gateway.virtual_endpoints:
                continue  # Tyk runs them only with enable_jsvm; without it the request is proxied.
            self.refused += [(label, entry.matcher) for entry in self._entries(name)]
        for label, data in self.definition.refused_endpoints:
            matcher = self._matcher(data)
            if matcher:
                self.refused.append((label, matcher))
        self._answers()
        for plugin in self.plugins:
            problem = condition_problem(plugin.trigger["when"]) if plugin.trigger else None
            if problem:
                self._problem(problem)

    def _problem(self, reason: str) -> None:
        if reason not in self.problems:
            self.problems.append(reason)

    def _add(self, name: str, config: dict, node: dict | None = None) -> None:
        self.plugins.append(PluginSpec(name, config, self.ref, trigger=None if node is None else {"when": node}))

    # ----------------------------------------------------------------- entries

    def _matcher(self, data: dict, *, any_method: bool = False, listed: bool = False, grant: bool = False,
                 full_path: bool = False) -> Matcher | None:
        """The requests an entry is for, or None when it is for none.

        ``listed``: an entry of the allow, block, ignore or mock lists, which also have a case option of their own.
        ``grant``: the entry opens something, so a Tyk OAS definition reads it as exactly the declared operation.
        ``full_path``: Tyk tries the entry on the path with the listen path too. It does so for the lists only
        (``URLAllowedAndIgnored``); for all other settings it removes the listen path first (``FindSpecMatchesStatus``).
        """
        method = data.get("method") or ""
        if not isinstance(method, str) or (method and not _METHOD.fullmatch(method)) or (not method and not any_method):
            return None  # Tyk compares methods as text, so the entry never matches.
        if value_problem(data.get("path")):
            self._problem("the path of an endpoint entry comes from a secret store")
            return None
        folded = self.gateway.ignore_case or listed and self.extended and (
            self.version.get("ignore_endpoint_case") is True or data.get("ignore_case") is True)
        exact = grant and self.exact_grants
        try:
            paths = self.reader.read(data.get("path"), ignore_case=folded, exact=exact, full_path=full_path,
                                     parameters=data.get("parameters") if exact else None)
        except PatternProblem as problem:
            self._problem(f"an endpoint entry cannot be compared the way Tyk does: {problem}")
            return None
        matcher = Matcher(paths, frozenset([method]) if method else None)
        return None if matcher.empty else matcher

    def _active(self, name: str) -> list[dict]:
        result = []
        for item in seq(self.lists.get(name)):
            if not isinstance(item, dict):
                self._problem("an endpoint entry is not a mapping")
            elif item.get("disabled") is not True:
                known = _ENTRY_FIELDS.get(name)
                unknown = [] if known is None else sorted(
                    str(key) for key, value in item.items() if key not in known and fields.is_set(value))
                if unknown:
                    self._problem(f"an endpoint entry has fields this tool does not know ({fields.field_names(unknown)})")
                result.append(item)
        return result

    def _entries(self, name: str) -> list[_Entry]:
        """The entries of a list whose method must be equal, in Tyk's order."""
        found = [(self._matcher(item), item) for item in self._active(name)]
        return [_Entry(matcher, item) for matcher, item in found if matcher]

    # ------------------------------------------------- allow, block, ignore, reply

    def _list_items(self) -> list[_Entry]:
        items: list[_Entry] = []
        for name, outcome in (("internal", "block"), ("mock_response", "reply"), ("ignored", "ignore"),
                              ("black_list", "block"), ("white_list", "allow")):
            for data in self._active(name):
                if name == "white_list":
                    self.allow_mode = True
                options: dict[str, Any] = {
                    "listed": name != "internal", "grant": name in ("ignored", "white_list"),
                    "full_path": not self.exact_grants or name in ("internal", "black_list")}
                actions = data.get("method_actions")
                if name in ("internal", "mock_response") or actions is None:
                    matcher = self._matcher(data, any_method=name not in ("internal", "mock_response"), **options)
                    if matcher:
                        items.append(_Entry(matcher, data, outcome))
                    continue
                for method, action in mapping(actions).items():
                    matcher = self._matcher(data | {"method": method}, **options)
                    if matcher is None:
                        continue
                    action = mapping(action)
                    kind = action.get("action")
                    if kind == "reply":
                        reply = {"code": action.get("code"), "body": action.get("data"),
                                 "headers": action.get("headers")}
                        items.append(_Entry(matcher, reply, "reply"))
                    else:
                        items.append(_Entry(matcher, data, outcome if kind == "no_action" else "block"))
        return items

    def _outcome(self, outcome: str) -> _Union:
        union = _Union()
        for index, item in enumerate(self.items):
            if item.outcome == outcome:
                union.add(self.items, index, lambda entry: entry.outcome != outcome)
        return union

    def _answers(self) -> None:
        """The responses given before authentication: refusals, replies and preflights."""
        denied = self._outcome("block").node()
        if self.allow_mode:
            listed = condition([item.matcher for item in self.items])
            if listed is None:
                self._add("request_termination", dict(FORBIDDEN))
                return
            denied = any_of([*([denied] if denied else []), not_(listed)])
        replies: dict[str, tuple[dict, _Union]] = {}
        everyone = _Union()
        for index, item in enumerate(self.items):
            if item.outcome != "reply":
                continue
            config = self._reply(item.data)
            if config is None:
                self.refused.append(("a reply Ferrum cannot send", item.matcher))
                continue
            # Several replies differ from each other, so the first one keeps the request.
            replies.setdefault(json.dumps(config, sort_keys=True), (config, _Union()))[1].add(self.items, index)
            everyone.add(self.items, index)
        if denied is not None:
            self._add("request_termination", dict(FORBIDDEN), denied)
        for config, union in replies.values():
            node = union.node()
            if node is not None:
                self._add("request_termination", config, node)
        answered = everyone.node()
        refused = condition([matcher for _label, matcher in self.refused])
        if refused is not None:
            replies_first = any(may_overlap(item.matcher, matcher) for _label, matcher in self.refused
                                for item in self.items if item.outcome == "reply")
            self._add("request_termination", dict(REFUSED_ENDPOINT),
                      all_of([refused, not_(answered)]) if answered is not None and replies_first else refused)
        if mapping(self.data.get("CORS")).get("enable") is True:
            # Tyk's CORS handler answers every OPTIONS request itself; Ferrum's answers preflights only.
            before = [node for node in (denied, answered, refused) if node is not None]
            options = {"match": {"method": ["OPTIONS"]}}
            self._add("request_termination", {"status_code": 200, "body": ""},
                      all_of([options, not_(any_of(before))]) if before else options)

    def _reply(self, reply: dict) -> dict | None:
        code, body, headers = reply.get("code") or 200, reply.get("body") or "", reply.get("headers") or {}
        if not isinstance(body, str) or not isinstance(headers, dict) or value_problem(body) \
                or any(value_problem(value) for value in headers.values()):
            return None
        config: dict[str, Any] = {"status_code": util.as_int(code), "body": body}
        local = RouteSpec(ref=self.ref, name="", termination=config)
        # The helper reads Envoy's header format, in which a percent sign is written twice.
        apply_termination_response_headers(
            local, [("overwrite_or_add", key, value.replace("%", "%%") if isinstance(value, str) else value)
                    for key, value in headers.items()])
        if local.refusals or local.termination is None:
            return None
        result = local.termination
        if body and "content_type" not in result:
            # Go sends the type it detects, which is plain text for anything but markup.
            result = result | {"content_type": "text/plain; charset=utf-8"}
        return None if validate_termination_config(result) else result

    # ------------------------------------------------------------------- mocks

    def _mocks(self) -> None:
        """Mock responses of Tyk OAS definitions, which come after authentication and rate limits.

        An entry without a response stands for a declared path that a mock with path parameters does not answer.
        """
        entries = []
        for mock in self.definition.mocks:
            matcher = self._matcher(mock)
            if matcher:
                entries.append(_Entry(matcher, mock))
        for index, entry in enumerate(entries):
            if "code" not in entry.data:
                continue
            config = None if entry.data["from_examples"] else self._mock(entry.data)
            if config is None:
                self.refused.append(("a mock response Ferrum cannot send", entry.matcher))
                continue
            union = _Union()
            union.add(entries, index)
            node = union.node()
            if node is not None:
                self._add("response_mock", config, node)

    @staticmethod
    def _mock(mock: dict) -> dict | None:
        code, body = util.as_int(mock["code"]), mock["body"] or ""
        if code is None or not 200 <= code <= 599 or not isinstance(body, str) \
                or len(body.encode("utf-8")) > MAX_MOCK_BODY_BYTES or value_problem(body):
            return None
        headers = {}
        for name, value in mock["headers"].items():
            rule, problem = response_header_rule("update", name, value)
            if problem and isinstance(name, str) and name.lower() == "content-type" and header_value_ok(value, True):
                rule = {"key": "content-type", "value": value}
            if rule is None or value_problem(value) or len(rule["value"]) > MAX_MOCK_HEADER_BYTES:
                return None
            headers[rule["key"]] = rule["value"]
        if body and "content-type" not in headers:
            headers["content-type"] = "text/plain; charset=utf-8"
        if len(headers) > MAX_MOCK_HEADERS:
            return None
        rule = {"path": "~.*", "status_code": code, "headers": headers, "body": body}
        return {"passthrough_on_no_match": True, "rules": [rule]}

    # ----------------------------------------------------------------- headers

    def _header_rules(self, removed: Any, added: Any, build: Callable, request: bool) -> list[dict] | str:
        """Rules in Tyk's order, removals first; a text names the reason why there are none."""
        names = str_list(removed)
        if names is None or not isinstance(added if added is not None else {}, dict):
            return "header rules with unexpected types"
        rules = []
        for operation, name, value in ([("remove", name, None) for name in names if name]
                                       + [("update", name, value) for name, value in (added or {}).items()]):
            problem = value_problem(value)
            if problem:
                return f"a header with {problem}"
            if operation == "update" and request and isinstance(value, str):
                value = literal_value(value)
            rule, problem = build(operation, name, value)
            if problem:
                return problem
            rules.append(rule)
        return rules

    def _request_headers(self) -> None:
        disabled = self.version.get("global_headers_disabled") is True
        common = [] if disabled else self._header_rules(
            self.version.get("global_headers_remove"), self.version.get("global_headers"), request_header_rule, True)
        if isinstance(common, str):
            self._problem(f"its request headers cannot be reproduced: {common}")
            return
        entries = self._entries("transform_headers")
        groups: dict[str, tuple[list[dict], _Union]] = {}
        for index, entry in enumerate(entries):
            rules = self._header_rules(entry.data.get("delete_headers"), entry.data.get("add_headers"),
                                       request_header_rule, True)
            if isinstance(rules, str):
                self.refused.append((f"request headers ({rules})", entry.matcher))
                continue
            merged = [*common, *rules]
            groups.setdefault(json.dumps(merged), (merged, _Union()))[1].add(entries, index)
        for rules, union in groups.values():
            node = union.node()
            if rules and node is not None:
                self._add("request_transformer", {"rules": rules}, node)
        if common:
            special = condition([entry.matcher for entry in entries])
            self._add("request_transformer", {"rules": common}, None if special is None else not_(special))

    def _global_response_rules(self) -> list[dict]:
        if self.version.get("global_response_headers_disabled") is True:
            return []
        rules = self._header_rules(self.version.get("global_response_headers_remove"),
                                   self.version.get("global_response_headers"), response_header_rule, False)
        if isinstance(rules, str):
            self._problem(f"its response headers cannot be reproduced: {rules}")
            return []
        for processor in seq(self.data.get("response_processors")):
            if mapping(processor).get("name") != "header_injector":
                continue
            options = mapping(mapping(processor).get("options"))
            more = self._header_rules(options.get("remove_headers"), options.get("add_headers"),
                                      response_header_rule, False)
            if isinstance(more, str):
                self._problem(f"its response headers cannot be reproduced: {more}")
                return []
            rules += more
        return rules

    # ---------------------------------------------- timeouts, rewrites, responses

    def _dispatch(self, common: list[dict]) -> None:
        """Per-request overrides. Ferrum applies the first matching rule only, so one rule carries every setting."""
        modes: list[list[_Entry]] = [[], [], []]
        for entry in self._entries("hard_timeouts"):
            if entry.data.get("duration") not in (None, "", 0):
                limit = seconds(entry.data["duration"])
            else:
                limit = util.as_int(entry.data.get("timeout") or 0)
            if limit is None:
                self.refused.append(("a timeout Ferrum cannot read", entry.matcher))
                limit = 0
            milliseconds = min(round(limit * 1000), util.MAX_TIMEOUT_MS)
            modes[0].append(_Entry(entry.matcher, {"timeout_ms": milliseconds, "attempt_timeout_ms": milliseconds}
                                   if milliseconds > 0 else {}))
        overridden = {rule["key"] for rule in common}
        for entry in self._entries("transform_response_headers"):
            rules = self._header_rules(entry.data.get("delete_headers"), entry.data.get("add_headers"),
                                       response_header_rule, False)
            if isinstance(rules, str):
                self.refused.append((f"response headers ({rules})", entry.matcher))
                rules = []
            # Tyk applies the API's own rules last, Ferrum first: only what they leave alone may change.
            rules = [rule for rule in rules if rule["key"] not in overridden]
            modes[1].append(_Entry(entry.matcher, {"response_transform": rules} if rules else {}))
        rewrites = self._entries("url_rewrites")
        for entry in rewrites:
            effect = self._rewrite(entry)
            if effect is None:
                self.refused.append(("a URL rewrite Ferrum cannot reproduce", entry.matcher))
                effect = {}
            elif self._looked_up_after(entry, effect, modes[0] + modes[1]):
                self.refused.append(("a URL rewrite combined with a timeout or response headers", entry.matcher))
            modes[2].append(_Entry(entry.matcher, effect))
        self._dispatch_rules(modes)
        if any("response_transform" in rule for rule in self.dispatch_rules):
            self._add("response_transformer", {"rules": common, "apply_route_overrides": True})
        elif common:
            self._add("response_transformer", {"rules": common})

    def _dispatch_rules(self, modes: list[list[_Entry]]) -> None:
        refused = [matcher for _label, matcher in self.refused]
        matchers: list[Matcher] = []
        for mode in modes:
            for entry in mode:
                if entry.matcher not in matchers and not any(covers(other, entry.matcher) for other in refused):
                    matchers.append(entry.matcher)
        accepted: list[tuple[Matcher, dict]] = []
        for matcher in matchers:
            effect: dict | None = {}
            for mode in modes:
                for entry in mode:
                    if covers(entry.matcher, matcher):
                        effect = effect | entry.data
                        break
                    if may_overlap(entry.matcher, matcher) and not covers(matcher, entry.matcher) \
                            and not any(covers(other, entry.matcher) for other in refused):
                        effect = None
                        break
                if effect is None:
                    break
            if effect is None:
                refused.append(matcher)
                self.refused.append(("settings whose paths overlap in part", matcher))
            else:
                accepted.append((matcher, effect))
        # A narrower entry comes before every entry that contains it.
        accepted = sorted(accepted, key=lambda pair: -sum(covers(other, pair[0]) for other, _effect in accepted))
        # A rule without an effect only matters in front of a wider one, which it keeps from applying.
        while accepted and not accepted[-1][1]:
            accepted.pop()
        for matcher, effect in accepted:
            # Ferrum needs an action or a condition per rule; the condition alone is enough.
            self.dispatch_rules += [{"match": match, **effect} for match in dispatch_matches(matcher)]

    def _rewrite(self, entry: _Entry) -> dict | None:
        """A rewrite whose result is one fixed path, or a fixed prefix followed by the rest of the URL.

        Tyk searches the pattern in the whole request URL, listen path and query included, and replaces the URL with
        the result (``gateway/mw_url_rewrite.go``).
        """
        pattern, target = entry.data.get("match_pattern"), entry.data.get("rewrite_to")
        if fields.is_set(entry.data.get("triggers")) or not isinstance(pattern, str) or not isinstance(target, str) \
                or value_problem(target) or not target.startswith("/") or target.startswith("//"):
            return None
        starts = [value if paths.kind != "regex" else util.regex_literal_prefix(paths.values[0])
                  for paths in entry.matcher.paths for value in paths.values]
        if any(paths.ignore_case for paths in entry.matcher.paths) or not all(starts):
            return None
        if self.gateway.rewrite_strips_listen_path and any(
                target.startswith(base) for base in self.reader.bases if base):
            return None
        body = pattern[1:] if pattern.startswith("^") else pattern
        captured = re.fullmatch(r"(/[A-Za-z0-9/_.~-]*)\(\.\*\)\$?", body.replace("\\/", "/").replace("\\-", "-"))
        if captured and target.endswith("$1") and "$" not in target[:-2] and "?" not in target:
            prefix, literal = target[:-2], captured.group(1).replace("\\.", ".")
            places = {start[:start.find(literal) + len(literal)] if literal in start else None for start in starts}
            if len(places) != 1 or None in places or pattern.startswith("^") and not starts[0].startswith(literal):
                return None
            if util.canonical_path_problem(prefix):
                return None
            return {"rewrite": {"uri": prefix, "match_prefix": places.pop()}}
        if "$" in target or "?" in target or util.canonical_path_problem(target) \
                or util.ends_with_unescaped_dollar(pattern) or util.regex_problem(pattern):
            return None
        try:
            # Without an end anchor, a match in the fixed start of a path stays one whatever follows it.
            if not all(re.search(pattern, start) for start in starts):
                return None
        except re.error:
            return None
        self.report.warning(
            "tyk-rewrite-query", self.ref,
            "A URL rewrite replaces the whole URL in Tyk, so the backend does not see the client's query string. Ferrum "
            "replaces the path and passes the query string on.",
            "Check that the rewritten endpoints ignore query parameters clients may add.")
        return {"rewrite": {"uri": target}}

    def _looked_up_after(self, entry: _Entry, effect: dict, others: list[_Entry]) -> bool:
        """Whether another setting applies to the request: Tyk looks timeouts and response headers up by the new path."""
        rewrite = effect["rewrite"]
        paths = tuple(base + rewrite["uri"] for base in dict.fromkeys((*self.reader.bases, "")))
        after = Matcher((PathSet("prefix" if "match_prefix" in rewrite else "exact", paths),), entry.matcher.methods)
        return any(may_overlap(other.matcher, matcher) for other in others for matcher in (entry.matcher, after))

    # ------------------------------------------------------------------ limits

    def _in_any_version(self, name: str) -> list[dict]:
        """The entries of a list in all versions. Tyk reads them to decide whether a limit is on for the API at all."""
        versions = mapping(mapping(self.data.get("version_data")).get("versions")).values()
        return [mapping(item) for version in versions
                for item in seq(mapping(mapping(version).get("extended_paths")).get(name))]

    def _rate_limits(self) -> None:
        if self.data.get("disable_rate_limit") is True:
            return
        entries = self._entries("rate_limit")
        own = _Union()
        for index, entry in enumerate(entries):
            rate, per = entry.data.get("rate"), entry.data.get("per")
            if not _positive(rate) or not _positive(per):
                continue  # Tyk then falls back to the API's limit.
            config = self.limit_config(rate, per, "service")
            if config is None:
                self.refused.append(("a rate limit Ferrum cannot count", entry.matcher))
                continue
            union = _Union()
            union.add(entries, index)
            own.add(entries, index)
            node = union.node()
            if node is not None:
                self._add("rate_limiting", config, node)
        limit = mapping(self.data.get("global_rate_limit"))
        # With any endpoint limit Tyk applies the API's rate to all other requests even when that limit is disabled.
        if _positive(limit.get("rate")) and (limit.get("disabled") is not True or any(
                item.get("disabled") is not True for item in self._in_any_version("rate_limit"))):
            config = self.limit_config(limit.get("rate"), limit.get("per"), "service")
            if config is None:
                self._problem("its rate limit is not a whole number of requests per whole number of seconds that "
                              "Ferrum can count")
                return
            node = own.node()
            self._add("rate_limiting", config, None if node is None else not_(node))

    def limit_config(self, rate: Any, per: Any, limit_by: str) -> dict | None:
        requests, window = util.as_int(rate), util.as_int(per)
        if requests is None or window is None or requests <= 0 or not 0 < window <= MAX_WINDOW_SECONDS:
            return None
        if requests > util.MAX_RATE_LIMIT_REQUESTS:
            self.report.warning(
                "tyk-rate-limit-capped", self.ref,
                rate_limit_capped_message("Tyk", [f"more than {util.MAX_RATE_LIMIT_REQUESTS} requests per window"],
                                          "tyk-rate-limit-per-node"), RATE_LIMIT_CAPPED_ACTION)
            requests = util.MAX_RATE_LIMIT_REQUESTS
        self.report.warning(
            "tyk-rate-limit-per-node", self.ref,
            "Tyk shares its rate limits and quotas between all gateway nodes. Ferrum counts them on each node, starts "
            "again from zero after a restart, and uses its own window algorithm.", RATE_LIMIT_SYNC_ACTION)
        return {"limit_by": limit_by,
                "limits": [{"scope": "default", "window_seconds": window, "max_requests": requests}]}

    def _size_limits(self) -> None:
        own = util.as_int(self.version.get("global_size_limit") or 0)
        if own is None:
            self._problem("its request size limit is not a whole number")
            return
        # With any endpoint limit, even a disabled one, Tyk applies the API's limit even when that is disabled.
        if self.version.get("global_size_limit_disabled") is True and not self._in_any_version("size_limits"):
            own = 0
        limits = [limit for limit in (own, self.gateway.max_body) if limit > 0]
        for entry in self._entries("size_limits"):
            if entry.data["method"] in _UNLIMITED_METHODS:
                continue
            size = util.as_int(entry.data.get("size_limit") or 0)
            if size is None or not limits or min(limits) > size:
                self.refused.append(("a request size limit of its own", entry.matcher))
        if limits:
            self._add("request_size_limiting", {"max_bytes": min(limits)})
            self.report.warning(
                "tyk-request-size", self.ref,
                "Tyk refuses a request above the size limit with 400 and one without Content-Length with 411. Ferrum "
                "answers 413, applies the limit to every method, and forwards a body of unknown length until it "
                "passes the limit.", STREAMING_BODY_LIMIT_ACTION)

    # ------------------------------------------------------------------ result

    def report_refused(self) -> None:
        if not self.refused:
            return
        labels = sorted({label for label, _matcher in self.refused})
        shown = "; ".join(safe_label(label, 120) for label in labels[:6]) + ("; ..." if len(labels) > 6 else "")
        self.report.error(
            "tyk-endpoint-refused", self.ref,
            f"{len(self.refused)} endpoint setting(s) have no faithful Ferrum equivalent ({shown}). Requests to these "
            "endpoints get 503; the rest of the API is migrated.",
            "Recreate them in Ferrum by hand, or move them into the backend, then remove the 503 response.")


def _positive(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0
