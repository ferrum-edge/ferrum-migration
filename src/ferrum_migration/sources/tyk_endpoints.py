"""Tyk endpoint patterns as conditions on Ferrum's full request path.

Tyk keeps one route per API and applies its endpoint settings (allow and block lists, header rules, timeouts...) to the
requests whose method and path match an entry. Ferrum does the same with a per-instance plugin ``trigger`` (Edge
``src/config/plugin_trigger.rs``), so every entry is compiled here to a condition on the path Ferrum sees.

How Tyk matches an entry (``PreparePathRegexp`` in ``internal/httputil/mux.go``, ``matchesPath`` in
``gateway/model_urlspec.go`` of 5.8 and ``gateway/model_apispec.go`` of 5.17):

* ``{name}`` stands for one path segment, ``/*/`` for one segment and ``/*`` for any remainder; the rest is an RE2
  expression.
* The expression is searched for in the path, without anchors. ``http_server_options.enable_path_prefix_matching`` and
  ``enable_path_suffix_matching`` in tyk.conf add ``^`` and ``$``.
* The path is the request path after the listen path. The allow, block, ignore and mock lists of classic definitions are
  tried on the full path as well.

Ferrum's trigger expressions are anchored at both ends (``^(?:...)$``) and see the full request path.
"""

from __future__ import annotations

import re
import warnings
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from .. import util

#: Ferrum's trigger limits (Edge ``src/config/plugin_trigger.rs``).
MAX_NODES = 128
MAX_DEPTH = 8
MAX_LIST = 64
MAX_LITERAL_BYTES = 1024
MAX_REGEX_BYTES = 512
MAX_REGEX_SIZE = 64 * 1024
#: Half the size of each named class in a compiled trigger expression, measured with Ferrum Edge 1.4.0 and rounded up.
#: Ferrum Edge v1.7.0 has the same regex crates and compiles triggers the same way.
_NAMED_CLASS_SIZE = {"w": 24_500, "d": 2_650, "D": 6_300, "s": 1_152, "p": 30_000}

_PARAMETER = re.compile(r"\{([^}]+)\}")
_META = frozenset("\\.^$*+?()[]{}|")
#: What a declared path may hold outside its parameters and wildcards. Tyk compares it as text and as an expression, and
#: both agree on these characters.
_DECLARED = re.compile(r"[A-Za-z0-9._~!&',;=:@/-]*")


class PatternProblem(ValueError):
    """An entry that cannot be written as a Ferrum condition. The text never contains the pattern."""


@dataclass(frozen=True)
class PathSet:
    """Paths on which one kind of comparison holds: ``exact`` or ``prefix`` literals, or one ``regex``."""

    kind: str
    values: tuple[str, ...]
    ignore_case: bool = False

    def contains(self, path: str) -> bool:
        folded = path.casefold() if self.ignore_case else path
        if self.kind == "regex":
            return _fullmatch(self.values[0], path, self.ignore_case)
        values = [value.casefold() if self.ignore_case else value for value in self.values]
        return folded in values if self.kind == "exact" else folded.startswith(tuple(values))


@dataclass(frozen=True)
class Matcher:
    """A request matches when its method is in ``methods`` (None: any) and one of ``paths`` contains its path."""

    paths: tuple[PathSet, ...]
    methods: frozenset[str] | None = None

    @property
    def empty(self) -> bool:
        return not self.paths or self.methods == frozenset()


@dataclass(frozen=True)
class PathReader:
    """Compiles the entries of one API (or of one version of it).

    ``bases`` are the literal prefixes Tyk removes before it compares a path, without a trailing slash (the listen
    path and, for a version named in the URL, the listen path with the version). ``anchor_start`` and ``anchor_end``
    are the two tyk.conf options.
    """

    bases: tuple[str, ...]
    anchor_start: bool
    anchor_end: bool
    bare_path_served: bool = True

    def read(self, pattern: object, *, ignore_case: bool = False, full_path: bool = True, exact: bool = False,
             parameters: Mapping[str, str] | None = None) -> tuple[PathSet, ...]:
        """The paths an entry matches. ``full_path``: Tyk also compares the path with its listen path in place.

        ``exact`` reads the pattern as declared path, anchored at both ends whatever tyk.conf says (the allow and
        ignore-authentication entries of Tyk OAS definitions, which grant only the declared operation). Unless tyk.conf
        anchors the end itself, one trailing slash is accepted then. ``parameters`` are expressions for path parameters
        whose value is restricted; their case always counts.
        """
        if not isinstance(pattern, str):
            raise PatternProblem("its path is not a string")
        if exact:
            if not pattern.startswith("/"):
                return ()
            if not _DECLARED.fullmatch(_PARAMETER.sub("", pattern).replace("/*", "/")):
                raise PatternProblem("its declared path has characters with a meaning in expressions")
            pattern = pattern.replace(".", "\\.")
        start, end = self.anchor_start or exact, self.anchor_end or exact
        restricted = {name: f"(?-i:{value})" if ignore_case else value for name, value in (parameters or {}).items()}
        prepared = _prepare(pattern, start, end, restricted)
        body = prepared[1:] if prepared.startswith("^") else prepared
        starts = prepared.startswith("^")
        ends = util.ends_with_unescaped_dollar(body)
        if ends:
            body = body[:-1]
        if not body:
            # An empty expression is found in every path; with both anchors only in an empty path, which does not exist.
            return () if starts and ends else (PathSet("prefix", ("/",)),)
        if util.has_top_level_alternation(body):
            raise PatternProblem("its path has an alternation outside a group")
        if _inner_anchor(body):
            raise PatternProblem("its path has an anchor inside the expression")
        problem = util.regex_problem(body, max_bytes=MAX_REGEX_BYTES)
        if problem:
            raise PatternProblem(f"its path is not representable ({problem})")
        slash = exact and not self.anchor_end and not body.endswith(("/", ".*"))
        found = self._paths(body, starts, ends, ignore_case, full_path, slash)
        # The bare listen path reaches Tyk's endpoint matching as "/".
        bare = tuple(base for base in self.bases if base)
        if bare and self.bare_path_served and _search(prepared, "/", ignore_case) \
                and not all(any(item.contains(base) for item in found) for base in bare):
            found.append(PathSet("exact", bare))
        return tuple(found)

    def _paths(self, body: str, starts: bool, ends: bool, ignore_case: bool, full_path: bool,
               slash: bool) -> list[PathSet]:
        text = _literal(body)
        if starts:
            heads = list(self.bases)
            prefix = util.regex_literal_prefix(body)
            if full_path and "" not in heads and any(
                    _compatible(prefix, base, ignore_case) for base in self.bases):
                heads.append("")
            if text is not None:
                tails = (text, text + "/") if slash else (text,)
                values = tuple(dict.fromkeys(head + tail for head in heads for tail in tails))
                if all(_literal_ok(value) for value in values):
                    return [PathSet("exact" if ends else "prefix", values, ignore_case)]
                raise PatternProblem("its path is not a canonical request path")
            head = _heads(heads)
        else:
            head = ".*" if full_path or "" in self.bases else _heads(list(self.bases)) + ".*"
            body = body if text is None else re.escape(text)
        pattern = head + body + ("/?" if slash else "") + ("" if ends else ".*")
        problem = _regex_problem(pattern, ignore_case)
        if problem:
            raise PatternProblem(f"its path is not representable ({problem})")
        return [PathSet("regex", (pattern,), ignore_case)]


def _compiled_size(pattern: str, ignore_case: bool) -> int:
    """At least the bytes Ferrum needs for a compiled trigger expression: twice the estimate for its other limits."""
    return 2 * util.regex_compile_cost(("(?i)" if ignore_case else "") + pattern, named_classes=_NAMED_CLASS_SIZE,
                                       work_included=False)


def _regex_problem(pattern: str, ignore_case: bool) -> str | None:
    problem = util.regex_problem(pattern, max_bytes=MAX_REGEX_BYTES)
    if problem is None and _compiled_size(pattern, ignore_case) > MAX_REGEX_SIZE:
        problem = f"regex exceeds the {MAX_REGEX_SIZE} bytes a compiled Ferrum trigger expression may have, estimated"
    return problem


def _prepare(pattern: str, start: bool, end: bool, parameters: Mapping[str, str]) -> str:
    pattern = pattern.replace("/*/", "/[^/]+/").replace("/*", "/.*")
    if pattern.count("{") and pattern.count("{") == pattern.count("}"):
        pattern = _PARAMETER.sub(lambda name: f"({parameters.get(name.group(1), '[^/]+')})", pattern)
    if start and pattern.startswith("/"):
        pattern = "^" + pattern
    if end and not pattern.endswith("$"):
        pattern += "$"
    return pattern


def _literal(body: str) -> str | None:
    """The one text an expression stands for, or None when it stands for more."""
    text = re.sub(r"\\([^A-Za-z0-9])", "", body)
    return None if any(char in _META for char in text) else re.sub(r"\\([^A-Za-z0-9])", r"\1", body)


def _inner_anchor(body: str) -> bool:
    """Whether ``^`` or ``$`` is left outside a character class."""
    in_class = False
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            if body[index + 1:index + 2] in ("A", "z"):
                return True
            index += 2
            continue
        if char == "[" and not in_class:
            in_class = True
            if body[index + 1:index + 2] == "^":
                index += 1
        elif char == "]":
            in_class = False
        elif char in "^$" and not in_class:
            return True
        index += 1
    return False


def _heads(heads: list[str]) -> str:
    texts = [re.escape(head).replace("\\-", "-").replace("\\~", "~") for head in heads if head]
    if not texts:
        return ""
    group = texts[0] if len(texts) == 1 and "" not in heads else "(?:" + "|".join(texts) + ")"
    return group + "?" if "" in heads else group


def _literal_ok(value: str) -> bool:
    return len(value.encode("utf-8")) <= MAX_LITERAL_BYTES and util.canonical_path_problem(value) is None


def _compatible(first: str, second: str, ignore_case: bool = False) -> bool:
    if ignore_case:
        first, second = first.casefold(), second.casefold()
    return first.startswith(second) or second.startswith(first)


def _compile(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FutureWarning)
        return re.compile(pattern, re.IGNORECASE if ignore_case else 0)


def _search(pattern: str, path: str, ignore_case: bool) -> bool:
    try:
        return _compile(pattern, ignore_case).search(path) is not None
    except (re.error, OverflowError, RecursionError):
        raise PatternProblem("its path is not a supported expression") from None


def _fullmatch(pattern: str, path: str, ignore_case: bool) -> bool:
    try:
        return _compile(pattern, ignore_case).fullmatch(path) is not None
    except (re.error, OverflowError, RecursionError):
        raise PatternProblem("its path is not a supported expression") from None


# ------------------------------------------------------------------ relations

def may_overlap(first: Matcher, second: Matcher) -> bool:
    """Whether one request can match both. Answers True unless it can show the opposite."""
    if first.empty or second.empty:
        return False
    if first.methods is not None and second.methods is not None and not first.methods & second.methods:
        return False
    return any(_paths_overlap(a, b) for a in first.paths for b in second.paths)


def _paths_overlap(first: PathSet, second: PathSet) -> bool:
    fold = first.ignore_case or second.ignore_case
    if first.kind == "exact":
        # A path that differs only in case is still the same request to a case-insensitive entry.
        wider = PathSet(second.kind, second.values, fold)
        return any(wider.contains(value) for value in first.values)
    if second.kind == "exact":
        return _paths_overlap(second, first)
    return any(_compatible(a, b, fold) for a in _literals(first) for b in _literals(second))


def _literals(paths: PathSet) -> tuple[str, ...]:
    return paths.values if paths.kind == "prefix" else (util.regex_literal_prefix(paths.values[0]),)


def covers(outer: Matcher, inner: Matcher) -> bool:
    """Whether every request ``inner`` matches is provably matched by ``outer``."""
    if outer.methods is not None and (inner.methods is None or not inner.methods <= outer.methods):
        return False
    return all(any(_path_covers(wide, narrow) for wide in outer.paths) for narrow in inner.paths)


def _path_covers(outer: PathSet, inner: PathSet) -> bool:
    if outer.kind == "prefix" and "/" in outer.values:
        return True
    if inner.ignore_case and not outer.ignore_case:
        return False
    if inner.kind == "exact":
        return all(outer.contains(value) for value in inner.values)
    if inner.kind == "prefix" and outer.kind == "prefix":
        return all(outer.contains(value) for value in inner.values)
    return inner.kind == outer.kind and inner.values == outer.values


# ----------------------------------------------------------------- conditions

def any_of(nodes: Sequence[dict]) -> dict:
    flat = [child for node in nodes for child in (node["any"] if set(node) == {"any"} else [node])]
    return flat[0] if len(flat) == 1 else {"any": flat}


def all_of(nodes: Sequence[dict]) -> dict:
    flat = [child for node in nodes for child in (node["all"] if set(node) == {"all"} else [node])]
    return flat[0] if len(flat) == 1 else {"all": flat}


def not_(node: dict) -> dict:
    return node["not"] if set(node) == {"not"} else {"not": node}


def condition(matchers: Iterable[Matcher]) -> dict | None:
    """The trigger node for "one of these matches", or None when none can match.

    Entries are merged by method and comparison, so an API with a hundred operations stays within Ferrum's limits.
    """
    by_paths: dict[tuple[PathSet, ...], frozenset[str] | None] = {}
    for matcher in matchers:
        if matcher.empty:
            continue
        known = by_paths.get(matcher.paths, frozenset())
        by_paths[matcher.paths] = None if known is None or matcher.methods is None else known | matcher.methods
    by_methods: dict[frozenset[str] | None, list[PathSet]] = {}
    for paths, methods in by_paths.items():
        by_methods.setdefault(methods, []).extend(paths)
    nodes: list[dict] = []
    for methods, path_sets in by_methods.items():
        node = any_of(_path_nodes(path_sets))
        nodes.append(node if methods is None else all_of([{"match": {"method": sorted(methods)}}, node]))
    return any_of(nodes) if nodes else None


def _path_nodes(path_sets: Iterable[PathSet]) -> list[dict]:
    groups: dict[tuple[str, bool], list[str]] = {}
    for paths in path_sets:
        values = groups.setdefault((paths.kind, paths.ignore_case), [])
        values.extend(value for value in paths.values if value not in values)
    nodes = []
    for (kind, ignore_case), values in groups.items():
        chunks: list = _regex_chunks(values, ignore_case) if kind == "regex" else [
            values[index:index + MAX_LIST] for index in range(0, len(values), MAX_LIST)]
        for chunk in chunks:
            comparison = {kind: chunk}
            if ignore_case:
                comparison["case_insensitive"] = True
            nodes.append({"match": {"path": comparison}})
    return nodes


def _regex_chunks(patterns: list[str], ignore_case: bool) -> list[str]:
    chunks: list[list[str]] = []
    length = size = 0
    for pattern in patterns:
        longer, larger = len(pattern.encode("utf-8")) + 1, _compiled_size(pattern, ignore_case)
        if not chunks or length + longer > MAX_REGEX_BYTES - 4 or size + larger > MAX_REGEX_SIZE:
            chunks.append([])
            length = size = 0
        chunks[-1].append(pattern)
        length += longer
        size += larger
    return [chunk[0] if len(chunk) == 1 else "(?:" + "|".join(chunk) + ")" for chunk in chunks]


def condition_problem(node: dict) -> str | None:
    """Why Ferrum would refuse ``node`` as a trigger, or None."""
    count = 0
    stack = [(node, 1)]
    while stack:
        item, depth = stack.pop()
        count += 1
        if depth > MAX_DEPTH:
            return "the condition is nested too deeply for a Ferrum trigger"
        (kind, value), = item.items()
        if kind in ("any", "all"):
            if len(value) > MAX_LIST:
                return f"the condition needs more than the {MAX_LIST} alternatives a Ferrum trigger may have"
            stack.extend((child, depth + 1) for child in value)
        elif kind == "not":
            stack.append((value, depth + 1))
        else:
            comparison = value.get("path") or {}
            pattern = comparison.get("regex")
            problem = None if pattern is None else _regex_problem(pattern, comparison.get("case_insensitive") is True)
            if problem:
                return f"the condition is not representable ({problem})"
    if count > MAX_NODES:
        return f"the condition needs more than the {MAX_NODES} nodes a Ferrum trigger may have"
    return None


# ------------------------------------------------------------- dispatch rules

def dispatch_matches(matcher: Matcher) -> list[dict]:
    """The ``mesh_route_dispatch`` matches (Edge ``docs/plugins/mesh_route_dispatch.md``) that select ``matcher``."""
    matches = []
    for paths in matcher.paths:
        for value in paths.values:
            uri = {paths.kind: "(?i)" + value if paths.kind == "regex" and paths.ignore_case else value}
            match: dict = {"methods": sorted(matcher.methods)} if matcher.methods is not None else {}
            match["uri"] = uri
            if paths.ignore_case and paths.kind != "regex":
                match["ignore_uri_case"] = True
            matches.append(match)
    return matches
