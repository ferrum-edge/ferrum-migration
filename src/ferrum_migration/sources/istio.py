"""Istio networking CRDs (multi-document YAML or a ``kind: List``) to the IR.

This is an *ingress projection*: Gateway-bound VirtualServices are translated
into Ferrum edge routes using the Gateway servers' hosts/ports/TLS,
DestinationRules (TLS mode, load balancer) and ServiceEntries (static
endpoints). Service-discovery hosts (``*.svc.cluster.local``) are emitted as
plain DNS targets. Mesh-internal routing (``gateways: [mesh]``), workload mTLS
and sidecar behavior are reported, not translated or claimed.
AuthorizationPolicy/RequestAuthentication/EnvoyFilter/WasmPlugin resources that
(may) apply to a Gateway's workloads refuse that Gateway's routes. Kubernetes
Secrets are never read.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from typing import Any

from .. import matching, util
from ..errors import InputError
from ..model import (BackendRef, HostScope, Plan, PluginSpec, ReportEntry, RouteSpec, Target, TlsSpec, UpstreamSpec,
                     upstream_key)
from ..redact import safe_label
from ..report import Caveat, Report
from ..safe_load import load_structured
from .common import (ENVOY_APPEND, ENVOY_EDGE_WRITTEN_REQUEST_HEADERS, ENVOY_OVERWRITE, EnvoyHeaderRules,
                     STREAMED_GRPC_RETRY_NOTE, WEIGHTS_ROUNDED, SourceContext, apply_first_match_order,
                     apply_termination_response_headers,
                     check_route_budget, choose_main_port, cookie_attributes, cors_config,
                     cors_origin_star_probe, envoy_cookie_hash, envoy_sanitized_headers,
                     fault_injection_config, hash_cookie_attributes, hash_on_value,
                     endpoints_are_hosts, header_value_ok, istio_connection_pool, istio_outlier_passive,
                     lost_cookie_attributes, mapping, merge_weighted_targets, mistyped,
                     parse_percentage, replaced_prefix_backend_path,
                     replaced_prefix_keeps_double_slash, request_id_plugin, retry_adds_buffering, retry_applies,
                     retry_buffering_message, retry_from_policy, selection_targets, seq, str_list)
from .envoy_fields import field_names
from .listener_tls import record_listener_tls, version_range
from .object_fields import (ISTIO_CONSISTENT_HASH, ISTIO_HASH_COOKIE, ISTIO_HASH_COOKIE_ATTRIBUTE,
                            ISTIO_LOAD_BALANCER, ISTIO_MATCH, ISTIO_MATCH_TYPES, ISTIO_RETRIES,
                            ISTIO_TRAFFIC_POLICY, ObjectFields, report_omitted_fields)

PLATFORM = "istio"
ROOT_NAMESPACE = "istio-system"
# Sentinel representing any namespace not explicitly listed in a DestinationRule's exportTo (for example
# Helm's istio-ingress). Angle brackets guarantee it can never collide with a valid Kubernetes namespace.
_UNLISTED_GATEWAY_POD_NS = "<unlisted-gateway-pod-namespace>"
ISTIO_GROUPS = ("networking.istio.io/", "security.istio.io/", "extensions.istio.io/", "telemetry.istio.io/")
POLICY_KINDS = ("AuthorizationPolicy", "RequestAuthentication", "EnvoyFilter", "WasmPlugin")
DEFAULT_RETRY_ON = "connect-failure,refused-stream,unavailable,cancelled,retriable-status-codes"
# MeshConfig's default connectTimeout (10s), for destinations whose DestinationRule sets none. Ferrum's default is 5s.
DEFAULT_POOL_SETTINGS = {"backend_connect_timeout_ms": 10_000}
# ServerTLSSettings fields that restrict which client certificates a MUTUAL/OPTIONAL_MUTUAL server accepts.
CLIENT_CERT_CONSTRAINTS = ("subjectAltNames", "verifyCertificateSpki", "verifyCertificateHash", "caCrl")
# Request headers an Istio ingress gateway never forwards from the client, removed before a VirtualService's own header
# operations run. Its connection manager uses useRemoteAddress: true and forward_client_cert_details: SANITIZE_SET on
# plaintext and HTTPS servers alike (pilot/pkg/networking/core/gateway.go, buildGatewayConnectionManager), which strips
# Envoy's control headers and drops or replaces x-forwarded-client-cert. By default the gateway also writes the attempt
# count (include_request_attempt_count, pilot/pkg/networking/util/proxy_headers.go) and its own peer metadata
# (metadata exchange, pilot/pkg/networking/core/listener_builder.go) over whatever the client sent.
GATEWAY_REMOVED_REQUEST_HEADERS = (
    *envoy_sanitized_headers(edge=True), "x-forwarded-client-cert", "x-envoy-attempt-count",
    "x-envoy-peer-metadata", "x-envoy-peer-metadata-id",
)
# The gateway overwrites this one with the client address it determined.
GATEWAY_CLIENT_ADDRESS_HEADER = "x-envoy-external-address"


def _gateway_request_rules() -> list[dict]:
    """``request_transformer`` rules for the request headers an ingress gateway removes or overwrites itself."""
    rules = [{"operation": "remove", "target": "header", "key": name} for name in GATEWAY_REMOVED_REQUEST_HEADERS]
    rules.append({"operation": "update", "target": "header", "key": GATEWAY_CLIENT_ADDRESS_HEADER,
                  "value": "$(client_ip)"})
    return rules


def _header_writes(section: dict) -> list[tuple[str, Any, Any, bool]]:
    """``set`` and ``add`` as Istio passes them to Envoy: it never sets ``keep_empty_value`` (``route.go``)."""
    return [(action, name, str(value), False) for operation, action in (("set", ENVOY_OVERWRITE), ("add", ENVOY_APPEND))
            for name, value in mapping(section.get(operation)).items()]


def _meta(obj: dict) -> tuple[str, str]:
    metadata = mapping(obj.get("metadata"))
    return str(metadata.get("namespace") or "default"), str(metadata.get("name") or "unnamed")


def _se_host_tier(entry: dict, fqdn: str) -> int | None:
    """0 when the ServiceEntry declares ``fqdn`` exactly, 1 when only a wildcard host covers it, else ``None``."""
    hosts = [h.lower() for h in (str_list(mapping(entry.get("spec")).get("hosts")) or [])]
    if fqdn in hosts:
        return 0
    return 1 if any(matching.host_cover(h, fqdn) for h in hosts) else None


def _se_export(entry: dict) -> tuple[str, list[str]]:
    """Classify ``ServiceEntry.spec.exportTo`` as ``(visibility, namespaces)``.

    ``"public"``: omitted, empty or ``["*"]`` (Istio's default ``meshConfig.defaultServiceExportTo: "*"`` is assumed
    when omitted). ``"none"``: ``["~"]``. ``"restricted"``: any other list, with the namespaces it names (``"."`` is the
    entry's own namespace). ``"malformed"``: not a list of strings, or ``"*"`` / ``"~"`` together with another entry,
    which Istio's validation rejects (``validateExportTo``), so the object is not one Istio would have served.
    """
    raw = mapping(entry.get("spec")).get("exportTo")
    if raw is None:
        return "public", []
    exports = str_list(raw) if isinstance(raw, list) else None
    if exports is None or (len(exports) > 1 and ("*" in exports or "~" in exports)):
        return "malformed", []
    if not exports or exports == ["*"]:
        return "public", []
    namespace, _name = _meta(entry)
    targets = sorted({namespace if item == "." else item for item in exports if item != "~"})
    return ("restricted", targets) if targets else ("none", [])


def _se_sans(entry: dict) -> list[str] | None:
    """``ServiceEntry.spec.subjectAltNames``, or ``None`` when it is not a list of strings."""
    raw = mapping(entry.get("spec")).get("subjectAltNames")
    return [] if raw is None else str_list(raw)


def _service_visibility(service: dict | None) -> str:
    """``"public"``, ``"none"`` or ``"restricted"``: which namespaces see the Kubernetes Service, from its annotation
    ``networking.istio.io/exportTo`` (Istio's default ``meshConfig.defaultServiceExportTo: "*"`` is assumed without
    it)."""
    annotations = mapping(mapping(mapping(service).get("metadata")).get("annotations"))
    value = annotations.get("networking.istio.io/exportTo")
    return {"": "public", "*": "public", "~": "none"}.get("" if value is None else str(value).strip(), "restricted")


def _is_unusable_host(fqdn: str) -> bool:
    """Whether a destination host only names a service after the clean-up that Ferrum's hosts get and Istio's do not."""
    return fqdn.endswith(".") or any(ch.isspace() for ch in fqdn)


def _exact_form(value: Any) -> str:
    """A parsed value as text, to compare two copies: the order of mapping keys does not count, but 0, False and 0.0,
    which Python takes for equal, differ."""
    if isinstance(value, dict):
        return "{" + ",".join(sorted(f"{_exact_form(key)}:{_exact_form(item)}" for key, item in value.items())) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(_exact_form, value)) + "]"
    return repr(value)


def _is_headless(spec: dict) -> bool:
    """Whether a Kubernetes Service has no cluster IP, so that its DNS name leads to the pods."""
    return "None" in (spec.get("clusterIP"), *seq(spec.get("clusterIPs")))


def _tcp_ports(spec: dict, port: int | None) -> list[dict]:
    """The TCP entries of a Kubernetes Service for ``port``; the same number can be listed for UDP too."""
    return [item for item in map(mapping, seq(spec.get("ports")))
            if port is not None and util.parse_port(item.get("port")) == port
            and str(item.get("protocol") or "TCP").upper() == "TCP"]


class _Istio:
    def __init__(self, objects: list[dict], ctx: SourceContext) -> None:
        self.ctx = ctx
        self.report = ctx.report
        self.plan = Plan(platform=PLATFORM, hosts_first=True)
        self.gateways: dict[tuple[str, str], dict] = {}
        self.virtual_services: list[dict] = []
        self.destination_rules: list[dict] = []
        self.service_entries: list[dict] = []
        self.policies: list[dict] = []
        self.no_dr_warned = False
        self.se_reported: set[tuple[str, str, str]] = set()
        # internal.istio.io/route-semantics of the VirtualService being translated ("ingress", "gateway" or None).
        self.route_semantics: str | None = None
        # Workload selector of the Gateway currently being bound (for DestinationRule workloadSelector checks).
        self.current_gw_selector: dict = {}
        self.resilience_cache: dict[tuple, tuple[dict | None, dict]] = {}
        self.hash_cookies: dict[int, tuple[dict, list[ReportEntry], list[Caveat]]] = {}
        # Destinations (as in UpstreamSpec.source_destinations) whose policy sets a retryBudget.
        self.retry_budgets: set[str] = set()
        # Kubernetes Service objects from the input, by (namespace, name).
        self.services: dict[tuple[str, str], dict] = {}
        self.discovery_namespaces: set[str] = set()
        self.discovery_reported: set[tuple[str, str]] = set()
        self.shared_bind: str | None = None
        # One entry per emitted projection (VirtualService x Gateway binding x frontend group), checked together
        # once every binding is known (see _check_frontend_scopes).
        self.projections: list[dict] = []
        for obj in objects:
            self._classify(obj)

    def _classify(self, obj: dict) -> None:
        kind = str(obj.get("kind", ""))
        api = str(obj.get("apiVersion", ""))
        namespace, name = _meta(obj)
        ref = f"{kind or 'object'} {safe_label(namespace)}/{safe_label(name)}"
        if kind == "Secret":
            self.report.warning("istio-secret-ignored", ref, "Kubernetes Secret objects are never read or copied.")
            return
        service_name = mapping(obj.get("metadata")).get("name")
        if kind == "Service" and api == "v1" and isinstance(service_name, str) and service_name.strip():
            duplicate = (namespace, name) in self.services
            if self.ctx.kubernetes_service_discovery:
                if duplicate:
                    raise InputError("duplicate Kubernetes Service (the EndpointSlice port would depend on document "
                                     "order)")
                self.services[(namespace, name)] = obj  # selects the EndpointSlice port
                return
            if duplicate and _exact_form(self.services[(namespace, name)]) != _exact_form(obj):
                obj = {}  # which of several different objects counts is unknown
            self.services[(namespace, name)] = obj
            self.report.info("istio-object-ignored", ref, "Kubernetes Service read only to check the destinations that "
                             "name it.")
            return
        if not api.startswith(ISTIO_GROUPS):
            self.report.info("istio-object-ignored", ref, "Non-Istio object ignored.")
            return
        if kind == "Gateway":
            if (namespace, name) in self.gateways:
                raise InputError("duplicate Istio Gateway")
            self.gateways[(namespace, name)] = obj
        elif kind == "VirtualService":
            self.virtual_services.append(obj)
        elif kind == "DestinationRule":
            self.destination_rules.append(obj)
        elif kind == "ServiceEntry":
            hosts = mapping(obj.get("spec")).get("hosts")
            if isinstance(hosts, list) and str_list(hosts):
                self.service_entries.append(obj)
            else:
                self.report.error("istio-serviceentry-hosts", ref, "ServiceEntry spec.hosts is missing, empty or not a "
                                  "list of strings (Istio rejects that), so the ServiceEntry was ignored.",
                                  "Correct spec.hosts in a copy of the input and convert again.")
        elif kind in POLICY_KINDS:
            self.policies.append(obj)
        elif kind == "PeerAuthentication":
            self.report.warning("istio-peer-authentication", ref, "PeerAuthentication governs workload mTLS; Ferrum in "
                                "file mode talks to backends without mesh identity, so STRICT workloads reject it "
                                "(fail closed).", "Use Ferrum mesh mode or DestinationRule TLS with file paths.")
        else:
            self.report.info("istio-kind-ignored", ref, f"{safe_label(kind, 40)} is not migrated.")

    def run(self) -> Plan:
        self._elect_ports()
        check_route_budget(sum(len(seq(mapping(v.get("spec")).get("http"))) for v in self.virtual_services),
                           self.ctx.limits)
        for vs in self.virtual_services:
            self._virtual_service(vs)
        self._check_frontend_scopes()
        self._resolve_https_redirects()
        check_route_budget(len(self.plan.routes), self.ctx.limits)
        # Counted once the emitter has applied its own refusals.
        self.plan.final_route_reports.append(self._report_retry_buffering)
        self.plan.final_route_reports.append(self._report_retry_budgets)
        return self.plan

    def _report_retry_buffering(self) -> None:
        count = sum(1 for spec in self.plan.routes if retry_adds_buffering(spec))
        if count:
            self.report.warning("istio-retry-buffering", "istio VirtualService retries",
                                retry_buffering_message("Istio", count,
                                                        "Istio's Envoy proxy streams the body to the backend, "
                                                        "unless a buffer filter collects it first, and does not retry "
                                                        "a request whose body is larger than its buffer limit. "
                                                        + STREAMED_GRPC_RETRY_NOTE),
                                "Remove retry from upload and streaming routes in the generated config, or "
                                "set retries.attempts: 0 on those routes in the source, or raise "
                                "FERRUM_REQUEST_BUFFER_MAX_TOTAL_BYTES and the route's backend_read_timeout_ms.")

    def _report_retry_budgets(self) -> None:
        for spec in self.plan.routes:
            if spec.skip or spec.refusals or spec.backend is None or not retry_applies(spec):
                continue
            upstream = self.plan.upstreams.get(spec.backend.upstream_key or "")
            if upstream is not None and upstream.source_destinations & self.retry_budgets:
                self.report.error("istio-retry", spec.ref, "trafficPolicy.retryBudget is not migrated: Ferrum does not "
                                  "limit how many requests may be retries at the same time, so this route's retries "
                                  "can put more load on a failing backend.",
                                  "Lower the route's retry.max_retries if the backend needs that protection.")

    # ---------------------------------------------------------------- gateways

    def _servers(self, gateway: dict) -> list[dict]:
        namespace, name = _meta(gateway)
        servers = []
        for index, raw in enumerate(seq(mapping(gateway.get("spec")).get("servers"))):
            raw = mapping(raw)
            port = mapping(raw.get("port"))
            tls = mapping(raw.get("tls"))
            protocol = str(port.get("protocol", "HTTP")).upper()
            servers.append({
                "ref": f"istio Gateway '{safe_label(namespace)}/{safe_label(name)}' server #{index + 1}",
                "port": util.parse_port(port.get("number")),
                "protocol": protocol,
                "tls": protocol == "HTTPS",
                "tls_mode": _server_tls_mode(tls.get("mode")) if protocol == "HTTPS" else None,
                "redirect": tls.get("httpsRedirect") is True and protocol != "HTTPS",
                "hosts": str_list(raw.get("hosts")) or [],
                "tls_config": tls,
                "bind": _bind_address(raw.get("bind")),
            })
        return servers

    def _elect_ports(self) -> None:
        plain: dict[int, int] = {}
        tls: dict[int, int] = {}
        binds: set[str | None] = set()
        for gateway in self.gateways.values():
            for server in self._servers(gateway):
                if server["port"] and server["protocol"] in ("HTTP", "HTTP2", "GRPC", "HTTPS"):
                    bucket = tls if server["tls"] else plain
                    bucket[server["port"]] = bucket.get(server["port"], 0) + 1
                    binds.add(server["bind"])
        self.plan.settings.main_http_port = choose_main_port(plain)
        self.plan.settings.main_https_port = choose_main_port(tls)
        # Server.bind restricts a listener to one address (or a Unix socket). Ferrum binds one proxy address for
        # all routes, so a restricted bind is only reproduced when every HTTP(S) server shares the same IP literal.
        specific = {bind for bind in binds if bind}
        self.shared_bind = None
        if len(specific) == 1 and None not in binds and _is_ip_literal(next(iter(specific))):
            self.shared_bind = next(iter(specific))
            self.plan.settings.bind_address = self.shared_bind

    def _server_tls(self, server: dict) -> str | None:
        mode = server["tls_mode"]
        tls = server["tls_config"]
        if mode not in ("SIMPLE", "MUTUAL", "OPTIONAL_MUTUAL"):
            if mode is None:
                return "TLS mode is not one that Istio knows"
            unset = "" if tls.get("mode") else " (Istio's default, because the server sets no mode)"
            return f"TLS mode {mode}{unset} is not migrated"
        cert, key = tls.get("serverCertificate"), tls.get("privateKey")
        if isinstance(cert, str) and isinstance(key, str):
            self.plan.settings.frontend_cert_pairs.append((cert, key))
        elif tls.get("credentialName"):
            self.plan.settings.frontend_certs_unread = True
            self.report.warning("istio-credential-name", server["ref"], "credentialName refers to a Kubernetes Secret, "
                                "which is never read.", "Export the certificate/key to files and set "
                                "FERRUM_FRONTEND_TLS_CERT_PATH/KEY_PATH.")
        self.plan.settings.frontend_tls_expected = True
        if mode in ("MUTUAL", "OPTIONAL_MUTUAL"):
            # These ServerTLSSettings fields narrow which client certificates the CA bundle admits (SAN, SPKI or
            # certificate-hash pins, a CRL). Ferrum's listener-wide client CA bundle would admit every client
            # certificate that CA issued, so the trust boundary cannot be reproduced.
            constraints = [key for key in CLIENT_CERT_CONSTRAINTS if tls.get(key)]
            if constraints:
                self.report.error("istio-client-ca", server["ref"],
                                  "The server requires client certificates with extra constraints ("
                                  + ", ".join(constraints) + ") that Ferrum's frontend client CA bundle cannot "
                                  "reproduce.", "Configure a Ferrum frontend dedicated to this trust boundary and "
                                  "review the dropped constraints before serving traffic.")
                return "client certificate constraints beyond the CA bundle (" + ", ".join(constraints) + \
                    ") cannot be reproduced"
            ca = tls.get("caCertificates")
            if isinstance(ca, str) and ca.strip():
                # Recorded per server; the emitter decides whether one listener-wide bundle preserves every scope.
                server["client_ca"] = ca
            else:
                return "mutual TLS without a caCertificates file path"
            if mode == "OPTIONAL_MUTUAL":
                self.report.warning("istio-optional-mutual", server["ref"], "OPTIONAL_MUTUAL becomes mandatory client "
                                    "certificates (stricter).")
        return None

    def _gateway_policies(self, gateway: dict, ref: str) -> list[str]:
        """Policies that (may) apply to the gateway workloads and cannot be safely translated.

        Neither the namespace the ingress gateway *pods* run in nor the cluster's
        ``meshConfig.rootNamespace`` is part of a static Istio CRD bundle. A workload
        selector is therefore treated as applying in any namespace unless it is provably
        disjoint from the Gateway's selector: a label key both selectors pin to different
        values. Extra or different label keys are no proof, because one pod can carry all
        of them. A namespace-wide policy (no selector) also applies in any namespace
        (fail closed); outside the Gateway's and the default root namespace it is also
        reported, because it only matters if the gateway pods run there.
        ``RequestAuthentication`` is refused fail-closed alongside ``AuthorizationPolicy``,
        ``EnvoyFilter``, and ``WasmPlugin`` because static CRDs cannot prove root-namespace
        or workload-namespace scope without authoritative MeshConfig.
        """
        gw_ns, gw_name = _meta(gateway)
        selector = mapping(mapping(gateway.get("spec")).get("selector"))
        reasons: list[str] = []
        for policy in self.policies:
            ns, name = _meta(policy)
            spec = mapping(policy.get("spec"))
            kind = str(policy.get("kind"))
            refs = [mapping(r) for r in seq(spec.get("targetRefs")) + seq(spec.get("targetRef"))]
            labels = mapping(mapping(spec.get("selector")).get("matchLabels")) or \
                mapping(mapping(spec.get("workloadSelector")).get("labels"))
            label = f"{kind} {safe_label(ns)}/{safe_label(name)}"
            if refs:
                applies = any(_target_ref_may_apply(r, ns, gw_ns, gw_name, selector) for r in refs)
            elif labels:
                applies = not _selectors_disjoint(selector, labels)
            else:
                applies = True
                if ns not in (gw_ns, ROOT_NAMESPACE):
                    self.report.error("istio-policy-scope-unknown", ref,
                                      f"{label} has no workload selector, so it applies to every workload in its "
                                      "namespace. The gateway pods' namespace is not part of the input, so it may "
                                      "apply to them; this gateway's routes were refused (fail closed).",
                                      "Confirm the gateway pods' namespace. If the policy does not apply to them, "
                                      "convert again without it; otherwise recreate its policy in Ferrum first.")
            if applies:
                reasons.append(f"{label} applies to this gateway's workloads and cannot be translated")
        return reasons

    # --------------------------------------------------------- virtualservices

    def _virtual_service(self, vs: dict) -> None:
        namespace, name = _meta(vs)
        ref = f"istio VirtualService '{safe_label(namespace)}/{safe_label(name)}'"
        spec = mapping(vs.get("spec"))
        # Istio marks the VirtualServices it generates from Kubernetes Ingress and Gateway API resources with
        # internal.istio.io/route-semantics: ingress|gateway. For those, a uri.prefix other than "/" is a
        # path-separated prefix with one trailing "/" trimmed, and under "gateway" a rewrite to "/" drops the
        # prefix and keeps a leading "/" (pilot/pkg/networking/core/route/route.go, translateRouteMatch and
        # the RegexRewrite for UseGatewaySemantics).
        semantics = mapping(mapping(vs.get("metadata")).get("annotations")).get("internal.istio.io/route-semantics")
        self.route_semantics = semantics if semantics in ("ingress", "gateway") else None
        if spec.get("tls") or spec.get("tcp"):
            self.report.error("istio-l4-routes", ref, "tls/tcp routes are not migrated (HTTP only).")
        raw_gateways = spec.get("gateways")
        if raw_gateways is None:
            gateways = ["mesh"]
        else:
            parsed_gateways = str_list(raw_gateways)
            if parsed_gateways is None:
                self.report.error("istio-gateways-invalid", ref,
                                  "VirtualService spec.gateways has unexpected types; its routes were not migrated.")
                return
            gateways = parsed_gateways or ["mesh"]
        vs_hosts = [h.lower() for h in (str_list(spec.get("hosts")) or [])]
        for host in vs_hosts:
            if host != "*" and "." not in host:
                self.report.error("istio-short-host", ref, "Short (namespace-relative) hosts are not routable at the "
                                  "edge; use fully qualified host names.")
        vs_hosts = [h for h in vs_hosts if h == "*" or "." in h]
        export_refusal = None
        raw_export = spec.get("exportTo")
        if raw_export is not None:
            # A VirtualService is only visible to gateway proxies in the namespaces it is exported to (Istio
            # PushContext.VirtualServicesForGateway: private and namespace-exported VirtualServices are indexed by the
            # proxy's namespace). The gateway pods' namespace is not in the input, so a restricted export cannot be
            # proven to reach them.
            exports = str_list(raw_export) if isinstance(raw_export, list) else None
            if exports is None:
                self.report.error("istio-virtualservice-export", ref,
                                  "VirtualService spec.exportTo has unexpected types; its routes were not migrated.")
                return
            if exports and "*" not in exports:
                targets = sorted({namespace if entry == "." else entry for entry in exports if entry != "~"})
                if not targets:
                    if any(g != "mesh" for g in gateways):
                        self.report.warning("istio-virtualservice-export", ref,
                                            "spec.exportTo exports this VirtualService to no namespace ('~'), so no "
                                            "Istio gateway served its routes; not migrated.")
                    return
                export_refusal = ("VirtualService spec.exportTo is restricted to namespace(s) "
                                  f"{', '.join(safe_label(t, 48) for t in targets[:5])}"
                                  f"{' and others' if len(targets) > 5 else ''}, and the gateway pods' namespace is "
                                  "not in the input")
        for gateway_ref in gateways:
            if gateway_ref == "mesh":
                self.report.info("istio-mesh-routes", ref, "Mesh-internal routing (gateways: mesh) is not translated: "
                                 "this tool only projects Gateway-bound routes onto Ferrum's edge proxy. Ferrum "
                                 "documents separate mesh/Istio CRD support, which this tool does not exercise.")
                continue
            gw_ns, _, gw_name = gateway_ref.rpartition("/")
            gw_ns = gw_ns or namespace
            gateway = self.gateways.get((gw_ns, gw_name))
            if gateway is None:
                self.report.error("istio-gateway-missing", ref, f"Gateway {safe_label(gateway_ref)} is not in the "
                                  "input; its routes are not migrated.")
                continue
            start = len(self.plan.routes)
            self._bind(vs, spec, namespace, name, ref, vs_hosts, gateway, gw_ns, gateway_ref,
                       extra_refusal=export_refusal)
            if export_refusal and len(self.plan.routes) > start:
                self.report.error("istio-virtualservice-export", ref,
                                  f"{export_refusal}. Istio serves this VirtualService on Gateway "
                                  f"{safe_label(gateway_ref)} only when the gateway pods run in an exported namespace "
                                  "(and returns 404 for its hosts otherwise), which cannot be proven. Its routes were "
                                  "refused (fail closed).",
                                  "If the gateway pods run in an exported namespace, add '*' to spec.exportTo in a "
                                  "copy of the input and convert again; otherwise remove the Gateway from "
                                  "spec.gateways.")

    def _bind(self, vs: dict, spec: dict, namespace: str, name: str, ref: str, vs_hosts: list[str],
              gateway: dict, gw_ns: str, gateway_ref: str, *, extra_refusal: str | None = None) -> None:
        settings = self.plan.settings
        self.current_gw_selector = mapping(mapping(gateway.get("spec")).get("selector"))
        # One group per Ferrum projection: (listen_port, requires_tls, client CA, TLS refusal). HTTPS servers with
        # different client trust stay apart, so one server's trust requirement never covers another's hosts.
        groups: dict[tuple, dict] = {}
        refusals = self._gateway_policies(gateway, f"{ref} via {safe_label(gateway_ref)}")
        for server in self._servers(gateway):
            hosts, any_host = _bind_hosts(vs_hosts, namespace, gw_ns, server["hosts"])
            if not hosts and not any_host:
                continue
            if server["protocol"] not in ("HTTP", "HTTP2", "GRPC", "HTTPS"):
                self.report.error("istio-server-protocol", server["ref"], "Non-HTTP gateway servers are not migrated.")
                continue
            if server["bind"] and server["bind"] != self.shared_bind:
                # A listener restricted to one address (or a Unix socket) must not become reachable on Ferrum's
                # shared proxy address. Requests on the other addresses never reached this server in the source.
                self.report.error("istio-server-bind", server["ref"],
                                  "The server binds a specific address or Unix socket that Ferrum cannot reproduce "
                                  "(other servers listen elsewhere, or it is not an IP address). Ferrum binds one "
                                  "proxy address for all routes, which would expose it more widely; skipped.",
                                  "Run a separate Ferrum instance bound to that address for these routes.")
                continue
            if server["redirect"]:
                continue
            refusal = None
            client_ca = None
            if server["tls"]:
                problem = self._server_tls(server)
                if server["port"] != settings.main_https_port:
                    if problem:
                        self.report.error("istio-server-tls", server["ref"], f"{problem}; server skipped.")
                    else:
                        self.report.error("istio-tls-port", server["ref"], "TLS on a non-main port is not migrated.")
                    continue
                if problem:
                    # Skipping the server would let a plaintext server's routes for the same hosts serve its
                    # HTTPS traffic without its TLS requirements; refuse its routes instead (fail closed).
                    self.report.error("istio-server-tls", server["ref"], f"{problem}; the routes bound to this "
                                      "server are refused (fail closed).")
                else:
                    tls = server["tls_config"]
                    problem = record_listener_tls(
                        self.report, settings, "istio", server["ref"],
                        version_range(tls.get("minProtocolVersion"), tls.get("maxProtocolVersion")),
                        tls.get("cipherSuites"), None)
                if problem:
                    refusal = f"the HTTPS gateway server's TLS settings cannot be reproduced ({problem})"
                client_ca = server.get("client_ca")
                key: tuple = (None, True, client_ca, refusal)
            else:
                key = (None if server["port"] == settings.main_http_port else server["port"], False, None, None)
            group = groups.setdefault(key, {"hosts": [], "any": False, "port": server["port"], "listen_port": key[0],
                                            "requires_tls": key[1], "client_cas": [client_ca] if client_ca else [],
                                            "refusals": [refusal] if refusal else []})
            if any_host:
                group["any"] = True
            for host in hosts:
                if host not in group["hosts"]:
                    group["hosts"].append(host)
        # match.port selects routes per gateway server port; a shared projection must not pick one port's view.
        port_specific = any(mapping(match).get("port") for entry in seq(spec.get("http"))
                            for match in seq(mapping(entry).get("match")))
        # Hosts this binding served on the main HTTPS listener, taken before the merge below folds HTTPS groups into
        # plaintext ones. Only these count as an HTTPS source frontend for a merged plaintext route set.
        https_any = any(group["any"] for key, group in groups.items() if key[1] is True)
        https_hosts = {host for key, group in groups.items() if key[1] is True for host in group["hosts"]}
        self._merge_shared_hosts(groups, ref, port_specific)
        for group in groups.values():
            listen_port, requires_tls = group["listen_port"], group["requires_tls"]
            if requires_tls:
                frontends = frozenset({"https"})
            elif listen_port is not None:
                frontends = frozenset()  # extra plaintext listener: never emitted (extra-listener-refused)
            elif https_any or (not group["any"] and group["hosts"]
                               and all(host in https_hosts for host in group["hosts"])):
                frontends = frozenset({"http", "https"})  # every host is also bound on the main HTTPS server
            else:
                frontends = frozenset({"http"})
            hosts = [] if group["any"] else group["hosts"]
            # Ferrum has no route for some hosts and for any host at once: the catch-all routes serve every host, but
            # another VirtualService's routes for a wildcard over one of its own names would come before them.
            unrepresented = [host for host in group["hosts"] if host in vs_hosts] if group["any"] else []
            server_ports = group.get("shared_ports") or [group["port"]]
            routes: list[RouteSpec] = []
            for index, entry in enumerate(seq(spec.get("http"))):
                routes.extend(self._http_route(mapping(entry), index, namespace, name, ref, hosts, listen_port,
                                               requires_tls, gw_ns, gateway_ref, server_ports))
            for route in routes:
                route.client_cas = list(group["client_cas"])
                route.protocols = frontends
                route.unrepresented_hosts = list(unrepresented)
                for reason in group["refusals"] + refusals:
                    route.refuse(reason)
                if extra_refusal:
                    # Refuses this VirtualService's routes only; the gateway frontend itself is unaffected, so other
                    # VirtualServices bound to the same hosts keep their routes.
                    route.refuse(extra_refusal)
            if group["client_cas"] and any(route.backend and not route.refusals for route in routes):
                self.report.error("istio-forward-client-cert", f"{ref} via {safe_label(gateway_ref)}",
                                  "The HTTPS gateway server verifies client certificates, and an Istio gateway then "
                                  "writes the verified certificate into x-forwarded-client-cert for the backend. "
                                  "Ferrum cannot write this header from the client certificate, so the migrated "
                                  "routes remove it from every request: the backend no longer learns who the client "
                                  "is. Ferrum still requires a certificate from the configured client CA over HTTPS.",
                                  "Move the backend's client identity check to Ferrum (for example mtls_auth), or "
                                  "confirm that no backend of these routes reads x-forwarded-client-cert.")
            apply_first_match_order(routes, self.report)
            self.plan.routes.extend(routes)
            self.projections.append({
                "binding": (ref, gateway_ref), "ref": f"{ref} via {safe_label(gateway_ref)}",
                "hosts": list(hosts), "listen_port": listen_port, "routes": routes,
                # What a request for these hosts gets from the source frontend before any route matches: the
                # protocol, the client-certificate trust, and whether the frontend itself is refused (TLS settings,
                # shared-scope conflict, or a gateway policy).
                "frontend": (bool(requires_tls), tuple(sorted(group["client_cas"])),
                             bool(group["refusals"] or refusals)),
            })
            if hosts:
                self.plan.host_scopes.append(
                    HostScope(f"{ref} via {safe_label(gateway_ref)}", list(hosts), listen_port, protocols=frontends)
                )

    def _resolve_https_redirects(self) -> None:
        """Fold main-port Gateway ``httpsRedirect`` servers away only when live HTTPS exists and no other main plain routes do.

        Extra-port ``httpsRedirect`` servers always emit extra-listener placeholders and never block main-port
        folding. When main-port redirects cannot fold, emit a fail-closed refused placeholder for each redirect
        server's host scope and refuse only plaintext main-port projections that can tie with or outrank a
        redirect placeholder in Ferrum's host-tier order (exact > wildcard > catch-all).
        """
        settings = self.plan.settings
        main_redirects: list[tuple[tuple[str, str], int, dict, list[str]]] = []
        extra_redirects: list[tuple[tuple[str, str], int, dict, list[str]]] = []
        max_hosts = self.ctx.limits.max_precedence_routes
        total_hosts = 0
        for (gw_ns, gw_name), gateway in self.gateways.items():
            for srv_idx, server in enumerate(self._servers(gateway), start=1):
                if not server["redirect"]:
                    continue
                if server["protocol"] not in ("HTTP", "HTTP2", "GRPC"):
                    continue
                if server["bind"] and server["bind"] != self.shared_bind:
                    continue
                seen_hosts: set[str] = set()
                stripped: list[str] = []
                any_host = False
                for entry in server["hosts"]:
                    _, _, raw_host = entry.rpartition("/")
                    host = raw_host.lower().strip()
                    if host == "*":
                        if not any_host:
                            any_host = True
                            total_hosts += 1
                            if total_hosts > max_hosts:
                                raise InputError(f"more than {max_hosts} hosts across Istio httpsRedirect servers")
                    elif host:
                        norm_host = util.normalize_host(host) or host.rstrip(".")
                        if norm_host and norm_host not in seen_hosts:
                            seen_hosts.add(norm_host)
                            stripped.append(norm_host)
                            total_hosts += 1
                            if total_hosts > max_hosts:
                                raise InputError(f"more than {max_hosts} hosts across Istio httpsRedirect servers")
                if not any_host and not stripped:
                    continue
                bucket = main_redirects if server["port"] == settings.main_http_port else extra_redirects
                bucket.append(((gw_ns, gw_name), srv_idx, server, [] if any_host else stripped))
        seen_extra_scopes: set[tuple[int | None, frozenset[str]]] = set()
        for (gw_ns, gw_name), srv_idx, server, hosts in extra_redirects:
            scope_key = (server["port"], frozenset(hosts))
            if scope_key in seen_extra_scopes:
                continue
            seen_extra_scopes.add(scope_key)
            route = RouteSpec(
                ref=server["ref"],
                name=f"{gw_ns}-{gw_name}-https-redirect-{srv_idx}",
                hosts=list(hosts),
                kind="prefix",
                path="/",
                listen_port=server["port"],
                requires_tls=False,
                protocols=frozenset(),
            )
            route.refuse("Gateway httpsRedirect server on a non-main HTTP port is not migrated")
            self.plan.routes.append(route)
            if hosts:
                self.plan.host_scopes.append(
                    HostScope(server["ref"], list(hosts), server["port"], protocols=frozenset())
                )
        if not main_redirects:
            return
        has_live_https = any(not r.skip and not r.refusals and "https" in (r.protocols or ())
                             for r in self.plan.routes)
        has_other_plain = any(not r.skip and not r.requires_tls and r.listen_port is None for r in self.plan.routes)
        seen_main_scopes: set[frozenset[str]] = set()
        if has_live_https and not has_other_plain:
            for (gw_ns, gw_name), srv_idx, server, hosts in main_redirects:
                scope_key_m = frozenset(hosts)
                if scope_key_m in seen_main_scopes:
                    continue
                seen_main_scopes.add(scope_key_m)
                route = RouteSpec(
                    ref=server["ref"],
                    name=f"{gw_ns}-{gw_name}-https-redirect-{srv_idx}",
                    hosts=list(hosts),
                    kind="hostonly" if hosts else "prefix",
                    path=None if hosts else "/",
                    listen_port=None,
                    requires_tls=False,
                    protocols=frozenset({"http"}),
                    skip=True,
                    skip_reason="HTTPS redirect",
                    https_redirect_fold=("istio-https-redirect", server["ref"]),
                )
                self.plan.routes.append(route)
            return
        any_redir_ref: str | None = None
        exact_redir: dict[str, str] = {}
        wild_redir: dict[str, str] = {}
        for (gw_ns, gw_name), srv_idx, server, hosts in main_redirects:
            scope_key_m = frozenset(hosts)
            if scope_key_m in seen_main_scopes:
                continue
            seen_main_scopes.add(scope_key_m)
            route = RouteSpec(
                ref=server["ref"],
                name=f"{gw_ns}-{gw_name}-https-redirect-{srv_idx}",
                hosts=list(hosts),
                kind="hostonly" if hosts else "prefix",
                path=None if hosts else "/",
                listen_port=None,
                requires_tls=False,
                protocols=frozenset({"http"}),
            )
            route.refuse("Gateway httpsRedirect server cannot be folded away alongside other plaintext routes or "
                         "without a live HTTPS server")
            self.plan.routes.append(route)
            if hosts:
                self.plan.host_scopes.append(
                    HostScope(server["ref"], list(hosts), None, protocols=frozenset({"http"}))
                )
                for host in hosts:
                    if host.startswith("*."):
                        wild_redir.setdefault(host[1:], server["ref"])
                    else:
                        exact_redir.setdefault(host, server["ref"])
            elif any_redir_ref is None:
                any_redir_ref = server["ref"]
        # Index-backed check against plaintext main-port projections only: refuse a projection only when its host
        # scope can tie with or outrank a redirect placeholder in Ferrum (exact > wildcard > catch-all).
        for proj in self.projections:
            if proj["listen_port"] is not None or proj["frontend"][0]:
                continue
            matched_ref: str | None = any_redir_ref
            if matched_ref is None and proj["hosts"]:
                for raw_host in proj["hosts"]:
                    host = util.normalize_host(raw_host) or raw_host.strip().lower().rstrip(".")
                    if host.startswith("*."):
                        # A wildcard plaintext host ties with an identical wildcard redirect or is covered by a
                        # broader wildcard redirect.
                        suffix = host[1:]
                        if suffix in wild_redir:
                            matched_ref = wild_redir[suffix]
                            break
                        dot = suffix.find(".", 1)
                        while dot != -1:
                            parent = suffix[dot:]
                            if parent in wild_redir:
                                matched_ref = wild_redir[parent]
                                break
                            dot = suffix.find(".", dot + 1)
                        if matched_ref is not None:
                            break
                    else:
                        if host in exact_redir:
                            matched_ref = exact_redir[host]
                            break
                        dot = host.find(".")
                        while dot != -1:
                            parent = host[dot:]
                            if parent in wild_redir:
                                matched_ref = wild_redir[parent]
                                break
                            dot = host.find(".", dot + 1)
                        if matched_ref is not None:
                            break
            if matched_ref is not None:
                reason = (f"{matched_ref} enforces Gateway-level httpsRedirect for overlapping hosts; "
                          "Ferrum cannot keep the redirect and plaintext routes apart on the same listener")
                for proj_route in proj["routes"]:
                    proj_route.refuse(reason)
                self.report.error("istio-frontend-scope-conflict", proj["ref"],
                                  f"This projection overlaps {matched_ref} (httpsRedirect) while plaintext "
                                  "routes remain active. Every route of this projection was refused (fail closed).",
                                  "Serve redirected hosts and plaintext hosts on separate Ferrum instances, or "
                                  "remove plaintext routes so Ferrum can run TLS-only.")

    def _check_frontend_scopes(self) -> None:
        """Refuse overlapping projections from different bindings whose source frontends differ.

        ``_merge_shared_hosts`` reconciles the plaintext and HTTPS servers of one VirtualService-to-Gateway binding.
        Separate bindings (another VirtualService, or the same one through another Gateway) are only compared here,
        on the final set of projections, refused ones included. Ferrum serves every port-agnostic route on its
        plaintext and its HTTPS listener and has one client CA bundle, so for an overlapping host it would answer
        one binding's HTTPS (or plaintext) requests with another binding's routes: routes the source only exposed
        over plaintext become reachable over HTTPS next to a stricter or refused HTTPS frontend, or a refused
        frontend's hosts reach another binding's live routes. Equivalence of such mixed plans is not provable, so
        every projection in a conflicting pair is refused (fail closed). Projections with the same frontend (same
        protocol, client CA and refusal state) are left to the emitter's per-route checks; extra-listener
        projections are never emitted (``extra-listener-refused``).
        """
        projections = [p for p in self.projections if p["listen_port"] is None]
        conflicts: dict[int, list[str]] = {}
        for i, first in enumerate(projections):
            for j in range(i + 1, len(projections)):
                second = projections[j]
                if first["binding"] == second["binding"] or first["frontend"] == second["frontend"]:
                    continue
                if not matching.hosts_overlap(first["hosts"], second["hosts"]):
                    continue
                conflicts.setdefault(i, []).append(second["ref"])
                conflicts.setdefault(j, []).append(first["ref"])
        for index, others in conflicts.items():
            projection = projections[index]
            names = ", ".join(dict.fromkeys(others))[:400]
            reason = (f"another Gateway binding with a different frontend ({names}) serves overlapping hosts; Ferrum "
                      "serves port-agnostic routes on both its plaintext and HTTPS listeners, so the two frontends' "
                      "protocol, client-certificate requirement or refusal cannot be kept apart")
            for route in projection["routes"]:
                route.refuse(reason)
            self.report.error("istio-frontend-scope-conflict", projection["ref"],
                              f"This projection and {len(dict.fromkeys(others))} projection(s) of other Gateway "
                              "bindings serve overlapping hosts through different frontends (plaintext vs HTTPS, "
                              "different client-certificate trust, or a refused frontend). Ferrum serves these "
                              "routes on all of its listeners, so requests for one binding's frontend could reach "
                              "the other binding's routes. Every route of this projection was refused (fail closed).",
                              "Bind such hosts through one Gateway with the same servers, or serve each frontend "
                              "from a separately configured Ferrum instance, then convert again.")

    def _merge_shared_hosts(self, groups: dict, ref: str, port_specific: bool) -> None:
        """Keep an HTTPS server's requirements for hosts a plaintext main-port server also binds.

        Ferrum serves port-agnostic routes on its plaintext and its HTTPS listener, so such hosts get one route
        set. It must carry the HTTPS server's client CA (Ferrum checks the client CA bundle on the HTTPS listener
        only, so plaintext access stays as in the source) or its refusal; dropping the HTTPS group would serve
        HTTPS without them.

        Overlap is decided on actual host scopes (wildcards included), not on equal strings. A merge is only made
        where the contract is proven: the same host names, or a catch-all on one side. When the scopes overlap
        through different names (``*.example.com`` vs ``a.example.com``) and the HTTPS server is stricter or the
        VirtualService selects routes by ``match.port``, Ferrum would answer some HTTPS requests from the
        plaintext projection; both projections are refused instead. A shared projection keeps both server ports,
        so a port-specific match in it is refused rather than silently resolved for one port.
        """
        plain_key = (None, False, None, None)
        for key in [k for k in groups if k[1] is True]:
            plain = groups.get(plain_key)
            if plain is None:
                return
            secure = groups[key]
            strict = bool(secure["client_cas"] or secure["refusals"])
            ports = sorted({port for port in (plain["port"], secure["port"]) if port is not None})
            if not plain["any"] and not secure["any"]:
                pairs = [(s, p) for s in secure["hosts"] for p in plain["hosts"] if matching.host_overlap(s, p)]
                if not pairs:
                    continue
                if (strict or port_specific) and any(s != p for s, p in pairs):
                    self._refuse_shared_scope(plain, secure, ref)
                    continue
            if plain["any"]:
                # The plaintext catch-all routes already serve every host this HTTPS server binds.
                del groups[key]
                if strict:
                    self._carry_tls(plain, secure, ref, whole_catch_all=not secure["any"])
                if port_specific:
                    plain["shared_ports"] = ports
                continue
            if secure["any"]:
                if plain["hosts"]:  # every plaintext host is shared
                    if strict:
                        self._carry_tls(plain, secure, ref, whole_catch_all=False)
                    if port_specific:
                        plain["shared_ports"] = ports
                continue
            shared = [host for host in secure["hosts"] if host in plain["hosts"]]
            secure["hosts"] = [host for host in secure["hosts"] if host not in shared]
            if not secure["hosts"]:
                del groups[key]
            if not shared or not (strict or port_specific):
                continue
            plain["hosts"] = [host for host in plain["hosts"] if host not in shared]
            split = {"hosts": shared, "any": False, "port": plain["port"], "listen_port": None, "requires_tls": False,
                     "client_cas": [], "refusals": [], "shared_ports": ports if port_specific else None}
            if strict:
                self._carry_tls(split, secure, ref, whole_catch_all=False)
            groups[("shared",) + key] = split
            if not plain["hosts"]:
                del groups[plain_key]

    def _refuse_shared_scope(self, plain: dict, secure: dict, ref: str) -> None:
        reason = ("a plaintext and an HTTPS gateway server bind overlapping but different host scopes; Ferrum serves "
                  "these port-agnostic routes on both listeners, so the HTTPS server's client-certificate requirement, "
                  "refusal or port-specific routes cannot be proven to apply to every overlapping host")
        for group in (plain, secure):
            if reason not in group["refusals"]:
                group["refusals"].append(reason)
        self.report.error("istio-shared-host-scope", ref,
                          "A plaintext and an HTTPS gateway server bind overlapping host scopes through different "
                          "names (for example a wildcard and a host it covers). The HTTPS server requires client "
                          "certificates, is refused, or the VirtualService selects routes by match.port, and Ferrum "
                          "would answer some HTTPS requests from the plaintext projection. Both projections were "
                          "refused (fail closed).",
                          "Bind the same host names on both servers (or split them into separate Gateways/Ferrum "
                          "frontends), then convert again.")

    def _carry_tls(self, target: dict, secure: dict, ref: str, whole_catch_all: bool) -> None:
        for ca in secure["client_cas"]:
            if ca not in target["client_cas"]:
                target["client_cas"].append(ca)
        for reason in secure["refusals"]:
            if reason not in target["refusals"]:
                target["refusals"].append(reason)
        message = ("A plaintext and an HTTPS gateway server bind the same hosts. Ferrum serves one route set for "
                   "them on both listeners, so the HTTPS server's client certificate requirement or refusal is kept "
                   "on those routes (Ferrum checks client certificates on its HTTPS listener only).")
        if whole_catch_all:
            message += (" The plaintext server matches any host, so this applies to every host it serves over "
                        "HTTPS (stricter or refused).")
        self.report.warning("istio-shared-host-tls", ref, message)

    def _http_route(self, entry: dict, index: int, namespace: str, vs_name: str, vs_ref: str, hosts: list[str],
                    listen_port: int | None, requires_tls: bool, gw_ns: str, gateway_ref: str,
                    server_ports: list[int | None]) -> list[RouteSpec]:
        name = str(entry.get("name") or f"{vs_name}-http-{index + 1}")
        base_ref = f"istio route '{safe_label(name)}' in {vs_ref}"
        blocks: dict[tuple, dict] = {}
        # `match: {}` would otherwise read as one entry that matches every request.
        matches = [None] if entry.get("match") == {} else seq(entry.get("match"))
        for raw_match in matches or [{}]:
            match = mapping(raw_match)
            port_condition = False
            port = util.as_int(match.get("port"))
            if match.get("port") and port is not None:
                if port not in server_ports:
                    continue
                # One projection serves several gateway server ports (plaintext and HTTPS share these hosts):
                # Ferrum cannot keep a match that only applied on one of them.
                port_condition = len(server_ports) > 1
            match_gateways = str_list(match.get("gateways"))
            if match.get("gateways") is not None and match_gateways is None:
                extra = ["gateways matcher with unexpected types"]
            else:
                gw_ns_ref, gw_sep, gw_name_ref = gateway_ref.rpartition("/")
                gw_key = (gw_ns_ref if gw_sep else namespace, gw_name_ref)
                if match_gateways and not any(
                    ((g.rpartition("/")[0] if "/" in g else namespace), g.rpartition("/")[2]) == gw_key
                    for g in match_gateways
                ):
                    continue
                extra = []
            # A condition that cannot be read must not be left out: the route would serve requests that Istio sends
            # elsewhere.
            if not isinstance(raw_match, dict):
                extra.append("an entry that is not a mapping")
            wrong = mistyped(match, ISTIO_MATCH_TYPES)
            extra.extend(f"a {key} value of the wrong type" for key in wrong)
            if match.get("port") is not None and port is None:
                extra.append("a port that is not a number")
            unknown = ISTIO_MATCH.omitted(match)
            if unknown:
                extra.append(f"field(s) {field_names(unknown, 10)}")
            # A null field is not set (ProtoJSON), so it must not hide the one that is.
            uri, method = ({key: value for key, value in mapping(match.get(name)).items() if value is not None}
                           for name in ("uri", "method"))
            path_ok = "uri" not in wrong and len(uri) < 2
            if len(uri) > 1:
                extra.append("a uri with more than one value")
            extra.extend(key for key in ("headers", "queryParams", "authority", "scheme", "sourceLabels",
                                         "sourceNamespace", "withoutHeaders") if match.get(key) and key not in wrong)
            if port_condition:
                extra.append("one gateway server port (match.port) while Ferrum serves these hosts on both its "
                             "plaintext and HTTPS listeners")
            if "exact" in uri:
                kind, path = "exact", uri["exact"]
            elif "prefix" in uri:
                # A VirtualService uri.prefix is a plain string prefix (/api also matches /apix); flagged for the
                # emitter's sibling report below. exact and regex matches are not prefixes. Istio-generated
                # (route-semantics) VirtualServices use path-separated prefixes instead.
                kind, path = "prefix", "/" if uri["prefix"] == "" else uri["prefix"]
                if self.route_semantics and isinstance(path, str) and path != "/":
                    kind, path = "segment", (path[:-1] if path.endswith("/") else path) or "/"
            elif "regex" in uri:
                kind, path = "regex", uri["regex"]
            elif uri:
                kind, path = "prefix", "/"
                extra.append("uri matcher")
            else:
                kind, path = "prefix", "/"
            if not isinstance(path, str):
                path, path_ok = "/", False
                extra.append("a uri value that is not a string")
            # ignoreUriCase applies to exact and prefix URI matches only. Ferrum matches paths case-sensitively:
            # the route keeps its exact-case path and the emitter refuses every route that could receive the case
            # variants (fail closed), instead of letting them reach an overlapping route.
            # A value of the wrong type refuses this route; the other routes are kept away from the case variants too.
            ignore_case = (match.get("ignoreUriCase") is True or "ignoreUriCase" in wrong) \
                and kind in ("exact", "prefix", "segment")
            if ignore_case:
                self.report.warning("istio-ignore-case", base_ref,
                                    "ignoreUriCase: Ferrum matches this path case-sensitively. Only the exact-case "
                                    "path is routed here; other case variants answer 404 or a fail-closed response, "
                                    "and routes that could receive them were refused.")
            methods = None
            if method:
                if list(method) == ["exact"] and isinstance(method["exact"], str):
                    methods = [method["exact"].upper()]
                else:
                    extra.append("non-exact method matcher")
            key = (kind, path, tuple(extra), ignore_case, path_ok)
            block = blocks.setdefault(key, {"methods": [], "all": False})
            if methods is None:
                block["all"] = True
            else:
                block["methods"].extend(m for m in methods if m not in block["methods"])
        routes = []
        for number, ((kind, path, extra, ignore_case, path_ok), block) in enumerate(blocks.items()):
            spec = RouteSpec(ref=base_ref if len(blocks) == 1 else f"{base_ref} match #{number + 1}",
                             name=name if number == 0 else f"{name}-{number + 1}",
                             hosts=list(hosts), kind=kind, path=path, listen_port=listen_port,
                             requires_tls=requires_tls)
            if kind == "segment":
                spec.kind, spec.prefix_semantics = "prefix", "segment"
            spec.case_insensitive = ignore_case
            spec.path_ok = path_ok
            spec.methods = None if block["all"] else list(block["methods"])
            spec.report_prefix_siblings = kind == "prefix"
            for condition in extra:
                spec.extra_conditions = True
                spec.refuse(f"matches on {condition}, which Ferrum cannot express")
            self._route_action(spec, entry, namespace, gw_ns, requires_tls)
            routes.append(spec)
        return routes

    def _route_action(self, spec: RouteSpec, entry: dict, namespace: str, gw_ns: str, requires_tls: bool) -> None:
        ref = spec.ref
        if entry.get("delegate"):
            spec.refuse("delegate VirtualServices are not migrated")
            return
        if entry.get("directResponse"):
            response = mapping(entry["directResponse"])
            status = util.as_int(response.get("status"))
            body = mapping(response.get("body"))
            if status is None or not 200 <= status <= 599 or body.get("bytes"):
                spec.refuse("directResponse is not representable")
            elif status in (204, 205, 304):
                spec.termination = {"status_code": status, "body": str(body.get("string", ""))}
            else:
                spec.termination = {"status_code": status, "content_type": "text/plain",
                                    "body": str(body.get("string", ""))}
            if entry.get("fault"):
                spec.refuse("Istio VirtualService cannot combine fault with directResponse")
            default_ct = None if (spec.termination is None or spec.termination.get("status_code") in (204, 205, 304)) else "text/plain"
            self._apply_local_response_headers(spec, entry.get("headers"), default_content_type=default_ct)
            return
        if entry.get("redirect"):
            redirect = mapping(entry["redirect"])
            scheme = redirect.get("scheme") or ("https" if requires_tls else None)
            authority, uri = redirect.get("authority"), redirect.get("uri")
            code = util.as_int(redirect.get("redirectCode")) or 301
            location = f"{scheme}://{authority}{uri}" if (scheme and authority and isinstance(uri, str) and uri) else ""
            if not (scheme and authority and isinstance(uri, str) and uri) or redirect.get("derivePort") \
                    or redirect.get("port") or not 200 <= code <= 599 \
                    or not header_value_ok(location, nonempty=True, strict_ws=True):
                spec.refuse("only fully static redirects (scheme, authority and uri without custom port) are migrated")
            elif "?" not in uri:
                spec.refuse("Istio redirect preserves incoming query strings unless uri sets a fixed query, "
                            "which Ferrum request_termination cannot reproduce dynamically")
            else:
                spec.termination = {"status_code": code, "headers": {"location": location},
                                    "body": ""}
            if entry.get("fault"):
                spec.refuse("Istio VirtualService cannot combine fault with redirect")
            self._apply_local_response_headers(spec, entry.get("headers"), default_content_type=None)
            return
        destinations = [mapping(d) for d in seq(entry.get("route"))]
        if not destinations:
            spec.refuse("route has no destination")
            return
        self._destinations(spec, destinations, namespace, gw_ns)
        rewrite = mapping(entry.get("rewrite"))
        if rewrite.get("uriRegexRewrite"):
            spec.refuse("uriRegexRewrite is not supported")
        # Istio builds a URI rewrite only for a nonempty uri (route.go): "" leaves the path unchanged.
        if isinstance(rewrite.get("uri"), str) and rewrite["uri"] != "":
            if spec.kind == "regex":
                spec.refuse("uri rewrite on a regex match is not supported")
            else:
                spec.strip = True
                if self.route_semantics == "gateway" and spec.prefix_semantics == "segment" \
                        and rewrite["uri"] == "/":
                    # Istio's regex rewrite keeps "/" + the rest after the prefix: Ferrum's remainder exactly.
                    spec.backend_path = None
                else:
                    spec.backend_path, exact = replaced_prefix_backend_path(spec.kind, spec.path, rewrite["uri"])
                    if not exact and replaced_prefix_keeps_double_slash(spec.kind, spec.path, rewrite["uri"]):
                        self.report.warning("istio-rewrite-slash", ref, "The uri rewrite ends with '/': Envoy "
                                            "keeps both slashes between it and the rest of the path "
                                            "(/v1/ + /x = /v1//x), whereas Ferrum joins them with one (/v1/x).")
                    elif not exact:
                        self.report.warning("istio-rewrite-slash", ref, "The uri prefix ends with '/' but the "
                                            "rewrite does not: Envoy joins the rest of the path without a slash "
                                            "(/v1 + x = /v1x), whereas Ferrum inserts one (/v1/x).")
        spec.preserve_host = True
        if rewrite.get("authority"):
            spec.preserve_host = False
            self.report.warning("istio-authority-rewrite", ref, "authority rewrite: Ferrum sends the selected target's "
                                "authority instead of the configured value.")
        # Istio waits for the response without a limit unless the route sets a timeout. Ferrum's default is 30s, so
        # its maximum is written out.
        spec.read_timeout_ms = util.MAX_TIMEOUT_MS
        deadline = 0  # Istio's own limit for the request in ms; 0: none
        if entry.get("timeout"):
            timeout = util.parse_go_duration_ms(entry["timeout"])
            if timeout is None:
                self.report.warning("istio-dropped", ref, "timeout is not a valid duration and is not migrated.")
            else:
                deadline = timeout
                spec.read_timeout_ms = util.MAX_TIMEOUT_MS + 1 if timeout == 0 else timeout
        retries = entry.get("retries")
        if isinstance(retries, dict):
            config, notes = retry_from_policy(retries.get("retryOn", DEFAULT_RETRY_ON), retries.get("attempts", 0))
            spec.retry = config
            for note in notes:
                self.report.warning("istio-retry", ref, note)
            if util.as_int(retries.get("attempts", 0)) != 0:
                self._retry_unmapped(spec, retries, deadline, ref)
        else:
            self.report.info("istio-default-retries", ref, "Istio's implicit default retry policy is not reproduced.")
        if entry.get("fault"):
            fault_status, fault_val = _translate_istio_fault(entry["fault"])
            if fault_status == "plugin":
                spec.plugins.append(PluginSpec("fault_injection", fault_val, ref))
            elif fault_status == "omit":
                self.report.info("istio-fault-noop", ref,
                                 "fault injection has 0% abort/delay probability (inert); omitted.")
            else:
                self.report.warning("istio-dropped", ref, f"fault injection is dropped ({fault_val}).")
        if entry.get("mirror") or entry.get("mirrors"):
            self._mirrors(spec, entry, namespace, gw_ns, ref)
        self._cors(spec, mapping(entry.get("corsPolicy")))
        raw_headers = entry.get("headers")
        if raw_headers is not None and not isinstance(raw_headers, dict):
            spec.refuse("route headers section is not a mapping")
        self._headers(spec, mapping(raw_headers))

    def _retry_unmapped(self, spec: RouteSpec, retries: dict, deadline: int, ref: str) -> None:
        """Report each ``retries`` setting the Ferrum retry config cannot carry."""
        per_try = retries.get("perTryTimeout")
        limit = util.parse_go_duration_ms(per_try) if per_try is not None else 0
        # Zero means no limit, and Envoy ignores one that is not shorter than the route's timeout.
        if limit is None or (limit > 0 and (deadline == 0 or limit < deadline)):
            spec.caveats.append(("error", "istio-retry", ref, "retries.perTryTimeout is not migrated: Ferrum has no "
                                 "deadline for a single attempt, so a slow attempt that Istio would end can keep "
                                 "running.",
                                 "Lower the route's backend_read_timeout_ms if slow attempts must end sooner."))
        if retries.get("backoff") is not None:
            self.report.warning("istio-retry", ref, "retries.backoff is not carried over; Ferrum waits a fixed 100 ms "
                                "between attempts.")
        self._report_fields(ISTIO_RETRIES, retries, ref)

    def _report_fields(self, fields: ObjectFields, item: dict, ref: str) -> None:
        report_omitted_fields(self.report, PLATFORM, ref, fields.label, fields.omitted(item))

    def _mirrors(self, spec: RouteSpec, entry: dict, namespace: str, gw_ns: str, ref: str) -> None:
        # Istio mirrors rewrite :authority with '-shadow' and apply mesh Auto mTLS / DestinationRule namespace
        # precedence, whereas Ferrum file-mode request_mirror strips Host to the mirror endpoint's authority.
        # Ignore explicitly 0%-percentage (inert) mirrors (including empty percentage wrappers, which default to 0.0
        # in protobuf) and drop active mirrors with a warning.
        dropped = 0
        if entry.get("mirror") is not None:
            if "mirrorPercentage" in entry and entry["mirrorPercentage"] is not None:
                pct_obj = entry["mirrorPercentage"]
                raw_pct = pct_obj.get("value", 0.0) if isinstance(pct_obj, dict) else None
            elif "mirrorPercent" in entry and entry["mirrorPercent"] is not None:
                raw_pct = entry["mirrorPercent"]
            else:
                raw_pct = 100.0
            if isinstance(raw_pct, bool) or not isinstance(raw_pct, (int, float)) \
                    or (isinstance(raw_pct, float) and not math.isfinite(raw_pct)) or raw_pct != 0:
                dropped += 1
        for item in seq(entry.get("mirrors")):
            if not isinstance(item, dict):
                dropped += 1
                continue
            if "percentage" in item and item["percentage"] is not None:
                pct_obj = item["percentage"]
                raw_pct = pct_obj.get("value", 0.0) if isinstance(pct_obj, dict) else None
            else:
                raw_pct = 100.0
            if isinstance(raw_pct, bool) or not isinstance(raw_pct, (int, float)) \
                    or (isinstance(raw_pct, float) and not math.isfinite(raw_pct)) or raw_pct != 0:
                dropped += 1
        if dropped:
            self.report.warning("istio-dropped", ref,
                                f"{dropped} mirror destination(s) were dropped: Istio mirrors append '-shadow' to "
                                ":authority and apply mesh mTLS/DestinationRule precedence, whereas Ferrum file-mode "
                                "request_mirror strips Host to the mirror endpoint's authority. Configure "
                                "request_mirror manually if the shadow destination accepts its own endpoint Host.")

    def _cors(self, spec: RouteSpec, policy: dict) -> None:
        if not policy:
            return
        raw_creds = policy.get("allowCredentials")
        if raw_creds is not None and not isinstance(raw_creds, bool):
            spec.refuse("CORS policy has an invalid allowCredentials value")
            return
        creds = raw_creds if isinstance(raw_creds, bool) else None
        raw_unmatched = policy.get("unmatchedPreflights")
        unmatched_mode = "forward"
        if raw_unmatched is not None:
            if isinstance(raw_unmatched, str) and raw_unmatched in ("UNSPECIFIED", "FORWARD"):
                unmatched_mode = "forward"
            elif isinstance(raw_unmatched, str) and raw_unmatched == "IGNORE":
                unmatched_mode = "ignore"
            else:
                spec.refuse("CORS policy has an unsupported unmatchedPreflights value")
                return
        # Istio treats allowOrigins as authoritative whenever the key is present (even if empty []);
        # fall back to deprecated allowOrigin only when allowOrigins is omitted or null.
        origins = []
        matcher_problem: str | None = None
        if "allowOrigins" in policy and policy.get("allowOrigins") is not None:
            raw_modern = policy["allowOrigins"]
            if not isinstance(raw_modern, list):
                matcher_problem = "allowOrigins must be a list"
            else:
                for raw_m in raw_modern:
                    matcher = mapping(raw_m)
                    extra_keys = set(matcher) - {"exact", "prefix", "regex"}
                    present = [k for k in ("exact", "prefix", "regex") if k in matcher]
                    if extra_keys or len(present) != 1:
                        origins = []
                        matcher_problem = "allowOrigins entry uses unsupported or ambiguous matcher fields"
                        break
                    key = present[0]
                    origins.append({key: matcher[key]})
        else:
            for origin in seq(policy.get("allowOrigin")):
                origins.append({"exact": origin})
        if matcher_problem:
            spec.refuse(f"active CORS policy cannot be safely migrated ({matcher_problem})")
            return
        if len(origins) > 64:
            spec.refuse("active CORS policy cannot be safely migrated (more than 64 allowed origins)")
            return
        # Istio/Envoy treats any origin matcher matching literal "*" (exact, prefix, or regex) as allow-all.
        star_probes = [cors_origin_star_probe(o) for o in origins]
        if "error" in star_probes:
            spec.refuse("active CORS policy contains an origin regex that cannot be safely verified or admitted")
            return
        if "star" in star_probes:
            if creds is True:
                spec.refuse("CORS policy combines allowCredentials=true with a wildcard '*' origin matcher, "
                            "which Ferrum downgrades by disabling credentials")
                return
            origins = ["*"]
        if creds is True and any("*" in (str_list(policy.get(k)) or [])
                                 for k in ("allowMethods", "allowHeaders", "exposeHeaders")):
            spec.refuse("CORS policy combines allowCredentials=true with wildcard '*' in "
                        "allowMethods/allowHeaders/exposeHeaders, which Ferrum returns literally; specify explicit lists")
            return
        raw_headers = policy.get("allowHeaders")
        parsed_headers = str_list(raw_headers) if raw_headers is not None else None
        if creds is not True and parsed_headers == ["*"]:
            # Istio forwards allowHeaders: ["*"] to Envoy as "*", which reflects requested headers including
            # Authorization; Fetch excludes Authorization from literal "*", so emit ["*", "authorization"].
            effective_headers: Any = ["*", "authorization"]
        else:
            effective_headers = raw_headers
        raw_max_age = policy.get("maxAge")
        max_age = util.parse_go_duration_ms(raw_max_age) if raw_max_age is not None else None
        if raw_max_age is not None and max_age is None:
            spec.refuse("active CORS policy has an invalid maxAge")
            return
        # Pass unmatched_preflights explicitly so Ferrum preserves omitted allowMethods/allowHeaders/maxAge
        # rather than supplying permissive defaults that could broaden credentialed CORS.
        built, problem = cors_config(origins, policy.get("allowMethods"), effective_headers,
                                     policy.get("exposeHeaders"), creds,
                                     max_age // 1000 if max_age is not None else None,
                                     unmatched_preflights=unmatched_mode)
        if built:
            spec.plugins.append(PluginSpec("cors", built, spec.ref))
        else:
            spec.refuse(f"active CORS policy cannot be safely migrated ({problem})")

    def _headers(self, spec: RouteSpec, headers: dict) -> None:
        """Request and response header operations, after the ones every gateway applies before it routes a request."""
        raw_req = headers.get("request")
        raw_resp = headers.get("response")
        # The gateway also writes a new x-request-id (gateway.go sets no preserve_external_request_id). Whether it takes
        # the address of the connection as the client's (gatewayTopology numTrustedProxies, proxyProtocol) is not known.
        request_rules = EnvoyHeaderRules(request=True, first=_gateway_request_rules(),
                                         written=ENVOY_EDGE_WRITTEN_REQUEST_HEADERS, request_id=True)
        response_rules = EnvoyHeaderRules(request=False)
        if raw_req is not None and not isinstance(raw_req, dict):
            spec.refuse("request headers section is not a mapping")
        request = mapping(raw_req)
        for section in ("set", "add"):
            if request.get(section) is not None and not isinstance(request[section], dict):
                spec.refuse(f"request header '{section}' section is not a mapping")
        remove_req = str_list(request.get("remove"))
        if request.get("remove") is not None and remove_req is None:
            spec.refuse("request header 'remove' list has unexpected types")
        request_rules.level(remove_req or [], _header_writes(request))
        if raw_resp is not None and not isinstance(raw_resp, dict):
            self.report.warning("istio-response-header", spec.ref,
                                "Response headers section is not a mapping; omitted.")
        response = mapping(raw_resp)
        for section in ("set", "add"):
            if response.get(section) is not None and not isinstance(response[section], dict):
                self.report.warning("istio-response-header", spec.ref,
                                    f"Response header '{section}' section is not a mapping; omitted.")
        remove_resp = str_list(response.get("remove"))
        if response.get("remove") is not None and remove_resp is None:
            self.report.warning("istio-response-header", spec.ref,
                                "Response header 'remove' list has unexpected types; omitted.")
        response_rules.level(remove_resp or [], _header_writes(response))
        for reason in request_rules.refusals + response_rules.refusals:
            spec.refuse(reason)
        for problem in response_rules.omitted:
            self.report.warning("istio-response-header", spec.ref, f"Response header not migrated ({problem}).")
        if response_rules.appended:
            self.report.warning("istio-response-add", spec.ref, "Response header 'add' only adds when absent in Ferrum.")
        spec.plugins.append(request_id_plugin("x-request-id", spec.ref))
        spec.plugins.append(PluginSpec("request_transformer", {"rules": request_rules.rules}, spec.ref))
        if response_rules.rules:
            spec.plugins.append(PluginSpec("response_transformer", {"rules": response_rules.rules}, spec.ref))

    def _apply_local_response_headers(
        self, spec: RouteSpec, raw_headers: Any, *, default_content_type: str | None = None
    ) -> None:
        """Apply Istio ``headers.response`` operations onto a ``directResponse`` or ``redirect`` termination.

        Envoy's ``HeaderParser::evaluateHeaders`` runs ``remove`` before ``add`` (``set`` then ``add``).
        """
        if raw_headers is None:
            return
        if not isinstance(raw_headers, dict):
            spec.refuse("route headers section is not a mapping")
            return
        raw_resp = raw_headers.get("response")
        if raw_resp is None:
            return
        if not isinstance(raw_resp, dict):
            spec.refuse("response headers section is not a mapping")
            return
        ops: list[tuple[str, Any, Any]] = []
        raw_remove = raw_resp.get("remove")
        if raw_remove is not None:
            remove_list = str_list(raw_remove)
            if remove_list is None:
                spec.refuse("response header 'remove' list has unexpected types")
                return
            for key in remove_list:
                ops.append(("remove", key, None))
        for action, section in (("overwrite_or_add", "set"), ("append_or_add", "add")):
            raw_section = raw_resp.get(section)
            if raw_section is None:
                continue
            if not isinstance(raw_section, dict):
                spec.refuse(f"response header '{section}' section is not a mapping")
                return
            for key, value in raw_section.items():
                if value == "":
                    continue  # Envoy ignores an empty value, and Istio never sets keep_empty_value.
                ops.append((action, key, str(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else value))
        apply_termination_response_headers(spec, ops, default_content_type=default_content_type)

    # ------------------------------------------------------------ destinations

    def _destinations(self, spec: RouteSpec, destinations: list[dict], namespace: str, gw_ns: str) -> None:
        resolved = []
        skipped = False
        live_count = sum(1 for raw in destinations
                         if (util.as_int(mapping(raw).get("weight")) or (100 if len(destinations) == 1 else 0)) > 0)
        for raw in destinations:
            if raw.get("headers"):
                spec.refuse("per-destination header operations are not migrated")
                return
            destination = mapping(raw.get("destination"))
            host = destination.get("host")
            if not isinstance(host, str):
                spec.refuse("destination without host")
                return
            if destination.get("subset"):
                spec.refuse("subset routing needs pod labels; use Ferrum's native Istio support in Kubernetes")
                return
            fqdn = _fqdn(host.lower(), namespace)
            if fqdn.count(".") == 1 and not _is_unusable_host(fqdn) and not _is_ip(fqdn) \
                    and not self._has_service_entry(fqdn):
                self.report.warning("istio-destination-host", spec.ref,
                                    f"Destination host {safe_label(fqdn)} contains a dot, so Istio does not expand it "
                                    "as a short name, and no ServiceEntry in the input declares it; it is used as "
                                    "written. If it names a Kubernetes Service in another namespace, write the full "
                                    "<service>.<namespace>.svc.cluster.local name.")
            port = util.parse_port(mapping(destination.get("port")).get("number"))
            if destination.get("port") is not None and port is None:
                spec.refuse("destination port is not a valid port number")
                return
            weight = util.as_int(raw.get("weight"))
            weight = 100 if weight is None and len(destinations) == 1 else (weight or 0)
            # A sole destination takes all the traffic whatever its weight; in a split, a zero weight takes none.
            serves_traffic = weight > 0 or len(destinations) == 1
            result = self._backend(fqdn, port, gw_ns, spec.ref, allow_discovery=live_count <= 1,
                                   serves_traffic=serves_traffic)
            if result.get("problem"):
                if serves_traffic:
                    spec.refuse(result["problem"])
                    return
                # Istio leaves a destination without weight out of the route, so what it would resolve to does not
                # matter.
                skipped = True
                continue
            resolved.append((weight, result))
        if skipped and not any(weight > 0 for weight, _result in resolved):
            spec.refuse("weighted destinations send no traffic anywhere")
            return
        live = [item for item in resolved if item[0] > 0]
        if len(resolved) == 1 or len(live) == 1:
            # One destination receives all the traffic: route to it as it is, with its own policy.
            only = (live or resolved)[0][1]
            spec.backend = only["backend"]
            spec.caveats += only["caveats"]
            return
        # Only the destinations that receive traffic form the merged pool and its TLS settings.
        keys = {item[1]["tls_key"] for item in live}
        if len(keys) > 1:
            spec.refuse("weighted destinations differ in TLS settings")
            return
        merged = merge_weighted_targets([
            (weight, selection_targets(self.plan.upstreams[item["backend"].upstream_key]))
            for weight, item in resolved])
        if merged is None:
            spec.refuse("weighted destinations send no traffic anywhere")
            return
        targets, approximate, cycle_distorts = merged
        if approximate:
            self.report.warning("istio-weights", spec.ref, *WEIGHTS_ROUNDED)
        first = self.plan.upstreams[live[0][1]["backend"].upstream_key]
        members = [self.plan.upstreams[item[1]["backend"].upstream_key] for item in live]
        settings = members[0].proxy_settings
        if any(m.proxy_settings != settings for m in members):
            self.report.warning("istio-resilience-weighted", spec.ref,
                                "Weighted destinations have different connect timeouts; Ferrum serves them from one "
                                "merged upstream, so the shortest one applies to all of them.")
            settings = min((m.proxy_settings for m in members), key=lambda item: item["backend_connect_timeout_ms"])
        if any(m.algorithm == "consistent_hashing" for m in members):
            self.report.warning("istio-hash", spec.ref,
                                "Each weighted destination's consistentHash applies to its own endpoints; Ferrum "
                                "serves the split from one merged upstream with weighted round robin, so stickiness is "
                                "lost for this route.")
        # Outlier detection applies to each destination's own endpoints (its ejection cap included); one merged
        # upstream would pool them, even when the settings match.
        health = None
        if any((m.health_checks or {}).get("passive") for m in members):
            self.report.warning("istio-outlier-weighted", spec.ref,
                                "Each weighted destination's outlierDetection applies to its own endpoints; Ferrum "
                                "serves the split from one merged upstream, so it was not migrated for this route.")
        destinations = set().union(*(m.source_destinations for m in members))
        # Keyed by the pool's content, not the route's ref: refs come from route names, which can repeat (a generated
        # name can equal another route's explicit one) and then one route's pool replaced the other's. Routes with
        # identical pools share one upstream.
        key = "weighted:" + json.dumps([sorted([t.host, t.port, t.weight] for t in targets), first.tls.key(), health,
                                        settings, sorted(destinations)], sort_keys=True)
        if key not in self.plan.upstreams:
            self.plan.upstreams[key] = UpstreamSpec(key=key, name=f"{spec.name}-weighted", ref=spec.ref,
                                                    targets=targets, tls=first.tls, algorithm="weighted_round_robin",
                                                    health_checks=dict(health) if health else None,
                                                    proxy_settings=dict(settings), source_destinations=destinations,
                                                    cycle_distorts=False)
        # Routes with other shares can round to the same weights; one of them outside the tolerance is reported.
        self.plan.upstreams[key].cycle_distorts |= cycle_distorts
        spec.backend = BackendRef(scheme=live[0][1]["backend"].scheme, upstream_key=key)

    def _backend(self, fqdn: str, port: int | None, gw_ns: str, ref: str, allow_discovery: bool = True,
                 serves_traffic: bool = True) -> dict:
        if _is_unusable_host(fqdn):
            return {"problem": "the destination host ends with a dot or has a space, and Istio finds no service of that "
                               "name; correct the host"}
        service = self._service(fqdn)
        has_service = service is not None and _service_visibility(service) != "none"
        entry, problem = self._service_entry_for(fqdn, report=serves_traffic, wildcards=not has_service)
        problem = problem or self._service_choice_problem(service, entry)
        if problem:
            return {"problem": problem}
        decorator = None
        if has_service and self._has_service_entry(fqdn):
            port, problem = self._decorated_service_port(service, entry, port)
            if problem:
                return {"problem": problem}
            # The destination resolves as without the ServiceEntry, which only adds its subjectAltNames.
            decorator, entry = entry, None
        if port is None and self.ctx.kubernetes_service_discovery and fqdn.endswith(".svc.cluster.local") \
                and entry is None:
            # Istio takes the port of a single-port Service; the Service object in the input supplies it.
            ports = [mapping(p) for p in seq(mapping(mapping(service).get("spec")).get("ports"))]
            if len(ports) == 1:
                port = util.parse_port(ports[0].get("port"))
        targets, port, se_sans, se_ns, problem = self._service_entry_targets(entry, fqdn, port)
        if problem:
            return {"problem": problem}
        if decorator is not None:
            se_sans = _se_sans(decorator)
        discovery = None
        # A destination that receives no traffic (zero weight in a split) is neither checked nor discovered.
        if serves_traffic and entry is None:
            # A known Service port that is not TCP is never served over HTTP, whether the destination then uses
            # discovery or keeps its DNS name (and for every destination of a weighted split that gets traffic).
            problem = self._service_port_protocol_problem(fqdn, port)
            if not problem and not (self.ctx.kubernetes_service_discovery and allow_discovery):
                problem = self._headless_port_problem(fqdn, port, allow_discovery)
            if problem:
                return {"problem": problem}
        if serves_traffic and self.ctx.kubernetes_service_discovery and fqdn.endswith(".svc.cluster.local") \
                and entry is None:
            if allow_discovery:
                discovery, port, problem = self._kubernetes_discovery(fqdn, port, ref)
                if problem:
                    return {"problem": problem}
            elif (fqdn, "weighted") not in self.discovery_reported:
                self.discovery_reported.add((fqdn, "weighted"))
                self.report.warning("istio-k8s-sd-weighted", ref,
                                    "A weighted split over several destinations is served from one merged Ferrum "
                                    "upstream, which cannot combine service-discovery providers; "
                                    f"{safe_label(fqdn)} keeps its Service DNS name for this route.")
        svc_ns = se_ns
        if svc_ns is None and fqdn.endswith(".svc.cluster.local"):
            labels = fqdn.split(".")
            if len(labels) == 5:
                svc_ns = labels[1]
        rule, dr_problem = self._destination_rule(fqdn, gw_ns, svc_ns)
        if dr_problem:
            return {"problem": dr_problem}
        tls, scheme, algorithm, hash_policy, problem = self._traffic_policy(rule, port, ref, se_sans)
        if problem:
            return {"problem": problem}
        if discovery is not None:
            targets = []
            if scheme == "https" and not tls.sni:
                # Discovered targets are pod addresses: keep verifying the backend certificate against the Service
                # name, as the DNS target did.
                tls.sni = fqdn
        if algorithm is None:
            # Istio's default is least requests. Ferrum's least_connections ignores weights, so endpoints with
            # different ones keep their shares instead.
            several = discovery is not None or len(targets) > 1
            algorithm = ("least_connections" if several and len({target.weight for target in targets}) <= 1
                         else "round_robin")
        hash_on, cookie_config, caveats = hash_policy if hash_policy else (None, None, [])
        passive, pool_settings = self._resilience(rule, port, f"istio destination {safe_label(fqdn)}:{port}", targets,
                                                  discovered=discovery is not None)
        if rule is not None and self._effective_policy(rule, port).get("retryBudget") is not None:
            self.retry_budgets.add(f"istio:{fqdn}:{port}")
        # An empty tls block means mode DISABLE, as in Istio.
        if serves_traffic and not self.no_dr_warned \
                and (rule is None or self._effective_policy(rule, port).get("tls") is None):
            self.no_dr_warned = True
            self.report.warning("istio-no-destination-rule", ref, "Destinations without a DestinationRule, or whose "
                                "DestinationRule has no tls settings for the port, are reached over plaintext HTTP. "
                                "Istio's automatic mTLS encrypts this traffic to workloads with a sidecar. Workloads "
                                "that require mTLS reject these requests (fail closed); workloads that accept both "
                                "get plaintext.",
                                "Use Ferrum mesh mode or DestinationRule TLS with file paths where the traffic must "
                                "stay encrypted.")
        key = upstream_key(fqdn, port, scheme, tls.key(), algorithm, hash_on, cookie_config, passive, pool_settings,
                           discovery)
        if key not in self.plan.upstreams:
            self.plan.upstreams[key] = UpstreamSpec(key=key, name=f"{fqdn}-{port}", ref=f"istio destination {fqdn}:{port}",
                                                    targets=targets, tls=tls, algorithm=algorithm, hash_on=hash_on,
                                                    hash_on_cookie_config=cookie_config,
                                                    health_checks={"passive": passive} if passive else None,
                                                    proxy_settings=dict(pool_settings), outlier_scoped=bool(passive),
                                                    # RANDOM is Envoy's unweighted random policy.
                                                    source_ignores_weights=algorithm == "random",
                                                    service_discovery=discovery,
                                                    source_destinations={f"istio:{fqdn}:{port}"})
        return {"backend": BackendRef(scheme=scheme, upstream_key=key), "targets": targets,
                "tls_key": scheme + tls.key(), "caveats": caveats}

    def _service(self, fqdn: str) -> dict | None:
        """The Kubernetes Service object in the input whose host is ``fqdn``."""
        labels = fqdn.split(".")
        if len(labels) != 5 or not fqdn.endswith(".svc.cluster.local"):
            return None
        return self.services.get((labels[1], labels[0]))

    @staticmethod
    def _service_choice_problem(service: dict | None, entry: dict | None) -> str | None:
        """The refusal for a destination host whose Kubernetes ``service`` in the input is ambiguous, or may be out of
        the gateway's reach. ``entry`` is the ServiceEntry selected for the host."""
        if service is None:
            return None
        if not service:
            return ("the input holds different Kubernetes Service objects of the destination host; keep the one that "
                    "the cluster uses")
        visibility = _service_visibility(service)
        if visibility == "none" and entry is None:
            return ("the Kubernetes Service of the destination host is exported to no namespace (networking.istio.io/"
                    "exportTo), so no Istio gateway reaches it; change the annotation in a copy of the input if Ferrum "
                    "should")
        if visibility == "restricted":
            return ("the Kubernetes Service of the destination host has a restricted networking.istio.io/exportTo, and "
                    "the gateway pods' namespace is not in the input; set it to '*' in a copy of the input if the "
                    "gateway sees the Service, or to '~' if not")
        return None

    @staticmethod
    def _decorated_service_port(service: dict, entry: dict | None,
                                port: int | None) -> tuple[int | None, str | None]:
        """The destination's port as ``(port, problem)``, for a host that a Kubernetes Service in the input and a
        ServiceEntry both cover. ``entry`` is the ServiceEntry that names the host exactly, if there is one.

        Istio keeps the Service, whichever object is older, and drops the ServiceEntry with its ports and resolution
        (``SidecarScope.appendSidecarServices``); a wildcard host is another service. So a ServiceEntry never stands in
        for a Service that cannot be translated.
        """
        spec = mapping(service.get("spec"))
        if str(spec.get("type", "ClusterIP")) == "ExternalName":
            return port, ("the Kubernetes Service of the destination host is an ExternalName, and Istio uses it "
                          "instead of the ServiceEntry; route to the external name")
        entry_spec = mapping(mapping(entry).get("spec"))
        if entry_spec.get("endpoints") not in (None, []) or entry_spec.get("workloadSelector") is not None:
            return port, ("the ServiceEntry has endpoints or a workloadSelector, but its host is a Kubernetes Service "
                          "in the input, whose endpoints Istio uses; remove those of the ServiceEntry in a copy of the "
                          "input to route to the Service")
        ports = [util.parse_port(mapping(p).get("port")) for p in seq(spec.get("ports"))]
        if port is None and len(ports) > 1:
            return port, "destination port is required (the Kubernetes Service of its host has several ports)"
        if port is None and ports:
            port = ports[0]
        if port is None or port not in ports:
            return port, ("the Kubernetes Service of the destination host does not declare the destination port, and "
                          "Istio uses it instead of the ServiceEntry; set a port that the Service declares")
        return port, None

    def _headless_port_problem(self, fqdn: str, port: int | None, allow_discovery: bool) -> str | None:
        """The refusal for a headless Service in the input that would be reached by its DNS name, unless its pods listen
        on ``port``: the name leads to the pods, and Istio sends to their own port. ``allow_discovery`` is whether
        --kubernetes-service-discovery could serve this route."""
        spec = mapping(mapping(self._service(fqdn)).get("spec"))
        if not _is_headless(spec):
            return None
        declared = _tcp_ports(spec, port)
        # Without a selector the endpoints are maintained by hand, with ports of their own.
        if len(declared) == 1 and mapping(spec.get("selector")):
            target = declared[0].get("targetPort")
            if target is None or type(target) is int and target in (0, port):
                return None
        discoverable = allow_discovery and len(declared) == 1 and spec.get("publishNotReadyAddresses") is not True \
            and spec.get("internalTrafficPolicy") != "Local"
        return ("the destination is a headless Kubernetes Service, and the input does not show that its pods listen on "
                "the destination port; " + ("convert with --kubernetes-service-discovery, which reads their port"
                                            if discoverable else
                                            "Ferrum's Kubernetes service discovery cannot read their port for this "
                                            "route"))

    def _service_port_protocol_problem(self, fqdn: str, port: int | None) -> str | None:
        """The refusal for a destination whose port in the input's Service object only exists as UDP or SCTP.
        Istio builds no outbound HTTP cluster for a non-TCP Service port, so the route is never served; Ferrum would
        send HTTP to it. A port listed for both TCP and another protocol is served over TCP."""
        service = self._service(fqdn)
        if service is None or port is None:
            return None
        matched = [mapping(p) for p in seq(mapping(service.get("spec")).get("ports"))
                   if util.parse_port(mapping(p).get("port")) == port]
        protocols = {str(p.get("protocol") or "TCP").upper() for p in matched}
        if matched and "TCP" not in protocols:
            return f"destination Service port {port} uses {safe_label('/'.join(sorted(protocols)), 16)}, not TCP"
        return None

    def _has_service_entry(self, fqdn: str) -> bool:
        """Whether a ServiceEntry that some proxy can see (not exported to no namespace) declares ``fqdn``."""
        return any(_se_host_tier(entry, fqdn) is not None and _se_export(entry)[0] != "none"
                   for entry in self.service_entries)

    def _service_entry_for(self, fqdn: str, report: bool = True,
                           wildcards: bool = True) -> tuple[dict | None, str | None]:
        """The ServiceEntry the ingress gateway uses for ``fqdn``, as ``(entry, problem)``; ``report=False`` for a
        destination that receives no traffic, ``wildcards=False`` to look only at entries that name the host exactly.

        Istio builds a gateway's clusters only from the services exported to the gateway *pods'* namespace
        (``SidecarScope``; ``exportTo`` defaults to ``meshConfig.defaultServiceExportTo: "*"``), and that namespace
        is not in the input. So:

        - an entry exported to no namespace (``["~"]``) is never used (warning);
        - a malformed ``exportTo`` refuses the destination;
        - among the remaining entries, one declaring ``fqdn`` exactly is preferred over wildcard hosts (the cluster is
          keyed by the exact host name); within that tier, an entry with a restricted ``exportTo`` refuses the
          destination, because whether the gateway sees it cannot be proven, and several entries refuse it as
          ambiguous (Istio picks by the proxy's namespace and creation time, neither of which is in the input).
        """
        matches = []
        for entry in self.service_entries:
            tier = _se_host_tier(entry, fqdn)
            if tier is None or (tier and not wildcards):
                continue
            ns, name = _meta(entry)
            se_ref = f"ServiceEntry {safe_label(ns)}/{safe_label(name)}"
            visibility, targets = _se_export(entry)
            if visibility == "malformed":
                if report:
                    self._report_once("error", "istio-serviceentry-export", se_ref, fqdn,
                                      "ServiceEntry spec.exportTo is not a list of strings, or combines '*' or '~' "
                                      "with other entries (Istio rejects both); routes to destination "
                                      f"{safe_label(fqdn)} were refused (fail closed).")
                return None, "ServiceEntry spec.exportTo is malformed"
            if visibility == "none":
                if report:
                    self._report_once("warning", "istio-serviceentry-export", se_ref, fqdn,
                                      "spec.exportTo exports this ServiceEntry to no namespace ('~'), so no Istio "
                                      f"gateway used it; it is ignored for destination {safe_label(fqdn)}.")
                continue
            matches.append((tier, se_ref, visibility, targets, entry))
        if not matches:
            return None, None
        best = min(tier for tier, *_ in matches)
        candidates = [m for m in matches if m[0] == best]
        for _tier, se_ref, visibility, targets, _entry in candidates:
            if visibility == "restricted":
                if report:
                    self._report_once(
                        "error", "istio-serviceentry-export", se_ref, fqdn,
                        "ServiceEntry spec.exportTo is restricted to namespace(s) "
                        f"{', '.join(safe_label(t, 48) for t in targets[:5])}"
                        f"{' and others' if len(targets) > 5 else ''}, and the gateway pods' namespace is not in the "
                        f"input, so whether the Istio gateway used it for destination {safe_label(fqdn)} cannot be "
                        "proven. Routes to that destination were refused (fail closed).",
                        "If the gateway pods run in an exported namespace, set spec.exportTo to ['*'] in a copy of the "
                        "input and convert again; if they do not, remove this ServiceEntry from the input.")
                return None, "a ServiceEntry for the destination host has a restricted exportTo"
        if len(candidates) > 1:
            refs = ", ".join(m[1] for m in candidates[:5]) + (" and others" if len(candidates) > 5 else "")
            if report:
                self._report_once("error", "istio-serviceentry-ambiguous", candidates[0][1], fqdn,
                                  f"Several ServiceEntries visible to every namespace declare destination "
                                  f"{safe_label(fqdn)} ({refs}); which one the Istio gateway used depends on its pods' "
                                  "namespace and the objects' creation times, which are not in the input. Routes to "
                                  "that destination were refused (fail closed).",
                                  "Keep exactly one ServiceEntry for the host in a copy of the input and convert "
                                  "again.")
            return None, "several ServiceEntries declare the destination host"
        return candidates[0][4], None

    def _report_once(self, level: str, code: str, ref: str, fqdn: str, message: str, action: str | None = None) -> None:
        key = (code, ref, fqdn)
        if key in self.se_reported:
            return
        self.se_reported.add(key)
        self.report.add(level, code, ref, message, action)

    def _kubernetes_discovery(self, fqdn: str, port: int | None,
                              ref: str) -> tuple[dict | None, int | None, str | None]:
        """Ferrum Kubernetes service discovery for ``<name>.<namespace>.svc.cluster.local``.

        Returns ``(service_discovery, port, problem)``: a discovery block only where Ferrum reproduces Istio's
        endpoint set exactly, otherwise ``None`` (the destination keeps its Service DNS name, reported), or a
        ``problem`` that refuses the route.

        Ferrum's provider (Edge ``src/service_discovery/kubernetes.rs``) lists the EndpointSlices labelled
        ``kubernetes.io/service-name=<name>`` in the namespace, takes every non-terminating ready and serving
        endpoint (``src/util/endpointslice.rs``) and uses the slice port whose name equals ``port_name`` (a
        missing slice port name counts as ``""``; the first port when ``port_name`` is unset). Slice ports carry
        the Service port names, so the Service object in the input maps the destination's port to that name.
        """
        labels = fqdn.split(".")
        if len(labels) != 5:
            return None, port, None
        name, namespace = labels[0], labels[1]
        reported = (fqdn, str(port))

        def keep_dns(message: str) -> tuple[None, int | None, str | None]:
            problem = self._headless_port_problem(fqdn, port, False)
            if problem:
                return None, port, problem
            if reported not in self.discovery_reported:
                self.discovery_reported.add(reported)
                headless = _is_headless(mapping(mapping(self._service(fqdn)).get("spec")))
                leads_to = "its pods" if headless else "the Service's cluster IP"
                self.report.warning("istio-k8s-sd-port", ref, message + f" {safe_label(fqdn)} keeps its Service DNS "
                                    f"name ({leads_to}).")
            return None, port, None

        if not (_DNS_LABEL.fullmatch(name) and _DNS_LABEL.fullmatch(namespace)):
            return keep_dns("The Service name or namespace is not a valid Kubernetes DNS label.")
        service = self.services.get((namespace, name))
        if service is None:
            return keep_dns("The Kubernetes Service object is not in the input, so the EndpointSlice port cannot be "
                            "selected.")
        spec = mapping(service.get("spec"))
        if str(spec.get("type", "ClusterIP")) == "ExternalName":
            return keep_dns("The Service is an ExternalName alias with no endpoints.")
        if spec.get("internalTrafficPolicy") == "Local":
            return keep_dns("The Service has internalTrafficPolicy: Local (node-local endpoints only), which Ferrum's "
                            "discovery does not apply.")
        if spec.get("publishNotReadyAddresses") is True:
            return keep_dns("The Service publishes not-ready addresses (Istio routes to them; Ferrum's discovery takes "
                            "only ready endpoints).")
        ports = [mapping(p) for p in seq(spec.get("ports"))]
        if port is None and len(ports) == 1:
            port = util.parse_port(ports[0].get("port"))
        matched = _tcp_ports(spec, port)
        if len(matched) != 1:
            return keep_dns("The destination port is not exactly one of the Service's TCP ports.")
        port_name = matched[0].get("name")
        if port_name is None or port_name == "":
            if len(ports) != 1:
                return keep_dns("The Service port is unnamed in a multi-port Service.")
            port_name = ""  # matches a slice port without a name, wherever it is listed
        elif not (isinstance(port_name, str) and _PORT_NAME.fullmatch(port_name) and "--" not in port_name
                  and any(ch.isalpha() for ch in port_name)):
            return keep_dns("The Service port name is not a valid Kubernetes port name.")
        self.discovery_namespaces.add(namespace)
        return ({"provider": "kubernetes",
                 "kubernetes": {"namespace": namespace, "service_name": name, "port_name": port_name}}, port, None)

    @staticmethod
    def _service_entry_targets(
        entry: dict | None, fqdn: str, port: int | None
    ) -> tuple[list[Target], int | None, list[str] | None, str | None, str | None]:
        if entry is not None:
            spec = mapping(entry.get("spec"))
            se_ns, _se_name = _meta(entry)
            se_sans = _se_sans(entry)
            ports = [mapping(p) for p in seq(spec.get("ports"))]
            if port is None and len(ports) == 1:
                port = util.parse_port(ports[0].get("number"))
            if port is None:
                return [], None, se_sans, se_ns, "destination port is required (ServiceEntry has several ports)"
            port_entry = next((p for p in ports if util.parse_port(p.get("number")) == port), None)
            if port_entry is None:
                # Istio builds the destination's cluster only for a port the ServiceEntry declares.
                return [], port, se_sans, se_ns, "destination port is not declared by the ServiceEntry"
            resolution = str(spec.get("resolution", "NONE")).upper()
            if resolution == "NONE":
                return [], port, se_sans, se_ns, "ServiceEntry with resolution NONE (passthrough) is not migrated"
            if spec.get("workloadSelector") is not None:
                return [], port, se_sans, se_ns, ("ServiceEntry workloadSelector takes the addresses from "
                                                  "WorkloadEntry objects or pods, which are not read")
            endpoints = [mapping(e) for e in seq(spec.get("endpoints"))]
            if not endpoints and resolution == "STATIC":
                return [], port, se_sans, se_ns, ("ServiceEntry with resolution STATIC has no endpoints (if its host "
                                                  "is a Kubernetes Service, Istio uses the endpoints of that Service)")
            if not endpoints:
                return [Target(fqdn, util.parse_port(port_entry.get("targetPort")) or port, 1)], port, se_sans, se_ns, None
            targets = []
            for endpoint in endpoints:
                address = endpoint.get("address")
                if not isinstance(address, str) or address.startswith("unix://"):
                    return [], port, se_sans, se_ns, "ServiceEntry endpoint address is not representable"
                endpoint_port = util.parse_port(mapping(endpoint.get("ports")).get(str(port_entry.get("name", "")))) \
                    or util.parse_port(port_entry.get("targetPort")) or port
                targets.append(Target(address, endpoint_port, util.as_int(endpoint.get("weight")) or 1))
            return targets, port, se_sans, se_ns, None
        if port is None:
            return [], None, [], None, "destination port is required (no ServiceEntry describes the service ports)"
        return [Target(fqdn, port, 1)], port, [], None, None

    @staticmethod
    def _parse_dr_export_to(spec: dict, rule_ns: str) -> tuple[bool, bool, bool, set[str] | None, str | None]:
        """Classify ``spec.exportTo`` as ``(is_public, is_private, is_shared, targets, problem)``.

        - ``is_public``: omitted, empty, or contains ``"*"`` (visible to every namespace; shared).
        - ``is_private``: non-empty targets consisting solely of ``rule_ns`` (``"."`` or ``rule_ns``).
        - ``is_shared``: ``is_public`` or exported to at least one namespace outside ``rule_ns``.
        - ``targets``: resolved target namespace set when not ``is_public`` (excluding ``"~"``), else ``None``.
        """
        raw = spec.get("exportTo")
        if raw is None:
            return True, False, True, None, None
        exports = str_list(raw)
        if exports is None:
            return False, False, False, None, "DestinationRule spec.exportTo has unexpected types"
        if not exports or "*" in exports:
            return True, False, True, None, None
        targets = {rule_ns if entry == "." else entry for entry in exports if entry != "~"}
        if not targets:
            return False, False, False, set(), None
        if targets == {rule_ns}:
            return False, True, False, targets, None
        return False, False, True, targets, None

    @staticmethod
    def _dr_is_visible(is_public: bool, targets: set[str] | None, consumer_ns: str) -> bool:
        return is_public or (targets is not None and consumer_ns in targets)

    @staticmethod
    def _dr_host_specificity(raw_host: Any, rule_ns: str, fqdn: str) -> tuple[tuple[int, int] | None, str | None]:
        if not isinstance(raw_host, str) or not raw_host.strip():
            return None, None
        host = raw_host.strip().lower()
        if "*" not in host:
            expanded = _fqdn(host, rule_ns)
            return ((0, 0), None) if expanded == fqdn else (None, None)
        if host == "*":
            return (2, 0), None
        if host.startswith("*.") and "*" not in host[2:]:
            return ((1, -len(host)), None) if matching.host_cover(host, fqdn) else (None, None)
        # Unsupported wildcard syntax (e.g. *bar.example or foo*.example): only flag when the wildcard pattern
        # can glob-match fqdn so an unrelated DestinationRule never poisons unrelated routes.
        parts = host.split("*")
        start = len(parts[0])
        end = len(fqdn) - len(parts[-1])
        if start <= end and fqdn.startswith(parts[0]) and fqdn.endswith(parts[-1]):
            pos = start
            matched = True
            for part in parts[1:-1]:
                idx = fqdn.find(part, pos, end)
                if idx == -1:
                    matched = False
                    break
                pos = idx + len(part)
            if matched:
                return None, f"DestinationRule host pattern {safe_label(host, 64)} uses unsupported wildcard syntax"
        return None, None

    def _select_dr_in_namespace(
        self,
        fqdn: str,
        scope_ns: str,
        proxy_ns: str,
        *,
        mode: str,
    ) -> tuple[dict | None, str | None]:
        """Select a matching DestinationRule inside ``scope_ns`` following Istio ``push_context.go`` semantics.

        ``mode``:
        - ``"local"``: Step 1 for ``proxy_ns != ROOT_NAMESPACE`` — all rules in ``proxy_ns`` visible to
          ``proxy_ns`` (both private and shared).
        - ``"root_private"``: Step 1 for ``proxy_ns == ROOT_NAMESPACE`` — only private rules in
          ``ROOT_NAMESPACE`` (``exportTo`` restricted solely to ``"."`` / ``ROOT_NAMESPACE``).
        - ``"shared"``: Step 2 (``svc_ns``) and Step 3 (``ROOT_NAMESPACE``) — rules shared outside
          ``scope_ns``; select the most specific host match FIRST, then check visibility to ``proxy_ns``
          (never falling back to a broader wildcard in the same namespace when a narrower shared rule is
          not exported to ``proxy_ns``).
        """
        candidates: list[tuple[tuple[int, int], dict, bool, str]] = []
        for rule in self.destination_rules:
            ns, _name = _meta(rule)
            if ns != scope_ns:
                continue
            spec = mapping(rule.get("spec"))
            is_public, is_private, is_shared, targets, exp_problem = self._parse_dr_export_to(spec, ns)
            specificity, host_problem = self._dr_host_specificity(spec.get("host"), ns, fqdn)
            if exp_problem is not None:
                if specificity is not None or host_problem is not None:
                    return None, exp_problem
                continue
            visible = self._dr_is_visible(is_public, targets, proxy_ns)
            if mode == "root_private":
                in_bucket = is_private
            elif mode == "local":
                in_bucket = visible
            else:
                in_bucket = is_shared
            if not in_bucket:
                continue
            if host_problem is not None:
                if visible or mode == "shared":
                    return None, host_problem
                continue
            if specificity is None:
                continue
            raw_ws = spec.get("workloadSelector")
            if raw_ws is None:
                ws_state = "none"
            else:
                ws_labels = mapping(mapping(raw_ws).get("matchLabels"))
                if isinstance(raw_ws, dict) and ws_labels and _selectors_disjoint(self.current_gw_selector, ws_labels):
                    ws_state = "disjoint"
                else:
                    ws_state = "may_match"
            candidates.append((specificity, rule, visible, ws_state))
        if not candidates:
            return None, None
        best_spec = min(item[0] for item in candidates)
        winners = [item for item in candidates if item[0] == best_spec]
        if mode == "shared" and not any(item[2] for item in winners):
            return None, None
        if any(item[3] == "may_match" and item[2] for item in winners):
            return None, ("DestinationRule workloadSelector may apply to this gateway's workloads; "
                          "TLS/traffic policy resolution is ambiguous")
        selectorless = [item for item in winners if item[3] == "none"]
        if not selectorless:
            # The most-specific host match in this namespace carries a disjoint workloadSelector and no
            # selectorless rule exists at that same specificity: Istio does not fall back to a broader
            # wildcard in this namespace, so fail closed rather than picking a broader wildcard or guessing.
            return None, (f"most-specific DestinationRule in namespace {safe_label(scope_ns, 48)} for "
                          f"{safe_label(fqdn, 64)} uses a workloadSelector that does not match this gateway; "
                          "cannot fall back to broader wildcard rules (fail closed)")
        if mode == "shared":
            visible_winners = [item for item in selectorless if item[2]]
            if not visible_winners:
                return None, None
            if len(selectorless) > 1:
                return None, (f"multiple shared DestinationRules in namespace {safe_label(scope_ns, 48)} match "
                              f"{safe_label(fqdn, 64)} with equal specificity; TLS/traffic policy resolution is "
                              "ambiguous")
            return visible_winners[0][1], None
        if len(selectorless) > 1:
            return None, (f"multiple visible DestinationRules in namespace {safe_label(scope_ns, 48)} match "
                          f"{safe_label(fqdn, 64)} with equal specificity; TLS/traffic policy resolution is "
                          "ambiguous")
        return selectorless[0][1], None

    def _destination_rule_for_proxy_ns(
        self, fqdn: str, proxy_ns: str, svc_ns: str | None
    ) -> tuple[dict | None, str | None]:
        """Istio ``push_context.destinationRule(proxy_ns, svc_ns, fqdn)`` 3-step lookup."""
        # Step 1: proxy namespace (private-only when proxy_ns == ROOT_NAMESPACE).
        rule, problem = self._select_dr_in_namespace(
            fqdn, proxy_ns, proxy_ns,
            mode="root_private" if proxy_ns == ROOT_NAMESPACE else "local",
        )
        if problem or rule is not None:
            return rule, problem
        # Step 2: service namespace (shared rules, specificity checked before visibility).
        if svc_ns and svc_ns != proxy_ns and svc_ns != ROOT_NAMESPACE:
            rule, problem = self._select_dr_in_namespace(fqdn, svc_ns, proxy_ns, mode="shared")
            if problem or rule is not None:
                return rule, problem
        # Step 3: mesh root namespace (shared rules, specificity checked before visibility).
        return self._select_dr_in_namespace(fqdn, ROOT_NAMESPACE, proxy_ns, mode="shared")

    def _candidate_pod_namespaces(self, fqdn: str, gw_ns: str) -> tuple[list[str], str | None]:
        """All namespaces where gateway pods could reside that might change DestinationRule resolution."""
        namespaces: list[str] = []

        def add_ns(ns: str) -> None:
            if ns and ns not in namespaces:
                namespaces.append(ns)

        add_ns(gw_ns)
        add_ns(ROOT_NAMESPACE)
        for rule in self.destination_rules:
            ns, _name = _meta(rule)
            spec = mapping(rule.get("spec"))
            specificity, host_problem = self._dr_host_specificity(spec.get("host"), ns, fqdn)
            if specificity is None and host_problem is None:
                continue
            is_public, _is_private, _is_shared, targets, exp_problem = self._parse_dr_export_to(spec, ns)
            if exp_problem is not None:
                return [], exp_problem
            add_ns(ns)
            if not is_public and targets:
                for target_ns in sorted(targets):
                    add_ns(target_ns)
        add_ns(_UNLISTED_GATEWAY_POD_NS)
        return namespaces, None

    def _destination_rule(self, fqdn: str, gw_ns: str, svc_ns: str | None) -> tuple[dict | None, str | None]:
        """Select the effective Istio DestinationRule for a Gateway in ``gw_ns``.

        Static Istio CRDs do not declare which namespace the gateway *pods* run in (commonly
        ``istio-system``, ``istio-ingress``, or ``gw_ns``). Evaluate the lookup across ``gw_ns``,
        ``ROOT_NAMESPACE``, every namespace holding a DestinationRule matching ``fqdn``, every
        namespace explicitly named in such a rule's ``exportTo``, and a sentinel unlisted namespace,
        and fail closed whenever any two candidate pod namespaces resolve to different DestinationRules.
        """
        candidates, problem = self._candidate_pod_namespaces(fqdn, gw_ns)
        if problem:
            return None, problem
        first_rule: dict | None = None
        first_ns: str | None = None
        for proxy_ns in candidates:
            rule, lookup_problem = self._destination_rule_for_proxy_ns(fqdn, proxy_ns, svc_ns)
            if lookup_problem:
                return None, lookup_problem
            if first_ns is None:
                first_rule, first_ns = rule, proxy_ns
            elif rule is not first_rule:
                other_desc = (
                    "an unlisted gateway pod namespace"
                    if proxy_ns == _UNLISTED_GATEWAY_POD_NS
                    else f"namespace '{safe_label(proxy_ns, 48)}'"
                )
                return None, (f"DestinationRule resolution for {safe_label(fqdn, 64)} differs depending on whether "
                              f"the gateway pods run in namespace '{safe_label(first_ns, 48)}' or {other_desc}; "
                              "policy resolution is ambiguous")
        return first_rule, None

    @staticmethod
    def _effective_policy(rule: dict, port: int | None) -> dict:
        """The DestinationRule trafficPolicy for one port. A matching portLevelSettings entry replaces the whole
        destination-level policy: settings it omits take their defaults, they are not inherited (Istio
        ``GetPortLevelTrafficPolicy`` in pilot/pkg/networking/util/util.go)."""
        policy = mapping(mapping(rule.get("spec")).get("trafficPolicy"))
        for level in seq(policy.get("portLevelSettings")):
            level = mapping(level)
            if util.parse_port(mapping(level.get("port")).get("number")) == port:
                return {k: v for k, v in level.items() if k != "port"}
        return policy

    def _resilience(self, rule: dict | None, port: int | None, ref: str, targets: list,
                    discovered: bool = False) -> tuple[dict | None, dict]:
        """(passive health check, per-proxy pool settings) from outlierDetection and connectionPool.

        Discovered targets are individual pods, the hosts Istio's outlier detection ejects."""
        if rule is None:
            return None, dict(DEFAULT_POOL_SETTINGS)
        # A wildcard rule serves several destinations, and what it becomes depends on their endpoints.
        cache_key = (id(rule), port, discovered, ref, tuple(target.host for target in targets))
        if cache_key in self.resilience_cache:  # one report per destination, however many routes use it
            return self.resilience_cache[cache_key]
        policy = self._effective_policy(rule, port)
        self._report_fields(ISTIO_TRAFFIC_POLICY, policy, ref)
        balancer = mapping(policy.get("loadBalancer"))
        self._report_fields(ISTIO_LOAD_BALANCER, balancer, ref)
        consistent = mapping(balancer.get("consistentHash"))
        self._report_fields(ISTIO_CONSISTENT_HASH, consistent, ref)
        hash_cookie = mapping(consistent.get("httpCookie"))
        self._report_fields(ISTIO_HASH_COOKIE, hash_cookie, ref)
        for item in self._hash_cookie(hash_cookie)[2] if hash_cookie else ():
            self.report.add(item.severity, item.code, ref, item.message, item.action)
        passive = None
        if isinstance(policy.get("outlierDetection"), dict):
            passive = istio_outlier_passive(policy["outlierDetection"], discovered or endpoints_are_hosts(targets),
                                            self.report, ref, None if discovered else len(targets))
        settings = dict(DEFAULT_POOL_SETTINGS)
        if isinstance(policy.get("connectionPool"), dict):
            settings.update(istio_connection_pool(policy["connectionPool"], self.report, ref))
        self.resilience_cache[cache_key] = (passive, settings)
        return passive, settings

    def _hash_cookie(self, cookie: dict) -> tuple[dict, list[ReportEntry], list[Caveat]]:
        """The Ferrum settings for a hash cookie's ``attributes``, and what to report about them, with an empty ref: the
        attributes that Ferrum does not send, and their fields that are not migrated.

        Read once per cookie: a wildcard rule can serve many destinations, and each of them many routes."""
        if id(cookie) not in self.hash_cookies:
            settings, lost = hash_cookie_attributes(cookie)
            fields = Report(PLATFORM, "")
            for attribute in cookie_attributes(cookie):
                report_omitted_fields(fields, PLATFORM, "", ISTIO_HASH_COOKIE_ATTRIBUTE.label,
                                      ISTIO_HASH_COOKIE_ATTRIBUTE.omitted(attribute))
            self.hash_cookies[id(cookie)] = (settings, lost_cookie_attributes(lost, "istio-hash", ""), fields.caveats)
        return self.hash_cookies[id(cookie)]

    def _traffic_policy(self, rule: dict | None, port: int | None, ref: str, se_sans: list[str] | None = None):
        """(tls, scheme, algorithm, hash policy, refusal reason). No algorithm means that the source names none."""
        tls = TlsSpec()
        if rule is None:
            return tls, "http", None, None, None
        policy = self._effective_policy(rule, port)
        if policy.get("proxyProtocol") is not None:
            return tls, "http", "round_robin", None, (
                "DestinationRule proxyProtocol makes Istio send a PROXY protocol header to the backend, which Ferrum "
                "does only on TCP proxies")
        if mistyped(mapping(rule.get("spec")), {"trafficPolicy": dict}) or mistyped(policy, {"tls": dict}):
            return tls, "http", "round_robin", None, "DestinationRule trafficPolicy or its tls is not a mapping"
        levels = mapping(mapping(rule.get("spec")).get("trafficPolicy")).get("portLevelSettings")
        if levels is not None and not (isinstance(levels, list) and all(
                util.parse_port(mapping(mapping(level).get("port")).get("number")) for level in levels)):
            # The setting that cannot be read may be the TLS of this port.
            return tls, "http", "round_robin", None, (
                "DestinationRule portLevelSettings has an entry that cannot be read")
        tls_policy = mapping(policy.get("tls"))
        mode = str(tls_policy.get("mode", "DISABLE")).upper()
        scheme = "http"
        if mode in ("SIMPLE", "MUTUAL"):
            scheme = "https"
            tls.verify = not tls_policy.get("insecureSkipVerify")
            if tls_policy.get("credentialName") or tls_policy.get("caCertCredentialName"):
                return tls, scheme, "round_robin", None, (
                    "DestinationRule credentialName/caCertCredentialName (Kubernetes Secret) is never read")
            extra_tls = [k for k in ("caCrl", "verifyCertificateSpki", "verifyCertificateHash") if tls_policy.get(k)]
            if extra_tls:
                return tls, scheme, "round_robin", None, (
                    "DestinationRule TLS validation constraints (" + ", ".join(extra_tls) + ") are not supported")
            if isinstance(tls_policy.get("caCertificates"), str):
                tls.ca_path = tls_policy["caCertificates"]
            if isinstance(tls_policy.get("sni"), str):
                tls.sni = tls_policy["sni"]
            raw_dr_sans = tls_policy.get("subjectAltNames")
            if raw_dr_sans is not None:
                parsed_dr_sans = str_list(raw_dr_sans)
                if parsed_dr_sans is None:
                    return tls, scheme, "round_robin", None, "DestinationRule subjectAltNames has unexpected types"
                sans = parsed_dr_sans
            else:
                sans = []
            if not sans:
                if se_sans is None:
                    return tls, scheme, "round_robin", None, "ServiceEntry subjectAltNames has unexpected types"
                sans = list(se_sans)
            if any(not util.valid_backend_tls_san(s) for s in sans):
                return tls, scheme, "round_robin", None, "DestinationRule/ServiceEntry subjectAltNames entry is not representable"
            tls.san_allow_list = sans
            if mode == "MUTUAL":
                cert, key = tls_policy.get("clientCertificate"), tls_policy.get("privateKey")
                if not (isinstance(cert, str) and cert.strip() and isinstance(key, str) and key.strip()):
                    return tls, scheme, "round_robin", None, "MUTUAL TLS without client certificate file paths"
                tls.client_cert_path, tls.client_key_path = cert, key
        elif mode == "ISTIO_MUTUAL":
            return tls, scheme, "round_robin", None, "ISTIO_MUTUAL needs mesh identity; use Ferrum mesh mode"
        elif mode != "DISABLE":
            return tls, scheme, "round_robin", None, f"DestinationRule TLS mode {safe_label(mode, 32)} is not supported"
        balancer = mapping(policy.get("loadBalancer"))
        algorithm, hash_on = None, None
        simple = str(balancer.get("simple") or "UNSPECIFIED").upper()
        if simple != "UNSPECIFIED":
            algorithm = {"ROUND_ROBIN": "round_robin", "LEAST_REQUEST": "least_connections",
                         "LEAST_CONN": "least_connections", "RANDOM": "random"}.get(simple)
            if algorithm is None:
                algorithm = "round_robin"
                self.report.warning("istio-lb-algorithm", ref,
                                    "The loadBalancer algorithm has no equivalent; using round robin.")
        consistent = mapping(balancer.get("consistentHash"))
        if consistent:
            algorithm = "round_robin"
            if consistent.get("httpHeaderName"):
                header_key = hash_on_value("header", consistent["httpHeaderName"])
                if header_key is None:
                    self.report.warning("istio-hash", ref, "consistentHash httpHeaderName is not an HTTP token Ferrum "
                                        "accepts; round robin.")
                else:
                    algorithm, hash_on = "consistent_hashing", header_key
            elif mapping(consistent.get("httpCookie")).get("name"):
                cookie = consistent["httpCookie"]
                attributes, entries, _fields = self._hash_cookie(cookie)
                cookie_hash, cookie_config = envoy_cookie_hash(cookie, attributes, self.report, "istio-hash", ref)
                if cookie_hash is not None:
                    # Ferrum issues this cookie only if the destination is not merged into a weighted split.
                    lost = [(severity, code, ref, *text) for severity, code, _ref, *text in entries]
                    algorithm, hash_on = "consistent_hashing", (cookie_hash, cookie_config, lost)
            elif consistent.get("useSourceIp"):
                algorithm, hash_on = "consistent_hashing", "ip"
            else:
                self.report.warning("istio-hash", ref, "consistentHash source has no equivalent; round robin.")
        # (hash_on, hash_on_cookie_config, caveats of the route), or None without consistent hashing.
        hash_policy = hash_on if isinstance(hash_on, tuple) else ((hash_on, None, []) if hash_on else None)
        return tls, scheme, algorithm, hash_policy, None


_GRPC_STATUS_NAMES = {
    "OK": 0, "CANCELLED": 1, "UNKNOWN": 2, "INVALID_ARGUMENT": 3, "DEADLINE_EXCEEDED": 4,
    "NOT_FOUND": 5, "ALREADY_EXISTS": 6, "PERMISSION_DENIED": 7, "RESOURCE_EXHAUSTED": 8,
    "FAILED_PRECONDITION": 9, "ABORTED": 10, "OUT_OF_RANGE": 11, "UNIMPLEMENTED": 12,
    "INTERNAL": 13, "UNAVAILABLE": 14, "DATA_LOSS": 15, "UNAUTHENTICATED": 16,
}


def _translate_istio_fault(raw: Any) -> tuple[str, Any]:
    if not isinstance(raw, dict):
        return "drop", "fault must be a mapping"
    delay_cfg: dict[str, Any] | None = None
    abort_cfg: dict[str, Any] | None = None
    if raw.get("delay") is not None:
        delay = raw.get("delay")
        if not isinstance(delay, dict) or delay.get("exponentialDelay") is not None:
            return "drop", "unsupported fault delay shape"
        duration_ms = util.parse_go_duration_ms(delay.get("fixedDelay"))
        if duration_ms is None:
            return "drop", "delay.fixedDelay is missing or invalid"
        pct_obj = delay.get("percentage")
        if isinstance(pct_obj, dict) and pct_obj.get("value") is not None:
            raw_pct = pct_obj["value"]
        elif delay.get("percent") is not None:
            raw_pct = delay["percent"]
        else:
            return "drop", "delay requires an explicit percentage"
        pct = parse_percentage(raw_pct)
        if pct is None:
            return "drop", "delay percentage is invalid"
        if pct > 0.0:
            delay_cfg = {"duration_ms": duration_ms, "percentage": pct}
    if raw.get("abort") is not None:
        abort = raw.get("abort")
        if not isinstance(abort, dict) or abort.get("http2Error") is not None:
            return "drop", "unsupported fault abort shape"
        pct_obj = abort.get("percentage")
        if not isinstance(pct_obj, dict) or pct_obj.get("value") is None:
            return "drop", "abort requires an explicit percentage"
        pct = parse_percentage(pct_obj["value"])
        if pct is None:
            return "drop", "abort percentage is invalid"
        http_raw = abort.get("httpStatus")
        grpc_raw = abort.get("grpcStatus")
        if http_raw is not None and grpc_raw is not None:
            return "drop", "abort cannot set both httpStatus and grpcStatus (mutually exclusive in Istio)"
        http_status = util.as_int(http_raw) if http_raw is not None else None
        grpc_code: int | None = None
        if grpc_raw is not None:
            if isinstance(grpc_raw, str) and grpc_raw.upper() in _GRPC_STATUS_NAMES:
                grpc_code = _GRPC_STATUS_NAMES[grpc_raw.upper()]
            else:
                grpc_code = util.as_int(grpc_raw)
            if grpc_code is None:
                return "drop", "abort.grpcStatus is not representable"
            # Envoy/Istio send HTTP 200 for gRPC-status aborts; Ferrum uses status_code directly on HTTP requests.
            http_status = 200
        if http_status is None:
            return "drop", "abort.httpStatus is missing or invalid"
        if pct > 0.0:
            abort_cfg = {"status_code": http_status, "percentage": pct, "body": "fault filter abort"}
            if grpc_code is not None:
                abort_cfg["grpc_status"] = grpc_code
    if delay_cfg is None and abort_cfg is None:
        return "omit", None
    cfg, err = fault_injection_config(abort=abort_cfg, delay=delay_cfg)
    return ("plugin", cfg) if cfg is not None else ("drop", err)


#: ServerTLSSettings.TLSmode in istio/api. The report names a mode only from this list, never the text of the input.
SERVER_TLS_MODES = ("PASSTHROUGH", "SIMPLE", "MUTUAL", "AUTO_PASSTHROUGH", "ISTIO_MUTUAL", "OPTIONAL_MUTUAL")


def _server_tls_mode(value: Any) -> str | None:
    """The TLS mode of a Gateway server, or None for one that Istio does not know.

    The protobuf default is PASSTHROUGH: Istio does not terminate TLS for a server that sets no mode, so it serves none
    of the HTTP routes.
    """
    if value is None or value == "":
        return "PASSTHROUGH"
    mode = value.upper() if isinstance(value, str) else None
    return mode if mode in SERVER_TLS_MODES else None


def _bind_address(value: Any) -> str | None:
    """A Gateway Server ``bind``: None for unset or a wildcard address, else the restricted address/socket."""
    if value is None:
        return None
    text = str(value).strip()
    if text in ("", "0.0.0.0", "::", "[::]"):
        return None
    return text


def _selectors_disjoint(gateway_selector: dict, policy_labels: dict) -> bool:
    """Whether no pod can match both label selectors: some key is pinned to different values.

    An empty Gateway selector, or labels the Gateway selector does not mention, prove nothing: one pod can
    carry every label of both selectors.
    """
    return any(key in gateway_selector and str(gateway_selector[key]) != str(value)
               for key, value in policy_labels.items())


def _target_ref_may_apply(ref: dict, policy_ns: str, gw_ns: str, gw_name: str, gateway_selector: dict) -> bool:
    """Whether a policy ``targetRef`` entry may apply to the legacy Gateway's workloads (fail closed).

    A Kubernetes Gateway API ``targetRef`` (``kind: Gateway``) attaches to gateway pods carrying either
    ``gateway.networking.k8s.io/gateway-name: <name>`` or legacy ``istio.io/gateway-name: <name>``. Under the
    same disjointness invariant as workload selectors, a ``kind: Gateway`` targetRef is provably unrelated only
    when it is well-formed, does not name this Gateway, AND ``gateway_selector`` pins BOTH gateway-name label
    keys to values different from the referenced Gateway name. Malformed refs (non-string namespace/group),
    ``kind: GatewayClass``, and unrecognized kind/group combinations always apply.
    """
    raw_kind = ref.get("kind")
    raw_name = ref.get("name")
    raw_ns = ref.get("namespace")
    raw_group = ref.get("group")
    if not (isinstance(raw_kind, str) and raw_kind and raw_kind == raw_kind.strip()
            and isinstance(raw_name, str) and raw_name and raw_name == raw_name.strip()):
        return True
    if raw_ns is not None and (not isinstance(raw_ns, str) or not raw_ns or raw_ns != raw_ns.strip()):
        return True
    if raw_group is not None and (not isinstance(raw_group, str) or raw_group != raw_group.strip()):
        return True
    ref_kind = raw_kind
    ref_name = raw_name
    ref_ns = raw_ns if isinstance(raw_ns, str) else policy_ns
    ref_group = raw_group if isinstance(raw_group, str) else ""
    # Istio targetRef attachment is strictly same-namespace; cross-namespace targetRefs are invalid and fail closed.
    if ref_ns != policy_ns:
        return True
    if (ref_kind == "Service" and ref_group == "") or (ref_kind == "ServiceEntry" and ref_group == "networking.istio.io"):
        return False
    if ref_kind == "Gateway" and ref_group == "gateway.networking.k8s.io":
        if ref_name == gw_name and ref_ns == gw_ns:
            return True
        return not (
            _selectors_disjoint(gateway_selector, {"gateway.networking.k8s.io/gateway-name": ref_name})
            and _selectors_disjoint(gateway_selector, {"istio.io/gateway-name": ref_name})
        )
    return True


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


#: Kubernetes object names / namespaces (RFC 1123 label) and Service port names (IANA_SVC_NAME, at most 15
#: characters); Ferrum's discovery copies them into the EndpointSlice query.
_DNS_LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
_PORT_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?")


def _fqdn(host: str, namespace: str) -> str:
    """Resolve a rule's host as Istio does (pilot ``ResolveShortnameToFQDN``): only a short name without a dot is
    expanded to ``<name>.<rule namespace>.svc.cluster.local``. A host with a dot (``httpbin.org``,
    ``reviews.prod``), an IP address and ``*`` are taken as written; ``reviews.prod`` is not a Service shorthand."""
    if "." in host or "*" in host or _is_ip(host):
        return host
    return f"{host}.{namespace}.svc.cluster.local"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _bind_hosts(vs_hosts: list[str], vs_ns: str, gw_ns: str, server_hosts: list[str]) -> tuple[list[str], bool]:
    """Named hosts a VirtualService serves through one Gateway server, and whether it serves any host there."""
    result: list[str] = []
    any_host = False
    for entry in server_hosts:
        ns_filter, _, host = entry.rpartition("/")
        ns_filter = ns_filter or "*"
        if ns_filter not in ("*", vs_ns) and not (ns_filter == "." and vs_ns == gw_ns):
            continue
        host = host.lower()
        for vs_host in vs_hosts:
            if vs_host == "*" and host == "*":
                any_host = True
            elif vs_host == "*":
                result.append(host)
            elif host == "*" or matching.host_cover(host, vs_host):
                result.append(vs_host)
            elif matching.host_cover(vs_host, host):
                result.append(host)
    return list(dict.fromkeys(result)), any_host


def translate(text: str, fmt: str, ctx: SourceContext) -> Plan:
    documents = load_structured(text, fmt, ctx.limits, allow_multi=True)
    objects: list[dict] = []
    for document in documents:
        if not isinstance(document, dict):
            raise InputError("every YAML document must be a Kubernetes object")
        if document.get("kind") == "List":
            for item in seq(document.get("items")):
                if not isinstance(item, dict):
                    raise InputError("every List item must be a Kubernetes object")
                objects.append(item)
        else:
            objects.append(document)
    return _Istio(objects, ctx).run()
