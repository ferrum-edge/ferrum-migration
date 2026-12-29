"""Render a ``ferrum.conf`` (``KEY=value``) profile for the intended run mode.

Only settings present in Ferrum Edge's public settings inventory
(``src/config/public_env_inventory.rs`` at the reference commit) are emitted.
Secrets are never written: secret-bearing settings appear as comments that tell
the operator to export the matching ``*_FILE`` variable in the environment
(Ferrum resolves ``_FILE`` suffixes from the environment only, never from
``ferrum.conf``). Values the tool cannot know are left as ``# REQUIRED`` comments
so the file stays valid until the operator fills them in.
"""

from __future__ import annotations

import re

from . import FERRUM_EDGE_REFERENCE_COMMIT, __version__
from .errors import InputError
from .model import SettingsHints

RUN_MODES = ("file", "database", "cp", "dp")

#: Environment-variable form of the profile, for ``docker run --env-file`` and Kubernetes ConfigMaps (``envFrom``).
ENV_FILE_NAME = "ferrum.env"

#: Settings the official Ferrum Edge image sets in its environment (ferrum-edge ``Dockerfile.release`` at the reference
#: commit). Ferrum gives environment variables precedence over ``ferrum.conf`` (``resolve_var`` in
#: ``src/config/env_config.rs``), so these replace the profile's values unless the profile is applied as environment.
#: Images before v1.2.0 also set the listener ports.
IMAGE_ENVIRONMENT = (("FERRUM_MODE", "database"), ("FERRUM_LOG_LEVEL", "warn"))
IMAGE_ENVIRONMENT_TEXT = ", ".join(f"{key}={value}" for key, value in IMAGE_ENVIRONMENT)

#: Subset of Ferrum's public settings inventory that this tool may mention.
KNOWN_SETTINGS = frozenset({
    "FERRUM_MODE", "FERRUM_FILE_CONFIG_PATH", "FERRUM_LOG_LEVEL", "FERRUM_NAMESPACE",
    "FERRUM_PROXY_HTTP_PORT", "FERRUM_PROXY_HTTPS_PORT", "FERRUM_PROXY_BIND_ADDRESS",
    "FERRUM_ADMIN_BIND_ADDRESS", "FERRUM_ADMIN_HTTP_PORT", "FERRUM_ADMIN_JWT_SECRET",
    "FERRUM_FRONTEND_TLS_CERT_PATH", "FERRUM_FRONTEND_TLS_KEY_PATH",
    "FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH", "FERRUM_MAX_REQUEST_BODY_SIZE_BYTES",
    "FERRUM_TRUSTED_PROXIES", "FERRUM_REAL_IP_HEADER", "FERRUM_BASIC_AUTH_HMAC_SECRET",
    "FERRUM_DB_TYPE", "FERRUM_DB_URL", "FERRUM_CP_GRPC_LISTEN_ADDR", "FERRUM_CP_DP_GRPC_JWT_SECRET",
    "FERRUM_DP_CP_GRPC_URLS", "FERRUM_ENABLE_HTTP3", "FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP",
    "FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS", "FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS",
    "FERRUM_K8S_CONTROLLER_ENABLED", "FERRUM_K8S_WATCH_ISTIO_CRDS",
    "FERRUM_TLS_MIN_VERSION", "FERRUM_TLS_CIPHER_SUITES", "FERRUM_TLS_KEY_EXCHANGE_GROUPS",
})


def conf_value(key: str, value: object) -> str:
    """Render ``value`` so Ferrum's ``ferrum.conf`` parser reads back exactly the same string.

    Ferrum (``src/config/conf_file.rs``) splits lines on newlines, trims each line and value, treats a value
    starting with ``"`` or ``'`` as quoted up to the next identical quote (no escapes), and otherwise ends an
    unquoted value at the first `` #``. Values that need it are quoted; values that cannot round-trip (empty,
    non-printable or line-breaking characters, or both quote characters when quoting is required) raise
    :class:`InputError` before anything is written. The message never contains the value.
    """
    text = str(value)
    if not text or not all(ch.isprintable() for ch in text):
        raise InputError(f"a source-derived value for {key} cannot be written safely in ferrum.conf syntax "
                         "(empty, or it contains control, line-breaking or other non-printable characters)")
    if text == text.strip() and text[0] not in "\"'" and " #" not in text:
        return text
    for quote in ('"', "'"):
        if quote not in text:
            return f"{quote}{text}{quote}"
    raise InputError(f"a source-derived value for {key} cannot be written safely in ferrum.conf syntax (it needs "
                     "quoting but contains both quote characters)")


def writable_setting(key: str, value: str) -> bool:
    """Whether ``key=value`` can be written as an active setting in both ``ferrum.conf`` and ``ferrum.env``."""
    try:
        rendered = conf_value(key, value)
    except InputError:
        return False
    line = f"{key}={rendered}\n"
    return bool(rendered) and not ENV_UNSAFE.search(rendered) and len(line.encode("utf-8")) <= MAX_ENV_LINE_BYTES


class _Lines:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def comment(self, text: str) -> None:
        self.lines.append(f"# {text}" if text else "#")

    def put(self, key: str, value: object, note: str | None = None) -> None:
        assert key in KNOWN_SETTINGS, key
        rendered = conf_value(key, value)  # fail closed: never write a setting Ferrum would read differently
        if note:
            self.comment(note)
        self.lines.append(f"{key}={rendered}")

    def suggest(self, key: str, value: object, note: str) -> None:
        assert key in KNOWN_SETTINGS, key
        self.comment(note)
        try:
            rendered = conf_value(key, value)
        except InputError:
            # Only a commented suggestion: omit the value rather than break out of the comment line.
            self.comment(f"{key}: the source value cannot be written safely in ferrum.conf syntax; set it manually.")
            return
        self.lines.append(f"# {key}={rendered}")

    def blank(self) -> None:
        self.lines.append("")


def render(run_mode: str, platform: str, settings: SettingsHints, tls_only: bool, basic_auth_used: bool,
           resources_name: str) -> str:
    if run_mode not in RUN_MODES:
        raise ValueError(run_mode)
    out = _Lines()
    out.comment(f"Generated by ferrum-migration {__version__} from {platform} input for FERRUM_MODE={run_mode}.")
    out.comment(f"Settings names verified against Ferrum Edge {FERRUM_EDGE_REFERENCE_COMMIT[:12]}.")
    out.comment("This file contains no secrets. Export secret settings as *_FILE variables in the process")
    out.comment("environment (Ferrum does not resolve *_FILE suffixes from ferrum.conf). Review before use.")
    out.comment(f"{ENV_FILE_NAME} repeats every active setting below and, applied as environment variables, wins over")
    out.comment(f"this file: when you change a setting (database, gRPC, certificate or CA paths), change it in {ENV_FILE_NAME} too.")
    out.blank()
    out.put("FERRUM_MODE", run_mode)
    out.put("FERRUM_LOG_LEVEL", "info")
    out.put("FERRUM_ADMIN_BIND_ADDRESS", "127.0.0.1", "Keep the admin API on loopback; see Ferrum docs before exposing it.")
    if run_mode == "file":
        out.suggest("FERRUM_FILE_CONFIG_PATH", resources_name,
                    f"Pass --spec {resources_name} (see the report's next steps) or set an absolute path here. "
                    "Without either, `ferrum-edge run` discovers ./resources.yaml before ./resources.json.")
    out.blank()

    # The emitter records which listeners every live route may be served on; a caller without a plan falls back to
    # the TLS-only flag. The rendered settings are checked against it below (assert_listener_invariant).
    protocols = settings.frontend_protocols or ("https" if tls_only else "both")
    if protocols not in LISTENER_MODES or tls_only != (protocols == "https"):
        raise AssertionError("profile listener mode disagrees with the emitter's frontend decision")
    if run_mode == "cp" and protocols != "both":
        out.comment("Listeners: this control plane serves no proxy traffic. Every data plane that loads these")
        out.comment("resources must open only the listener(s) below, or it serves routes on a protocol the source")
        out.comment("never served them on:")
        if protocols == "http":
            out.lines.append("#   FERRUM_PROXY_HTTPS_PORT=0 and no FERRUM_FRONTEND_TLS_* settings (plaintext only)")
        else:
            out.lines.append("#   FERRUM_PROXY_HTTP_PORT=0 (HTTPS only)")
        out.blank()
    if run_mode == "cp" and settings.client_ip_required and settings.trusted_proxies:
        out.comment("REQUIRED on every data plane that loads these resources: migrated ip_restriction/IP rate limits")
        out.comment("evaluate the client address these proxies report, as the source did:")
        out.suggest("FERRUM_TRUSTED_PROXIES", ",".join(settings.trusted_proxies), "Data plane setting.")
        if settings.real_ip_header:
            # The control plane refuses a data plane whose FERRUM_REAL_IP_HEADER differs from its own (Edge
            # src/grpc/cp_server.rs), so the header is active here as well.
            out.put("FERRUM_REAL_IP_HEADER", settings.real_ip_header,
                    "REQUIRED with the same value on every CP and DP: the control plane refuses data planes whose "
                    "FERRUM_REAL_IP_HEADER differs from its own.")
        out.blank()
    if run_mode == "cp" and settings.tls_settings:
        out.comment("REQUIRED on every data plane that loads these resources: the TLS limits of the source listeners.")
        for key, value in settings.tls_settings.items():
            out.suggest(key, value, "Data plane setting.")
        out.blank()
    if run_mode != "cp":
        out.comment("Listeners")
        if protocols == "https":
            out.put("FERRUM_PROXY_HTTP_PORT", 0, "Source routes require HTTPS: the plaintext listener is disabled.")
        elif settings.main_http_port:
            out.put("FERRUM_PROXY_HTTP_PORT", settings.main_http_port,
                    "Plaintext port from the source (ports below 1024 need CAP_NET_BIND_SERVICE).")
        if protocols == "http":
            out.put("FERRUM_PROXY_HTTPS_PORT", 0,
                    "Migrated routes were served over plaintext in the source: the HTTPS listener is disabled "
                    "explicitly, because Ferrum would open it on its default port whenever frontend TLS material is "
                    "configured and serve these routes there. Do not configure FERRUM_FRONTEND_TLS_* for this "
                    "profile (environment variables override this file).")
        elif settings.main_https_port:
            out.put("FERRUM_PROXY_HTTPS_PORT", settings.main_https_port, "TLS port from the source.")
        if settings.bind_address:
            out.put("FERRUM_PROXY_BIND_ADDRESS", settings.bind_address,
                    "The source only listened on this address; keep Ferrum on it too.")
        needs_cert = protocols != "http" and (protocols == "https" or settings.frontend_tls_expected
                                              or bool(settings.main_https_port))
        pairs = sorted(set(settings.frontend_cert_pairs))
        if needs_cert:
            if len(pairs) == 1 and not settings.frontend_certs_unread:
                out.put("FERRUM_FRONTEND_TLS_CERT_PATH", pairs[0][0], "Certificate path referenced by the source.")
                out.put("FERRUM_FRONTEND_TLS_KEY_PATH", pairs[0][1], "Private key path referenced by the source "
                        "(the tool never reads key files).")
            else:
                if pairs:
                    count = f"{len(pairs)} certificates" if not settings.frontend_certs_unread else "several certificates"
                    out.comment(f"The source used {count}; Ferrum file mode serves one default "
                                "frontend certificate. Choose one (or a SAN certificate covering all hosts).")
                out.comment("REQUIRED for HTTPS: write the certificate and key to files and set:")
                out.lines.append("# FERRUM_FRONTEND_TLS_CERT_PATH=/etc/ferrum/tls/fullchain.pem")
                out.lines.append("# FERRUM_FRONTEND_TLS_KEY_PATH=/etc/ferrum/tls/privkey.pem")
        # HTTPS disabled: no frontend TLS at all (the emitter configured no client CA and refused HTTPS-only routes).
        cas = sorted(set(settings.client_ca_paths)) if protocols != "http" else []
        ca_conflict = settings.client_ca_scope_conflict and protocols != "http"
        if len(cas) == 1 and not ca_conflict:
            out.put("FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH", cas[0],
                    "Every migrated route that required client certificates (mTLS) used this one CA bundle; Ferrum "
                    "applies it to the whole HTTPS listener.")
        elif cas or ca_conflict:
            # Never suggest merging bundles: that would let clients trusted by one source scope reach another.
            out.comment("REVIEW REQUIRED (frontend-client-ca-scope): the source required client certificates from")
            out.comment("several CA bundles on separate servers/listeners. One shared Ferrum listener cannot keep")
            out.comment("those trust scopes apart, so no client CA bundle is configured here and the affected routes")
            out.comment("were refused. Do NOT concatenate the bundles. Use a separately configured Ferrum frontend")
            out.comment("per trust boundary, each with its own FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH, and review")
            out.comment("and validate each one. See migration-report.md.")
        for key, value in settings.tls_settings.items():
            out.put(key, value, "TLS limit of the source listeners. It applies to every TLS connection, also to "
                    "backends.")
        if settings.max_request_body_bytes:
            out.put("FERRUM_MAX_REQUEST_BODY_SIZE_BYTES", settings.max_request_body_bytes,
                    "Largest request body any source route accepted; smaller per-route limits use request_size_limiting.")
        if settings.http3 and protocols != "http":
            out.suggest("FERRUM_ENABLE_HTTP3", "true", "The source enabled HTTP/3 (QUIC).")
        if settings.client_ip_required and settings.trusted_proxies:
            out.put("FERRUM_TRUSTED_PROXIES", ",".join(settings.trusted_proxies),
                    "REQUIRED: migrated ip_restriction/IP rate limits evaluate the client address these proxies "
                    "report, as the source did (without it they would evaluate the proxy's address).")
            if settings.real_ip_header:
                out.put("FERRUM_REAL_IP_HEADER", settings.real_ip_header,
                        "REQUIRED with FERRUM_TRUSTED_PROXIES: the source read the client IP from this header.")
        else:
            if settings.trusted_proxies:
                out.suggest("FERRUM_TRUSTED_PROXIES", ",".join(settings.trusted_proxies),
                            "SUGGESTED: the source trusted these proxies (IP addresses or CIDRs, comma-separated) "
                            "for client-IP resolution.")
            if settings.real_ip_header:
                out.suggest("FERRUM_REAL_IP_HEADER", settings.real_ip_header,
                            "SUGGESTED: the source read the client IP from this header.")
        if settings.proxy_protocol and settings.proxy_protocol_version:
            # Ferrum accepts off|v1|v2|auto per listener and, once enabled, requires the header from
            # FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS peers. Sources whose header was optional, or whose
            # listeners disagree on the version, are reported instead of suggested.
            version = settings.proxy_protocol_version
            note = (f"SUGGESTED: the source required PROXY protocol ({'v1 or v2' if version == 'auto' else version}). "
                    "Enable it only on the listeners that receive it, and set the load balancers' CIDRs below.")
            if protocols != "https":
                out.suggest("FERRUM_FRONTEND_PROXY_PROTOCOL_HTTP", version, note)
            # Only where the source had an HTTPS listener: a plan with nothing live keeps both listeners open.
            if protocols == "https" or (protocols == "both" and (settings.main_https_port
                                                                 or settings.frontend_tls_expected)):
                out.suggest("FERRUM_FRONTEND_PROXY_PROTOCOL_HTTPS", version, note)
            if settings.proxy_protocol_trusted:
                out.suggest("FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS", ",".join(settings.proxy_protocol_trusted),
                            "SUGGESTED: the source accepted PROXY headers from these addresses.")
            else:
                out.lines.append("# FERRUM_FRONTEND_PROXY_PROTOCOL_TRUSTED_CIDRS=<load balancer CIDRs, comma-separated>")
        out.blank()

    if basic_auth_used and run_mode != "cp":
        out.comment("REQUIRED by basic_auth: a unique random secret of at least 32 bytes, exported as")
        out.comment("FERRUM_BASIC_AUTH_HMAC_SECRET_FILE=/run/secrets/ferrum_basic_auth_hmac in the environment.")
        out.blank()

    if run_mode in ("database", "cp"):
        out.comment("Database")
        out.put("FERRUM_DB_TYPE", "sqlite", "Change to postgres, mysql or mongodb as needed.")
        out.comment("REQUIRED: export FERRUM_DB_URL (or FERRUM_DB_URL_FILE when it embeds credentials), e.g.")
        out.lines.append("# FERRUM_DB_URL=sqlite://ferrum.db?mode=rwc")
        out.comment("REQUIRED: export FERRUM_ADMIN_JWT_SECRET_FILE (secret of at least 32 characters).")
        out.blank()
    if run_mode == "cp":
        out.put("FERRUM_CP_GRPC_LISTEN_ADDR", "127.0.0.1:50051", "Loopback by default; use TLS before binding wider.")
        out.comment("REQUIRED: export FERRUM_CP_DP_GRPC_JWT_SECRET_FILE (secret of at least 32 characters).")
        out.blank()
    if run_mode == "dp":
        out.comment("REQUIRED: point the data plane at its control plane(s), e.g.")
        out.lines.append("# FERRUM_DP_CP_GRPC_URLS=https://cp.example.internal:50051")
        out.comment("REQUIRED: export FERRUM_CP_DP_GRPC_JWT_SECRET_FILE (the control plane's value).")
        out.comment("Leave FERRUM_ADMIN_JWT_SECRET unset: a data plane generates a random read-only key at startup and")
        out.comment("must never hold the control plane's admin secret.")
        out.comment("Resources are loaded into the control plane, not into the data plane.")
        out.blank()
    if platform == "istio":
        out.comment("This profile serves an ingress projection of Gateway-bound routes only (no mesh, no workload")
        out.comment("mTLS). Ferrum documents separate Istio CRD support (FERRUM_K8S_CONTROLLER_ENABLED,")
        out.comment("FERRUM_K8S_WATCH_ISTIO_CRDS; see Ferrum docs/mesh.md); ferrum-migration does not exercise it.")
    profile = "\n".join(out.lines).rstrip("\n") + "\n"
    assert_listener_invariant(profile, protocols, run_mode)
    return profile


def active_settings(text: str) -> list[tuple[str, str]]:
    """The active ``KEY=value`` lines of a rendered profile or env file, in order (values as written)."""
    values: list[tuple[str, str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        values.append((key.strip(), value.strip()))
    return values


def render_env(profile: str, run_mode: str) -> str:
    """Render the active settings of the rendered ``profile`` as an env file (``ferrum.env``).

    Ferrum reads ``ferrum.conf`` only for settings the process environment does not set, and the official image sets
    ``FERRUM_MODE`` and ``FERRUM_LOG_LEVEL`` in its environment. Applied as environment variables
    (``docker run --env-file``, Compose ``env_file``, Kubernetes ``envFrom``), these values win instead. Env files
    have no portable quoting or escaping: Docker and Kubernetes keep every character literally, while Compose's default
    parser strips quotes, interpolates ``$``, handles backslashes and drops `` #`` comments. Only values all three read
    identically are written (:data:`ENV_UNSAFE`); any other value rejects the input (fail closed) rather than leaving a
    setting out or changing it. The result must carry exactly the profile's active settings, so it opens the same
    listeners.
    """
    lines = [
        f"# Generated by ferrum-migration {__version__}: the settings of ferrum.conf (FERRUM_MODE={run_mode}) as",
        "# environment variables. Ferrum Edge reads ferrum.conf only for settings the environment does not set, and",
        f"# the official Ferrum Edge image sets {IMAGE_ENVIRONMENT_TEXT}.",
        "# Apply this file so these values win: `docker run --env-file ferrum.env ...`, Compose `env_file`, or a",
        "# Kubernetes ConfigMap created from it (`kubectl create configmap ... --from-env-file=ferrum.env`) used with",
        "# envFrom. Make sure nothing else sets these variables (Compose `environment:`, Kubernetes `env` or a later",
        "# envFrom source, or a FERRUM_*_SOURCE alias that overrides a *_PATH below). Change settings here, not only in",
        "# ferrum.conf. One KEY=value per line; values contain no whitespace, quotes, $, \\ or #, so every loader",
        "# reads them literally. Contains no secrets. Review before use.",
        "",
    ]
    for key, value in active_settings(profile):
        if not value or ENV_UNSAFE.search(value):
            raise InputError(f"a source-derived value for {key} cannot be written safely in {ENV_FILE_NAME} "
                             "(env files have no portable quoting or escaping: Docker, Compose and Kubernetes read a "
                             "value identically only without whitespace, quotes, $, \\, # or backticks)")
        if len(f"{key}={value}\n".encode("utf-8")) > MAX_ENV_LINE_BYTES:
            raise InputError(f"a source-derived value for {key} is too long for {ENV_FILE_NAME} (lines are limited to "
                             f"{MAX_ENV_LINE_BYTES} bytes so that every env-file loader reads them whole)")
        lines.append(f"{key}={value}")
    env = "\n".join(lines) + "\n"
    if active_settings(env) != active_settings(profile):
        raise AssertionError("ferrum.env does not carry exactly the settings of ferrum.conf")
    return env


#: Characters that Docker ``--env-file``, Compose ``env_file`` (default parsing) and Kubernetes ``--from-env-file`` do
#: not all read literally: whitespace (trimmed, or `` #`` comments), quotes (stripped by Compose), ``$`` (Compose
#: interpolation), backslashes (escapes) and ``#``/backticks.
ENV_UNSAFE = re.compile(r"[\s\"'`$\\#]")

#: Longest ``KEY=value`` line (UTF-8 bytes, newline included) written to ``ferrum.env``. This is the converter's own
#: portability policy: ``kubectl create configmap --from-env-file`` can silently drop an over-long line and everything
#: after it, at a length that depends on its version (Go's bufio.Scanner defaults to 64 KiB). 4096 bytes (PATH_MAX on
#: Linux) stays well below that.
MAX_ENV_LINE_BYTES = 4096

#: What a data plane must set when a control-plane profile's resources are served on one protocol only.
DATA_PLANE_LISTENERS = {
    "https": "HTTPS listener: set FERRUM_PROXY_HTTP_PORT=0 (these resources are to be served over HTTPS only)",
    "http": ("plaintext listener: set FERRUM_PROXY_HTTPS_PORT=0 and no FERRUM_FRONTEND_TLS_* settings (the source "
             "served these routes over plaintext only)"),
}

#: Frontend modes the emitter decides (see ferrum._decide_frontend).
LISTENER_MODES = ("http", "https", "both")


def assert_listener_invariant(profile: str, protocols: str, run_mode: str) -> None:
    """Hard invariant on the RENDERED profile: it opens exactly the listeners the emitter decided on.

    Ferrum opens its plaintext listener unless ``FERRUM_PROXY_HTTP_PORT=0`` and its HTTPS listener (default port)
    whenever frontend TLS material is configured unless ``FERRUM_PROXY_HTTPS_PORT=0``, so absent settings prove
    nothing. ``http``: HTTPS explicitly disabled and no active ``FERRUM_FRONTEND_TLS_*``/HTTP/3 setting; ``https``:
    plaintext explicitly disabled; ``both``: neither disabled. A control plane renders no proxy listeners. A
    violation is a tool bug: it raises, and the CLI writes nothing.
    """
    if protocols not in LISTENER_MODES:
        raise AssertionError("unknown frontend listener mode")
    if run_mode == "cp":
        return
    values: dict[str, str] = {}
    for line in profile.splitlines():
        text = line.strip()
        if not text or text.startswith("#") or "=" not in text:
            continue
        key, _, value = text.partition("=")
        values[key.strip()] = value.strip()
    http_off = values.get("FERRUM_PROXY_HTTP_PORT") == "0"
    https_off = values.get("FERRUM_PROXY_HTTPS_PORT") == "0"
    tls_active = any(key.startswith("FERRUM_FRONTEND_TLS_") or key == "FERRUM_ENABLE_HTTP3" for key in values)
    if protocols == "http":
        valid = https_off and not http_off and not tls_active
    elif protocols == "https":
        valid = http_off and not https_off
    else:
        valid = not http_off and not https_off
    if not valid:
        raise AssertionError("rendered listener settings do not match the emitter's frontend decision")


def next_steps(run_mode: str, resources_name: str, tls_only: bool, basic_auth_used: bool,
               secrets_emitted: int, frontend_protocols: str = "both") -> list[str]:
    steps = ["Read every error and warning in this report. An error marks an item that was refused, one that is "
             "fail-closed until you complete it, or one that works but is less strict than in the source. The summary "
             "counts the refused routes and the fail-closed placeholders."]
    keep_secrets = ("Nothing else may set these variables: remove or reconcile Compose `environment:` entries (they win "
                    "over env_file), Kubernetes `env` entries and later envFrom sources, and FERRUM_*_SOURCE aliases "
                    "(for example FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_SOURCE, which wins over the *_PATH setting). "
                    f"Make later changes to active settings in {ENV_FILE_NAME} as well as ferrum.conf. Keep secret "
                    "variables (for example FERRUM_BASIC_AUTH_HMAC_SECRET or FERRUM_BASIC_AUTH_HMAC_SECRET_FILE) in "
                    "the environment: Ferrum reads *_FILE variables only from there.")
    if run_mode == "cp":
        steps.append(f"Environment variables override ferrum.conf: Ferrum Edge reads it only for settings the "
                     f"environment does not set, and the official Ferrum Edge container image sets "
                     f"{IMAGE_ENVIRONMENT_TEXT}. Apply {ENV_FILE_NAME} (the same settings, FERRUM_MODE=cp) as "
                     "environment variables to the control-plane process only, for example `docker run --env-file "
                     f"{ENV_FILE_NAME}` or a Kubernetes ConfigMap from it with envFrom, and make sure nothing else sets "
                     f"them. {keep_secrets}")
        steps.append("Data planes need their own settings: the control-plane profile carries no listener, frontend "
                     "TLS or client CA setting. Repeat this conversion with the same input and the same options "
                     "(for example --tls-only), changing only `--run-mode cp` to `--run-mode dp` and using a fresh "
                     f"output directory, and apply that run's {ENV_FILE_NAME} (with its ferrum.conf) to every data "
                     "plane before it serves these resources; it carries the listeners, the frontend certificate "
                     "settings and any client CA the source required.")
        if frontend_protocols in DATA_PLANE_LISTENERS:
            steps.append(f"Every data plane that loads these resources must open only the "
                         f"{DATA_PLANE_LISTENERS[frontend_protocols]} in its own environment, which overrides its "
                         "settings file.")
    else:
        steps.append(f"Environment variables override ferrum.conf: Ferrum Edge reads it only for settings the "
                     f"environment does not set. The official Ferrum Edge container image sets "
                     f"{IMAGE_ENVIRONMENT_TEXT}, which would replace this profile's mode and log level; images "
                     "before v1.2.0 also set the listener ports and would reopen a listener the profile disables. "
                     f"Apply {ENV_FILE_NAME} (the same settings) as environment "
                     f"variables to the Ferrum process, for example `docker run --env-file {ENV_FILE_NAME}`, Compose "
                     "`env_file`, or a Kubernetes ConfigMap from it with envFrom, and make sure nothing else sets "
                     f"them. {keep_secrets}")
    if tls_only and run_mode != "cp":
        steps.append(f"Provide the frontend certificate and key paths in ferrum.conf and {ENV_FILE_NAME} (HTTPS only).")
    steps.append(f"Put every certificate, key and CA file that ferrum.conf or {resources_name} names in place: "
                 "`ferrum-edge validate` reads them and fails when one is missing.")
    if basic_auth_used:
        steps.append("Export FERRUM_BASIC_AUTH_HMAC_SECRET_FILE, the path of a UTF-8 file with a unique random secret of "
                     "at least 32 bytes (whitespace at the end does not count), or FERRUM_BASIC_AUTH_HMAC_SECRET, the "
                     "secret itself: `ferrum-edge validate` and the Ferrum process both need one of them.")
    if run_mode == "file":
        steps.append(f"Validate offline: `ferrum-edge validate --mode file --settings ferrum.conf --spec {resources_name}`.")
        steps.append(f"Try it: `ferrum-edge run --mode file --settings ferrum.conf --spec {resources_name}` in a shell "
                     "where no FERRUM_* variable is set except secrets (for example FERRUM_BASIC_AUTH_HMAC_SECRET or a "
                     "*_FILE variable), or in a container: "
                     f"`docker run --user \"$(id -u):$(id -g)\" --env-file {ENV_FILE_NAME} -v \"$PWD\":/cfg:ro "
                     f"docker.io/ferrumedge/ferrum-edge:v1.5.0 run --mode file --settings /cfg/ferrum.conf --spec /cfg/{resources_name}`. "
                     "The output files are private to you (mode 0600), so the container runs as your user to read "
                     "them; also mount the certificate files at the paths the profile names (readable by that user), "
                     "pass secret variables with -e and mount the files that *_FILE variables name, and publish the "
                     "ports the profile sets.")
    else:
        steps.append(f"Validate the resources in file mode first: `ferrum-edge validate -m file -c {resources_name}`.")
        steps.append("Import them through Ferrum's Admin API yourself. First convert them to JSON and drop the "
                     "file-mode-only top-level `resource_counts` key, which the Admin API does not accept. Then "
                     "choose: `POST /batch` is an additive, all-or-nothing import next to the existing configuration "
                     "(it fails as a whole on conflicts and has a 1 MiB request limit, so split large imports, but "
                     "keep each proxy in one request with its plugins: gateways can serve what one request stored "
                     "before the next one arrives). "
                     "`POST /restore?confirm=true` REPLACES the namespace's entire configuration, so take "
                     "`GET /backup` first. On gateways that already serve traffic, send the restore with "
                     "`If-Match` (see `GET /backup?conditional=true`): without it, a gateway that reloads while the "
                     "restore runs can answer 404 on every route until its next reload. See Ferrum "
                     "docs/admin_batch_api.md and docs/admin_backup_restore.md.")
        steps.append("This tool performs no network I/O, never connects to a live database, and has not "
                     "runtime-tested either import path.")
    if basic_auth_used:
        steps.append("Create Basic-auth credentials in Ferrum's hmac_sha256 format with that Basic-auth HMAC secret; "
                     "source password hashes cannot be converted.")
    if secrets_emitted:
        steps.append(f"{resources_name} contains {secrets_emitted} plaintext credential(s): keep it private "
                     "(mode 0600) and never commit it.")
    return steps
