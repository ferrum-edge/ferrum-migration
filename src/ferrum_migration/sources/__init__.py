"""Source platform translators. Each exposes ``translate(text, fmt, ctx) -> Plan``.

This package holds only what the command line needs before a translator runs. A translator is imported when it is
selected, so informational commands load none and a defect in one cannot affect another.
"""

from __future__ import annotations

import importlib
from collections.abc import Iterator, Mapping
from types import ModuleType

#: Every source platform; each is translated by the module of the same name in this package.
DESCRIPTIONS = {
    "kong": "Kong Gateway declarative config (DB-less kong.yml or decK dump; YAML/JSON)",
    "nginx": "NGINX OSS http reverse-proxy configuration (nginx.conf syntax, one file, includes not followed)",
    "traefik": "Traefik OSS dynamic configuration, file provider http section (YAML/TOML/JSON)",
    "envoy": "Envoy v3 static bootstrap with static_resources HTTP listeners (YAML/JSON)",
    "tyk": "Tyk Gateway API definitions, classic and Tyk OAS, with tyk.conf and policies in one bundle (JSON/YAML)",
    "istio": "Istio networking CRDs: Gateway, VirtualService, DestinationRule, ServiceEntry (multi-doc YAML)",
}

#: Traefik only. With it the operator states, after verifying the Traefik deployment, that the
#: input includes every effective routing, TLS and access control within the converted scope (static entryPoints,
#: the dynamic configuration and every other provider), or that no additional control applies. It is the operator's
#: scoped representation; the converter cannot check it and never treats it as a validation.
CONTROLS_ASSERTION_FLAG = "--assert-traefik-input-includes-effective-controls"
#: Kong only. The operator's statement that Kong resolved no client address from trusted proxies
#: (see ``kong._client_ip_control``).
REAL_IP_ASSERTION_FLAG = "--assert-kong-trusted-ips-empty"
#: NGINX only. The operator's statement, made after checking the proxies, that every ``set_real_ip_from`` proxy writes
#: the client address as one bare IP address: alone in a named ``real_ip_header``, or appended to ``X-Forwarded-For``
#: as its own comma-separated entry. The converter cannot check it and never treats it as a validation.
BARE_ADDRESSES_ASSERTION_FLAG = "--assert-nginx-trusted-proxies-write-bare-addresses"
#: Tyk only. The operator's statement that clients connect to Tyk directly and send neither X-Real-IP nor
#: X-Forwarded-For, so Tyk checked its IP lists against the connection's address (see ``tyk._ip_lists``).
TYK_CLIENT_IP_ASSERTION_FLAG = "--assert-tyk-clients-connect-directly"


def load_translator(platform: str) -> ModuleType:
    """Import the translator of ``platform``, one of ``DESCRIPTIONS``."""
    if platform not in DESCRIPTIONS:
        raise ValueError("unknown source platform")
    return importlib.import_module(f"{__name__}.{platform}")


class _Translators(Mapping[str, ModuleType]):
    """The translators by platform; looking one up imports it and no other."""

    def __getitem__(self, platform: str) -> ModuleType:
        if platform not in DESCRIPTIONS:
            raise KeyError(platform)
        return load_translator(platform)

    def __contains__(self, platform: object) -> bool:
        return platform in DESCRIPTIONS

    def __iter__(self) -> Iterator[str]:
        return iter(DESCRIPTIONS)

    def __len__(self) -> int:
        return len(DESCRIPTIONS)


SOURCES: Mapping[str, ModuleType] = _Translators()

__all__ = ["SOURCES", "DESCRIPTIONS"]
