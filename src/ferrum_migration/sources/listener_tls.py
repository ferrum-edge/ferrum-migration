"""The TLS versions, cipher suites and key exchange groups a source TLS listener accepted, in Ferrum's terms.

Ferrum has one TLS policy for the whole gateway (``FERRUM_TLS_MIN_VERSION``, ``FERRUM_TLS_CIPHER_SUITES``,
``FERRUM_TLS_KEY_EXCHANGE_GROUPS``; Edge ``src/tls/mod.rs``). The translators record the policy of every listener they
migrate, and the emitter derives the gateway's settings from all of them.
"""

from __future__ import annotations

import re
from typing import Any

from ..model import DEFAULT_KEY_EXCHANGE_GROUPS, KEY_EXCHANGE_GROUPS, TLS12_SUITES, SettingsHints, TlsPolicy
from ..report import Report

#: Version names of Envoy (``TLSv1_3``), Istio (``TLSV1_3``) and Traefik (``VersionTLS13``), in lower case. 0: unset.
_VERSIONS = {"": 0, "tls_auto": 0, **{f"tlsv1_{minor}": 10 + minor for minor in range(4)},
             **{f"versiontls1{minor}": 10 + minor for minor in range(4)}}

#: OpenSSL cipher-string words that select Ferrum's suites, beside each suite's own names (openssl ciphers(1)).
_COMMON_WORDS = frozenset("ALL DEFAULT HIGH TLSv1.2 ECDHE EECDH ECDH kECDHE kEECDH".split())
#: Words that select none of them. ``RSA`` is RSA key exchange, and ``SHA256``/``SHA384`` are HMAC suites.
_OTHER_WORDS = frozenset("""
    3DES ADH AECDH AESCCM AESCCM8 ARIA ARIA128 ARIA256 ARIAGCM CAMELLIA CAMELLIA128 CAMELLIA256 CBC
    COMPLEMENTOFALL COMPLEMENTOFDEFAULT DES DH DHE DSS EDH EXP EXPORT EXPORT40 EXPORT56 GOST2012 GOST89 GOST89MAC GOST94
    IDEA KRB5 LOW MD5 MEDIUM NULL PSK RC2 RC4 RSA SEED SHA SHA1 SHA256 SHA384 SRP SSLv2 SSLv3 TLSv1 TLSv1.0 TLSv1.1
    aDH aDSS aECDH aGOST aGOST01 aNULL aPSK aSRP eNULL kDH kDHE kDHEPSK kDHd kDHr kECDH kECDHEPSK kECDHe kECDHr kEDH
    kGOST kPSK kRSA kRSAPSK kSRP
""".split())
_GROUP_NAMES = {
    "x25519": "X25519",
    **dict.fromkeys(("secp256r1", "prime256v1", "p-256", "p256", "curvep256"), "secp256r1"),
    **dict.fromkeys(("secp384r1", "p-384", "p384", "curvep384"), "secp384r1"),
}
#: What :func:`_words` returns for a value that is not a list of names; no reader below accepts it.
_UNREADABLE = "-"


def _suite_words(suite: str) -> frozenset[str]:
    key, auth, cipher = suite.split("-", 2)
    iana = f"TLS_{key}_{auth}_WITH_" + {
        "AES128-GCM-SHA256": "AES_128_GCM_SHA256", "AES256-GCM-SHA384": "AES_256_GCM_SHA384",
        "CHACHA20-POLY1305": "CHACHA20_POLY1305_SHA256"}[cipher]
    words = {suite, iana, iana.replace("POLY1305_SHA256", "POLY1305")}  # Go also accepts the name without the hash
    words |= {"aRSA"} if auth == "RSA" else {"ECDSA", "aECDSA"}
    words |= {"CHACHA20"} if cipher.startswith("CHACHA20") else {"AES", "AESGCM", "FIPS", cipher[:6]}
    return _COMMON_WORDS | words


_WORDS_OF_SUITE = {suite: _suite_words(suite) for suite in TLS12_SUITES}


def version_range(minimum: Any, maximum: Any) -> tuple[bool, bool] | None:
    """Whether TLS 1.2 and TLS 1.3 lie between two version names (None: the default). None for an unknown name."""
    low, high = (_VERSIONS.get("" if value is None else str(value).lower()) for value in (minimum, maximum))
    if low is None or high is None:
        return None
    high = high or 13
    return low <= 12 <= high, low <= 13 == high


def tls12_suites(text: str) -> frozenset[str] | None:
    """The TLS 1.2 suites of Ferrum that an OpenSSL or BoringSSL cipher string selects.

    None when a word is neither a suite name nor a known selector, so what it selects is unknown.
    """
    accepted: set[str] = set()
    removed: set[str] = set()
    for word in re.split(r"[\s:,;|\[\]]+", text):
        if not word or re.fullmatch(r"@(STRENGTH|SECLEVEL=[0-3])", word):
            continue
        operator, selectors = (word[0], word[1:]) if word[0] in "!-+" else ("", word)
        matched = set(TLS12_SUITES)
        for name in selectors.split("+"):
            known = {suite for suite, words in _WORDS_OF_SUITE.items() if name in words}
            if not known and name not in _OTHER_WORDS and not re.fullmatch(r"\w+(-\w+)+|TLS_\w+", name):
                return None
            matched &= known
        if operator == "":
            accepted |= matched - removed
        elif operator != "+":  # "+" only moves suites to the end
            accepted -= matched
            if operator == "!":
                removed |= matched
    return frozenset(accepted)


def exchange_groups(text: str) -> frozenset[str] | None:
    """The key exchange groups of Ferrum in a list of group names; None when it removes groups from a default."""
    groups: set[str] = set()
    for word in re.split(r"[\s:,/]+", text):
        name = word.lstrip("*?").lower()  # OpenSSL 3.5: key share and "ignore if unknown" marks
        if name.startswith("-"):
            return None
        if name in ("auto", "default"):
            groups.update(KEY_EXCHANGE_GROUPS)
        elif name in _GROUP_NAMES:
            groups.add(_GROUP_NAMES[name])
    return frozenset(groups)


def _words(value: Any) -> str:
    """A string or list of names as one string; empty when unset."""
    if value is None or value == []:
        return ""
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return ":".join(value)
    return value if isinstance(value, str) else _UNREADABLE


def restricts_ferrum(versions: tuple[bool, bool] | None, suites: Any, groups: Any) -> bool:
    """Whether a source TLS client accepts less than Ferrum's defaults do, or cannot be compared with them.

    ``versions``: whether it accepts TLS 1.2 and TLS 1.3 (None: unreadable). Ferrum offers both.
    """
    suites, groups = _words(suites), _words(groups)
    accepted = exchange_groups(groups) if groups else frozenset(KEY_EXCHANGE_GROUPS)
    return (versions is None or not all(versions)
            or bool(suites) and tls12_suites(suites) != frozenset(TLS12_SUITES)
            or accepted is None or not accepted >= DEFAULT_KEY_EXCHANGE_GROUPS)


def record_listener_tls(report: Report, settings: SettingsHints, source: str, ref: str,
                        versions: tuple[bool, bool] | None, suites: Any, groups: Any) -> str | None:
    """Record what a TLS listener on the main HTTPS port accepted. Returns a refusal reason when Ferrum cannot.

    ``versions``: whether it accepted TLS 1.2 and TLS 1.3 (None: unreadable). ``suites`` and ``groups``: the source's
    lists, empty for its defaults, which include everything Ferrum offers. Suites of TLS 1.3 are never restricted by
    these lists.
    """
    accepted, exchange = frozenset(TLS12_SUITES), frozenset(KEY_EXCHANGE_GROUPS)
    unknown = []
    if _words(suites) and versions and versions[0]:
        read = tls12_suites(_words(suites))
        if read is None:
            unknown.append("cipher suites")
        else:
            accepted = read
    if _words(groups):
        read = exchange_groups(_words(groups))
        if read is None:
            unknown.append("key exchange groups")
        else:
            exchange = read
    problem = None
    if versions is None:
        problem = "the TLS versions the source accepts cannot be read"
    elif not exchange or not (versions[1] or versions[0] and accepted):
        problem = "the source accepts none of the TLS versions, cipher suites or key exchange groups Ferrum offers"
    if problem:
        report.error(f"{source}-listener-tls", ref, f"Listener TLS settings cannot be reproduced: {problem}. The "
                     "routes served over it were refused (fail closed).",
                     "Change these settings in a copy of the input to something Ferrum offers (TLS 1.2 or 1.3) and "
                     "convert again.")
        return problem
    if unknown:
        report.error(f"{source}-listener-tls", ref, f"The {' and '.join(unknown)} this listener accepts cannot be "
                     "compared with Ferrum's, so Ferrum's own are used.",
                     "List them by name in a copy of the input and convert again, or set FERRUM_TLS_CIPHER_SUITES and "
                     "FERRUM_TLS_KEY_EXCHANGE_GROUPS to what the source accepts.")
    settings.listener_tls[ref] = TlsPolicy(versions[0], versions[1], accepted, exchange)
    return None
