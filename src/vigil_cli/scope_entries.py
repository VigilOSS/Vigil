"""Canonical syntax, normalization, classification and pattern matching for authored scope entries.

A scope entry is one of: a host or IP address (``bare_host``), a leading ``*.``
wildcard that covers its apex and every subdomain (``wildcard``), a CIDR
network (``cidr``), an http(s) URL matched at host granularity (``url``), or a
``pattern`` whose ``*`` sits anywhere left of a literal suffix of two or more
labels (``*test*.example.com``, ``api-*.example.com``). In a pattern each ``*``
matches any run of hostname characters, dots included, so ``*test*.example.com``
covers ``foo-test-bar.example.com`` and ``qa.test.example.com`` alike; the
literal suffix after the last ``*`` is never matched by a ``*``. A run of ``*``
reads as one ``*``, so ``**.example.com`` is the wildcard ``*.example.com``.
Allow and deny lists read every kind the same way.

Authored entries hold LDH labels only. A host being matched may also carry
``_`` in a label (DNS names such as ``_dmarc.example.com`` or
``foo_bar.example.com``), so a wildcard or pattern root covers such a host and
a carve-out denies it: :func:`normalize_host_for_match` is that reading.
"""
from __future__ import annotations

import functools
import ipaddress
import re
import sys
from urllib.parse import SplitResult, urlsplit, urlunsplit

_DNS_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$", re.IGNORECASE)
_MATCH_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$", re.IGNORECASE)
_warned_scope_keys: set[str] = set()

ACCEPTED_SCOPE_SHAPES = (
    "accepted shapes: a host (app.example.com), a wildcard (*.example.com), a pattern "
    "whose '*' sits left of a literal suffix of two or more labels (*test*.example.com), "
    "an IP address, a CIDR (10.0.0.0/24), or an http(s) URL"
)


class ScopeEntryError(ValueError):
    """An authored authorization root is syntactically ambiguous or invalid."""


def is_dns_label(value: str) -> bool:
    return bool(value and _DNS_LABEL_RE.fullmatch(value))


def ip_literal(value: str) -> str:
    candidate = value.strip()
    if candidate.startswith("[") != candidate.endswith("]"):
        return ""
    if candidate.startswith("["):
        candidate = candidate[1:-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return ""


def parse_cidr(
    value: str,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if "/" not in value:
        return None
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def to_a_label(value: str) -> str:
    cleaned = value.strip().rstrip(".").lower()
    if not cleaned:
        return ""
    try:
        return cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return ""


def _normalized_host(value: str, label_re: re.Pattern[str], allow_single_label: bool) -> str:
    literal = ip_literal(value)
    if literal:
        return literal
    host = to_a_label(value)
    if not host or len(host) > 253:
        return ""
    labels = host.split(".")
    if any(not label_re.fullmatch(label) for label in labels):
        return ""
    if len(labels) == 4 and all(label.isdigit() for label in labels):
        return ""
    if len(labels) == 1 and not allow_single_label:
        return ""
    return host


def normalize_host(value: str, *, allow_single_label: bool = True) -> str:
    """The canonical form of an authored host (LDH labels), or ""."""
    return _normalized_host(value, _DNS_LABEL_RE, allow_single_label)


def normalize_host_for_match(value: str, *, allow_single_label: bool = True) -> str:
    """The canonical form of a host being matched against scope, or "".

    The same as :func:`normalize_host` except that a label may also hold ``_``,
    which DNS names carry and the crawl fence's host regexes admit.
    """
    return _normalized_host(value, _MATCH_LABEL_RE, allow_single_label)


def _authority_host(value: str) -> tuple[str, int | None]:
    try:
        parsed = urlsplit("//" + value)
        port = parsed.port
    except ValueError as exc:
        raise ScopeEntryError("malformed host authority") from exc
    if parsed.username is not None or parsed.password is not None:
        raise ScopeEntryError("credentials are not valid in a scope host")
    if parsed.path or parsed.query or parsed.fragment or not parsed.hostname:
        raise ScopeEntryError("malformed host authority")
    host = normalize_host(parsed.hostname)
    if not host:
        raise ScopeEntryError("invalid host labels")
    return host, port


def _canonical_url(parsed: SplitResult, host: str, port: int | None) -> str:
    authority_host = f"[{host}]" if ":" in host else host
    netloc = authority_host if port is None else f"{authority_host}:{port}"
    return urlunsplit(
        (
            parsed.scheme.lower(),
            netloc,
            parsed.path,
            parsed.query,
            parsed.fragment,
        )
    )


# What a pattern's ``*`` may match: any run of hostname characters, dots
# included. RE2-compatible, so the crawl fence hands the same text to katana.
_PATTERN_STAR = r"[a-z0-9_.-]*"
_PATTERN_LABEL_RE = re.compile(r"^[a-z0-9*-]+$")


def _parse_host_pattern(stripped: str) -> str:
    """The canonical form of a ``*``-bearing host pattern, or ScopeEntryError."""
    if "/" in stripped or ":" in stripped:
        raise ScopeEntryError("a '*' pattern is a bare host pattern, not a URL, path or port")
    pattern = re.sub(r"\*+", "*", stripped.lower().rstrip("."))
    _, _, tail = pattern.rpartition("*")
    _, dot, suffix = tail.partition(".")
    if not dot:
        raise ScopeEntryError("the last '*' must be followed by a literal suffix such as .example.com")
    suffix_host = normalize_host(suffix, allow_single_label=False)
    if not suffix_host or ip_literal(suffix_host) or suffix_host.rsplit(".", 1)[-1].isdigit():
        raise ScopeEntryError(
            "the literal suffix after the last '*' must be a DNS name of two or more labels"
        )
    prefix = pattern[: len(pattern) - len(suffix)]
    labels = prefix[:-1].split(".")
    if any(not label or not _PATTERN_LABEL_RE.fullmatch(label) for label in labels):
        raise ScopeEntryError(
            "pattern labels may hold only a-z, 0-9, '-' and '*' (write IDN labels as xn--)"
        )
    if any("*" not in label and not is_dns_label(label) for label in labels):
        raise ScopeEntryError("invalid host labels")
    return prefix + suffix_host


def host_pattern_regex(pattern: str) -> str:
    """The unanchored RE2/Python regex for a canonical ``pattern`` entry.

    The one definition of what a pattern matches: :func:`host_matches_pattern`
    full-matches it and the crawl fence embeds it in katana's scope regexes.
    """
    return _PATTERN_STAR.join(part.replace(".", r"\.") for part in pattern.split("*"))


@functools.lru_cache(maxsize=1024)
def _compiled_host_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(host_pattern_regex(pattern))


def host_matches_pattern(pattern: str, host: str) -> bool:
    """True when the normalized ``host`` matches the canonical ``pattern`` entry."""
    if not host or ip_literal(host):
        return False
    return _compiled_host_pattern(pattern).fullmatch(host) is not None


def _parse_scope_entry(raw: str) -> tuple[str, str, str, bool]:
    stripped = raw.strip()
    if not stripped or any(character.isspace() for character in stripped):
        raise ScopeEntryError("scope entries must be one non-empty token")
    stripped = re.sub(r"\*+", "*", stripped)

    if stripped.startswith("*.") and stripped.count("*") == 1 and "/" not in stripped:
        host = normalize_host(stripped[2:], allow_single_label=False)
        if not host or ip_literal(host):
            raise ScopeEntryError("wildcard requires a valid DNS suffix")
        return f"*.{host}", "wildcard", host, False
    if "*" in stripped:
        pattern = _parse_host_pattern(stripped)
        return pattern, "pattern", pattern, False

    if "://" in stripped:
        try:
            parsed = urlsplit(stripped)
            port = parsed.port
        except ValueError as exc:
            raise ScopeEntryError("malformed URL scope entry") from exc
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ScopeEntryError("scope URL must be absolute HTTP(S)")
        if parsed.username is not None or parsed.password is not None:
            raise ScopeEntryError("credentials are not valid in a scope URL")
        host = normalize_host(parsed.hostname)
        if not host:
            raise ScopeEntryError("scope URL contains an invalid host")
        return _canonical_url(parsed, host, port), "url", host, bool(parsed.path.strip("/"))

    if "/" in stripped:
        network = parse_cidr(stripped)
        if network is None:
            if host_path_parts(stripped) is not None:
                raise ScopeEntryError("a host with a path is not a scope shape: scope is matched per host")
            raise ScopeEntryError("slash-bearing scope entry is not a valid CIDR")
        return str(network), "cidr", str(network), False

    literal = ip_literal(stripped)
    if literal:
        return literal, "bare_host", literal, False
    host, _port = _authority_host(stripped)
    return host, "bare_host", host, False


def host_path_parts(raw: str) -> tuple[str, str] | None:
    """``(host entry, path)`` for a ``host/path`` token such as ``example.com/admin``.

    The host part is a canonical host or wildcard entry; None when ``raw`` is
    any other shape (a URL, a CIDR, a bare path).
    """
    stripped = raw.strip()
    if "://" in stripped or "/" not in stripped or parse_cidr(stripped) is not None:
        return None
    host, _, rest = stripped.partition("/")
    try:
        entry, kind, _host, _warning = _parse_scope_entry(host)
    except ScopeEntryError:
        return None
    return (entry, "/" + rest) if kind in {"bare_host", "wildcard"} else None


def canonicalize_scope_entry(raw: str) -> str:
    """The stored form of ``raw``; ScopeEntryError names the accepted shapes."""
    try:
        canonical, _kind, _host, _path_warning = _parse_scope_entry(raw)
    except ScopeEntryError as exc:
        raise ScopeEntryError(f"{exc}; {ACCEPTED_SCOPE_SHAPES}") from exc
    return canonical


def scope_entry_problem(raw: str) -> str | None:
    """Why no scope consumer can match ``raw``, or None when it is a supported shape."""
    try:
        _parse_scope_entry(raw)
    except ScopeEntryError as exc:
        return str(exc)
    return None


def unsupported_entry_notice(list_name: str, raw: str, problem: str) -> str:
    """The stderr notice for a stored entry every consumer ignores."""
    if list_name == "out_of_scope":
        effect = (
            "hosts it was meant to carve out read as in scope. Replace it: "
            f"`vigil engagement remove-oos <key> '{raw}'`, then `vigil engagement add-oos <key> <entry>`"
        )
    else:
        effect = (
            "it admits no host. Replace it in scope.json `hosts` "
            "(`vigil engagement add-host <key> <entry>` adds a valid root)"
        )
    return (
        f"scope: {list_name} entry '{raw}' is not a supported scope shape ({problem}) and is "
        f"ignored, so {effect}; {ACCEPTED_SCOPE_SHAPES}."
    )


def classify_scope_entry(raw: str) -> dict[str, str] | None:
    try:
        _canonical, kind, host, path_warning = _parse_scope_entry(raw)
    except ScopeEntryError:
        return None
    stripped = raw.strip()
    if path_warning and stripped not in _warned_scope_keys:
        _warned_scope_keys.add(stripped)
        print(
            f"scope: entry '{stripped}' carries a path; scope is matched at host "
            f"granularity, so this admits the whole host '{host}'. The path boundary "
            "is not enforced — narrow the engagement in-band if it matters.",
            file=sys.stderr,
        )
    return {"scope_entry": stripped, "entry_kind": kind, "host": host}

