"""Shared enums for `vigil assess kali` command-audit metadata fields.

Single source of truth for ``technique`` and ``probe_kind`` valid values.
Consumed by:

- ``agent/scripts/assess/lib/kali.py`` for host-side CLI flag validation.
- ``agent/scripts/assess/commands/list_command_runs.py`` for the
  ``--technique`` / ``--probe-kind`` argparse choices.
- ``agent/scripts/assess/commands/host_exec.py`` for the blue ``--technique``
  check (:data:`BLUE_TECHNIQUE_TAGS` or a MITRE ATT&CK technique id).

Enum values are **additive**: never remove or rename one, because historical
``command_runs.technique`` rows carry them as plain TEXT. The host-side CLI
fails closed when a caller uses an out-of-enum value so prompt drift is caught
before an audit row is written. The backend stores plain TEXT for forward
compatibility with older or externally-written rows.

Every ``TECHNIQUE_ENUM`` value needs a matching ``TECHNIQUE_TO_CLASS`` row in
``vuln_taxonomy``, and every web-testable canonical vuln class needs a tag here
(or an explicit ``TECHNIQUE_EXEMPT_CLASSES`` entry). Both directions are pinned
by ``orchestrator/backend/tests/test_vuln_taxonomy.py``, so the "record it" and
"run it" surfaces cannot drift apart.
"""
from __future__ import annotations

import re


TECHNIQUE_ENUM: tuple[str, ...] = (
    "SSRF",
    "XSS",
    "XXE",
    "SQLI",
    "NOSQLI",
    "LDAP-INJECTION",
    "XPATH-INJECTION",
    "ELASTICSEARCH-INJECTION",
    "SSTI",
    "SSI-INJECTION",
    "RCE",
    "CMDI",
    "LFI",
    "RFI",
    "PATH-TRAVERSAL",
    "CRLF",
    "CSV-INJECTION",
    "DESERIALIZATION",
    "PROTOTYPE-POLLUTION",
    "MASS-ASSIGNMENT",
    "IDOR",
    "BOLA",
    "BFLA",
    "PATH-AUTHZ",
    "AUTH",
    "JWT",
    "OAUTH",
    "SAML",
    "SESSION",
    "USER-ENUMERATION",
    "OPEN-REDIRECT",
    "CSRF",
    "CORS",
    "CLICKJACKING",
    "REQUEST-SMUGGLING",
    "HOST-HEADER",
    "CACHE-POISONING",
    "WEBSOCKET",
    "GRAPHQL",
    "FILE-UPLOAD",
    "BUSINESS-LOGIC",
    "RACE-CONDITION",
    "RATE-LIMIT",
    "ALGORITHMIC-DOS",
    "CRYPTO-MISUSE",
    "INFO-DISCLOSURE",
    "SECRETS-EXPOSURE",
    "SOURCE-DISCLOSURE",
    "DEBUG-EXPOSURE",
    "PROMPT-INJECTION",
    "AI-ML-SECURITY",
    "NETWORK-EXPOSURE",
    "RECON",
    "DISCOVERY",
    "PARAM-DISCOVERY",
    "FUZZ",
    "OSINT",
    "CVE-VALIDATION",
    "EXPLOIT-CHAIN",
    "META",
    "HEALTH",
    "LOG-READ",
    "OTHER",
)


def normalize_technique(value: str) -> str:
    """Canonicalize a ``--technique`` tag to its ``TECHNIQUE_ENUM`` spelling.

    Case- and separator-insensitive: ``ssrf`` / ``Ssrf`` / ``SSRF`` and
    ``open_redirect`` / ``open-redirect`` all resolve to the canonical enum
    value, so a cosmetic mismatch never forces the LLM into a retry (L3-2). A
    value that does not resolve is returned upper/hyphen-normalized so the
    caller still raises a clear out-of-enum error — never a silent coercion to
    ``OTHER``.
    """
    if not value:
        return value
    return value.strip().upper().replace("_", "-")


def normalize_probe_kind(value: str) -> str:
    """Canonicalize a ``--probe-kind`` to its ``PROBE_KIND_ENUM`` (lowercase) form."""
    if not value:
        return value
    return value.strip().lower()


# 6-value probe_kind enum.
#
# - fingerprint: learning the target (versions, headers, tech stack) — no payload
# - baseline:    vanilla control request against the target surface, for diff
# - payload:     crafted attack payload testing a hypothesis
# - exploit:     attacker-outcome proof (extract token, read a file, dump DB)
# - replay:      captured primitive used against a new surface (lateral)
# - cleanup:     undoing target-side changes
PROBE_KIND_ENUM: tuple[str, ...] = (
    "fingerprint",
    "baseline",
    "payload",
    "exploit",
    "replay",
    "cleanup",
)


# A blue engagement's host-exec ``--technique``: a MITRE ATT&CK technique id
# when the command tests one technique, otherwise one of these IR tags. Blue
# containment proof reads ``CONTAINMENT`` off the command-run row.
BLUE_TECHNIQUE_TAGS: tuple[str, ...] = (
    "TRIAGE-FETCH",
    "AUDIT-PULL",
    "IOC-ENRICH",
    "CORRELATION",
    "REPRO",
    "CONTAINMENT",
    "HEALTH",
    "META",
    "LOG-READ",
    "OTHER",
)

_MITRE_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def normalize_blue_technique(value: str) -> str | None:
    """The canonical blue ``--technique`` (``T1078.004``, ``IOC-ENRICH``), or
    ``None`` when the value is neither a MITRE technique id nor an IR tag.
    Case- and separator-insensitive like :func:`normalize_technique`."""
    candidate = normalize_technique(value or "")
    if candidate in BLUE_TECHNIQUE_TAGS or _MITRE_TECHNIQUE_ID_RE.match(candidate):
        return candidate
    return None


__all__ = [
    "TECHNIQUE_ENUM",
    "PROBE_KIND_ENUM",
    "BLUE_TECHNIQUE_TAGS",
    "normalize_technique",
    "normalize_probe_kind",
    "normalize_blue_technique",
]
