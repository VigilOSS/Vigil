"""Use the canonical agent scope matcher for backend admission, without copies.

Every backend scope decision classifies scope.json entries with the canonical
parser (``vigil_cli.scope_entries`` through ``assess.lib.scope``) and matches
them with ``assess.lib.scope.entry_matches_host``, so host, wildcard, pattern
(``*test*.example.com``), CIDR and URL entries mean the same thing here as in
the CLI oracle, the recon filter and the crawl fence. Two readings share it:

* :func:`admitted_host` — proof execution: exactly the CLI's ``host_admitted``.
* :func:`coverage_admitted_host` — the coverage/readiness gates: the same,
  except a literal (host or URL) allow root also admits its subdomains, so a
  completeness gate over-counts obligations rather than missing a sibling. The
  denylist never expands: a literal carve-out denies that one host.

An entry no shape accepts matches nothing; :func:`unsupported_scope_entries`
names each one so the readiness projection can show it.
"""
from __future__ import annotations

import functools
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

_LITERAL_KINDS = frozenset({"bare_host", "url"})


@functools.cache
def _scope_lib() -> ModuleType:
    agent_scripts = Path(__file__).resolve().parents[4] / 'agent' / 'scripts'
    if str(agent_scripts) not in sys.path:
        sys.path.insert(0, str(agent_scripts))
    from assess.lib import scope

    return scope


def _canonical() -> ModuleType:
    _scope_lib()  # puts the canonical parser on the import path
    from vigil_cli import scope_entries

    return scope_entries


@functools.lru_cache(maxsize=512)
def _classified(raw: tuple[str, ...]) -> tuple[dict[str, str], ...]:
    classify = _scope_lib().classify_scope_entry
    return tuple(entry for item in raw if (entry := classify(item)))


def _entries(raw: list[str]) -> tuple[dict[str, str], ...]:
    return _classified(tuple(item for item in raw if isinstance(item, str)))


def admitted_host(host: str, allow: list[str], deny: list[str]) -> bool:
    scope = _scope_lib()
    return scope.host_admitted(host, list(_entries(allow)), list(_entries(deny)))


def matching_carve_out(host: str, deny: list[str]) -> str | None:
    """The ``out_of_scope`` entry that covers ``host``, or None."""
    if not host:
        return None
    matches = _scope_lib().entry_matches_host
    return next((entry["scope_entry"] for entry in _entries(deny) if matches(entry, host)), None)


def coverage_allows(host: str, allow: list[str]) -> bool:
    """Whether a coverage-reading allow root covers ``host`` (literal roots expand)."""
    if not host:
        return False
    scope = _scope_lib()
    normalized = _canonical().normalize_host_for_match(host) or host
    for entry in _entries(allow):
        if scope.entry_matches_host(entry, host):
            return True
        if entry["entry_kind"] in _LITERAL_KINDS and normalized.endswith("." + entry["host"]):
            return True
    return False


def coverage_admitted_host(host: str, allow: list[str], deny: list[str]) -> bool:
    """Coverage admission: an allow root covers ``host`` (or there is no allowlist)
    and no carve-out does. The denylist always wins."""
    if not host:
        return False
    if allow and not coverage_allows(host, allow):
        return False
    return matching_carve_out(host, deny) is None


def unsupported_scope_entries(allow: list[str], deny: list[str]) -> list[dict[str, Any]]:
    """Each stored entry no consumer can match, with the parser's reason."""
    problem = _canonical().scope_entry_problem
    rows: list[dict[str, Any]] = []
    for list_name, values in (("hosts", allow), ("out_of_scope", deny)):
        for item in values:
            if isinstance(item, str) and item.strip() and (reason := problem(item)):
                rows.append({"list": list_name, "entry": item, "problem": reason})
    return rows
