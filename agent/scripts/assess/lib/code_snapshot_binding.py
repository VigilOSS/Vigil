"""Derive the code-snapshot binding a file finding or a code record must carry.

The binding is three mechanical values — a repository id plus that repository's
``active_generation`` and ``source_manifest_digest`` — which a caller could only
ever transcribe out of its Code Source Identity block. Transcription is not an
attestation, and never was: what makes a stored binding worth anything is the
sibling ``code_snapshot_attestation`` the backend stamps from the dispatch it
resolves out of ``provenance.agent_id``. So the mechanical half is derived here
from the same repository rows the currency gate reads, and the identity half
stays the caller's to assert.

Deriving does not soften the gate. The values come from the repository's CURRENT
active generation, so a derived binding is current by construction or refused by
``_require_current_code_snapshot`` for the same reason a transcribed one would
be; an authored binding always wins, stale included.

Code-record verbs (threat model, fuzz decision and campaign, variant check) carry
the same three values as flat fields of their record. ``fill_record_identity``
derives the omitted ones by the same repository-selection rule and refuses a
supplied one that differs from the current binding, because those writes are
only ever accepted against the current snapshot.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any

from assess.lib.client import AssessError

BINDING_KEY = "code_snapshot"
IDENTITY_FIELDS = ("repo_id", "repo_generation", "source_manifest_digest")


@dataclass(frozen=True)
class _Phrasing:
    """How refusals name what is derived and how the caller selects a repository."""

    derived: str  # what cannot be derived
    needs: str  # why a binding is needed at all
    selector: str  # how the caller names a repository, before its id
    select: str  # the remedy when several analysis repositories exist
    bound: str  # the record the repository is bound to
    redirect: str  # how to bind the reviewed source instead of a reference repository
    explicit: str  # the alternative to ingesting and indexing, as a trailing clause
    nested: bool  # candidates paste into provenance (True) or into the record's fields


_FINDING = _Phrasing(
    derived="provenance.code_snapshot",
    needs="a file: finding needs provenance.code_snapshot",
    selector="--code-repo-id",
    select=(
        "Pass --code-repo-id <repo-id> (the repo_id in your Code Source Identity block) "
        "or set provenance.code_snapshot explicitly to one of"
    ),
    bound="the finding",
    redirect=(
        "If the defect lives in the reviewed source, pass the repo_id of the analysis "
        "repository in your Code Source Identity block instead."
    ),
    explicit=", or pass the binding explicitly",
    nested=True,
)
_RECORD = _Phrasing(
    derived="the record's repo_generation and source_manifest_digest",
    needs="a code record is bound to one repository's current snapshot",
    selector="repo_id",
    select=(
        "Set repo_id in the input (the repo_id in your Code Source Identity block); "
        "the CLI fills the rest. The candidates are"
    ),
    bound="the record",
    redirect=(
        "If the record is about the reviewed source, set repo_id to the analysis "
        "repository's repo_id from your Code Source Identity block instead."
    ),
    # A record's supplied values are checked against the binding, so there is
    # no explicit alternative to a repository with a complete current identity.
    explicit="",
    nested=False,
)


def _repo_binding(
    repo: dict[str, Any], *, operation: str, phrasing: _Phrasing = _FINDING
) -> dict[str, Any]:
    repo_id = repo.get("id")
    generation = repo.get("active_generation")
    digest = str(repo.get("source_manifest_digest") or "")
    valid = (
        type(repo_id) is int
        and repo_id >= 1
        and type(generation) is int
        and generation >= 1
        and len(digest) == 64
        and all(character in "0123456789abcdef" for character in digest)
    )
    if not valid:
        raise AssessError(
            f"{operation}: code repository {repo.get('repo_key') or repo_id!r} has no "
            "complete source identity (repo id, active generation, manifest digest), so "
            f"{phrasing.derived} cannot be derived. Re-run `vigil assess code-ingest` "
            f"and `vigil assess code-index sync`{phrasing.explicit}."
        )
    return {
        "repo_id": int(repo_id),
        "repo_generation": int(generation),
        "source_manifest_digest": digest,
    }


def is_analysis_repository(repo: Any) -> bool:
    """A published repository that is a reviewed subject, not reference source.

    The same rule `agent start` applies when it renders Code Source Identity: a
    ``reference`` repository is sealed and citable navigation source, never the
    subject a dispatch is handed, so it is never a derivation candidate.
    """
    return (
        isinstance(repo, dict)
        and int(repo.get("active_generation") or 0) > 0
        and repo.get("repo_role") != "reference"
    )


def _paste_ready(repo: dict[str, Any], *, nested: bool = True) -> str:
    """One candidate's binding exactly as ``provenance`` (or a record) would carry it."""
    binding = {
        "repo_id": repo.get("id"),
        "repo_generation": repo.get("active_generation"),
        "source_manifest_digest": repo.get("source_manifest_digest"),
    }
    return json.dumps({BINDING_KEY: binding} if nested else binding, separators=(",", ":"))


def current_binding(
    client: Any,
    *,
    repo_id: int | None = None,
    stored: bool = False,
    operation: str,
    phrasing: _Phrasing = _FINDING,
) -> dict[str, Any]:
    """Return the current binding for ``repo_id``, or for the one analysis repo.

    ``repo_id`` comes from the finding's stored binding (``stored=True``) or from
    the caller's ``--code-repo-id``. A caller-selected repository must be active;
    naming a reference repository is a deliberate choice, so it binds with a
    warning that the repository owes no coverage. A stored binding is the
    finding's own record and is read whatever its role.
    Without ``repo_id`` the engagement must hold exactly one active analysis
    repository, because a guess between two repositories would bind a finding
    to source nobody reviewed.
    """

    if repo_id is not None:
        repo = client.get(f"code/repos/{int(repo_id)}")
        if not isinstance(repo, dict):
            raise AssessError(
                f"{operation}: code repository {repo_id} returned an invalid response"
            )
        if not stored and not is_analysis_repository(repo):
            label = f"{phrasing.selector} {repo_id} ({repo.get('repo_key') or repo_id})"
            if repo.get("repo_role") != "reference" or int(repo.get("active_generation") or 0) < 1:
                raise AssessError(
                    f"{operation}: {label} is not an active analysis repository; pass the "
                    "repo_id of the analysis repository in your Code Source Identity block."
                )
            print(
                f"WARN {operation}: {label} is a reference repository (citable navigation "
                f"source, not a reviewed subject); {phrasing.bound} is bound to it as named, and "
                f"it carries no coverage obligation. {phrasing.redirect}",
                file=sys.stderr,
            )
        return _repo_binding(repo, operation=operation, phrasing=phrasing)

    repos = client.get("code/repos")
    if not isinstance(repos, list):
        raise AssessError(f"{operation}: code repository listing returned an invalid response")
    active = [repo for repo in repos if is_analysis_repository(repo)]
    if not active:
        raise AssessError(
            f"{operation}: {phrasing.needs}, and this "
            "engagement has no active indexed analysis repository to derive it from. "
            "Ingest and index the source first (`vigil assess code-ingest`, `vigil "
            f"assess code-index sync`){phrasing.explicit}."
        )
    if len(active) > 1:
        candidates = "\n".join(
            f"  {repo.get('repo_key')} ({phrasing.selector} {repo.get('id')}): "
            f"{_paste_ready(repo, nested=phrasing.nested)}"
            for repo in active
        )
        raise AssessError(
            f"{operation}: {len(active)} active analysis repositories exist, so "
            f"{phrasing.derived} cannot be derived without guessing which source was "
            f"reviewed. {phrasing.select}:\n"
            f"{candidates}"
        )
    return _repo_binding(active[0], operation=operation, phrasing=phrasing)


def fill_binding(
    provenance: dict[str, Any],
    client: Any,
    *,
    repo_id: int | None = None,
    stored: bool = False,
    operation: str,
) -> None:
    """Fill ``provenance[code_snapshot]`` in place unless the caller authored one."""

    if provenance.get(BINDING_KEY):
        return
    provenance[BINDING_KEY] = current_binding(
        client, repo_id=repo_id, stored=stored, operation=operation
    )


def fill_record_identity(record: dict[str, Any], client: Any, *, operation: str) -> list[str]:
    """Fill a code record's omitted snapshot identity; refuse a contradicting one.

    ``record`` carries ``repo_id``, ``repo_generation`` and
    ``source_manifest_digest`` as flat fields. A supplied ``repo_id`` selects
    the repository; without one the engagement's single analysis repository is
    used, by ``current_binding``'s rule. A supplied generation or digest must
    equal that repository's current value, since the backend accepts these
    records only against the current snapshot. Returns the fields it filled.
    """

    repo_id = record.get("repo_id")
    current = current_binding(
        client,
        repo_id=int(repo_id) if repo_id is not None else None,
        operation=operation,
        phrasing=_RECORD,
    )
    for field in IDENTITY_FIELDS[1:]:
        if field in record and record[field] != current[field]:
            raise AssessError(
                f"{operation}: {field} {record[field]!r} does not match repository "
                f"{current['repo_id']}'s current {field} {current[field]!r}; the value is "
                "stale or mistyped. Check the work against the current sealed source, then "
                f"omit {field} so the CLI fills it from the current snapshot."
            )
    filled = [field for field in IDENTITY_FIELDS if field not in record]
    for field in filled:
        record[field] = current[field]
    if filled:
        print(
            f"{operation}: filled {', '.join(filled)} from repository "
            f"{current['repo_id']}'s current snapshot (generation "
            f"{current['repo_generation']}).",
            file=sys.stderr,
        )
    return filled
