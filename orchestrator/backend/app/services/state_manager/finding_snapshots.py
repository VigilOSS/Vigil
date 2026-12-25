"""Code-snapshot bindings and finding author provenance.

Finding writes and merge orchestration live in :mod:`findings`; this module owns
the sealed source identity attached to a finding and the server-resolved
provenance that makes that identity auditable.
"""

from __future__ import annotations

import difflib
import json
import re
import sqlite3
from typing import Any
from urllib.parse import quote, urlencode

from fastapi import HTTPException, status

from . import _common
from ._common import _json_object, _serialize_finding_record, is_file_finding
from .finding_details import validate_stored_reply_sequence_identity
from .finding_next_tests import current_next_test, current_next_tests
from .proofs import proof_receipts_for_finding, proof_receipts_for_findings
from .repro_currentness import reproduction_basis_for_receipts

CODE_SNAPSHOT_PROVENANCE_KEY = "code_snapshot"
# Names the binding an audited relocation out of ``file:`` reserved rather than
# deleted — it is the record of which bytes were reviewed while the finding was a
# file finding.
SUPERSEDED_CODE_SNAPSHOT_PROVENANCE_KEY = "superseded_code_snapshot"
# WHO asserted the binding, and under which audited work. The gate proves the
# snapshot identity is well-formed and current for the repo; it cannot prove that
# THIS verifier read THESE bytes for THIS finding, so a binding copied verbatim
# from another finding satisfies it while attesting nothing — a laundered binding
# that is indistinguishable from a genuine one, which is strictly worse for the
# sealed-evidence guarantee than an honest refusal. This sibling block is stamped
# SERVER-SIDE on every write that asserts a binding, from identities the backend
# resolves itself, so the two cases stop looking alike.
CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY = "code_snapshot_attestation"
# Every ``write_mode`` an attestation stamps. The finding write path takes
# record, patch and verify; only `finding rebind` stamps rebind.
CODE_SNAPSHOT_REBIND_WRITE_MODE = "rebind"
CODE_SNAPSHOT_WRITE_MODES = frozenset(
    {"record", "patch", "verify", CODE_SNAPSHOT_REBIND_WRITE_MODE}
)


_LINE_SEGMENT = re.compile(r"([0-9]+)(?:-([0-9]+))?")


def parse_file_location(canonical_location: str) -> tuple[str, int | None, int | None]:
    """Split ``file:<path>[:<line>[-<end>]][:<column>]`` into path and lines.

    ``:null`` is the documented form for a decompiled file without line mapping
    and cites no line. A trailing column is ignored.
    """

    body = str(canonical_location or "").strip()[len("file:"):]
    segments = body.split(":")
    if len(segments) > 1 and segments[-1] == "null":
        return ":".join(segments[:-1]), None, None
    if (
        len(segments) > 2
        and _LINE_SEGMENT.fullmatch(segments[-2])
        and re.fullmatch(r"[0-9]+", segments[-1])
    ):
        segments.pop()
    if len(segments) > 1:
        match = _LINE_SEGMENT.fullmatch(segments[-1])
        if match:
            end = int(match[2]) if match[2] is not None else None
            return ":".join(segments[:-1]), int(match[1]), end
    return body, None, None


def _generation_roster(
    connection: sqlite3.Connection,
    engagement_id: int,
    repo_id: int,
    repo_generation: int,
    *,
    roster_cache: dict[tuple[int, int], list[str]] | None,
    basename_cache: dict[tuple[int, int], dict[str, list[str]]] | None,
) -> tuple[list[str], dict[str, list[str]]]:
    """One generation's file paths, and the same paths by file name."""

    roster_key = (repo_id, repo_generation)
    paths = roster_cache.get(roster_key) if roster_cache is not None else None
    if paths is None:
        paths = [
            str(row["file_path"])
            for row in connection.execute(
                """
                SELECT file_path FROM code_source_generation_files
                WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
                """,
                (engagement_id, repo_id, repo_generation),
            ).fetchall()
        ]
        if roster_cache is not None:
            roster_cache[roster_key] = paths
    by_basename = basename_cache.get(roster_key) if basename_cache is not None else None
    if by_basename is None:
        by_basename = {}
        for candidate in paths:
            by_basename.setdefault(candidate.rsplit("/", 1)[-1], []).append(candidate)
        if basename_cache is not None:
            basename_cache[roster_key] = by_basename
    return paths, by_basename


def snapshot_namesakes(
    connection: sqlite3.Connection,
    engagement_id: int,
    repo_id: int,
    repo_generation: int,
    path: str,
    *,
    roster_cache: dict[tuple[int, int], list[str]] | None = None,
    basename_cache: dict[tuple[int, int], dict[str, list[str]]] | None = None,
    namesake_cache: dict[tuple[int, int, str], list[str]] | None = None,
) -> list[str]:
    """Every file in the generation with ``path``'s file name, nearest spelling first.

    The spelling order is a reading aid, not evidence: when admin and client
    trees carry same-named files, only the cited code says which one a
    citation meant.
    """

    key = (repo_id, repo_generation, path)
    if namesake_cache is not None and key in namesake_cache:
        return namesake_cache[key]
    _paths, by_basename = _generation_roster(
        connection, engagement_id, repo_id, repo_generation,
        roster_cache=roster_cache, basename_cache=basename_cache,
    )
    same_name = by_basename.get(path.rsplit("/", 1)[-1], [])
    namesakes = (
        difflib.get_close_matches(path, same_name, n=len(same_name), cutoff=0)
        if same_name else []
    )
    if namesake_cache is not None:
        namesake_cache[key] = namesakes
    return namesakes


def closest_snapshot_path(
    connection: sqlite3.Connection,
    engagement_id: int,
    repo_id: int,
    repo_generation: int,
    path: str,
    *,
    roster_cache: dict[tuple[int, int], list[str]] | None = None,
    basename_cache: dict[tuple[int, int], dict[str, list[str]]] | None = None,
    closest_cache: dict[tuple[int, int, str, bool], str | None] | None = None,
    namesake_cache: dict[tuple[int, int, str], list[str]] | None = None,
    same_basename_only: bool = False,
) -> str | None:
    """The generation's file nearest ``path``: same basename first, then spelling."""

    key = (repo_id, repo_generation, path, same_basename_only)
    if closest_cache is not None and key in closest_cache:
        return closest_cache[key]
    namesakes = snapshot_namesakes(
        connection, engagement_id, repo_id, repo_generation, path,
        roster_cache=roster_cache, basename_cache=basename_cache,
        namesake_cache=namesake_cache,
    )
    # Readiness only contradicts a missing citation when an admitted namesake
    # exists. Generic write diagnostics still offer a spelling-based fallback.
    if namesakes:
        result: str | None = namesakes[0]
    elif same_basename_only:
        result = None
    else:
        paths, _by_basename = _generation_roster(
            connection, engagement_id, repo_id, repo_generation,
            roster_cache=roster_cache, basename_cache=basename_cache,
        )
        closest = difflib.get_close_matches(path, paths, n=1, cutoff=0.6)
        result = closest[0] if closest else None
    if closest_cache is not None:
        closest_cache[key] = result
    return result


_NAMESAKES_SHOWN = 5


def _literal_glob(name: str) -> str:
    """``name`` as an fnmatch pattern that matches only itself: each glob
    character (``[``, ``]``, ``*``, ``?``) becomes a one-character class."""
    return "".join(f"[{char}]" if char in "[]*?" else char for char in name)


def namesakes_list_read(repo_id: int, path: str) -> str:
    """The read that lists every current file named like ``path``.

    The name is matched literally (a Next.js ``[id].tsx`` is a name, not a
    character class) and the query is percent-encoded, keeping the glob
    characters readable, so ``&``, ``#``, ``+``, spaces and quotes survive.
    """

    name = _literal_glob(path.rsplit("/", 1)[-1])
    query = urlencode(
        [("repo_id", repo_id), ("path_glob", name), ("path_glob", f"*/{name}")],
        quote_via=quote,
        safe="/*[]?",
    )
    return f"vigil assess fetch 'code/files?{query}'"


def _namesakes_reason(repo_id: int, path: str, namesakes: list[str]) -> str:
    shown = ", ".join(repr(candidate) for candidate in namesakes[:_NAMESAKES_SHOWN])
    more = len(namesakes) - _NAMESAKES_SHOWN
    if more > 0:
        shown += (
            f", and {more} more (the current generation's are listed by "
            f"`{namesakes_list_read(repo_id, path)}`)"
        )
    return (
        f"; {len(namesakes)} admitted files share its name, nearest spelling first: "
        f"{shown}; the spelling order does not say which one holds the cited code"
    )


def snapshot_location_problem(
    connection: sqlite3.Connection,
    engagement_id: int,
    repo_id: int,
    repo_generation: int,
    path: str,
    line: int | None = None,
    *,
    end_line: int | None = None,
    roster_cache: dict[tuple[int, int], list[str]] | None = None,
    basename_cache: dict[tuple[int, int], dict[str, list[str]]] | None = None,
    closest_cache: dict[tuple[int, int, str, bool], str | None] | None = None,
    namesake_cache: dict[tuple[int, int, str], list[str]] | None = None,
    same_basename_only: bool = False,
) -> tuple[dict[str, Any] | None, str]:
    """Look ``path`` (and its lines) up in one sealed generation's file roster.

    Returns ``(file_row, "")`` when the citation resolves, else ``(row_or_None,
    reason)``. Callers that refuse use :func:`resolve_snapshot_location`.
    """

    row = connection.execute(
        """
        SELECT file_id AS id, file_path, file_hash, language, loc
        FROM code_source_generation_files
        WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
          AND file_path = ?
        """,
        (engagement_id, repo_id, repo_generation, path),
    ).fetchone()
    if row is None:
        roster = connection.execute(
            """
            SELECT 1 FROM code_source_generation_files
            WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
            LIMIT 1
            """,
            (engagement_id, repo_id, repo_generation),
        ).fetchone()
        if roster is None:
            return None, (
                f"generation {repo_generation} of repository {repo_id} has no files "
                "in its sealed roster, so nothing in it can be cited; re-ingest the "
                "repository so its current generation records the files it holds"
            )
        reason = f"'{path}' is not a file in generation {repo_generation} of repository {repo_id}"
        namesakes = snapshot_namesakes(
            connection, engagement_id, repo_id, repo_generation, path,
            roster_cache=roster_cache, basename_cache=basename_cache,
            namesake_cache=namesake_cache,
        )
        if len(namesakes) > 1:
            return None, reason + _namesakes_reason(repo_id, path, namesakes)
        closest = closest_snapshot_path(
            connection, engagement_id, repo_id, repo_generation, path,
            roster_cache=roster_cache, basename_cache=basename_cache,
            closest_cache=closest_cache, namesake_cache=namesake_cache,
            same_basename_only=same_basename_only,
        )
        if closest is not None:
            reason += f"; closest admitted path: {closest!r}"
        return None, reason
    file_row = dict(row)
    loc = int(file_row["loc"] or 0)
    for number in (line, end_line):
        if number is not None and not 1 <= number <= loc:
            return file_row, f"line {number} is outside {path} ({loc} lines)"
    return file_row, ""


def resolve_snapshot_location(
    connection: sqlite3.Connection,
    engagement_id: int,
    repo_id: int,
    repo_generation: int,
    path: str,
    line: int | None,
    *,
    end_line: int | None = None,
) -> dict[str, Any]:
    """Return the sealed file row a citation names, or refuse it with 400.

    The one check that a cited path is a file in the generation, and each cited
    line lies inside it, for finding locations, lead bindings and cross-file
    triggers alike.
    """

    file_row, problem = snapshot_location_problem(
        connection, engagement_id, repo_id, repo_generation, path, line,
        end_line=end_line,
    )
    if problem:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=problem)
    assert file_row is not None
    return file_row


def require_cited_file_location(
    connection: sqlite3.Connection,
    engagement_id: int,
    binding: dict[str, Any],
    canonical_location: str,
) -> dict[str, Any]:
    """Resolve a ``file:`` finding location in the generation its binding seals."""

    path, line, end_line = parse_file_location(canonical_location)
    if end_line is not None and line is not None and end_line < line:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"line range {line}-{end_line} in {canonical_location!r} runs backwards",
        )
    return resolve_snapshot_location(
        connection,
        engagement_id,
        int(binding["repo_id"]),
        int(binding["repo_generation"]),
        path,
        line,
        end_line=end_line,
    )


def _code_snapshot_binding(
    provenance: dict[str, Any] | None,
    *,
    strict: bool,
) -> dict[str, Any] | None:
    payload = provenance or {}
    if CODE_SNAPSHOT_PROVENANCE_KEY not in payload:
        return None
    binding = payload.get(CODE_SNAPSHOT_PROVENANCE_KEY)
    valid = (
        isinstance(binding, dict)
        and type(binding.get("repo_id")) is int
        and binding["repo_id"] >= 1
        and type(binding.get("repo_generation")) is int
        and binding["repo_generation"] >= 1
        and isinstance(binding.get("source_manifest_digest"), str)
        and len(binding["source_manifest_digest"]) == 64
        and all(
            character in "0123456789abcdef"
            for character in binding["source_manifest_digest"]
        )
    )
    if not valid:
        if strict:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "provenance.code_snapshot requires positive integer repo_id and "
                    "repo_generation plus a lowercase SHA-256 source_manifest_digest"
                ),
            )
        return None
    return {
        "repo_id": int(binding["repo_id"]),
        "repo_generation": int(binding["repo_generation"]),
        "source_manifest_digest": str(binding["source_manifest_digest"]),
    }


def code_snapshot_binding(
    finding: dict[str, Any] | sqlite3.Row,
) -> dict[str, Any] | None:
    """The sealed generation a finding's stored provenance binds, or ``None``.

    The read-path counterpart to :func:`_require_current_code_snapshot`: a
    malformed or absent binding yields ``None`` instead of refusing, so a
    projection can ask which generation a finding's citations belong to without
    deciding whether the finding is writable.
    """

    return _code_snapshot_binding(_finding_provenance(dict(finding)), strict=False)


def _resolve_dispatch_id(
    connection: sqlite3.Connection,
    engagement_id: int,
    agent_id: Any,
) -> int | None:
    """Resolve a claimed ``agent_id`` to a real dispatch row in this engagement.

    Resolved, never taken on trust: an id that names no dispatch yields ``None``,
    which is exactly the signal that the binding arrived outside audited work.
    """

    if not isinstance(agent_id, str) or not agent_id.strip():
        return None
    row = connection.execute(
        """
        SELECT id
        FROM assessment_dispatches
        WHERE engagement_id = ? AND agent_id = ?
        """,
        (engagement_id, agent_id.strip()),
    ).fetchone()
    return int(row["id"]) if row is not None else None


def _resolve_command_run_id(
    connection: sqlite3.Connection,
    engagement_id: int,
    command_run_id: Any,
) -> int | None:
    """Resolve a claimed command-run id to a real audited run in this engagement."""

    if type(command_run_id) is not int or command_run_id < 1:
        return None
    row = connection.execute(
        """
        SELECT id
        FROM assessment_command_runs
        WHERE id = ? AND engagement_id = ?
        """,
        (command_run_id, engagement_id),
    ).fetchone()
    return int(row["id"]) if row is not None else None


def _code_snapshot_attestation(
    connection: sqlite3.Connection,
    engagement_id: int,
    *,
    incoming_provenance: dict[str, Any] | None,
    stored_provenance: dict[str, Any],
    finding_slug: str,
    source_name: str,
    write_mode: str,
) -> dict[str, Any]:
    """Build the attestation for a write that asserts a code-snapshot binding.

    Two things make a copied binding visible:

    * ``dispatch_id`` / ``command_run_id`` are RESOLVED against real rows rather
      than believed. A binding asserted outside any audited dispatch or run
      resolves to ``None`` on both and reads as unattested — which is the honest
      description of a claim with nothing behind it.
    * An incoming attestation naming a DIFFERENT finding is preserved as
      ``copied_from_finding_slug`` instead of being silently overwritten. Copying
      another finding's provenance is precisely the reported workaround, and it
      carries this block along with the binding it was meant to justify.
    """

    incoming = incoming_provenance or {}
    prior = incoming.get(CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY)
    if not isinstance(prior, dict):
        prior = stored_provenance.get(CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY)
    attestation: dict[str, Any] = {
        "finding_slug": finding_slug,
        "recorded_by": str(source_name or ""),
        "write_mode": write_mode,
        "agent_id": str(incoming.get("agent_id") or ""),
        "dispatch_id": _resolve_dispatch_id(
            connection, engagement_id, incoming.get("agent_id")
        ),
        "command_run_id": _resolve_command_run_id(
            connection, engagement_id, incoming.get("command_run_id")
        ),
        "at": _common._utcnow_iso_dispatch(),
    }
    if isinstance(prior, dict):
        prior_slug = str(prior.get("finding_slug") or "")
        if prior_slug and prior_slug != finding_slug:
            attestation["copied_from_finding_slug"] = prior_slug
    return attestation


def code_snapshot_attestation_status(
    finding: dict[str, Any] | sqlite3.Row,
) -> str:
    """How much the stored binding's attestation is worth.

    ``legacy`` is deliberately NOT a violation: rows written before the
    attestation existed carry no stamp and must stay readable and writable.
    """

    record = dict(finding)
    provenance = _finding_provenance(record)
    if CODE_SNAPSHOT_PROVENANCE_KEY not in provenance:
        return "not_applicable"
    attestation = provenance.get(CODE_SNAPSHOT_ATTESTATION_PROVENANCE_KEY)
    if not isinstance(attestation, dict):
        return "legacy"
    if attestation.get("copied_from_finding_slug"):
        return "copied"
    if attestation.get("dispatch_id") is None and attestation.get("command_run_id") is None:
        return "unattested"
    return "attested"


def _finding_provenance(record: dict[str, Any]) -> dict[str, Any]:
    provenance = record.get("provenance")
    if isinstance(provenance, dict):
        return provenance
    return _json_object(record.get("provenance_json", "{}"))


def _require_record_author_dispatch(
    connection: sqlite3.Connection,
    engagement_id: int,
    *,
    existing: dict[str, Any] | sqlite3.Row | None,
    provenance: dict[str, Any] | None,
) -> str:
    """Return the immutable, engagement-local author for a record write."""

    incoming_author = (provenance or {}).get("agent_id")
    incoming_author = (
        incoming_author.strip() if isinstance(incoming_author, str) else ""
    )
    if existing is None:
        if not incoming_author:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "new findings require provenance.agent_id naming the authoring "
                    "dispatch; pass finding record --agent-id <Runtime Identity agent_id>"
                ),
            )
        if _resolve_dispatch_id(connection, engagement_id, incoming_author) is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"provenance.agent_id '{incoming_author}' does not resolve to a "
                    "dispatch in this engagement"
                ),
            )
        return incoming_author

    stored_value = _finding_provenance(dict(existing)).get("agent_id")
    stored_author = stored_value.strip() if isinstance(stored_value, str) else ""
    if not stored_author:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "this historical finding has no provenance.agent_id; repair it once "
                "with `vigil assess finding bind-author` before re-recording it"
            ),
        )
    if _resolve_dispatch_id(connection, engagement_id, stored_author) is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"stored provenance.agent_id '{stored_author}' does not resolve to a "
                "dispatch in this engagement; repair it once with "
                "`vigil assess finding bind-author` before re-recording it"
            ),
        )
    return stored_author


def _provenance_update_preserving_author(
    existing_provenance_json: Any,
    incoming: dict[str, Any] | None,
    *,
    reject_rebind: bool,
) -> dict[str, Any]:
    """Return mutable provenance without rebinding the finding's author."""

    payload = dict(incoming or {})
    incoming_author = str(payload.get("agent_id") or "").strip()
    stored_author = str(
        _json_object(existing_provenance_json).get("agent_id") or ""
    ).strip()
    if reject_rebind and incoming_author and incoming_author != stored_author:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="finding provenance.agent_id is immutable after creation",
        )
    payload.pop("agent_id", None)
    return payload


def load_code_repo_snapshot_states(
    connection: sqlite3.Connection,
    engagement_id: int,
) -> dict[int, dict[str, Any]]:
    """Load all repository identities once for batch finding classification."""

    return {
        int(row["id"]): dict(row)
        for row in connection.execute(
            """
            SELECT id, name, active_generation, source_manifest_digest,
                   source_snapshot_quality
            FROM code_repos
            WHERE engagement_id = ?
            """,
            (engagement_id,),
        ).fetchall()
    }


# Why a ``stale`` finding is stale, decided from the sealed generation rosters
# alone. The order is the triage order: an unchanged citation is the cheap
# rebind, and an invalid binding cannot be compared at all.
CODE_SNAPSHOT_STALE_REASONS = (
    "cited_source_unchanged",
    "cited_source_changed",
    "cited_file_removed",
    "binding_invalid",
)
# What each reason means, for refusals that name it; only the first admits a rebind.
CODE_SNAPSHOT_STALE_REASON_DETAILS = {
    "cited_source_unchanged": (
        "the cited file and every anchor of the finding's analysis receipts in its "
        "bound generation are byte-identical in the active generation"
    ),
    "cited_source_changed": (
        "the cited file or an anchor of the finding's analysis receipts changed, "
        "or an anchor file left the active generation"
    ),
    "cited_file_removed": (
        "the cited file is not at its cited path in the active generation "
        "(retired or renamed)"
    ),
    "binding_invalid": (
        "the binding names no sealed generation, repository or cited file the "
        "active generation can be compared with"
    ),
}


def _snapshot_classification(
    connection: sqlite3.Connection,
    engagement_id: int,
    record: dict[str, Any],
    *,
    repo_states: dict[int, dict[str, Any]] | None,
) -> tuple[str, Any, dict[str, Any] | None]:
    """The status, the bound repository row, and the parsed binding."""

    provenance = _finding_provenance(record)
    if CODE_SNAPSHOT_PROVENANCE_KEY not in provenance:
        status = (
            "unbound"
            if is_file_finding(str(record.get("canonical_location", "")))
            else "not_applicable"
        )
        return status, None, None
    binding = _code_snapshot_binding(provenance, strict=False)
    if binding is None:
        return "stale", None, None
    repo = (
        repo_states.get(binding["repo_id"])
        if repo_states is not None
        else connection.execute(
            """
            SELECT id, name, active_generation, source_manifest_digest,
                   source_snapshot_quality
            FROM code_repos
            WHERE id = ? AND engagement_id = ?
            """,
            (binding["repo_id"], engagement_id),
        ).fetchone()
    )
    if repo is None:
        return "stale", None, binding
    current = (
        str(repo["source_snapshot_quality"]) == "verified"
        and int(repo["active_generation"]) == binding["repo_generation"]
        and str(repo["source_manifest_digest"]) == binding["source_manifest_digest"]
    )
    return ("current" if current else "stale"), repo, binding


def finding_code_snapshot_status(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding: dict[str, Any] | sqlite3.Row,
    *,
    repo_states: dict[int, dict[str, Any]] | None = None,
) -> str:
    status, _repo, _binding = _snapshot_classification(
        connection, engagement_id, dict(finding), repo_states=repo_states
    )
    return status


def _receipt_anchors(
    connection: sqlite3.Connection,
    engagement_id: int,
    slugs: list[str],
) -> dict[str, list[tuple[int, int, set[int]]]]:
    """Each slug's analysis receipts as ``(repo_generation, file_id, anchor file ids)``.

    The anchors are the receipt's own file, every ``callable_refs`` and
    ``reviewed_spans`` file id, and every linked registry callable's file.
    """

    anchors: dict[str, list[tuple[int, int, set[int]]]] = {slug: [] for slug in slugs}
    if not slugs:
        return anchors
    rows = connection.execute(
        """
        SELECT results.finding_slug, results.repo_generation, results.file_id,
               results.callable_refs_json, results.reviewed_spans_json,
               (
                   SELECT json_group_array(linked.file_id)
                   FROM code_analysis_result_callables AS linked
                   WHERE linked.result_id = results.id
               ) AS callable_file_ids_json
        FROM code_analysis_results AS results
        WHERE results.engagement_id = ?
          AND results.finding_slug IN (SELECT value FROM json_each(?))
        """,
        (engagement_id, json.dumps(sorted(set(slugs)))),
    ).fetchall()
    for row in rows:
        file_ids = {int(row["file_id"])}
        for column in ("callable_refs_json", "reviewed_spans_json", "callable_file_ids_json"):
            try:
                entries = json.loads(str(row[column] or "[]"))
            except json.JSONDecodeError:
                entries = []
            for entry in entries if isinstance(entries, list) else []:
                value = entry.get("file_id") if isinstance(entry, dict) else entry
                if type(value) is int:
                    file_ids.add(value)
        anchors.setdefault(str(row["finding_slug"]), []).append(
            (int(row["repo_generation"]), int(row["file_id"]), file_ids)
        )
    return anchors


class StaleReasonReads:
    """The sealed-roster facts a page of stale findings is explained from.

    Loaded with a fixed number of reads however many findings the page holds:
    their analysis receipts, the bound generations' manifest digests, the cited
    files in the bound generations, and the bound and active roster rows of
    every cited and anchor file. Records that are not stale cost nothing.
    """

    def __init__(self) -> None:
        self.anchors: dict[str, list[tuple[int, int, set[int]]]] = {}
        self.sealed_digests: dict[tuple[int, int], str] = {}
        self.cited_file_ids: dict[tuple[int, int, str], int] = {}
        self.rosters: dict[tuple[int, int], dict[int, tuple[str, str]]] = {}

    @classmethod
    def load(
        cls,
        connection: sqlite3.Connection,
        engagement_id: int,
        records: list[dict[str, Any]],
        repo_states: dict[int, dict[str, Any]] | None,
    ) -> StaleReasonReads:
        reads = cls()
        stale: list[tuple[str, int, int, int, str | None]] = []
        for record in records:
            status, repo, binding = _snapshot_classification(
                connection, engagement_id, record, repo_states=repo_states
            )
            if status != "stale" or repo is None or binding is None:
                continue
            location = str(record.get("canonical_location") or "")
            stale.append((
                str(record.get("slug") or ""),
                binding["repo_id"],
                binding["repo_generation"],
                int(repo["active_generation"]),
                parse_file_location(location)[0] if is_file_finding(location) else None,
            ))
        if not stale:
            return reads
        reads.anchors = _receipt_anchors(
            connection, engagement_id, [slug for slug, *_rest in stale]
        )
        pairs = sorted({(repo_id, bound) for _slug, repo_id, bound, _active, _path in stale})
        for row in connection.execute(
            """
            SELECT repo_id, repo_generation, source_manifest_digest
            FROM code_source_generations
            WHERE engagement_id = ? AND (repo_id, repo_generation) IN (
                SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]')
                FROM json_each(?)
            )
            """,
            (engagement_id, json.dumps(pairs)),
        ).fetchall():
            reads.sealed_digests[(int(row["repo_id"]), int(row["repo_generation"]))] = str(
                row["source_manifest_digest"]
            )
        cited = sorted({
            (repo_id, bound, path)
            for _slug, repo_id, bound, _active, path in stale
            if path is not None
        })
        for row in connection.execute(
            """
            SELECT repo_id, repo_generation, file_path, file_id
            FROM code_source_generation_files
            WHERE engagement_id = ? AND (repo_id, repo_generation, file_path) IN (
                SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'),
                       json_extract(value, '$[2]')
                FROM json_each(?)
            )
            """,
            (engagement_id, json.dumps(cited)),
        ).fetchall():
            reads.cited_file_ids[
                (int(row["repo_id"]), int(row["repo_generation"]), str(row["file_path"]))
            ] = int(row["file_id"])
        wanted: set[tuple[int, int, int]] = set()
        for slug, repo_id, bound, active, path in stale:
            file_ids = {
                file_id
                for generation, receipt_file_id, anchor_ids in reads.anchors.get(slug, [])
                if generation == bound
                for file_id in (receipt_file_id, *anchor_ids)
            }
            cited_file_id = reads.cited_file_ids.get((repo_id, bound, path or ""))
            if cited_file_id is not None:
                file_ids.add(cited_file_id)
            for generation in (bound, active):
                reads.rosters.setdefault((repo_id, generation), {})
                wanted.update((repo_id, generation, file_id) for file_id in file_ids)
        if wanted:
            for row in connection.execute(
                """
                SELECT repo_id, repo_generation, file_id, file_path, file_hash
                FROM code_source_generation_files
                WHERE engagement_id = ? AND (repo_id, repo_generation, file_id) IN (
                    SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]'),
                           json_extract(value, '$[2]')
                    FROM json_each(?)
                )
                """,
                (engagement_id, json.dumps(sorted(wanted))),
            ).fetchall():
                reads.rosters[(int(row["repo_id"]), int(row["repo_generation"]))][
                    int(row["file_id"])
                ] = (str(row["file_path"]), str(row["file_hash"]))
        return reads


def cited_source_comparison(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding: dict[str, Any] | sqlite3.Row,
    *,
    repo_states: dict[int, dict[str, Any]] | None = None,
    reads: StaleReasonReads | None = None,
) -> dict[str, Any]:
    """Compare a finding's cited source in its bound generation with the active one.

    Returns ``status`` and ``source_repository_name`` (as the snapshot status
    reads them) plus, for a stale finding, ``stale_reason`` and the identity it
    was decided on: ``cited_path``, ``file_id``, the bound and active
    ``file_hash`` of the cited file, and the bound and active generations. The
    cited source is the ``file:`` location's file and every anchor of the
    finding's analysis receipts recorded in the bound generation; a file is
    unchanged when the active generation holds the same file id at the same path
    with the same sealed hash. ``reads`` is a page's preloaded
    :class:`StaleReasonReads`; without it this finding's are read.
    """

    record = dict(finding)
    status, repo, binding = _snapshot_classification(
        connection, engagement_id, record, repo_states=repo_states
    )
    result: dict[str, Any] = {
        "status": status,
        "source_repository_name": str(repo["name"]) if repo is not None else None,
        "stale_reason": None,
    }
    if status != "stale":
        return result
    result["stale_reason"] = "binding_invalid"
    if binding is None or repo is None:
        return result
    if reads is None:
        reads = StaleReasonReads.load(
            connection, engagement_id, [record], {binding["repo_id"]: repo}
        )
    repo_id = binding["repo_id"]
    bound_generation = binding["repo_generation"]
    active_generation = int(repo["active_generation"])
    result.update(
        bound_generation=bound_generation,
        active_generation=active_generation,
        cited_path=None,
        file_id=None,
        bound_file_hash=None,
        active_file_hash=None,
    )
    if (
        str(repo["source_snapshot_quality"]) != "verified"
        or bound_generation >= active_generation
        or reads.sealed_digests.get((repo_id, bound_generation))
        != binding["source_manifest_digest"]
    ):
        return result

    canonical_location = str(record.get("canonical_location") or "")
    cited_file_id: int | None = None
    if is_file_finding(canonical_location):
        cited_path, _line, _end = parse_file_location(canonical_location)
        result["cited_path"] = cited_path
        cited_file_id = reads.cited_file_ids.get((repo_id, bound_generation, cited_path))
        if cited_file_id is None:
            return result
        result["file_id"] = cited_file_id

    bound = reads.rosters.get((repo_id, bound_generation), {})
    active = reads.rosters.get((repo_id, active_generation), {})
    # A receipt cites this repository only when its own file is in the bound
    # roster; generation numbers are per repository.
    anchor_ids = {
        file_id
        for generation, receipt_file_id, file_ids in reads.anchors.get(
            str(record.get("slug") or ""), []
        )
        if generation == bound_generation and receipt_file_id in bound
        for file_id in file_ids
    }
    if cited_file_id is None and not anchor_ids:
        return result
    if cited_file_id is not None:
        result["bound_file_hash"] = bound[cited_file_id][1]
        active_row = active.get(cited_file_id)
        if active_row is None or active_row[0] != bound[cited_file_id][0]:
            result["stale_reason"] = "cited_file_removed"
            return result
        result["active_file_hash"] = active_row[1]
    unchanged = all(
        file_id in bound and active.get(file_id) == bound[file_id]
        for file_id in anchor_ids | ({cited_file_id} - {None})
    )
    result["stale_reason"] = (
        "cited_source_unchanged" if unchanged else "cited_source_changed"
    )
    return result


def finding_code_snapshot_metadata(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding: dict[str, Any] | sqlite3.Row,
    *,
    repo_states: dict[int, dict[str, Any]] | None = None,
    reads: StaleReasonReads | None = None,
) -> dict[str, Any]:
    """The snapshot status, the bound repository's name, and why it is stale.

    ``stale_reason`` is one of :data:`CODE_SNAPSHOT_STALE_REASONS` for a stale
    finding and ``None`` otherwise; the status vocabulary is unchanged.
    """

    comparison = cited_source_comparison(
        connection, engagement_id, finding, repo_states=repo_states, reads=reads
    )
    return {
        "status": comparison["status"],
        "source_repository_name": comparison["source_repository_name"],
        "stale_reason": comparison["stale_reason"],
    }


_STALE_SAMPLE_ROWS = 20


def stale_findings_by_reason(
    connection: sqlite3.Connection,
    *,
    repo_id: int,
    reason: str | None = None,
    limit: int = _STALE_SAMPLE_ROWS,
    offset: int = 0,
) -> dict[str, Any]:
    """Live findings bound to ``repo_id`` that read stale, counted by reason.

    ``rows`` is a bounded page (``slug``, ``reason``, ``cited_path`` and the
    finding's severity, verification status and bound generation), unchanged
    citations first because they are the cheap rebinds, then by severity.
    ``reason`` narrows the page, never the counts. ``rows_omitted`` counts the
    matching rows after this page and ``full_list`` is the CLI read that pages
    them.
    Merged and killed findings are not counted.
    """

    if reason is not None and reason not in CODE_SNAPSHOT_STALE_REASONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"unknown stale reason {reason!r}; expected one of "
                + ", ".join(CODE_SNAPSHOT_STALE_REASONS)
            ),
        )
    full_list = f"vigil assess code-carry --repo-id {int(repo_id)} --list findings"
    if reason is not None:
        full_list += f" --reason {reason}"
    by_reason = {name: 0 for name in CODE_SNAPSHOT_STALE_REASONS}
    repo = connection.execute(
        """
        SELECT id, engagement_id, name, active_generation, source_manifest_digest,
               source_snapshot_quality
        FROM code_repos WHERE id = ?
        """,
        (int(repo_id),),
    ).fetchone()
    if repo is None:
        return {
            "stale_total": 0, "by_reason": by_reason, "rows": [],
            "rows_omitted": 0, "full_list": full_list,
        }
    engagement_id = int(repo["engagement_id"])
    findings = [
        dict(row)
        for row in connection.execute(
            """
            SELECT id, slug, severity, verification_status, canonical_location,
                   provenance_json
            FROM assessment_findings
            WHERE engagement_id = ?
              AND status NOT IN ('merged', 'false_positive')
              AND CASE WHEN json_valid(provenance_json) THEN CAST(json_extract(
                  provenance_json, '$.code_snapshot.repo_id'
              ) AS INTEGER) END = ?
            """,
            (engagement_id, int(repo_id)),
        ).fetchall()
    ]
    repo_states = {int(repo["id"]): dict(repo)}
    reads = StaleReasonReads.load(connection, engagement_id, findings, repo_states)
    stale: list[dict[str, Any]] = []
    for row in findings:
        comparison = cited_source_comparison(
            connection, engagement_id, row, repo_states=repo_states, reads=reads
        )
        if comparison["status"] != "stale":
            continue
        by_reason[comparison["stale_reason"]] += 1
        stale.append({
            "slug": str(row["slug"]),
            "reason": comparison["stale_reason"],
            "cited_path": comparison.get("cited_path"),
            "severity": str(row["severity"]),
            "verification_status": str(row["verification_status"]),
            "bound_generation": comparison.get("bound_generation"),
        })
    stale.sort(key=lambda item: (
        CODE_SNAPSHOT_STALE_REASONS.index(item["reason"]),
        -_common.SEVERITY_RANK.get(str(item["severity"]).lower(), -1),
        item["slug"],
    ))
    matching = [item for item in stale if reason is None or item["reason"] == reason]
    start = max(0, int(offset))
    page = matching[start:start + max(0, int(limit))]
    return {
        "stale_total": len(stale),
        "by_reason": by_reason,
        "rows": page,
        "rows_omitted": max(0, len(matching) - start - len(page)),
        "full_list": full_list,
    }


def finding_has_current_code_snapshot(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding: dict[str, Any] | sqlite3.Row,
) -> bool:
    return finding_code_snapshot_status(connection, engagement_id, finding) == "current"


def _serialize_finding_with_code_snapshot_status(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding: dict[str, Any] | sqlite3.Row,
    *,
    repo_states: dict[int, dict[str, Any]] | None = None,
    current_receipts: list[dict[str, Any]] | None = None,
    current_plans: dict[int, dict[str, Any]] | None = None,
    reads: StaleReasonReads | None = None,
) -> dict[str, Any]:
    record = _serialize_finding_record(finding)
    validate_stored_reply_sequence_identity(
        record["details"], finding_slug=str(record.get("slug") or "")
    )
    snapshot = finding_code_snapshot_metadata(
        connection, engagement_id, record, repo_states=repo_states, reads=reads
    )
    record["code_snapshot_status"] = snapshot["status"]
    record["source_repository_name"] = snapshot["source_repository_name"]
    # Null unless stale; why the binding no longer reads current.
    record["code_snapshot_stale_reason"] = snapshot["stale_reason"]
    # Beside the binding's currency, how much that binding is WORTH: the gate can
    # only prove the snapshot identity is current for the repo, never that this
    # verifier read these bytes for this finding.
    record["code_snapshot_attestation_status"] = code_snapshot_attestation_status(
        record
    )
    record["proof_receipts"] = (
        proof_receipts_for_finding(connection, engagement_id, int(record["id"]))
        if current_receipts is None else current_receipts
    )
    record["reproduction_basis"] = reproduction_basis_for_receipts(
        str(record.get("canonical_location") or ""), record["proof_receipts"]
    )
    record["next_test"] = (
        current_next_test(
            connection, engagement_id, int(record["id"]), str(record["verification_status"]),
            workflow_status=str(record["workflow_status"]),
        ) if current_plans is None else current_plans.get(int(record["id"]))
    )
    return record


def _serialize_findings_with_code_snapshot_status(
    connection: sqlite3.Connection,
    engagement_id: int,
    findings: list[sqlite3.Row],
) -> list[dict[str, Any]]:
    """Keep collection and point projections identical while sharing request work."""
    if not findings:
        return []
    records = [dict(row) for row in findings]
    repo_states = load_code_repo_snapshot_states(connection, engagement_id)
    receipts = proof_receipts_for_findings(
        connection, engagement_id, [int(row["id"]) for row in records]
    )
    plans = current_next_tests(connection, engagement_id, records)
    reads = StaleReasonReads.load(connection, engagement_id, records, repo_states)
    return [
        _serialize_finding_with_code_snapshot_status(
            connection, engagement_id, row, repo_states=repo_states,
            current_receipts=receipts[int(row["id"])], current_plans=plans,
            reads=reads,
        )
        for row in records
    ]


def _require_current_code_snapshot(
    connection: sqlite3.Connection,
    engagement_id: int,
    provenance: dict[str, Any] | None,
) -> dict[str, Any]:
    binding = _code_snapshot_binding(provenance, strict=True)
    if binding is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "file findings require provenance.code_snapshot bound to the "
                "current verified repository snapshot"
            ),
        )
    repo = connection.execute(
        """
        SELECT active_generation, source_manifest_digest, source_snapshot_quality
        FROM code_repos
        WHERE id = ? AND engagement_id = ?
        """,
        (binding["repo_id"], engagement_id),
    ).fetchone()
    if repo is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="code snapshot repository is not part of this engagement",
        )
    if str(repo["source_snapshot_quality"]) != "verified":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="code snapshot repository is not a verified source snapshot",
        )
    if int(repo["active_generation"]) != binding["repo_generation"]:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="code snapshot repository generation is stale; refetch and re-review",
        )
    if str(repo["source_manifest_digest"]) != binding["source_manifest_digest"]:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="code snapshot source manifest digest is stale; refetch and re-review",
        )
    return binding
