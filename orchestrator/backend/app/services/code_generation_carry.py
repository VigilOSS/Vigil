"""Carry byte-identical review across a source generation (`code-carry`).

A refresh that advances a repository's generation supersedes every queue row,
receipt and trigger of the replaced generation (ADR 0026), and that boundary
stays. Carry runs after the new generation's structural index is synced: for
each file whose canonical attempt was terminal just before promotion (a
successful review, or an accounted skip), it decides from structured identity alone -- file id, path, bytes,
language, every receipt anchor, every cited callable, the indexer, the
obligation set and, for a cross-file family, structural edges -- whether that
review still describes the active bytes. A carried review is written as NEW
active-generation rows pointing back at their origin
(`carried_from_queue_item_id`, `carried_from_result_id`,
`carried_from_trigger_id`), so every existing currency predicate reads it
unchanged and nothing of the replaced generation is rewritten. A refused file
gets one closed reason (`CARRY_REFUSAL_REASONS`) with structured detail and
owes a normal attempt.

Each apply is recorded once per (repository, from, to): a run row and one item
per judged attempt. A second apply returns the recorded run.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status

from ..db import get_connection
from .code_analysis import (
    _UNSKIPPABLE_CLASSIFICATIONS,
    NOT_APPLICABLE_COVERAGE_FAMILY,
    _apply_obligation_change,
    _closeout_missing_families,
    _review_identity_changed,
    _engagement_family_exclusions,
    _file_family_obligations,
    _threat_model_state,
    require_no_processing_leases,
)
from .code_analysis_support import (
    ANALYSIS_REPO_ROLE,
    TOP_LEVEL_CALLABLE_NAME,
    TRIGGER_ORIGIN_DEPTH_FLOOR,
    _CURRENT_ACCOUNTED_FILE_EXISTS_SQL,
    _TERMINAL_TRIGGER_RESOLUTION_STATUSES,
    _TRIGGER_STATUS_PENDING,
    _attempt_owned_result_sql,
    _get_published_repo_row,
    _latest_current_queue_attempt_sql,
    _valid_claimed_terminal_attempt_sql,
    accounted_skip_row_sql,
    _hydrate_code_repo,
    _json_decode,
    _json_list_text,
    _json_text,
    _now_iso,
    _result_not_replaced_sql,
    _successful_terminal_review_row_sql,
    _sync_file_analysis_status,
    _valid_current_root_finding_result_sql,
    _sync_module_rollup,
    _sync_trigger_status_for_file,
    receipt_current_at_promotion_sql,
    require_current_source_binding,
    structural_index_state,
)
from .events import _engagement_or_404
from .state_manager.dispatches import _decision_recorder
from .state_manager.finding_snapshots import (
    CODE_SNAPSHOT_STALE_REASONS,
    stale_findings_by_reason,
)
from .state_manager.taxonomy_bridge import vuln_taxonomy

# `code_analysis_queue.inserted_by` of an attempt `code-carry` wrote.
CARRY_INSERTER = "generation-carry"
_GENERATION_REPLACED_REASON = "source_generation_replaced"

# One reason per refused file, judged in this order so the most specific fact
# about the file itself is the one named.
CARRY_REFUSAL_REASONS: tuple[str, ...] = (
    "retired",
    "admission_changed",
    "renamed",
    "content_changed",
    "reopened",
    "not_terminal",
    "index_unrecorded",
    "indexer_changed",
    "anchor_changed",
    "callable_changed",
    "obligations_grew",
    "dependency_changed",
)
# The sets a summary counts and `GET code/repos/{id}/carry?set=` pages.
CARRY_SETS: tuple[str, ...] = (
    "unchanged",
    "changed",
    "metadata_only",
    "renamed",
    "new",
    "retired",
    "kept",
    "refused",
    "owed",
    "dependents",
    "findings",
)
# Why an owed file is owed: no attempt that counts and none done, so it owes an
# initial attempt (`owed-queue.json` lists exactly these); a kept `finding`
# review whose live finding is bound to the replaced generation (owed a
# `finding rebind` or `finding verify`, never a queued attempt); or a current
# attempt that is done but does not count, such as a kept `finding` review
# whose finding died (owed a `code-dispatch reanalyze`, because an initial
# queue item conflicts with a done attempt).
OWED_REASONS: tuple[str, ...] = (
    "no_accounted_attempt", "finding_not_current", "reanalysis_required",
)
# The reasons `GET code/repos/{id}/carry?set=&reason=` filters each set by.
CARRY_REASONS_BY_SET: dict[str, tuple[str, ...]] = {
    "refused": CARRY_REFUSAL_REASONS,
    "owed": OWED_REASONS,
    "findings": CODE_SNAPSHOT_STALE_REASONS,
}
# Why a threat model may not be re-recorded from a replaced generation, judged
# in this order.
THREAT_MODEL_CARRY_REFUSAL_REASONS: tuple[str, ...] = (
    "model_not_from_generation",
    "tier_unrecorded",
    "critical_files_moved",
    "unclassified_files",
)
# Rows a summary samples per set; `full_list` is the read for every row.
CARRY_SET_SAMPLE = 10
DEFAULT_CARRY_PAGE = 200
MAX_CARRY_PAGE = 2000
# Targets a dependent row names before saying how many it left out.
DEPENDENT_TARGET_SAMPLE = 10
# Critical files a threat-model carry refusal names before its omitted count.
THREAT_MODEL_REFUSAL_SAMPLE = 10

_STRUCTURAL_INDEX_ROOT = ("tools", "analysis-state", "structural-index")
_ARCHITECTURE_ROOT = ("tools", "analysis-state", "architecture")
_SNAPSHOTS_ROOT = ("tools", "analysis-state", "code-snapshots")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_CALLEE_SEPARATORS = re.compile(r"\.|::|->")


# ---------------------------------------------------------------------------
# Generation inventories
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _GenerationFile:
    file_id: int
    file_path: str
    file_hash: str
    language: str
    loc: int
    header_snippet: str
    git_churn_score: int
    has_past_cve_fix: bool
    classification_at_supersession: str | None
    # ``{"slot_types": [...], "language": ...}`` as the generation ended.
    review_identity_at_supersession: dict[str, Any] | None


def _generation_files(
    connection, engagement_id: int, repo_id: int, generation: int
) -> dict[int, _GenerationFile]:
    return {
        int(row["file_id"]): _GenerationFile(
            file_id=int(row["file_id"]),
            file_path=str(row["file_path"]),
            file_hash=str(row["file_hash"]),
            language=str(row["language"] or ""),
            loc=int(row["loc"] or 0),
            header_snippet=str(row["header_snippet"] or ""),
            git_churn_score=int(row["git_churn_score"] or 0),
            has_past_cve_fix=bool(row["has_past_cve_fix"]),
            classification_at_supersession=(
                str(row["classification_at_supersession"])
                if row["classification_at_supersession"] is not None
                else None
            ),
            review_identity_at_supersession=(
                _json_decode(row["review_identity_at_supersession"], None)
                if row["review_identity_at_supersession"] is not None
                else None
            ),
        )
        for row in connection.execute(
            """
            SELECT * FROM code_source_generation_files
            WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
            ORDER BY file_path
            """,
            (engagement_id, repo_id, generation),
        ).fetchall()
    }


@dataclass
class _FileDiff:
    """How every file of the two generations relates, by file id."""

    previous: dict[int, _GenerationFile]
    current: dict[int, _GenerationFile]
    unchanged: list[int] = field(default_factory=list)
    changed: list[int] = field(default_factory=list)
    metadata_only: list[int] = field(default_factory=list)
    renamed: list[int] = field(default_factory=list)
    new: list[int] = field(default_factory=list)
    retired: list[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        for file_id, before in self.previous.items():
            after = self.current.get(file_id)
            if after is None:
                self.retired.append(file_id)
            elif after.file_path != before.file_path:
                self.renamed.append(file_id)
            elif (
                after.file_hash != before.file_hash
                or after.language != before.language
                or after.loc != before.loc
                or after.header_snippet != before.header_snippet
            ):
                self.changed.append(file_id)
            elif (
                after.git_churn_score != before.git_churn_score
                or after.has_past_cve_fix != before.has_past_cve_fix
            ):
                self.metadata_only.append(file_id)
            else:
                self.unchanged.append(file_id)
        self.new = [file_id for file_id in self.current if file_id not in self.previous]
        self._same = frozenset(self.unchanged) | frozenset(self.metadata_only)

    def change_of(self, file_id: int) -> str | None:
        """None for an identical file, else how it moved."""
        if file_id in self._same:
            return None
        if file_id in self.retired:
            return "retired"
        if file_id in self.renamed:
            return "renamed"
        if file_id in self.new:
            return "new"
        if file_id in self.changed:
            return "changed"
        return "not_admitted"

    def moved(self) -> list[int]:
        """Changed, renamed and retired files: what a dependency edge may not reach."""
        return sorted({*self.changed, *self.renamed, *self.retired})


# ---------------------------------------------------------------------------
# Sealed manifests and structural indexes on disk
# ---------------------------------------------------------------------------


def _read_json_file(path: Path) -> Any:
    try:
        with path.open("rb") as handle:
            return json.loads(handle.read())
    except (OSError, ValueError):
        return None


def _snapshot_exclusions(
    engagement_root: str, repo_key: str, generation_row: Mapping[str, Any]
) -> list[tuple[str, str]] | None:
    """The sealed manifest's exclusion entries, or None when it cannot be read."""
    digest = str(generation_row["snapshot_digest"] or "")
    if not engagement_root or not repo_key or not _SHA256.fullmatch(digest):
        return None
    manifest = _read_json_file(
        Path(engagement_root).resolve().joinpath(*_SNAPSHOTS_ROOT, repo_key, digest)
        / "manifest.json"
    )
    entries = manifest.get("excluded_entries") if isinstance(manifest, dict) else None
    if not isinstance(entries, list):
        return None
    return sorted(
        (str(entry.get("path") or ""), str(entry.get("kind") or ""))
        for entry in entries
        if isinstance(entry, dict)
    )


def _excluded_by(path: str, exclusions: Iterable[tuple[str, str]]) -> bool:
    for excluded, kind in exclusions:
        if path == excluded or (kind == "directory" and path.startswith(excluded.rstrip("/") + "/")):
            return True
    return False


def structural_indexer_digest(
    manifest_path: str, *, repo_id: int, generation: int, source_manifest_digest: str
) -> str:
    """The indexer identity a synced structural manifest path names, or ''.

    `code-index build` writes every index under
    ``structural-index/<repo>/<generation>/<epoch>/<source digest>/<indexer
    digest>/<input digest>/manifest.json``; a path that does not have that
    shape for this repository generation names no indexer.
    """
    parts = Path(manifest_path).parts if manifest_path else ()
    if (
        len(parts) < 8
        or parts[-8] != _STRUCTURAL_INDEX_ROOT[-1]
        or parts[-7] != str(repo_id)
        or parts[-6] != str(generation)
        or parts[-4] != source_manifest_digest
        or parts[-1] != "manifest.json"
        or not _SHA256.fullmatch(parts[-3])
    ):
        return ""
    return parts[-3]


@dataclass
class _FileEdges:
    imports: list[dict[str, Any]]
    callees: list[str]


def _structural_edges(
    engagement_root: str,
    manifest_path: str,
    *,
    repo_id: int,
    generation: int,
    source_manifest_digest: str,
    indexer_digest: str,
    paths: Collection[str],
) -> dict[str, _FileEdges] | None:
    """Each named file's import targets and callees from the synced index.

    Read under the engagement's current root, each artifact checked against
    the manifest's recorded SHA-256. None when the index cannot be read or
    does not describe this generation: a caller that needs edges must then
    treat every file as possibly dependent.
    """
    if not engagement_root or not indexer_digest:
        return None
    parts = Path(manifest_path).parts
    structural_root = Path(engagement_root).resolve().joinpath(*_STRUCTURAL_INDEX_ROOT)
    local_manifest = structural_root.joinpath(*parts[-7:])
    manifest = _read_json_file(local_manifest)
    if (
        not isinstance(manifest, dict)
        or manifest.get("repo_id") != repo_id
        or manifest.get("repo_generation") != generation
        or manifest.get("source_manifest_digest") != source_manifest_digest
        or manifest.get("indexer_digest") != indexer_digest
        or not isinstance(manifest.get("files"), dict)
    ):
        return None
    edges: dict[str, _FileEdges] = {}
    for path in sorted(paths):
        binding = manifest["files"].get(path)
        if not isinstance(binding, dict):
            return None
        index_path = str(binding.get("index_path") or "")
        expected = str(binding.get("index_sha256") or "")
        artifact_path = (structural_root / index_path).resolve()
        if (
            not index_path
            or not _SHA256.fullmatch(expected)
            or os.path.commonpath([str(structural_root), str(artifact_path)])
            != str(structural_root)
        ):
            return None
        try:
            data = artifact_path.read_bytes()
        except OSError:
            return None
        if hashlib.sha256(data).hexdigest() != expected:
            return None
        try:
            artifact = json.loads(data)
        except ValueError:
            return None
        if not isinstance(artifact, dict):
            return None
        imports = [
            entry for entry in artifact.get("import_targets") or [] if isinstance(entry, dict)
        ]
        callees = [
            str(entry.get("callee"))
            for entry in artifact.get("call_sites") or []
            if isinstance(entry, dict) and isinstance(entry.get("callee"), str)
        ]
        edges[path] = _FileEdges(imports=imports, callees=callees)
    return edges


def _import_candidates(importer_path: str, record: Mapping[str, Any]) -> set[str]:
    """Repository paths an import record may name, read generously.

    The index resolves an import to a likely path without the build's module
    roots, so both the repository-relative and the importer-relative reading
    are kept; matching then over-approximates, which only ever withholds carry.
    """
    importer_dir = posixpath.dirname(importer_path)
    candidates: set[str] = set()
    for key in ("path", "resolved"):
        value = record.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        text = value.strip().replace("\\", "/")
        relative = text.startswith(("./", "../")) or (
            key == "path" and record.get("anchor") == "file_dir"
        )
        candidates.add(posixpath.normpath(posixpath.join(importer_dir, text)))
        if not relative:
            candidates.add(posixpath.normpath(text.lstrip("/")))
    return {
        candidate for candidate in candidates
        if candidate not in {"", "."} and not candidate.startswith("../")
    }


def _import_reaches(candidate: str, target_path: str) -> bool:
    stem = posixpath.splitext(target_path)[0]
    directory = posixpath.dirname(target_path)
    return (
        candidate in {target_path, stem}
        or target_path.endswith("/" + candidate)
        or stem.endswith("/" + candidate)
        or (bool(directory) and (
            candidate == directory
            or directory.endswith("/" + candidate)
            or candidate.endswith("/" + directory)
        ))
    )


def _callee_name(callee: str) -> str:
    return _CALLEE_SEPARATORS.split(callee.strip().lstrip("$"))[-1].strip()


# ---------------------------------------------------------------------------
# The predicate
# ---------------------------------------------------------------------------


@dataclass
class _Decision:
    file_id: int
    file_path: str
    origin_queue_item_id: int
    disposition: str
    reason: str = ""
    detail: dict[str, Any] = field(default_factory=dict)
    dependency_targets: list[dict[str, Any]] = field(default_factory=list)
    carried_queue_item_id: int | None = None

    @property
    def carried(self) -> bool:
        return not self.reason


@dataclass
class _Evaluation:
    repo: dict[str, Any]
    from_generation: int
    to_generation: int
    diff: _FileDiff
    boundary_changed: bool | None
    # None when the replaced generation's index identity was never recorded.
    indexer_changed: bool | None
    decisions: list[_Decision]
    # `_index_unrecorded`'s verdict: why nothing carries, else None.
    index_unrecorded: dict[str, Any] | None = None
    origin_attempts: dict[int, dict[str, Any]] = field(default_factory=dict)
    origin_receipts: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    callable_map: dict[int, int] = field(default_factory=dict)
    live_triggers: list[dict[str, Any]] = field(default_factory=list)

    def kept(self) -> list[_Decision]:
        return [decision for decision in self.decisions if decision.carried]

    def refused(self) -> list[_Decision]:
        return [decision for decision in self.decisions if not decision.carried]


def _generation_row(
    connection, engagement_id: int, repo_id: int, generation: int
) -> dict[str, Any] | None:
    row = connection.execute(
        """
        SELECT * FROM code_source_generations
        WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
        """,
        (engagement_id, repo_id, generation),
    ).fetchone()
    return dict(row) if row is not None else None


def _resolve_from_generation(
    connection, engagement_id: int, repo: dict[str, Any], from_generation: int | None
) -> tuple[int, int]:
    to_generation = int(repo["active_generation"])
    chosen = to_generation - 1 if from_generation is None else int(from_generation)
    if chosen < 1 or chosen >= to_generation or _generation_row(
        connection, engagement_id, int(repo["id"]), chosen
    ) is None:
        recorded = [
            int(row["repo_generation"])
            for row in connection.execute(
                """
                SELECT repo_generation FROM code_source_generations
                WHERE engagement_id = ? AND repo_id = ? AND repo_generation < ?
                ORDER BY repo_generation
                """,
                (engagement_id, int(repo["id"]), to_generation),
            ).fetchall()
        ]
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"from_generation {chosen} is not a replaced source generation of "
                f"repository {repo['id']} (active generation {to_generation}); "
                "generations it can carry from: "
                + (", ".join(str(value) for value in recorded) or "none")
            ),
        )
    return chosen, to_generation


def _require_synced_index(connection, engagement_id: int, repo: dict[str, Any]) -> None:
    repo_id = int(repo["id"])
    published = connection.execute(
        """
        SELECT 1 FROM code_structural_callable_publications
        WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
        """,
        (engagement_id, repo_id, int(repo["active_generation"])),
    ).fetchone()
    if structural_index_state(repo)["current"] and published is not None:
        return
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=(
            f"Repository {repo_id}'s active generation {repo['active_generation']} has no "
            "synced structural index with a sealed callable registry, and carry maps every "
            "cited callable into it. Run `vigil assess code-index build` and then "
            f"`vigil assess code-index sync --repo-id {repo_id}`, then code-carry again."
        ),
    )


def _origin_attempts(
    connection, engagement_id: int, repo_id: int, from_generation: int
) -> dict[int, dict[str, Any]]:
    """Each file's canonical attempt in *from_generation* as it stood at promotion.

    The rows promotion stamped `source_generation_replaced` are exactly the
    rows that were current; among them the canonical attempt is the latest,
    unshadowed by another active one, and it carries only when it was terminal
    then: the successful terminal review predicate holds over its receipts as
    they stood, or it is a claimed accounted skip (terminal, and the bytes it
    accounted for are what the predicate compares).
    """
    successful = _successful_terminal_review_row_sql("queue", as_of_promotion=True)
    accounted_skip = (
        f"{accounted_skip_row_sql('queue')} AND ({_valid_claimed_terminal_attempt_sql('queue')})"
    )
    rows = connection.execute(
        f"""
        SELECT queue.*,
               (({successful}) OR ({accounted_skip})) AS terminal_at_promotion,
               EXISTS (
                   SELECT 1 FROM code_analysis_queue AS shadow
                   WHERE shadow.engagement_id = queue.engagement_id
                     AND shadow.file_id = queue.file_id
                     AND shadow.repo_generation = queue.repo_generation
                     AND shadow.source_supersession_reason = ?
                     AND shadow.replacement_repo_generation = queue.replacement_repo_generation
                     AND shadow.status IN ('pending', 'processing')
                     AND shadow.id != queue.id
               ) AS shadowed
        FROM code_analysis_queue AS queue
        JOIN code_files AS files
          ON files.id = queue.file_id
         AND files.engagement_id = queue.engagement_id
        WHERE queue.engagement_id = ? AND files.repo_id = ?
          AND queue.repo_generation = ?
          AND queue.source_supersession_reason = ?
          AND queue.replacement_repo_generation = ?
          AND queue.id = (
              SELECT MAX(latest.id) FROM code_analysis_queue AS latest
              WHERE latest.engagement_id = queue.engagement_id
                AND latest.file_id = queue.file_id
                AND latest.repo_generation = queue.repo_generation
                AND latest.source_supersession_reason = ?
                AND latest.replacement_repo_generation = queue.replacement_repo_generation
          )
        ORDER BY queue.file_id
        """,
        (
            _GENERATION_REPLACED_REASON,
            engagement_id, repo_id, from_generation, _GENERATION_REPLACED_REASON,
            from_generation + 1, _GENERATION_REPLACED_REASON,
        ),
    ).fetchall()
    return {int(row["file_id"]): dict(row) for row in rows}


def _origin_receipts(
    connection, engagement_id: int, attempt_ids: list[int]
) -> dict[int, list[dict[str, Any]]]:
    """The receipts each attempt held at promotion, with their callable links."""
    receipts: dict[int, list[dict[str, Any]]] = {attempt_id: [] for attempt_id in attempt_ids}
    if not attempt_ids:
        return receipts
    rows = connection.execute(
        f"""
        SELECT results.*
        FROM code_analysis_results AS results
        JOIN code_analysis_queue AS queue
          ON queue.id = results.queue_item_id
         AND queue.engagement_id = results.engagement_id
        WHERE results.engagement_id = ?
          AND results.queue_item_id IN (SELECT value FROM json_each(?))
          AND results.file_id = queue.file_id
          AND results.repo_generation = queue.repo_generation
          AND results.receipt_binding_status NOT IN (
              'legacy_ambiguous', 'legacy_missing', 'legacy_unbound'
          )
          AND {receipt_current_at_promotion_sql("results")}
          AND ({_result_not_replaced_sql("results")})
          AND ({_attempt_owned_result_sql("queue", "results", match_author=False)})
        ORDER BY results.id
        """,
        (engagement_id, json.dumps(attempt_ids)),
    ).fetchall()
    by_id: dict[int, dict[str, Any]] = {}
    for row in rows:
        record = {**dict(row), "links": []}
        by_id[int(row["id"])] = record
        receipts[int(row["queue_item_id"])].append(record)
    if by_id:
        for link in connection.execute(
            """
            SELECT links.result_id, links.callable_id, links.file_id, links.ordinal,
                   callables.file_sha256, callables.name, callables.qualified_name,
                   callables.start_line, callables.end_line
            FROM code_analysis_result_callables AS links
            JOIN code_structural_callables AS callables ON callables.id = links.callable_id
            WHERE links.result_id IN (SELECT value FROM json_each(?))
            ORDER BY links.result_id, links.ordinal
            """,
            (json.dumps(sorted(by_id)),),
        ).fetchall():
            by_id[int(link["result_id"])]["links"].append(dict(link))
    return receipts


def _receipt_anchor_file_ids(receipt: Mapping[str, Any]) -> set[int]:
    anchors = {int(link["file_id"]) for link in receipt["links"]}
    for column in ("callable_refs_json", "reviewed_spans_json"):
        for anchor in _json_decode(receipt.get(column), []):
            if isinstance(anchor, dict) and type(anchor.get("file_id")) is int:
                anchors.add(int(anchor["file_id"]))
    return anchors


def _callable_identity(record: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        record.get("file_id"), record.get("qualified_name"),
        record.get("start_line"), record.get("end_line"),
    )


def _unlinked_callable_refs(receipt: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Cited callables of a receipt that none of its registry links names."""
    linked = {_callable_identity(link) for link in receipt["links"]}
    return [
        ref
        for ref in _json_decode(receipt.get("callable_refs_json"), [])
        if isinstance(ref, dict) and _callable_identity(ref) not in linked
    ]


def _live_triggers(
    connection, engagement_id: int, repo_id: int, from_generation: int
) -> list[dict[str, Any]]:
    """The replaced generation's triggers that were live at promotion."""
    return [
        dict(row)
        for row in connection.execute(
            """
            SELECT * FROM code_analysis_triggers
            WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
              AND source_supersession_reason = ?
              AND replacement_repo_generation = ?
            ORDER BY id
            """,
            (
                engagement_id, repo_id, from_generation, _GENERATION_REPLACED_REASON,
                from_generation + 1,
            ),
        ).fetchall()
    ]


def _queue_trigger_ids(queue_row: Mapping[str, Any]) -> set[int]:
    return {
        int(entry["trigger_id"])
        for entry in _json_decode(queue_row.get("cross_file_triggers_json"), [])
        if isinstance(entry, dict)
        and type(entry.get("trigger_id")) is int
        and entry.get("source") == "code_analysis_trigger"
    }


def _trigger_endpoint_change(
    diff: _FileDiff, file_id: Any, file_path: str
) -> tuple[int | None, str | None]:
    """``(file_id, change)`` for a trigger endpoint, change None when identical.

    An endpoint recorded only by path (no admitted file when it was raised) is
    identical while that path is admitted in neither generation.
    """
    if file_id is not None:
        return int(file_id), diff.change_of(int(file_id))
    for generation_files, change in ((diff.current, "new"), (diff.previous, "retired")):
        for entry in generation_files.values():
            if entry.file_path == file_path:
                return entry.file_id, change
    return None, None


def _coverage_families(attempt: Mapping[str, Any], receipts: list[dict[str, Any]]) -> set[str]:
    families: set[str] = set()
    for coverage in [
        _json_decode(attempt.get("cwe_coverage_json"), []),
        *(_json_decode(receipt.get("cwe_coverage_json"), []) for receipt in receipts),
    ]:
        for entry in coverage if isinstance(coverage, list) else []:
            family = str(entry.get("family") or "") if isinstance(entry, dict) else ""
            if family and family != NOT_APPLICABLE_COVERAGE_FAMILY:
                families.add(family)
    return families


def _crosses_files(families: Iterable[str]) -> bool:
    """True when any covered family's conclusion can rest on another file.

    Without the catalogue (a backend-only deployment) every family is treated
    as cross-file, which only withholds carry.
    """
    for family in families:
        if vuln_taxonomy is None or vuln_taxonomy.dependency_scope_of(family) != "file_local":
            return True
    return False


def _callable_map(
    connection,
    engagement_id: int,
    repo_id: int,
    to_generation: int,
    links: Iterable[Mapping[str, Any]],
) -> dict[int, int]:
    """Old callable id -> the active registry's callable with the same content identity."""
    wanted = {int(link["callable_id"]): link for link in links}
    if not wanted:
        return {}
    current = {
        (
            int(row["file_id"]), str(row["file_sha256"]), str(row["qualified_name"]),
            int(row["start_line"]), int(row["end_line"]),
        ): int(row["id"])
        for row in connection.execute(
            """
            SELECT id, file_id, file_sha256, qualified_name, start_line, end_line
            FROM code_structural_callables
            WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
              AND file_id IN (SELECT value FROM json_each(?))
            """,
            (
                engagement_id, repo_id, to_generation,
                json.dumps(sorted({int(link["file_id"]) for link in wanted.values()})),
            ),
        ).fetchall()
    }
    mapped: dict[int, int] = {}
    for callable_id, link in wanted.items():
        match = current.get((
            int(link["file_id"]), str(link["file_sha256"]), str(link["qualified_name"]),
            int(link["start_line"]), int(link["end_line"]),
        ))
        if match is not None:
            mapped[callable_id] = match
    return mapped


def _callable_names_by_file(
    connection, engagement_id: int, repo_id: int, generations: tuple[int, ...],
    file_ids: Collection[int],
) -> dict[int, set[str]]:
    names: dict[int, set[str]] = {}
    if not file_ids:
        return names
    for row in connection.execute(
        f"""
        SELECT file_id, name FROM code_structural_callables
        WHERE engagement_id = ? AND repo_id = ?
          AND repo_generation IN ({','.join('?' for _ in generations)})
          AND file_id IN (SELECT value FROM json_each(?))
          AND name != ?
        """,
        (
            engagement_id, repo_id, *generations, json.dumps(sorted(file_ids)),
            TOP_LEVEL_CALLABLE_NAME,
        ),
    ).fetchall():
        names.setdefault(int(row["file_id"]), set()).add(str(row["name"]))
    return names


def _dependency_targets(
    diff: _FileDiff,
    file_path: str,
    file_id: int,
    edges: _FileEdges,
    callable_names: Mapping[int, set[str]],
) -> list[dict[str, Any]]:
    """Every moved file this file imports or calls, imports first, by path."""
    own_names = callable_names.get(file_id, set())
    targets: list[dict[str, Any]] = []
    moved = sorted(
        diff.moved(),
        key=lambda target_id: (
            (diff.current.get(target_id) or diff.previous[target_id]).file_path,
            target_id,
        ),
    )
    callees = {_callee_name(callee) for callee in edges.callees} - own_names - {""}
    for edge in ("import", "call"):
        for target_id in moved:
            if any(target["file_id"] == target_id for target in targets):
                continue
            paths = {
                entry.file_path
                for entry in (diff.previous.get(target_id), diff.current.get(target_id))
                if entry is not None
            }
            if edge == "import":
                reached = any(
                    _import_reaches(candidate, target_path)
                    for record in edges.imports
                    for candidate in _import_candidates(file_path, record)
                    for target_path in paths
                )
            else:
                reached = bool(callees & callable_names.get(target_id, set()))
            if reached:
                targets.append({
                    "file_id": target_id,
                    "file_path": (diff.current.get(target_id) or diff.previous[target_id]).file_path,
                    "change": diff.change_of(target_id),
                    "edge": edge,
                })
    return targets


_REVIEW_IDENTITY_STAMP_KEYS = frozenset({"slot_types", "language", "context_tags"})
# `_index_unrecorded`'s ``cause``: a generation replaced before this version
# stamped it, or one replaced without ever syncing a structural index.
INDEX_UNRECORDED_CAUSES: tuple[str, ...] = ("predates_recording", "index_never_synced")


def _index_unrecorded(from_manifest_path: str, diff: _FileDiff) -> dict[str, Any] | None:
    """What the replaced generation never recorded that carry compares, else None.

    ``missing`` names each of: `structural_index` (no index path, so no
    indexer identity), `tier_stamp` and `review_identity_stamp` (a file's tier,
    or its slot types, language and context tags, as the generation ended).
    ``cause`` is `predates_recording` when a stamp is missing (the generation
    was replaced before this version recorded them, an upgraded database) and
    `index_never_synced` when only the index path is (the generation was
    replaced without ever syncing a structural index). Either way nothing its
    review rests on can be compared, so it carries nothing.
    """
    missing = [
        name for name, absent in (
            ("structural_index", not from_manifest_path),
            ("tier_stamp", any(
                entry.classification_at_supersession is None
                for entry in diff.previous.values()
            )),
            ("review_identity_stamp", any(
                not isinstance(entry.review_identity_at_supersession, dict)
                or not _REVIEW_IDENTITY_STAMP_KEYS <= set(entry.review_identity_at_supersession)
                for entry in diff.previous.values()
            )),
        )
        if absent
    ]
    if not missing:
        return None
    return {
        "cause": "index_never_synced" if missing == ["structural_index"] else "predates_recording",
        "missing": missing,
    }


def _evaluate(
    connection, engagement: Any, repo: dict[str, Any], from_generation: int
) -> _Evaluation:
    engagement_id = int(engagement.id)
    repo_id = int(repo["id"])
    to_generation = int(repo["active_generation"])
    from_row = _generation_row(connection, engagement_id, repo_id, from_generation) or {}
    to_row = _generation_row(connection, engagement_id, repo_id, to_generation) or {}
    diff = _FileDiff(
        previous=_generation_files(connection, engagement_id, repo_id, from_generation),
        current=_generation_files(connection, engagement_id, repo_id, to_generation),
    )
    engagement_root = str(engagement.engagement_root or "")
    repo_key = str(repo["repo_key"])
    from_exclusions = _snapshot_exclusions(engagement_root, repo_key, from_row)
    to_exclusions = _snapshot_exclusions(engagement_root, repo_key, to_row)
    boundary_changed = (
        None if from_exclusions is None or to_exclusions is None
        else from_exclusions != to_exclusions
    )
    from_manifest_path = str(from_row.get("structural_index_manifest_path") or "")
    unrecorded = _index_unrecorded(from_manifest_path, diff)
    from_indexer = structural_indexer_digest(
        from_manifest_path,
        repo_id=repo_id, generation=from_generation,
        source_manifest_digest=str(from_row.get("source_manifest_digest") or ""),
    )
    to_manifest_path = str(to_row.get("structural_index_manifest_path") or "")
    to_indexer = structural_indexer_digest(
        to_manifest_path, repo_id=repo_id, generation=to_generation,
        source_manifest_digest=str(to_row.get("source_manifest_digest") or ""),
    )
    indexer_changed = not (from_indexer and to_indexer and from_indexer == to_indexer)

    attempts = _origin_attempts(connection, engagement_id, repo_id, from_generation)
    receipts = _origin_receipts(
        connection, engagement_id, sorted(int(row["id"]) for row in attempts.values())
    )
    live_triggers = _live_triggers(connection, engagement_id, repo_id, from_generation)
    raised: dict[int, list[dict[str, Any]]] = {}
    resolved: dict[int, list[dict[str, Any]]] = {}
    triggers_by_id = {int(row["id"]): row for row in live_triggers}
    for trigger in live_triggers:
        if trigger["source_queue_item_id"] is not None:
            raised.setdefault(int(trigger["source_queue_item_id"]), []).append(trigger)
        if trigger["resolved_queue_item_id"] is not None:
            resolved.setdefault(int(trigger["resolved_queue_item_id"]), []).append(trigger)
    live_attempts = {
        int(row["file_id"]): int(row["id"])
        for row in connection.execute(
            """
            SELECT queue.file_id, MAX(queue.id) AS id
            FROM code_analysis_queue AS queue
            JOIN code_files AS files
              ON files.id = queue.file_id AND files.engagement_id = queue.engagement_id
            WHERE queue.engagement_id = ? AND files.repo_id = ?
              AND queue.repo_generation = ? AND queue.source_superseded_at IS NULL
            GROUP BY queue.file_id
            """,
            (engagement_id, repo_id, to_generation),
        ).fetchall()
    }
    # Across a skipped generation, the first attempt any intermediate
    # generation opened for a file: its review was reopened after the one
    # being carried.
    intermediate_attempts = {
        int(row["file_id"]): (int(row["id"]), int(row["repo_generation"]))
        for row in connection.execute(
            """
            SELECT queue.file_id, MIN(queue.id) AS id, MIN(queue.repo_generation) AS repo_generation
            FROM code_analysis_queue AS queue
            JOIN code_files AS files
              ON files.id = queue.file_id AND files.engagement_id = queue.engagement_id
            WHERE queue.engagement_id = ? AND files.repo_id = ?
              AND queue.repo_generation > ? AND queue.repo_generation < ?
            GROUP BY queue.file_id
            """,
            (engagement_id, repo_id, from_generation, to_generation),
        ).fetchall()
    }
    callable_map = _callable_map(
        connection, engagement_id, repo_id, to_generation,
        [link for rows in receipts.values() for receipt in rows for link in receipt["links"]],
    )
    file_rows = {
        int(row["id"]): dict(row)
        for row in connection.execute(
            "SELECT * FROM code_files WHERE engagement_id = ? AND repo_id = ?",
            (engagement_id, repo_id),
        ).fetchall()
    }
    exclusions = _engagement_family_exclusions(connection, engagement_id)

    decisions: list[_Decision] = []
    pending_dependency: list[tuple[_Decision, bool]] = []
    for file_id, attempt in sorted(attempts.items()):
        before = diff.previous.get(file_id)
        after = diff.current.get(file_id)
        decision = _Decision(
            file_id=file_id,
            file_path=(after or before).file_path if (after or before) else "",
            origin_queue_item_id=int(attempt["id"]),
            disposition=str(attempt["disposition"] or ""),
        )
        decisions.append(decision)

        def refuse(reason: str, **detail: Any) -> None:
            decision.reason = reason
            decision.detail = detail

        if before is None:
            # Never admitted in the replaced generation's inventory: nothing
            # identifies the bytes the attempt read.
            refuse("not_terminal", status=str(attempt["status"]), cause="not_in_inventory")
            continue
        if after is None:
            if to_exclusions is not None and _excluded_by(before.file_path, to_exclusions):
                refuse("admission_changed", from_path=before.file_path)
            else:
                refuse("retired", from_path=before.file_path)
            continue
        if after.file_path != before.file_path:
            refuse("renamed", from_path=before.file_path, to_path=after.file_path)
            continue
        if (
            after.file_hash != before.file_hash
            or after.language != before.language
            or after.loc != before.loc
        ):
            refuse(
                "content_changed",
                from_file_hash=before.file_hash, to_file_hash=after.file_hash,
                from_language=before.language, to_language=after.language,
            )
            continue
        if after.header_snippet != before.header_snippet:
            refuse("reopened", cause="header_changed")
            continue
        if str(attempt["disposition"] or "") == "superseded":
            refuse("reopened", cause="review_reopened")
            continue
        stamp = before.review_identity_at_supersession
        current_file = file_rows.get(file_id, {})
        current_slot_types = _json_decode(current_file.get("slot_types_json"), [])
        current_language = str(current_file.get("language") or "")
        if isinstance(stamp, dict) and _review_identity_changed(
            {
                "slot_types_json": json.dumps(stamp.get("slot_types") or []),
                "language": stamp.get("language") or "",
            },
            slot_types=current_slot_types, language=current_language,
        ):
            # A classification that changes slot types or language reopens a
            # review within a generation; made before the carry, it found no
            # review to reopen, so the carry is refused instead.
            refuse(
                "reopened", cause="review_identity_changed",
                previous_slot_types=stamp.get("slot_types"), slot_types=current_slot_types,
                previous_language=stamp.get("language"), language=current_language,
            )
            continue
        if file_id in live_attempts:
            refuse("reopened", cause="active_generation_attempt", current_queue_item_id=live_attempts[file_id])
            continue
        if file_id in intermediate_attempts:
            queue_item_id, generation = intermediate_attempts[file_id]
            refuse(
                "reopened",
                cause="intermediate_generation_attempt",
                queue_item_id=queue_item_id,
                repo_generation=generation,
            )
            continue
        if not attempt["terminal_at_promotion"] or attempt["shadowed"]:
            refuse(
                "not_terminal",
                status=str(attempt["status"]),
                disposition=str(attempt["disposition"] or ""),
                **({"cause": "shadowed_by_active_attempt"} if attempt["shadowed"] else {}),
            )
            continue
        if unrecorded:
            refuse("index_unrecorded", from_generation=from_generation, **unrecorded)
            continue
        if indexer_changed:
            refuse(
                "indexer_changed",
                from_indexer_digest=from_indexer, to_indexer_digest=to_indexer,
            )
            continue
        attempt_receipts = receipts.get(int(attempt["id"]), [])
        anchors = sorted(
            {anchor for receipt in attempt_receipts for anchor in _receipt_anchor_file_ids(receipt)}
            - {file_id}
        )
        anchor_problem: dict[str, Any] | None = None
        for anchor in anchors:
            change = diff.change_of(anchor)
            if change is not None:
                entry = diff.current.get(anchor) or diff.previous.get(anchor)
                anchor_problem = {
                    "anchor_file_id": anchor,
                    "anchor_file_path": entry.file_path if entry else "",
                    "anchor_change": change,
                    "anchor_kind": "receipt",
                }
                break
        if anchor_problem is None:
            trigger_rows = [
                *raised.get(int(attempt["id"]), []),
                *resolved.get(int(attempt["id"]), []),
                *(
                    triggers_by_id[trigger_id]
                    for trigger_id in sorted(_queue_trigger_ids(attempt))
                    if trigger_id in triggers_by_id
                ),
            ]
            for trigger in trigger_rows:
                for endpoint_id, endpoint_path in (
                    (trigger["source_file_id"], ""),
                    (trigger["target_file_id"], str(trigger["target_file_path"] or "")),
                ):
                    if endpoint_id is None and not endpoint_path:
                        continue
                    resolved_id, change = _trigger_endpoint_change(diff, endpoint_id, endpoint_path)
                    if change is not None:
                        entry = (
                            diff.current.get(resolved_id) or diff.previous.get(resolved_id)
                            if resolved_id is not None else None
                        )
                        anchor_problem = {
                            "anchor_file_id": resolved_id,
                            "anchor_file_path": entry.file_path if entry else endpoint_path,
                            "anchor_change": change,
                            "anchor_kind": "trigger",
                            "trigger_id": int(trigger["id"]),
                        }
                        break
                if anchor_problem is not None:
                    break
        if anchor_problem is not None:
            refuse("anchor_changed", **anchor_problem)
            continue
        unmapped = next(
            (
                link
                for receipt in attempt_receipts
                for link in receipt["links"]
                if int(link["callable_id"]) not in callable_map
            ),
            None,
        )
        if unmapped is not None:
            refuse(
                "callable_changed",
                file_id=int(unmapped["file_id"]),
                callable_id=int(unmapped["callable_id"]),
                qualified_name=str(unmapped["qualified_name"]),
                start_line=int(unmapped["start_line"]),
                end_line=int(unmapped["end_line"]),
            )
            continue
        unlinked = next(
            (
                ref
                for receipt in attempt_receipts
                for ref in _unlinked_callable_refs(receipt)
            ),
            None,
        )
        if unlinked is not None:
            # A cited callable with no registry link cannot be re-linked, and
            # its key names the replaced generation.
            refuse(
                "callable_changed",
                file_id=unlinked.get("file_id"),
                callable_key=str(unlinked.get("callable_key") or ""),
                qualified_name=str(unlinked.get("qualified_name") or ""),
                cause="cited_callable_not_linked",
            )
            continue
        file_row = file_rows.get(file_id, {})
        required, _optional = _file_family_obligations(file_row, exclusions)
        recorded = {
            str(entry.get("family") or "")
            for entry in _json_decode(attempt.get("cwe_coverage_json"), [])
            if isinstance(entry, dict)
        }
        missing = _closeout_missing_families(
            str(file_row.get("classification") or ""), sorted(required), recorded
        )
        if missing:
            refuse("obligations_grew", families=missing)
            continue
        classification = str(file_row.get("classification") or "")
        if decision.disposition == "skipped" and classification in _UNSKIPPABLE_CLASSIFICATIONS:
            # `done skipped` refuses this tier, and a tier change onto it
            # reopens a skip-closed file (`_skip_closeout_refused_by_tier`).
            refuse("obligations_grew", cause="tier_refuses_skip", classification=classification)
            continue
        pending_dependency.append(
            (decision, _crosses_files(_coverage_families(attempt, attempt_receipts)))
        )

    if pending_dependency and diff.moved():
        edges = _structural_edges(
            engagement_root,
            to_manifest_path,
            repo_id=repo_id,
            generation=to_generation,
            source_manifest_digest=str(to_row.get("source_manifest_digest") or ""),
            indexer_digest=to_indexer,
            paths={decision.file_path for decision, _cross in pending_dependency},
        )
        callable_names = _callable_names_by_file(
            connection, engagement_id, repo_id, (from_generation, to_generation),
            {*diff.moved(), *(decision.file_id for decision, _cross in pending_dependency)},
        )
        for decision, cross_file in pending_dependency:
            if edges is None:
                if cross_file:
                    decision.reason = "dependency_changed"
                    decision.detail = {"edge_index": "unavailable"}
                continue
            targets = _dependency_targets(
                diff, decision.file_path, decision.file_id, edges[decision.file_path],
                callable_names,
            )
            if targets and cross_file:
                first = targets[0]
                decision.reason = "dependency_changed"
                decision.detail = {
                    "target_file_id": first["file_id"],
                    "target_file_path": first["file_path"],
                    "target_change": first["change"],
                    "edge": first["edge"],
                    "targets": len(targets),
                }
            elif targets:
                decision.dependency_targets = targets

    return _Evaluation(
        repo=repo,
        from_generation=from_generation,
        to_generation=to_generation,
        diff=diff,
        boundary_changed=boundary_changed,
        indexer_changed=None if unrecorded else indexer_changed,
        decisions=decisions,
        index_unrecorded=unrecorded,
        origin_attempts=attempts,
        origin_receipts=receipts,
        callable_map=callable_map,
        live_triggers=live_triggers,
    )


# ---------------------------------------------------------------------------
# Applying a carry
# ---------------------------------------------------------------------------

_QUEUE_COPIED_COLUMNS = (
    "engagement_id", "file_id", "priority", "status", "assigned_agent",
    "owner_dispatch_id", "lease_token", "last_heartbeat_at", "adopted_leases_json",
    "disposition", "analysis_notes", "skip_reason", "expansion_request_json",
    "batch_theme", "slot_types_json", "guidance_hypotheses_json", "cwe_coverage_json",
    "cross_file_triggers_json", "queue_mode", "reanalysis_reason", "consumed_at",
    "first_claimed_at", "completed_at", "created_at",
)
_RESULT_COPIED_COLUMNS = (
    "engagement_id", "file_id", "agent_name", "producer_dispatch_id", "receipt_kind",
    "receipt_binding_status", "function_name", "hypothesis", "evidence",
    "evidence_ref", "disposition", "confidence", "finding_slug", "cwe_id", "slot_type",
    "notes", "audit_metadata_json", "cwe_coverage_json", "cross_file_triggers_json",
    "lease_token", "result_fingerprint", "created_at",
)


def _insert_carried_attempt(
    connection, evaluation: _Evaluation, decision: _Decision
) -> int:
    origin = evaluation.origin_attempts[decision.file_id]
    columns = (
        *_QUEUE_COPIED_COLUMNS, "repo_generation", "inserted_by",
        "carried_from_queue_item_id", "carried_from_generation",
    )
    cursor = connection.execute(
        f"""
        INSERT INTO code_analysis_queue ({', '.join(columns)})
        VALUES ({', '.join('?' for _ in columns)})
        """,
        (
            *(origin[column] for column in _QUEUE_COPIED_COLUMNS),
            evaluation.to_generation, CARRY_INSERTER, int(origin["id"]),
            evaluation.from_generation,
        ),
    )
    carried_id = int(cursor.lastrowid)
    current_paths = {entry.file_id: entry.file_path for entry in evaluation.diff.current.values()}
    for receipt in evaluation.origin_receipts.get(int(origin["id"]), []):
        refs = []
        mapped_rows = {}
        for link in receipt["links"]:
            mapped_rows[int(link["callable_id"])] = evaluation.callable_map[int(link["callable_id"])]
        new_callables = {
            int(row["id"]): dict(row)
            for row in connection.execute(
                "SELECT * FROM code_structural_callables WHERE id IN (SELECT value FROM json_each(?))",
                (json.dumps(sorted(set(mapped_rows.values()))),),
            ).fetchall()
        } if mapped_rows else {}
        by_identity = {_callable_identity(row): row for row in new_callables.values()}
        for ref in _json_decode(receipt.get("callable_refs_json"), []):
            if not isinstance(ref, dict):
                continue
            target = by_identity.get(_callable_identity(ref))
            refs.append({
                **ref,
                **(
                    {"callable_key": str(target["callable_key"]), "name": str(target["name"])}
                    if target is not None else {}
                ),
                "file_path": current_paths.get(int(ref["file_id"]), ref.get("file_path")),
            })
        spans = [
            {**span, "file_path": current_paths.get(int(span["file_id"]), span.get("file_path"))}
            if isinstance(span, dict) and type(span.get("file_id")) is int else span
            for span in _json_decode(receipt.get("reviewed_spans_json"), [])
        ]
        result_columns = (
            *_RESULT_COPIED_COLUMNS, "queue_item_id", "repo_generation",
            "callable_refs_json", "reviewed_spans_json", "carried_from_result_id",
        )
        result_cursor = connection.execute(
            f"""
            INSERT INTO code_analysis_results ({', '.join(result_columns)})
            VALUES ({', '.join('?' for _ in result_columns)})
            """,
            (
                *(receipt[column] for column in _RESULT_COPIED_COLUMNS),
                carried_id, evaluation.to_generation, _json_list_text(refs),
                _json_list_text(spans), int(receipt["id"]),
            ),
        )
        new_result_id = int(result_cursor.lastrowid)
        connection.executemany(
            """
            INSERT INTO code_analysis_result_callables (result_id, callable_id, file_id, ordinal)
            VALUES (?, ?, ?, ?)
            """,
            [
                (
                    new_result_id, mapped_rows[int(link["callable_id"])],
                    int(link["file_id"]), int(link["ordinal"]),
                )
                for link in receipt["links"]
            ],
        )
    return carried_id


def _carry_triggers(
    connection, evaluation: _Evaluation, attempt_map: Mapping[int, int]
) -> tuple[dict[int, int], set[int]]:
    """Carry the live triggers whose endpoints did not move; re-raise the rest.

    A depth_floor trigger follows its file's carried review. A cross-file
    trigger whose two endpoints are byte-identical is copied with its status
    and its resolving attempt (when that attempt was carried); one whose
    source or target moved is raised again `pending` against the active
    target, since the hypothesis now points at different code. A trigger whose
    target left the repository has nothing to be reviewed against.
    """
    diff = evaluation.diff
    carried_files = {decision.file_id for decision in evaluation.kept()}
    repo = evaluation.repo
    trigger_map: dict[int, int] = {}
    touched_files: set[int] = set()
    now = _now_iso()
    for trigger in evaluation.live_triggers:
        source_id = trigger["source_file_id"]
        target_path = str(trigger["target_file_path"] or "")
        target_id, target_change = _trigger_endpoint_change(
            diff, trigger["target_file_id"], target_path
        )
        source_change = diff.change_of(int(source_id)) if source_id is not None else None
        if str(trigger["origin"]) == TRIGGER_ORIGIN_DEPTH_FLOOR:
            if target_id is None or target_id not in carried_files:
                continue
            reraise = False
        elif source_change is None and target_change is None:
            reraise = False
        else:
            if target_id is None or target_id not in diff.current:
                continue
            reraise = True
        resolver = trigger["resolved_queue_item_id"]
        carried_resolver = attempt_map.get(int(resolver)) if resolver is not None else None
        trigger_status = str(trigger["status"])
        note = str(trigger["resolution_note"] or "")
        if reraise:
            trigger_status, note, carried_resolver = _TRIGGER_STATUS_PENDING, "", None
        elif trigger_status not in _TERMINAL_TRIGGER_RESOLUTION_STATUSES and (
            resolver is not None and carried_resolver is None
        ):
            trigger_status, note = _TRIGGER_STATUS_PENDING, ""
        source_attempt = trigger["source_queue_item_id"]
        cursor = connection.execute(
            """
            INSERT INTO code_analysis_triggers (
                engagement_id, source_queue_item_id, source_file_id, target_file_id,
                target_file_path, vuln_class, reason, origin, status,
                resolved_queue_item_id, resolution_note, repo_id, repo_generation,
                source_manifest_digest, carried_from_trigger_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(trigger["engagement_id"]),
                attempt_map.get(int(source_attempt)) if source_attempt is not None else None,
                source_id,
                target_id if target_id in diff.current else None,
                diff.current[target_id].file_path if target_id in diff.current else target_path,
                str(trigger["vuln_class"]),
                str(trigger["reason"]),
                str(trigger["origin"]),
                trigger_status,
                carried_resolver,
                note,
                int(repo["id"]),
                evaluation.to_generation,
                str(repo["source_manifest_digest"]),
                int(trigger["id"]),
                # A re-raised hypothesis is new to every review of the active
                # bytes (`trigger_review_basis` reads claims after it); a
                # carried one keeps the instant its reviews were measured by.
                now if reraise else trigger["created_at"],
            ),
        )
        trigger_map[int(trigger["id"])] = int(cursor.lastrowid)
        if target_id in diff.current:
            touched_files.add(int(target_id))
    return trigger_map, touched_files


def _remap_queue_triggers(
    connection, attempt_ids: Iterable[int], trigger_map: Mapping[int, int]
) -> None:
    for attempt_id in attempt_ids:
        row = connection.execute(
            "SELECT cross_file_triggers_json FROM code_analysis_queue WHERE id = ?",
            (attempt_id,),
        ).fetchone()
        entries = _json_decode(row["cross_file_triggers_json"], [])
        remapped = []
        for entry in entries:
            if (
                isinstance(entry, dict)
                and type(entry.get("trigger_id")) is int
                and entry.get("source") == "code_analysis_trigger"
            ):
                if int(entry["trigger_id"]) not in trigger_map:
                    continue
                entry = {**entry, "trigger_id": trigger_map[int(entry["trigger_id"])]}
            remapped.append(entry)
        if remapped != entries:
            connection.execute(
                "UPDATE code_analysis_queue SET cross_file_triggers_json = ? WHERE id = ?",
                (_json_list_text(remapped), attempt_id),
            )


def _measure_carried_floors(connection, evaluation: _Evaluation) -> None:
    """Apply to each carried review what its file's tier and tags changed since.

    A tier or context-tag change between the refresh and the carry found no
    review on record in the active generation, so it raised and retired
    nothing. Once the carried attempt stands, the change from the tier and
    tags stamped when the replaced generation ended to the current ones is
    applied exactly as a change on a reviewed file is
    (`_apply_obligation_change`, measured against the carried attempt even
    when it is a `finding` review awaiting a rebind): a raised floor or a newly
    required family raises a pending depth_floor trigger per family below the
    floor, and a lowered floor or a family no longer required retires the
    triggers it no longer owes (`tier_floor_lowered`,
    `family_no_longer_required`); never a refusal (ADR 0046). The review
    identity itself matched its stamp, or the file was refused `reopened`.
    """
    engagement_id = int(evaluation.repo["engagement_id"])
    for decision in evaluation.kept():
        if decision.disposition == "skipped" or decision.carried_queue_item_id is None:
            continue
        file_row = dict(connection.execute(
            "SELECT * FROM code_files WHERE engagement_id = ? AND id = ?",
            (engagement_id, decision.file_id),
        ).fetchone())
        stamped = evaluation.diff.previous[decision.file_id]
        identity = stamped.review_identity_at_supersession or {}
        before = {
            **file_row,
            "classification": str(stamped.classification_at_supersession or ""),
            "context_tags_json": json.dumps(identity.get("context_tags") or []),
        }
        carried = dict(connection.execute(
            "SELECT * FROM code_analysis_queue WHERE engagement_id = ? AND id = ?",
            (engagement_id, decision.carried_queue_item_id),
        ).fetchone())
        _apply_obligation_change(
            connection, engagement_id, before, file_row, measured_review=carried
        )


def _apply(connection, evaluation: _Evaluation) -> None:
    engagement_id = int(evaluation.repo["engagement_id"])
    attempt_map: dict[int, int] = {}
    for decision in evaluation.kept():
        carried_id = _insert_carried_attempt(connection, evaluation, decision)
        decision.carried_queue_item_id = carried_id
        attempt_map[decision.origin_queue_item_id] = carried_id
    trigger_map, touched = _carry_triggers(connection, evaluation, attempt_map)
    _remap_queue_triggers(connection, attempt_map.values(), trigger_map)
    _measure_carried_floors(connection, evaluation)
    modules: set[int] = set()
    for decision in evaluation.kept():
        _sync_file_analysis_status(
            connection, engagement_id, decision.file_id, deferred_modules=modules
        )
    for file_id in sorted(touched | {decision.file_id for decision in evaluation.kept()}):
        _sync_trigger_status_for_file(connection, engagement_id, file_id)
    for module_id in sorted(modules):
        _sync_module_rollup(connection, engagement_id, module_id)


# ---------------------------------------------------------------------------
# Threat model carry
# ---------------------------------------------------------------------------


def _threat_model_carry(
    connection,
    engagement_id: int,
    repo: dict[str, Any],
    from_generation: int,
    diff: _FileDiff | None = None,
) -> dict[str, Any]:
    """Whether generation *from_generation*'s threat model may be re-recorded.

    Allowed only when the model on record is that generation's, every file
    that moved between it and the active generation (changed, new, renamed or
    retired) is known not to be critical in either generation, and every
    changed, new or renamed file is classified in the active one: a refresh
    resets those to `unclassified`, so until the architect classifies them
    nothing shows the change brought no critical file in. A replaced
    generation's tier is the one stamped when it ended; a generation replaced
    before tiers were stamped (an upgraded database) cannot show a moved file
    was not critical, so it refuses as `tier_unrecorded`. One reason per
    refusal (`THREAT_MODEL_CARRY_REFUSAL_REASONS`), with the files it names
    bounded and counted.
    """
    repo_id = int(repo["id"])
    to_generation = int(repo["active_generation"])
    recorded_generation = repo.get("threat_model_generation")
    if recorded_generation is None or int(recorded_generation) != from_generation:
        return {
            "carry_allowed": False,
            "carry_refusal": {
                "reason": "model_not_from_generation",
                "recorded_generation": (
                    int(recorded_generation) if recorded_generation is not None else None
                ),
            },
        }
    diff = diff or _FileDiff(
        previous=_generation_files(connection, engagement_id, repo_id, from_generation),
        current=_generation_files(connection, engagement_id, repo_id, to_generation),
    )
    current_tiers = {
        int(row["id"]): str(row["classification"] or "")
        for row in connection.execute(
            "SELECT id, classification FROM code_files WHERE engagement_id = ? AND repo_id = ?",
            (engagement_id, repo_id),
        ).fetchall()
    }

    def row_of(file_id: int) -> dict[str, Any]:
        before = diff.previous.get(file_id)
        after = diff.current.get(file_id)
        return {
            "file_id": file_id,
            "file_path": (after or before).file_path,  # type: ignore[union-attr]
            "change": diff.change_of(file_id),
            "previous_classification": (
                before.classification_at_supersession if before else None
            ),
            "current_classification": (current_tiers.get(file_id) or None) if after else None,
        }

    moved = sorted(
        (row_of(file_id) for file_id in {*diff.changed, *diff.renamed, *diff.retired, *diff.new}),
        key=lambda row: (row["file_path"], row["file_id"]),
    )
    unstamped = [
        row for row in moved
        if row["change"] != "new" and row["previous_classification"] is None
    ]
    critical = [
        row for row in moved
        if "critical" in {row["previous_classification"], row["current_classification"]}
    ]
    unclassified = [
        row for row in moved
        if row["change"] != "retired"
        and row["current_classification"] in {None, "unclassified"}
    ]
    lists = ", ".join(
        f"`vigil assess code-carry --repo-id {repo_id} --from-generation {from_generation} "
        f"--list {name}`"
        for name in ("changed", "new", "renamed", "retired")
    )
    reattest = (
        "Dispatch the code-architect to re-attest the threat model against the change "
        f"({lists} list what moved) and record it with `vigil assess code-record threat-model`."
    )
    for reason, key, rows, next_step in (
        ("tier_unrecorded", "unstamped_files", unstamped, reattest),
        ("critical_files_moved", "critical_files", critical, reattest),
        (
            "unclassified_files", "unclassified_files", unclassified,
            "Dispatch the code-architect to classify the moved files (each owed row names "
            "its classification) and carry again, or to re-attest the threat model against "
            f"the change ({lists} list what moved) and record it with "
            "`vigil assess code-record threat-model`.",
        ),
    ):
        if not rows:
            continue
        sample = rows[:THREAT_MODEL_REFUSAL_SAMPLE]
        block: dict[str, Any] = {
            "total": len(rows), "rows": sample, "rows_omitted": len(rows) - len(sample),
        }
        if reason == "unclassified_files":
            block["full_list"] = _full_list(repo_id, from_generation, "owed")
        return {
            "carry_allowed": False,
            "carry_refusal": {"reason": reason, key: block, "next": next_step},
        }
    return {"carry_allowed": True, "carry_refusal": None}


def record_carried_threat_model(
    engagement_id: int,
    repo_id: int,
    *,
    repo_generation: int,
    source_manifest_digest: str,
    carried_from_generation: int,
) -> dict[str, Any]:
    """Re-record generation *carried_from_generation*'s threat model for the active one.

    The stored model is unchanged; its generation advances and
    ``threat_model_carried_from_generation`` labels where it came from, which
    `get_threat_model` exposes. Refused (409) under `_threat_model_carry`.
    """
    engagement = _engagement_or_404(engagement_id)
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        repo = _get_published_repo_row(connection, engagement.id, repo_id)
        require_current_source_binding(
            repo,
            repo_generation=repo_generation,
            source_manifest_digest=source_manifest_digest,
            label="threat model",
        )
        from_generation, _to = _resolve_from_generation(
            connection, engagement.id, repo, carried_from_generation
        )
        verdict = _threat_model_carry(connection, engagement.id, repo, from_generation)
        refusal = verdict["carry_refusal"]
        if refusal is not None:
            if refusal["reason"] == "model_not_from_generation":
                on_record = (
                    "no threat model is on record"
                    if refusal["recorded_generation"] is None
                    else f"the model on record is generation {refusal['recorded_generation']}'s"
                )
                detail = (
                    f"Cannot carry repository {repo_id}'s threat model from generation "
                    f"{from_generation}: {on_record}. Record the model for the active "
                    "generation with `vigil assess code-record threat-model`."
                )
            else:
                key, cause = {
                    "tier_unrecorded": (
                        "unstamped_files",
                        f"generation {from_generation} predates tier stamping (it was "
                        "replaced before each file's closing tier was recorded), so "
                        "whether these moved files were critical then is unknown",
                    ),
                    "critical_files_moved": (
                        "critical_files", "these moved files are classified critical",
                    ),
                    "unclassified_files": (
                        "unclassified_files",
                        "these changed, new or renamed files are still unclassified in the "
                        "active generation",
                    ),
                }[refusal["reason"]]
                files = refusal[key]
                named = ", ".join(
                    f"{row['file_path']} ({row['change']})" for row in files["rows"]
                )
                omitted = (
                    f" and {files['rows_omitted']} more"
                    + (f" (`{files['full_list']}`)" if files.get("full_list") else "")
                    if files["rows_omitted"] else ""
                )
                detail = (
                    f"Cannot carry repository {repo_id}'s threat model from generation "
                    f"{from_generation}: {cause}: {named}{omitted}. " + refusal["next"]
                )
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)
        connection.execute(
            """
            UPDATE code_repos
            SET threat_model_generation = ?, threat_model_carried_from_generation = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE engagement_id = ? AND id = ?
            """,
            (repo_generation, from_generation, engagement.id, repo_id),
        )
        row = connection.execute(
            "SELECT * FROM code_repos WHERE engagement_id = ? AND id = ?",
            (engagement.id, repo_id),
        ).fetchone()
    return _hydrate_code_repo(row, engagement_root=engagement.engagement_root)


# ---------------------------------------------------------------------------
# Summary and pages
# ---------------------------------------------------------------------------


def _full_list(repo_id: int, from_generation: int, set_name: str) -> str:
    return (
        f"vigil assess code-carry --repo-id {repo_id} --from-generation {from_generation} "
        f"--list {set_name}"
    )


def _set_block(rows: list[dict[str, Any]], repo_id: int, from_generation: int, name: str) -> dict[str, Any]:
    sample = rows[:CARRY_SET_SAMPLE]
    return {
        "total": len(rows),
        "rows": sample,
        "rows_omitted": len(rows) - len(sample),
        "full_list": _full_list(repo_id, from_generation, name),
    }


def _file_rows(diff: _FileDiff, file_ids: Iterable[int], *, previous: bool = False) -> list[dict[str, Any]]:
    inventory = diff.previous if previous else diff.current
    return sorted(
        (
            {"file_id": file_id, "file_path": inventory[file_id].file_path}
            for file_id in file_ids
        ),
        key=lambda row: (row["file_path"], row["file_id"]),
    )


def _diff_sets(diff: _FileDiff) -> dict[str, list[dict[str, Any]]]:
    return {
        "unchanged": _file_rows(diff, diff.unchanged),
        "changed": _file_rows(diff, diff.changed),
        "metadata_only": _file_rows(diff, diff.metadata_only),
        "renamed": sorted(
            (
                {
                    "file_id": file_id,
                    "from_path": diff.previous[file_id].file_path,
                    "to_path": diff.current[file_id].file_path,
                    "file_path": diff.current[file_id].file_path,
                }
                for file_id in diff.renamed
            ),
            key=lambda row: (row["to_path"], row["file_id"]),
        ),
        "new": _file_rows(diff, diff.new),
        "retired": _file_rows(diff, diff.retired, previous=True),
    }


def _decision_rows(decisions: Iterable[_Decision]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    dependents: list[dict[str, Any]] = []
    for decision in sorted(decisions, key=lambda item: (item.file_path, item.file_id)):
        base = {
            "file_id": decision.file_id,
            "file_path": decision.file_path,
            "origin_queue_item_id": decision.origin_queue_item_id,
        }
        if decision.carried:
            kept.append({
                **base,
                "carried_queue_item_id": decision.carried_queue_item_id,
                "disposition": decision.disposition,
            })
            if decision.dependency_targets:
                targets = decision.dependency_targets[:DEPENDENT_TARGET_SAMPLE]
                dependents.append({
                    "file_id": decision.file_id,
                    "file_path": decision.file_path,
                    "targets": targets,
                    "targets_omitted": len(decision.dependency_targets) - len(targets),
                })
        else:
            refused.append({**base, "reason": decision.reason, "detail": decision.detail})
    return kept, refused, dependents


def _carried_finding_slugs(
    connection, engagement_id: int, attempt_ids: Collection[int]
) -> dict[int, list[str]]:
    """The finding slugs each attempt's live `finding` receipts cite, by attempt."""
    slugs: dict[int, list[str]] = {}
    if not attempt_ids:
        return slugs
    for row in connection.execute(
        f"""
        SELECT DISTINCT results.queue_item_id, trim(results.finding_slug) AS slug
        FROM code_analysis_results AS results
        WHERE results.engagement_id = ?
          AND results.queue_item_id IN (SELECT value FROM json_each(?))
          AND results.disposition = 'finding' AND trim(results.finding_slug) != ''
          AND results.superseded_at IS NULL
          AND ({_result_not_replaced_sql("results")})
        ORDER BY results.queue_item_id, slug
        """,
        (engagement_id, json.dumps(sorted(attempt_ids))),
    ).fetchall():
        slugs.setdefault(int(row["queue_item_id"]), []).append(str(row["slug"]))
    return slugs


def _origins_with_finding(
    connection, engagement_id: int, origins: Mapping[int, list[int]], *, as_of_promotion: bool
) -> set[int]:
    """Origin attempts holding a `finding` receipt whose finding is a reportable root.

    *origins* maps each origin attempt to the receipts carry copies (or
    copied). Bound to the active generation (``as_of_promotion`` false), the
    carried `finding` review counts. Bound to the origin's generation or the
    active one (``as_of_promotion`` true), it is live and still a root, so a
    `finding rebind` or `finding verify` binding it to the active generation
    makes the carried review count; a finding killed, merged or linked as a
    variant since is neither (`_valid_current_root_finding_result_sql`).
    """
    receipt_ids = sorted({receipt for receipts in origins.values() for receipt in receipts})
    if not receipt_ids:
        return set()
    return {
        int(row["id"])
        for row in connection.execute(
            f"""
            SELECT DISTINCT queue.id
            FROM code_analysis_queue AS queue
            JOIN code_analysis_results AS results
              ON results.queue_item_id = queue.id AND results.engagement_id = queue.engagement_id
            WHERE queue.engagement_id = ?
              AND queue.id IN (SELECT value FROM json_each(?))
              AND results.id IN (SELECT value FROM json_each(?))
              AND results.disposition = 'finding'
              AND (trim(results.evidence) != '' OR trim(results.evidence_ref) != '')
              AND ({_valid_current_root_finding_result_sql(
                  "queue", "results", as_of_promotion=as_of_promotion
              )})
            """,
            (engagement_id, json.dumps(sorted(origins)), json.dumps(receipt_ids)),
        ).fetchall()
    }


def _carried_finding_origins(
    connection, engagement_id: int, carried_ids: Collection[int]
) -> dict[int, tuple[int, list[int]]]:
    """Each carried attempt's origin attempt and the origin receipts its live receipts copy."""
    origins: dict[int, tuple[int, list[int]]] = {}
    if not carried_ids:
        return origins
    for row in connection.execute(
        """
        SELECT queue.id, queue.carried_from_queue_item_id AS origin_id,
               results.carried_from_result_id AS origin_result_id
        FROM code_analysis_queue AS queue
        LEFT JOIN code_analysis_results AS results
          ON results.queue_item_id = queue.id AND results.engagement_id = queue.engagement_id
         AND results.superseded_at IS NULL AND results.carried_from_result_id IS NOT NULL
        WHERE queue.engagement_id = ? AND queue.id IN (SELECT value FROM json_each(?))
        ORDER BY queue.id, results.id
        """,
        (engagement_id, json.dumps(sorted(carried_ids))),
    ).fetchall():
        origin_id, receipts = origins.setdefault(int(row["id"]), (int(row["origin_id"]), []))
        if row["origin_result_id"] is not None:
            receipts.append(int(row["origin_result_id"]))
    return origins


def _rebind_next(findings: list[dict[str, Any]]) -> str:
    """The command per finding that makes a kept `finding` review count."""
    return "; ".join(
        f"vigil assess finding rebind {entry['slug']} --agent-id <verifier dispatch> "
        "--proof-receipt-id <source_observation receipt>"
        if entry["stale_reason"] == "cited_source_unchanged"
        else f"vigil assess finding verify {entry['slug']}"
        for entry in findings
    )


def _reanalyze_next(file_id: int, attempt_id: int | None) -> str:
    item = {"file_id": file_id, **({"supersedes": attempt_id} if attempt_id else {})}
    return (
        "vigil assess code-dispatch reanalyze <queue-items-json-file holding "
        f"{json.dumps([item])}> \"<reason>\" (its current attempt is done but does not "
        "count, so an initial queue item conflicts with it)"
    )


def _owed_rows(
    connection,
    engagement_id: int,
    repo: dict[str, Any],
    diff: _FileDiff,
    *,
    stale_reasons: Mapping[str, str],
    preview: _Evaluation | None = None,
) -> list[dict[str, Any]]:
    """Admitted active files holding no accounted terminal attempt, read live.

    ``owed_reason`` (`OWED_REASONS`) says why. `finding_not_current` is a kept
    `finding` review whose cited finding is live and still a root but bound to
    the replaced generation: it counts once `finding rebind` (an unchanged
    citation) or `finding verify` binds it to the active one, and ``next``
    names that command per finding in ``findings``. `reanalysis_required` is a
    file whose current attempt is done but does not count, such as a kept
    `finding` review whose finding was killed, merged or linked as a variant
    since (no rebind makes it count): an initial queue item would conflict with
    that attempt, so ``next`` names the `code-dispatch reanalyze` that
    supersedes ``current_queue_item_id``. Every other row is
    `no_accounted_attempt`: it owes an initial attempt, and `owed-queue.json`
    lists exactly these rows. After an apply each file is
    read from its current attempt; a ``preview`` judges each kept file as its
    carried attempt would read. Rows name ``repo_id``, ``file_id`` and
    ``file_path`` (the `code-dispatch queue` item) beside ``classification``
    and ``new``; they carry no priority, which the backend reads at queue time.
    """
    if str(repo.get("repo_role") or ANALYSIS_REPO_ROLE) != ANALYSIS_REPO_ROLE:
        return []
    new_ids = set(diff.new)
    rows = connection.execute(
        f"""
        SELECT files.id, files.file_path, files.classification, current.id AS attempt_id,
               current.status AS attempt_status,
               current.carried_from_generation IS NOT NULL
                   AND current.status = 'done' AND current.disposition = 'finding'
                   AS carried_finding
        FROM code_files AS files
        JOIN code_repos AS repos
          ON repos.id = files.repo_id AND repos.engagement_id = files.engagement_id
        LEFT JOIN code_analysis_queue AS current
          ON current.engagement_id = files.engagement_id
         AND current.file_id = files.id
         AND current.repo_generation = repos.active_generation
         AND current.source_superseded_at IS NULL
         AND ({_latest_current_queue_attempt_sql("current", "repos", files_alias="files")})
        WHERE files.engagement_id = ? AND files.repo_id = ? AND files.retired_at IS NULL
          AND NOT ({_CURRENT_ACCOUNTED_FILE_EXISTS_SQL})
        ORDER BY files.file_path, files.id
        """,
        (engagement_id, int(repo["id"])),
    ).fetchall()
    # file id -> the finding attempt (carried, or the origin a preview would
    # carry) whose finding does not count, with the origin it copies.
    carried_origins = _carried_finding_origins(
        connection, engagement_id, [int(row["attempt_id"]) for row in rows if row["carried_finding"]]
    )
    not_counting: dict[int, tuple[int, int, list[int]]] = {
        int(row["id"]): (int(row["attempt_id"]), *carried_origins[int(row["attempt_id"])])
        for row in rows
        if row["carried_finding"] and int(row["attempt_id"]) in carried_origins
    }
    slugs = _carried_finding_slugs(
        connection, engagement_id, {attempt for attempt, _origin, _receipts in not_counting.values()}
    )
    kept_preview: dict[int, _Decision] = (
        {decision.file_id: decision for decision in preview.kept()} if preview else {}
    )
    if preview is not None and kept_preview:
        receipts_of = {
            decision.origin_queue_item_id: preview.origin_receipts.get(
                decision.origin_queue_item_id, []
            )
            for decision in kept_preview.values() if decision.disposition == "finding"
        }
        counted = _origins_with_finding(connection, engagement_id, {
            origin: [int(receipt["id"]) for receipt in receipts]
            for origin, receipts in receipts_of.items()
        }, as_of_promotion=False)
        for decision in kept_preview.values():
            origin = decision.origin_queue_item_id
            if origin not in receipts_of or origin in counted:
                continue
            not_counting[decision.file_id] = (
                origin, origin, [int(receipt["id"]) for receipt in receipts_of[origin]]
            )
            slugs[origin] = sorted({
                str(receipt["finding_slug"]).strip()
                for receipt in receipts_of[origin]
                if str(receipt["disposition"]) == "finding"
                and str(receipt["finding_slug"] or "").strip()
            })
    clearable = _origins_with_finding(connection, engagement_id, {
        origin: receipts for _attempt, origin, receipts in not_counting.values()
    }, as_of_promotion=True)
    owed: list[dict[str, Any]] = []
    for row in rows:
        file_id = int(row["id"])
        if file_id in kept_preview and file_id not in not_counting:
            continue
        entry: dict[str, Any] = {
            "file_id": file_id,
            "file_path": str(row["file_path"]),
            "repo_id": int(repo["id"]),
            "classification": str(row["classification"] or ""),
            "new": file_id in new_ids,
            "owed_reason": "no_accounted_attempt",
        }
        attempt, origin, _receipts = not_counting.get(file_id, (None, None, []))
        if origin is not None and origin in clearable:
            findings = [
                {"slug": slug, "stale_reason": stale_reasons.get(slug)}
                for slug in slugs.get(attempt, [])  # type: ignore[arg-type]
            ]
            entry.update({
                "owed_reason": "finding_not_current",
                "findings": findings,
                "next": _rebind_next(findings),
            })
        elif origin is not None or str(row["attempt_status"] or "") == "done":
            # A preview's kept review is not inserted yet: the apply writes
            # the attempt a reanalysis supersedes.
            current = int(row["attempt_id"]) if row["attempt_id"] is not None else None
            entry.update({
                "owed_reason": "reanalysis_required",
                "current_queue_item_id": current,
                "next": _reanalyze_next(file_id, current),
            })
        owed.append(entry)
    return owed


def _lead_counts(connection, engagement_id: int, repo_id: int, to_generation: int) -> dict[str, int]:
    promoted = connection.execute(
        """
        SELECT promoted_at FROM code_source_generations
        WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
        """,
        (engagement_id, repo_id, to_generation),
    ).fetchone()
    promoted_at = str(promoted["promoted_at"]) if promoted is not None else ""
    carried = connection.execute(
        """
        SELECT COUNT(*) FROM code_lead_bindings
        WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
          AND unbound_at IS NULL AND source_superseded_at IS NULL
          AND julianday(created_at) < julianday(?)
        """,
        (engagement_id, repo_id, to_generation, promoted_at),
    ).fetchone()[0]
    stale = connection.execute(
        """
        SELECT COUNT(*) FROM code_lead_bindings
        WHERE engagement_id = ? AND repo_id = ? AND unbound_at IS NULL
          AND source_supersession_reason = ? AND replacement_repo_generation = ?
        """,
        (engagement_id, repo_id, _GENERATION_REPLACED_REASON, to_generation),
    ).fetchone()[0]
    return {"carried": int(carried), "stale": int(stale)}


def _stale_planning_artifacts(
    engagement_root: str, repo_id: int, from_generation: int, to_generation: int
) -> list[str]:
    """Phase-1 artifacts recorded for the replaced generation and not yet for the active one."""
    if not engagement_root:
        return []
    root = Path(engagement_root).resolve()
    architecture = root.joinpath(*_ARCHITECTURE_ROOT, str(repo_id))
    previous = architecture / str(from_generation)
    current = architecture / str(to_generation)
    if not previous.is_dir():
        return []
    return sorted(
        str(path.relative_to(root))
        for path in previous.iterdir()
        if path.is_file() and not (current / path.name).exists()
    )


def _generation_counts(connection, engagement_id: int, repo_id: int, generation: int) -> tuple[int, int]:
    variants = connection.execute(
        "SELECT COUNT(*) FROM code_variant_check_receipts "
        "WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?",
        (engagement_id, repo_id, generation),
    ).fetchone()[0]
    fuzz = sum(
        int(connection.execute(
            f"SELECT COUNT(*) FROM {table} "
            "WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?",
            (engagement_id, repo_id, generation),
        ).fetchone()[0])
        for table in ("code_fuzz_decisions", "code_fuzz_campaign_receipts")
    )
    return int(variants), fuzz


def _stale_findings(connection, repo_id: int) -> tuple[dict[str, Any], dict[str, str]]:
    """Every stale finding of the repository (counts, rows) and each slug's stale reason."""
    findings = stale_findings_by_reason(connection, repo_id=repo_id, limit=2**31)
    return findings, {row["slug"]: row["reason"] for row in findings["rows"]}


def _summary(
    connection,
    engagement: Any,
    evaluation: _Evaluation,
    *,
    applied: bool,
    run_id: int | None,
) -> dict[str, Any]:
    """The summary payload: the run's judgments with every other block read now.

    ``review.kept``/``refused``, ``dependents`` and the kept, refused and
    dependents sets are *evaluation*'s decisions (a recorded run's, once
    applied); the file sets are the two sealed inventories; owed, findings,
    leads, the threat model and planning artifacts are read from the current
    state on every call.
    """
    engagement_id = int(engagement.id)
    repo = evaluation.repo
    repo_id = int(repo["id"])
    diff = evaluation.diff
    from_generation = evaluation.from_generation
    kept, refused, dependents = _decision_rows(evaluation.decisions)
    all_findings, stale_reasons = _stale_findings(connection, repo_id)
    findings = {
        **all_findings,
        "rows": all_findings["rows"][:CARRY_SET_SAMPLE],
        "rows_omitted": max(0, len(all_findings["rows"]) - CARRY_SET_SAMPLE),
    }
    owed = _owed_rows(
        connection, engagement_id, repo, diff, stale_reasons=stale_reasons,
        preview=None if applied else evaluation,
    )
    kept_ids = {row["file_id"] for row in kept}
    pending_rebind = [row for row in owed if row["owed_reason"] == "finding_not_current"]
    diff_sets = _diff_sets(diff)
    by_reason: dict[str, int] = {}
    for row in refused:
        by_reason[row["reason"]] = by_reason.get(row["reason"], 0) + 1
    threat_state = _threat_model_state(repo)
    variants_stale, fuzz_stale = _generation_counts(
        connection, engagement_id, repo_id, from_generation
    )
    sets = {
        **diff_sets,
        "kept": kept,
        "refused": refused,
        "owed": owed,
        "dependents": dependents,
    }
    set_blocks = {
        name: _set_block(sets[name], repo_id, from_generation, name) for name in sets
    }
    set_blocks["findings"] = {
        "total": findings["stale_total"],
        "rows": findings["rows"],
        "rows_omitted": findings["rows_omitted"],
        "full_list": _full_list(repo_id, from_generation, "findings"),
    }
    return {
        "repo_id": repo_id,
        "repo_name": str(repo["name"]),
        "from_generation": from_generation,
        "to_generation": evaluation.to_generation,
        "applied": applied,
        "run_id": run_id,
        "boundary_changed": evaluation.boundary_changed,
        "indexer_changed": evaluation.indexer_changed,
        # Why the replaced generation cannot be compared (`_index_unrecorded`), else null.
        "index_unrecorded": evaluation.index_unrecorded,
        "files": {
            "admitted": len(diff.current),
            "previous_admitted": len(diff.previous),
            **{name: len(diff_sets[name]) for name in (
                "unchanged", "changed", "metadata_only", "renamed", "new", "retired",
            )},
        },
        "review": {
            "prior_terminal_attempts": len(evaluation.decisions),
            "kept": len(kept),
            # Kept `finding` reviews that count only once their finding is
            # rebound or re-verified; each is also an owed row.
            "kept_pending_rebind": sum(1 for row in pending_rebind if row["file_id"] in kept_ids),
            "refused": {
                "total": len(refused),
                "by_reason": {
                    reason: by_reason[reason] for reason in CARRY_REFUSAL_REASONS
                    if reason in by_reason
                },
            },
            "owed": {
                "total": len(owed),
                "new": sum(1 for row in owed if row["new"]),
                "unclassified": sum(1 for row in owed if row["classification"] == "unclassified"),
                "finding_not_current": len(pending_rebind),
                "reanalysis_required": sum(
                    1 for row in owed if row["owed_reason"] == "reanalysis_required"
                ),
            },
        },
        "dependents": {"total": len(dependents)},
        "leads": _lead_counts(connection, engagement_id, repo_id, evaluation.to_generation),
        "threat_model": {
            "generation": threat_state["repo_generation"],
            "current": threat_state["current"],
            "carried_from_generation": threat_state["carried_from_generation"],
            **_threat_model_carry(connection, engagement_id, repo, from_generation, diff),
        },
        "findings": {
            "stale_total": findings["stale_total"], "by_reason": findings["by_reason"],
        },
        "stale_planning_artifacts": _stale_planning_artifacts(
            str(engagement.engagement_root or ""), repo_id, from_generation,
            evaluation.to_generation,
        ),
        "variants_stale": variants_stale,
        "fuzz_stale": fuzz_stale,
        "sets": {name: set_blocks[name] for name in CARRY_SETS},
    }


def _recorded_run(
    connection, engagement_id: int, repo_id: int, from_generation: int, to_generation: int
) -> dict[str, Any] | None:
    row = connection.execute(
        """
        SELECT * FROM code_generation_carry_runs
        WHERE engagement_id = ? AND repo_id = ? AND from_generation = ? AND to_generation = ?
        """,
        (engagement_id, repo_id, from_generation, to_generation),
    ).fetchone()
    return dict(row) if row is not None else None


def _persist_run(
    connection,
    evaluation: _Evaluation,
    *,
    recorded_by: str,
) -> int:
    engagement_id = int(evaluation.repo["engagement_id"])
    repo_id = int(evaluation.repo["id"])
    kept = evaluation.kept()
    refused = evaluation.refused()
    cursor = connection.execute(
        """
        INSERT INTO code_generation_carry_runs (
            engagement_id, repo_id, from_generation, to_generation, carried, refused,
            recorded_by
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            engagement_id, repo_id, evaluation.from_generation, evaluation.to_generation,
            len(kept), len(refused), recorded_by,
        ),
    )
    run_id = int(cursor.lastrowid)
    connection.executemany(
        """
        INSERT INTO code_generation_carry_items (
            engagement_id, carry_run_id, repo_id, from_generation, to_generation, file_id,
            file_path, origin_queue_item_id, carried_queue_item_id, outcome, reason,
            detail_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                engagement_id, run_id, repo_id, evaluation.from_generation,
                evaluation.to_generation, decision.file_id, decision.file_path,
                decision.origin_queue_item_id, decision.carried_queue_item_id,
                "carried" if decision.carried else "refused", decision.reason,
                _json_text(
                    decision.detail if not decision.carried
                    else (
                        {"dependency_targets": decision.dependency_targets}
                        if decision.dependency_targets else {}
                    )
                ),
            )
            for decision in evaluation.decisions
        ],
    )
    return run_id


def _decisions_from_items(connection, run_id: int) -> list[_Decision]:
    decisions = []
    for row in connection.execute(
        """
        SELECT items.*, queue.disposition
        FROM code_generation_carry_items AS items
        LEFT JOIN code_analysis_queue AS queue ON queue.id = items.origin_queue_item_id
        WHERE items.carry_run_id = ?
        ORDER BY items.file_path, items.file_id
        """,
        (run_id,),
    ).fetchall():
        detail = _json_decode(row["detail_json"], {})
        carried = str(row["outcome"]) == "carried"
        decisions.append(_Decision(
            file_id=int(row["file_id"]),
            file_path=str(row["file_path"]),
            origin_queue_item_id=int(row["origin_queue_item_id"]),
            disposition=str(row["disposition"] or ""),
            reason="" if carried else str(row["reason"]),
            detail={} if carried else detail,
            dependency_targets=list(detail.get("dependency_targets") or []) if carried else [],
            carried_queue_item_id=row["carried_queue_item_id"],
        ))
    return decisions


def _recorded_evaluation(
    connection, engagement: Any, repo: dict[str, Any], recorded: Mapping[str, Any]
) -> _Evaluation:
    """A recorded run's judgments over the two sealed inventories it compared."""
    engagement_id = int(engagement.id)
    repo_id = int(repo["id"])
    from_generation = int(recorded["from_generation"])
    to_generation = int(recorded["to_generation"])
    flags = _json_decode(recorded["summary_json"], {})
    return _Evaluation(
        repo=repo,
        from_generation=from_generation,
        to_generation=to_generation,
        diff=_FileDiff(
            previous=_generation_files(connection, engagement_id, repo_id, from_generation),
            current=_generation_files(connection, engagement_id, repo_id, to_generation),
        ),
        boundary_changed=flags.get("boundary_changed"),
        indexer_changed=flags.get("indexer_changed"),
        index_unrecorded=flags.get("index_unrecorded"),
        decisions=_decisions_from_items(connection, int(recorded["id"])),
    )


def _recorded_summary(
    connection, engagement: Any, repo: dict[str, Any], recorded: Mapping[str, Any]
) -> dict[str, Any]:
    """A second apply or preview of a recorded run: its judgments, the rest read now."""
    return _summary(
        connection, engagement, _recorded_evaluation(connection, engagement, repo, recorded),
        applied=True, run_id=int(recorded["id"]),
    )


def carry_repository_review(
    engagement_id: int,
    repo_id: int,
    *,
    from_generation: int | None,
    dry_run: bool,
    agent_id: str | None = None,
) -> dict[str, Any]:
    """Preview or apply `code-carry` for one repository; returns the summary payload.

    Both need the active generation's structural index synced (the carry maps
    every cited callable into it). An apply is also refused while any analysis
    lease of the repository is processing, and runs once per (repository,
    from, to): a recorded run's judgments are returned as recorded, whether
    the call asks for a preview or an apply, beside owed, findings and the
    other blocks read now (`_summary`).
    """
    engagement = _engagement_or_404(engagement_id)
    with get_connection() as connection:
        if not dry_run:
            connection.execute("BEGIN IMMEDIATE")
        repo = _get_published_repo_row(connection, engagement.id, repo_id)
        chosen, to_generation = _resolve_from_generation(
            connection, engagement.id, repo, from_generation
        )
        recorded = _recorded_run(connection, engagement.id, repo_id, chosen, to_generation)
        if recorded is not None:
            return _recorded_summary(connection, engagement, repo, recorded)
        _require_synced_index(connection, engagement.id, repo)
        recorded_by = ""
        if not dry_run:
            require_no_processing_leases(
                connection, engagement.id, repo_id, action="apply code-carry"
            )
            named, role = _decision_recorder(connection, engagement.id, agent_id)
            recorded_by = named or role
        evaluation = _evaluate(connection, engagement, repo, chosen)
        if dry_run:
            return _summary(connection, engagement, evaluation, applied=False, run_id=None)
        _apply(connection, evaluation)
        run_id = _persist_run(connection, evaluation, recorded_by=recorded_by)
        repo = _get_published_repo_row(connection, engagement.id, repo_id)
        evaluation.repo = repo
        summary = _summary(connection, engagement, evaluation, applied=True, run_id=run_id)
        connection.execute(
            """
            UPDATE code_generation_carry_runs
            SET counts_json = ?, summary_json = ?
            WHERE id = ?
            """,
            (
                _json_text({
                    "files": summary["files"], "review": summary["review"],
                    "dependents": summary["dependents"],
                }),
                _json_text(summary),
                run_id,
            ),
        )
        return summary


def carry_prospect(engagement_id: int, repo_id: int) -> dict[str, Any] | None:
    """Whether `code-carry` has prior terminal work to judge for the active generation.

    None when no replaced generation precedes the active one. Otherwise the
    generation before the active one, how many of its canonical attempts were
    terminal at promotion (the attempts carry judges on their merits), and
    whether an apply is already recorded. `code-index sync` names the
    `code-carry` dry run from it rather than guessing.
    """
    engagement = _engagement_or_404(engagement_id)
    with get_connection() as connection:
        repo = _get_published_repo_row(connection, engagement.id, repo_id)
        to_generation = int(repo["active_generation"])
        from_generation = to_generation - 1
        if from_generation < 1 or _generation_row(
            connection, engagement.id, repo_id, from_generation
        ) is None:
            return None
        attempts = _origin_attempts(connection, engagement.id, repo_id, from_generation)
        recorded = _recorded_run(
            connection, engagement.id, repo_id, from_generation, to_generation
        )
    return {
        "from_generation": from_generation,
        "to_generation": to_generation,
        "prior_terminal_attempts": sum(
            1 for row in attempts.values()
            if row["terminal_at_promotion"] and not row["shadowed"]
        ),
        "applied": recorded is not None,
        "run_id": int(recorded["id"]) if recorded is not None else None,
    }


def carry_page(
    engagement_id: int,
    repo_id: int,
    *,
    from_generation: int | None,
    set_name: str,
    reason: str | None = None,
    limit: int = DEFAULT_CARRY_PAGE,
    offset: int = 0,
) -> dict[str, Any]:
    """One summary set in full, paged.

    A recorded run's kept, refused and dependents come from its items; the
    owed and findings sets are read live, applied or not.

    ``reason`` filters the refused set by carry refusal reason, the owed set by
    owed reason (`OWED_REASONS`) and the findings set by stale reason
    (`CODE_SNAPSHOT_STALE_REASONS`); any other pairing is refused, naming the
    values each set accepts.
    """
    if set_name not in CARRY_SETS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"set must be one of: {', '.join(CARRY_SETS)}",
        )
    if reason is not None and reason not in CARRY_REASONS_BY_SET.get(set_name, ()):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"reason {reason!r} does not filter set {set_name!r}: reason filters the "
                "refused set by carry refusal reason ("
                + ", ".join(CARRY_REFUSAL_REASONS)
                + "), the owed set by owed reason ("
                + ", ".join(OWED_REASONS)
                + ") and the findings set by stale reason ("
                + ", ".join(CODE_SNAPSHOT_STALE_REASONS)
                + ")"
            ),
        )
    engagement = _engagement_or_404(engagement_id)
    with get_connection() as connection:
        repo = _get_published_repo_row(connection, engagement.id, repo_id)
        chosen, to_generation = _resolve_from_generation(
            connection, engagement.id, repo, from_generation
        )
        recorded = _recorded_run(connection, engagement.id, repo_id, chosen, to_generation)
        page_meta = {
            "repo_id": repo_id,
            "from_generation": chosen,
            "to_generation": to_generation,
            "applied": recorded is not None,
            "run_id": int(recorded["id"]) if recorded is not None else None,
            "set": set_name,
            "reason": reason,
            "offset": offset,
            "limit": limit,
        }
        if set_name == "findings":
            findings = stale_findings_by_reason(
                connection, repo_id=repo_id, reason=reason, limit=limit, offset=offset
            )
            total = (
                findings["stale_total"] if reason is None else findings["by_reason"][reason]
            )
            return {
                **page_meta,
                "total": total,
                "count": len(findings["rows"]),
                "has_more": findings["rows_omitted"] > 0,
                "rows": findings["rows"],
            }
        diff = _FileDiff(
            previous=_generation_files(connection, engagement.id, repo_id, chosen),
            current=_generation_files(connection, engagement.id, repo_id, to_generation),
        )
        if set_name in _diff_sets(diff):
            rows = _diff_sets(diff)[set_name]
        else:
            if recorded is not None:
                evaluation = _recorded_evaluation(connection, engagement, repo, recorded)
            else:
                _require_synced_index(connection, engagement.id, repo)
                evaluation = _evaluate(connection, engagement, repo, chosen)
            if set_name == "owed":
                # Read live, applied or not: an owed file stops being owed
                # when it is reviewed or its finding is rebound.
                rows = [
                    row for row in _owed_rows(
                        connection, engagement.id, repo, diff,
                        stale_reasons=_stale_findings(connection, repo_id)[1],
                        preview=None if recorded is not None else evaluation,
                    )
                    if reason is None or row["owed_reason"] == reason
                ]
            else:
                kept, refused, dependents = _decision_rows(evaluation.decisions)
                rows = {
                    "kept": kept,
                    "refused": [
                        row for row in refused if reason is None or row["reason"] == reason
                    ],
                    "dependents": dependents,
                }[set_name]
    page = rows[offset: offset + limit]
    return {
        **page_meta,
        "total": len(rows),
        "count": len(page),
        "has_more": offset + len(page) < len(rows),
        "rows": page,
    }


__all__ = [
    "CARRY_INSERTER",
    "CARRY_REASONS_BY_SET",
    "CARRY_REFUSAL_REASONS",
    "CARRY_SETS",
    "DEFAULT_CARRY_PAGE",
    "INDEX_UNRECORDED_CAUSES",
    "MAX_CARRY_PAGE",
    "OWED_REASONS",
    "THREAT_MODEL_CARRY_REFUSAL_REASONS",
    "carry_page",
    "carry_prospect",
    "carry_repository_review",
    "record_carried_threat_model",
    "structural_indexer_digest",
]
