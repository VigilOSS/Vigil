from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal

from fastapi import HTTPException, status

from .artifact_index import _normalize_relative_path
from .engagement_tracks import has_track
from .state_manager.findings import (
    CODE_SNAPSHOT_PROVENANCE_KEY,
    finding_code_snapshot_status,
    is_file_finding,
)
from .state_manager._common import LEAD_OPEN_STATUSES
from .variant_scopes import (
    variant_parent_finding_set_digest as _variant_parent_finding_set_digest,
)
from .sql_like import like_contains

STRUCTURAL_INPUT_IDENTITY_SCHEMA = "structural-input-identity/v1"
STRUCTURAL_INDEX_SCHEMA = "structural-index/v7"
STRUCTURAL_CALLABLE_IDENTITY_SCHEMA = "structural-callable/v1"
# Dimensions the sink and call-site readers measure over callable spans and the
# file-scope complement. When the index declares one of them unavailable, the
# detectors returned nothing over source they did not fully read, so the file
# owes the same coverage proof as one with no function registry at all. A
# cross-tree mirror: the single source of truth is `FUNCTION_SCOPED_DIMENSIONS` in
# `agent/scripts/assess/lib/treesitter_index.py`, produced there by
# `_unscanned_scope_dimensions`, and the backend mirrors the agent tree rather
# than importing from it (CODE-MAP.md). Keep the two lists identical.
_INDEXED_STRUCTURAL_STATUSES = frozenset({"complete", "degraded"})
# A stylesheet or HTML page with no callable and no segment owes a whole-file
# span only when a reader reports one of these signals; imports only name other
# files. Every other language runs code a reader can miss.
_SIGNAL_GATED_LANGUAGES = frozenset({"css", "html"})
_REVIEW_SIGNAL_COUNTS = ("entry_points", "security_sinks", "security_sources")
FUNCTION_SCOPED_STRUCTURAL_DIMENSIONS = frozenset(
    {"call_sites", "dataflow", "security_sinks"}
)
# The dimensions every streaming-fallback index names unavailable: the payload
# validator requires them of that mode, and the applicable-family rule reads a
# markup file that names them as one whose code its index could not see. Mirrors
# `STREAMING_FALLBACK_BASELINE_UNAVAILABLE` in
# `agent/scripts/assess/lib/treesitter_streaming.py`; keep the two identical.
STREAMING_FALLBACK_UNAVAILABLE_BASELINE = frozenset(
    {"call_sites", "classes", "dataflow", "exports", "functions"}
)
# The file scope's callable name: the structural index publishes the file-scope
# lines between callables as records of this name, one per contiguous segment,
# and never counts them in `total_functions`. Mirrors
# `agent/scripts/assess/lib/code_structural_metadata.py:TOP_LEVEL_CALLABLE_NAME`.
TOP_LEVEL_CALLABLE_NAME = "<top-level>"
# Statuses under which the structural index measured a file, so its callable
# registry is the review-proof vocabulary for that file.
VARIANT_INPUT_IDENTITY_SCHEMA = "variant-input-identity/v1"
MAX_VARIANT_RECEIPT_PAGE = 500
DEFAULT_VARIANT_RECEIPT_PAGE = 100
# Adoption preserves a queue attempt across owners, and every preserved owner is
# walked by the readiness and coverage queries. A row abandoned this often is not
# making progress worth preserving, so the chain is bounded rather than endless.
MAX_ADOPTED_LEASE_CHAIN = 50
# Per-item progress renders a capped receipt list beside the true total.
MAX_PROGRESS_RECEIPTS = 200
# Open-lease worklists follow the capped-list + absolute-count pattern.
MAX_OPEN_LEASE_ROWS = 25

# B8: the repository role is the obligation axis, orthogonal to snapshot
# identity and generation. An `analysis` repository is the reviewed subject —
# every admitted file owes a queue row, a terminal accounting receipt, variant
# coverage and phase readiness. A `reference` repository is host or framework
# source loaded purely so a specialist can resolve a symbol and cite it: it
# stays sealed, indexed, searchable and citable with the same structured source
# identity, and simply never creates work. Reviewing a plugin must not silently
# buy coverage over the framework it plugs into.
ANALYSIS_REPO_ROLE = "analysis"
REFERENCE_REPO_ROLE = "reference"
CODE_REPO_ROLES: tuple[str, ...] = (ANALYSIS_REPO_ROLE, REFERENCE_REPO_ROLE)
# B2: plain-string projection of the canonical lead-disposition StrEnum set for
# SQL binding. The vocabulary itself stays owned by ``state_manager._common``;
# this is a rendering of it, never a second list.
_LEAD_OPEN_STATUS_VALUES: tuple[str, ...] = tuple(
    sorted(str(value) for value in LEAD_OPEN_STATUSES)
)
_LEAD_OPEN_STATUS_PLACEHOLDERS = ",".join("?" for _ in _LEAD_OPEN_STATUS_VALUES)
_REPORTABLE_FINDING_STATUSES = frozenset(
    {
        "active",
        "blocked",
        "exploited",
        "contained",
        "eradicated",
        "recovered",
        "reported",
    }
)
# Mirrors `agent/scripts/assess/lib/code_languages.py:CANONICAL_CODE_LANGUAGES`,
# plus spelling aliases the agent never emits (`c++`). It must be a SUPERSET of
# what ingest can detect: `canonical_structural_language` runs over every file in
# a repository from `structural_input_identity_digest`, so one file in a language
# missing here 400s `code-index sync` for the whole repository. Guarded by
# `orchestrator/backend/tests/test_structural_language_drift.py`.
_CANONICAL_STRUCTURAL_LANGUAGES = frozenset(
    {
        "",
        "blade",
        "c",
        "c++",
        "cpp",
        "freemarker",
        "powershell",
        "python",
        "javascript",
        "typescript",
        "go",
        "rust",
        "java",
        "kotlin",
        "ruby",
        "php",
        "csharp",
        "swift",
        "objectivec",
        "shell",
        "lua",
        "sql",
        "html",
        "css",
        "twig",
        "xml",
        "json",
        "yaml",
        "toml",
        "markdown",
        "text",
        "rst",
        "makefile",
        "cmake",
        "dockerfile",
    }
)
_STRUCTURAL_LANGUAGE_ALIASES = {"c++": "cpp"}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _json_text(value: Any) -> str:
    return json.dumps(value if value is not None else {}, sort_keys=True, separators=(",", ":"))


def _json_list_text(value: Any) -> str:
    return json.dumps(value if value is not None else [], sort_keys=True, separators=(",", ":"))


def _scalar_row(connection, query: str, params: tuple[Any, ...]) -> int:
    row = connection.execute(query, params).fetchone()
    return int(row[0]) if row and row[0] is not None else 0


def _fetch_all(connection, query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    return [dict(row) for row in connection.execute(query, params).fetchall()]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_structural_language(value: Any) -> str:
    if not isinstance(value, str) or value != value.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="structural index language must be a canonical unpadded string",
        )
    normalized = _STRUCTURAL_LANGUAGE_ALIASES.get(value, value)
    if normalized not in _CANONICAL_STRUCTURAL_LANGUAGES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"unsupported structural index language: {value!r}",
        )
    return normalized


def structural_input_identity_digest(
    *,
    repo_id: int,
    repo_generation: int,
    source_manifest_digest_value: str,
    files: list[dict[str, Any]],
) -> str:
    payload = {
        "schema": STRUCTURAL_INPUT_IDENTITY_SCHEMA,
        "repo_id": int(repo_id),
        "repo_generation": int(repo_generation),
        "source_manifest_digest": str(source_manifest_digest_value),
        "files": sorted(
            (
                {
                    "file_path": str(file_row["file_path"]),
                    "source_sha256": str(
                        file_row.get("source_sha256", file_row.get("file_hash", ""))
                    ),
                    "language": canonical_structural_language(
                        file_row.get("indexed_language", file_row.get("language", ""))
                    ),
                }
                for file_row in files
            ),
            key=lambda row: row["file_path"],
        ),
    }
    return hashlib.sha256(_json_text(payload).encode("utf-8")).hexdigest()


def _structural_callable_key(
    *,
    repo_id: int,
    repo_generation: int,
    source_manifest_digest: str,
    file_id: int,
    file_sha256: str,
    name: str,
    qualified_name: str,
    start_line: int,
    end_line: int,
) -> str:
    return hashlib.sha256(
        _json_text(
            {
                "schema": STRUCTURAL_CALLABLE_IDENTITY_SCHEMA,
                "repo_id": repo_id,
                "repo_generation": repo_generation,
                "source_manifest_digest": source_manifest_digest,
                "file_id": file_id,
                "file_sha256": file_sha256,
                "name": name,
                "qualified_name": qualified_name,
                "start_line": start_line,
                "end_line": end_line,
            }
        ).encode("utf-8")
    ).hexdigest()


def _canonical_structural_callables(
    item: dict[str, Any],
    file_row: dict[str, Any],
    *,
    repo_id: int,
    repo_generation: int,
    source_manifest_digest: str,
) -> list[dict[str, Any]]:
    callables = item.get("callables", [])
    if not isinstance(callables, list):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="structural callables must be a list",
        )
    if sum(
        1
        for raw in callables
        if not (isinstance(raw, dict) and raw.get("name") == TOP_LEVEL_CALLABLE_NAME)
    ) > int(item["total_functions"]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="structural callables cannot exceed total_functions",
        )
    canonical: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()
    for raw in callables:
        if not isinstance(raw, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="each structural callable must be an object",
            )
        _reject_unknown_fields(
            raw,
            {"name", "qualified_name", "start_line", "end_line"},
            entity_name="structural callable",
        )
        name = raw.get("name")
        qualified_name = raw.get("qualified_name")
        if (
            not isinstance(name, str)
            or not name
            or name != name.strip()
            or not isinstance(qualified_name, str)
            or not qualified_name
            or qualified_name != qualified_name.strip()
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="structural callable names must be non-empty unpadded strings",
            )
        start_line = raw.get("start_line")
        end_line = raw.get("end_line")
        if (
            type(start_line) is not int
            or type(end_line) is not int
            or start_line < 1
            or end_line < start_line
            or end_line > int(file_row["loc"])
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "structural callable source span must fall within the sealed file "
                    f"for file_id={file_row['id']}"
                ),
            )
        identity = (qualified_name, start_line, end_line)
        if identity in seen:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="structural callable identities must be unique within a file",
            )
        if (name == TOP_LEVEL_CALLABLE_NAME) != (qualified_name == TOP_LEVEL_CALLABLE_NAME):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"{TOP_LEVEL_CALLABLE_NAME} names only the file-scope callable",
            )
        seen.add(identity)
        canonical.append(
            {
                "engagement_id": int(file_row["engagement_id"]),
                "repo_id": repo_id,
                "repo_generation": repo_generation,
                "source_manifest_digest": source_manifest_digest,
                "file_id": int(file_row["id"]),
                "file_path": str(file_row["file_path"]),
                "file_sha256": str(file_row["file_hash"]),
                "name": name,
                "qualified_name": qualified_name,
                "start_line": start_line,
                "end_line": end_line,
                "callable_key": _structural_callable_key(
                    repo_id=repo_id,
                    repo_generation=repo_generation,
                    source_manifest_digest=source_manifest_digest,
                    file_id=int(file_row["id"]),
                    file_sha256=str(file_row["file_hash"]),
                    name=name,
                    qualified_name=qualified_name,
                    start_line=start_line,
                    end_line=end_line,
                ),
            }
        )
    callable_spans = [
        (record["start_line"], record["end_line"])
        for record in canonical
        if record["name"] != TOP_LEVEL_CALLABLE_NAME
    ]
    if any(
        start <= record["end_line"] and end >= record["start_line"]
        for record in canonical
        if record["name"] == TOP_LEVEL_CALLABLE_NAME
        for start, end in callable_spans
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"a {TOP_LEVEL_CALLABLE_NAME} segment cannot overlap a callable "
                f"for file_id={file_row['id']}"
            ),
        )
    return canonical


def _bind_legacy_analysis_results(
    connection,
    *,
    engagement_id: int,
    repo_id: int,
    repo_generation: int,
) -> None:
    legacy_rows = connection.execute(
        """
        SELECT results.id, results.file_id, results.function_name
        FROM code_analysis_results AS results
        JOIN code_files AS files
          ON files.id = results.file_id
         AND files.engagement_id = results.engagement_id
        WHERE results.engagement_id = ? AND files.repo_id = ?
          AND results.repo_generation = ?
          AND results.receipt_binding_status = 'legacy_unbound'
          AND trim(results.function_name) != ''
        """,
        (engagement_id, repo_id, repo_generation),
    ).fetchall()
    for legacy in legacy_rows:
        matches = connection.execute(
            """
            SELECT callables.*, files.file_path
            FROM code_structural_callables AS callables
            JOIN code_files AS files
              ON files.id = callables.file_id
             AND files.engagement_id = callables.engagement_id
            WHERE callables.engagement_id = ? AND callables.repo_id = ?
              AND callables.repo_generation = ? AND callables.file_id = ?
              AND (callables.name = ? OR callables.qualified_name = ?)
            ORDER BY callables.id
            """,
            (
                engagement_id,
                repo_id,
                repo_generation,
                int(legacy["file_id"]),
                str(legacy["function_name"]),
                str(legacy["function_name"]),
            ),
        ).fetchall()
        if len(matches) != 1:
            connection.execute(
                """
                UPDATE code_analysis_results
                SET receipt_binding_status = ?
                WHERE id = ? AND receipt_binding_status = 'legacy_unbound'
                """,
                (
                    "legacy_ambiguous" if matches else "legacy_missing",
                    int(legacy["id"]),
                ),
            )
            continue
        matched = matches[0]
        callable_ref = {
            "callable_key": str(matched["callable_key"]),
            "file_id": int(matched["file_id"]),
            "file_path": str(matched["file_path"]),
            "name": str(matched["name"]),
            "qualified_name": str(matched["qualified_name"]),
            "start_line": int(matched["start_line"]),
            "end_line": int(matched["end_line"]),
        }
        connection.execute(
            """
            UPDATE code_analysis_results
            SET callable_refs_json = ?, receipt_binding_status = 'legacy_bound'
            WHERE id = ? AND receipt_binding_status = 'legacy_unbound'
            """,
            (_json_list_text([callable_ref]), int(legacy["id"])),
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO code_analysis_result_callables (
                result_id, callable_id, file_id, ordinal
            ) VALUES (?, ?, ?, 0)
            """,
            (int(legacy["id"]), int(matched["id"]), int(matched["file_id"])),
        )


def _normalized_variant_language(value: Any) -> str:
    normalized = str(value or "").strip().lower()
    return _STRUCTURAL_LANGUAGE_ALIASES.get(normalized, normalized)


def _normalize_variant_evidence_ref(engagement_root: str, evidence_ref: str) -> str:
    if evidence_ref != evidence_ref.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="variant check evidence_ref must not contain surrounding whitespace",
        )
    if any(ord(character) < 32 or ord(character) == 127 for character in evidence_ref):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="variant check evidence_ref must not contain control characters",
        )
    raw_path = Path(evidence_ref)
    if raw_path.is_absolute() or evidence_ref.startswith("~") or ".." in raw_path.parts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="variant check evidence_ref must be an engagement-relative artifact path",
        )
    return _normalize_relative_path(Path(engagement_root).resolve(), evidence_ref)


def _variant_target(connection, engagement_id: int, finding_id: int) -> str | None:
    """The finding a live ``variant_of`` link on *finding_id* names, or None."""
    row = connection.execute(
        """
        SELECT target_ref
        FROM assessment_finding_links
        WHERE engagement_id = ? AND finding_id = ?
          AND link_kind = 'variant_of' AND target_kind = 'finding' AND retired_at IS NULL
        ORDER BY id ASC
        LIMIT 1
        """,
        (engagement_id, finding_id),
    ).fetchone()
    return None if row is None else str(row["target_ref"])


def _variant_root_chain(
    connection, engagement_id: int, finding: dict[str, Any]
) -> tuple[str, str]:
    """How a variant reaches its root, and the root's slug ('' when none survives).

    Follows each ``variant_of`` link, and each merge into its surviving
    finding, until a finding that is neither; a cycle or a missing target ends
    the walk without a root.
    """
    steps: list[str] = []
    current = finding
    seen: set[int] = set()
    while int(current["id"]) not in seen:
        seen.add(int(current["id"]))
        merged_into = current.get("merged_into_finding_id")
        if merged_into is not None:
            row = connection.execute(
                "SELECT * FROM assessment_findings WHERE engagement_id = ? AND id = ?",
                (engagement_id, int(merged_into)),
            ).fetchone()
            if row is None:
                return "; ".join(steps), ""
            steps.append(f"{current['slug']} is merged into {row['slug']}")
            current = dict(row)
            continue
        target = _variant_target(connection, engagement_id, int(current["id"]))
        if target is None:
            return "; ".join(steps), str(current["slug"])
        steps.append(f"{current['slug']} is a variant_of {target}")
        row = connection.execute(
            "SELECT * FROM assessment_findings WHERE engagement_id = ? AND slug = ?",
            (engagement_id, target),
        ).fetchone()
        if row is None:
            return "; ".join(steps), ""
        current = dict(row)
    return "; ".join(steps) + " (a cycle)", ""


def variant_input_identity_digest(
    *,
    repo: dict[str, Any],
    file_row: Any,
    parent_finding_slugs: list[str],
) -> str:
    payload = {
        "schema": VARIANT_INPUT_IDENTITY_SCHEMA,
        "repo_id": int(repo["id"]),
        "repo_generation": int(repo.get("active_generation", 0) or 0),
        "source_manifest_digest": str(repo.get("source_manifest_digest", "") or ""),
        "file": {
            "file_id": int(file_row["id"]),
            "file_path": str(file_row.get("file_path", "") or ""),
            "file_sha256": str(file_row.get("file_hash", "") or ""),
            "language": _normalized_variant_language(file_row.get("language", "")),
            "classification": str(file_row.get("classification", "") or "")
            .strip()
            .lower(),
            "role": str(file_row.get("role", "") or "").strip(),
            "slot_types": sorted(
                set(_json_decode(file_row.get("slot_types_json"), []))
            ),
        },
        "parent_finding_set_digest": _variant_parent_finding_set_digest(
            parent_finding_slugs
        ),
    }
    return hashlib.sha256(_json_text(payload).encode("utf-8")).hexdigest()


def _json_decode(value: Any, default: Any) -> Any:
    if isinstance(value, str) and value:
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return default
    return default


@dataclass(frozen=True)
class StructuralReviewObligation:
    """The review proof a file's structural index leaves it owing.

    *whole_file_reason* says why a whole-file span is the only span that proves
    a review: the function registry is incomplete, the index scanned no
    function scope, or an indexed file has no callable to cite.
    *owes_callable* holds when the registry has functions, so a receipt must
    name one. *top_level_spans* are the file's `<top-level>` segments; each is
    discharged by an exact `callable_ref` or by reviewed spans that cover it,
    so file scope never rides on whichever function a receipt happened to cite.
    """

    whole_file_reason: str = ""
    owes_callable: bool = False
    top_level_spans: tuple[tuple[int, int], ...] = ()

    @property
    def owed(self) -> bool:
        return bool(self.whole_file_reason or self.owes_callable or self.top_level_spans)

    def span_requirement(self, loc: int) -> tuple[tuple[int, int], str] | None:
        """The lines every reviewed span must cover on its own, and the refusal.

        A file whose only callable is `<top-level>` keeps the whole-file rule
        over the source lines of the segments a receipt does not cite: a
        partial span would stand for file-scope lines nobody showed were read.
        Elsewhere spans add up across receipts.
        """
        if self.whole_file_reason:
            return (1, loc), (
                "reviewed spans require whole-file coverage while the structural "
                f"{self.whole_file_reason}"
            )
        if self.top_level_spans and not self.owes_callable:
            first = min(start for start, _end in self.top_level_spans)
            last = max(end for _start, end in self.top_level_spans)
            return (first, last), (
                f"reviewed spans must cover every {TOP_LEVEL_CALLABLE_NAME} source line "
                f"({first}-{last}) while the structural registry holds no other callable"
            )
        return None

    def proven(
        self,
        *,
        loc: int,
        function_cited: bool,
        cited_top_level: set[tuple[int, int]],
        reviewed_spans: list[tuple[int, int]],
    ) -> bool:
        """Whether current receipts discharge every part of this obligation."""
        if any(start <= 1 and end >= loc for start, end in reviewed_spans):
            return True
        if self.whole_file_reason and not self.owes_callable:
            return False
        if self.owes_callable and not function_cited:
            return False
        return all(
            span in cited_top_level or _spans_cover(reviewed_spans, span)
            for span in self.top_level_spans
        )


def _spans_cover(spans: list[tuple[int, int]], target: tuple[int, int]) -> bool:
    """Whether the union of *spans* covers every line of *target*."""
    reached = target[0] - 1
    for start, end in sorted(spans):
        if start > reached + 1:
            break
        reached = max(reached, end)
        if reached >= target[1]:
            return True
    return reached >= target[1]


def _carries_review_signal(file_row: dict[str, Any]) -> bool:
    counts = _json_decode(file_row.get("structural_signal_counts_json"), {})
    if not isinstance(counts, dict):
        counts = {}
    return (
        any(_safe_int(counts.get(name)) > 0 for name in _REVIEW_SIGNAL_COUNTS)
        or _safe_int(file_row.get("total_entry_points")) > 0
        or _safe_int(file_row.get("total_sinks")) > 0
    )


def structural_review_obligation(
    file_row: dict[str, Any],
    top_level_spans: tuple[tuple[int, int], ...] = (),
) -> StructuralReviewObligation:
    """What review proof a file owes. The receipt span gate and the coverage gate both ask here.

    A file whose function registry is incomplete, or whose function-scoped
    dimensions were never scanned, has nothing a partial span can be read
    against. Every `<top-level>` segment is owed like any other callable. A
    file with no callable or segment owes a whole-file span: class attributes,
    static fields, decorators and line-read scripts run without opening one. A
    stylesheet or HTML page owes one only when its readers report an entry
    point, sink or source; without one a span would prove no review.
    """
    if _safe_int(file_row.get("loc")) <= 0:
        return StructuralReviewObligation()
    analysis_status = str(file_row.get("structural_analysis_status") or "")
    unavailable = set(_json_decode(file_row.get("structural_unavailable_dimensions_json"), []))
    truncated = set(_json_decode(file_row.get("structural_truncated_dimensions_json"), []))
    total_functions = _safe_int(file_row.get("total_functions"))
    reason = ""
    if analysis_status == "unsupported" or "functions" in unavailable | truncated:
        reason = "function registry is incomplete"
    elif unavailable & FUNCTION_SCOPED_STRUCTURAL_DIMENSIONS:
        reason = "index scanned no function scope"
    elif (
        analysis_status in _INDEXED_STRUCTURAL_STATUSES
        and total_functions <= 0
        and not top_level_spans
        and (
            file_row.get("language") not in _SIGNAL_GATED_LANGUAGES
            or _carries_review_signal(file_row)
        )
    ):
        reason = "registry holds no callable for this file"
    return StructuralReviewObligation(
        whole_file_reason=reason,
        owes_callable=total_functions > 0,
        top_level_spans=tuple(sorted(top_level_spans)),
    )


def function_callable_link_sql(links_alias: str) -> str:
    """True when a receipt link names a function, not a `<top-level>` segment.

    `total_functions` counts functions only, so every function-coverage
    numerator counts only these links.
    """
    return (
        "EXISTS (SELECT 1 FROM code_structural_callables AS linked_callable"
        f" WHERE linked_callable.id = {links_alias}.callable_id"
        f" AND linked_callable.name != '{TOP_LEVEL_CALLABLE_NAME}')"
    )


def _current_top_level_spans(
    connection, engagement_id: int, file_ids: list[int]
) -> dict[int, list[tuple[int, int, int]]]:
    """`(callable id, start, end)` of each file's `<top-level>` segments in its active generation."""
    if not file_ids:
        return {}
    file_ids_json = json.dumps(file_ids)
    spans: dict[int, list[tuple[int, int, int]]] = {}
    for row in connection.execute(
        """
        SELECT callables.file_id, callables.id, callables.start_line, callables.end_line
        FROM code_structural_callables AS callables
        JOIN code_files AS files
          ON files.id = callables.file_id AND files.engagement_id = callables.engagement_id
        JOIN code_repos AS repos
          ON repos.id = files.repo_id AND repos.engagement_id = files.engagement_id
         AND repos.active_generation = callables.repo_generation
        WHERE callables.engagement_id = ? AND callables.name = ?
          AND callables.file_id IN (SELECT value FROM json_each(?))
        ORDER BY callables.file_id, callables.start_line
        """,
        (engagement_id, TOP_LEVEL_CALLABLE_NAME, file_ids_json),
    ).fetchall():
        spans.setdefault(int(row["file_id"]), []).append(
            (int(row["id"]), int(row["start_line"]), int(row["end_line"]))
        )
    return spans


def structural_review_gaps(
    connection,
    engagement_id: int,
    file_ids: list[int],
    current_result_receipt: str,
) -> tuple[set[int], set[int]]:
    """(files that owe structural review proof, those current receipts leave unproven).

    *current_result_receipt* is the caller's current-receipt predicate over the
    `results`, `result_queue`, `result_files` and `result_repos` aliases, so the
    proof is read from exactly the receipts the caller counts.
    """
    if not file_ids:
        return set(), set()
    file_ids_json = json.dumps(file_ids)
    file_rows = {
        int(row["id"]): dict(row)
        for row in connection.execute(
            """
            SELECT id, loc, total_functions, total_entry_points, total_sinks,
                   structural_signal_counts_json, structural_analysis_status,
                   language, structural_unavailable_dimensions_json,
                   structural_truncated_dimensions_json
            FROM code_files
            WHERE engagement_id = ? AND id IN (SELECT value FROM json_each(?))
            """,
            (engagement_id, file_ids_json),
        ).fetchall()
    }
    top_level = _current_top_level_spans(connection, engagement_id, list(file_rows))
    receipt_joins = """
        JOIN code_analysis_queue AS result_queue
          ON result_queue.id = results.queue_item_id
        JOIN code_files AS result_files
          ON result_files.id = results.file_id
        JOIN code_repos AS result_repos
          ON result_repos.id = result_files.repo_id
    """
    linked: dict[int, set[int]] = {}
    function_cited: set[int] = set()
    for row in connection.execute(
        f"""
        SELECT DISTINCT links.file_id, links.callable_id, callables.name
        FROM code_analysis_results AS results
        JOIN code_analysis_result_callables AS links
          ON links.result_id = results.id
        JOIN code_structural_callables AS callables
          ON callables.id = links.callable_id
        {receipt_joins}
        WHERE results.engagement_id = ?
          AND links.file_id IN (SELECT value FROM json_each(?))
          AND ({current_result_receipt})
        """,
        (engagement_id, file_ids_json),
    ).fetchall():
        file_id = int(row["file_id"])
        if str(row["name"]) == TOP_LEVEL_CALLABLE_NAME:
            linked.setdefault(file_id, set()).add(int(row["callable_id"]))
        else:
            function_cited.add(file_id)
    reviewed: dict[int, list[tuple[int, int]]] = {}
    # CROSS JOIN pins the join order: each receipt's spans resolve their file by
    # primary key. Left free, the planner drives span_files from the engagement
    # index once per receipt, which is quadratic in the receipt corpus.
    for row in connection.execute(
        f"""
        SELECT span_files.id AS file_id,
               CAST(json_extract(span.value, '$.start_line') AS INTEGER) AS start_line,
               CAST(json_extract(span.value, '$.end_line') AS INTEGER) AS end_line
        FROM code_analysis_results AS results
        CROSS JOIN json_each(results.reviewed_spans_json) AS span
        CROSS JOIN code_files AS span_files
          ON span_files.id = CAST(json_extract(span.value, '$.file_id') AS INTEGER)
         AND span_files.engagement_id = results.engagement_id
        {receipt_joins}
        WHERE results.engagement_id = ?
          AND span_files.id IN (SELECT value FROM json_each(?))
          AND ({current_result_receipt})
        """,
        (engagement_id, file_ids_json),
    ).fetchall():
        reviewed.setdefault(int(row["file_id"]), []).append(
            (int(row["start_line"]), int(row["end_line"]))
        )
    owing: set[int] = set()
    unproven: set[int] = set()
    for file_id, file_row in file_rows.items():
        segments = top_level.get(file_id, [])
        obligation = structural_review_obligation(
            file_row, tuple((start, end) for _id, start, end in segments)
        )
        if not obligation.owed:
            continue
        owing.add(file_id)
        if not obligation.proven(
            loc=_safe_int(file_row.get("loc")),
            function_cited=file_id in function_cited,
            cited_top_level={
                (start, end)
                for callable_id, start, end in segments
                if callable_id in linked.get(file_id, set())
            },
            reviewed_spans=reviewed.get(file_id, []),
        ):
            unproven.add(file_id)
    return owing, unproven


def _finding_snapshot_repo_id(finding: Any) -> int | None:
    provenance = _json_decode(dict(finding).get("provenance_json"), {})
    binding = provenance.get(CODE_SNAPSHOT_PROVENANCE_KEY)
    if not isinstance(binding, dict) or type(binding.get("repo_id")) is not int:
        return None
    return int(binding["repo_id"])


def _require_reportable_root_file_finding(
    connection,
    engagement_id: int,
    file_row: dict[str, Any],
    finding_slug: Any,
) -> dict[str, Any] | None:
    slug = str(finding_slug or "")
    if not slug or slug != slug.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "disposition='finding' requires a non-empty canonical finding_slug"
            ),
        )
    finding_row = connection.execute(
        """
        SELECT *
        FROM assessment_findings
        WHERE engagement_id = ? AND slug = ?
        """,
        (engagement_id, slug),
    ).fetchone()
    if finding_row is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="finding_slug references an unknown finding in this engagement",
        )
    finding = dict(finding_row)
    if str(finding.get("status", "")) not in _REPORTABLE_FINDING_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="finding_slug must reference a reportable finding",
        )
    if not is_file_finding(str(finding.get("canonical_location", ""))):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="finding_slug must reference a file finding",
        )
    if _finding_snapshot_repo_id(finding) != int(file_row["repo_id"]):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "finding_slug must reference a file finding from the same repository"
            ),
        )
    # This associates a current, source-bound review receipt with the canonical
    # issue. It does not rebind that issue's provenance or verify its old proof.
    if _variant_target(connection, engagement_id, int(finding["id"])) is not None:
        chain, root = _variant_root_chain(connection, engagement_id, finding)
        cite = (
            f"cite the root instead: \"finding_slug\": \"{root}\""
            if root
            else "no live root finding ends this chain; ask the operator to repair the "
            "variant_of link before citing it"
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "finding_slug must reference a root file finding, not a variant finding: "
                f"{chain}; {cite}"
            ),
        )

    snapshot_status = finding_code_snapshot_status(connection, engagement_id, finding)
    if snapshot_status == "current":
        return None
    return {
        "finding_slug": slug,
        "code_snapshot_status": snapshot_status,
        "reverification_required": True,
        "next_action": (
            "This receipt records current source review; the finding's prior proof "
            "remains non-current. Independently review current source, then use "
            f"`vigil assess finding verify {slug}` with current proof and source binding."
        ),
    }


def require_current_source_binding(
    repo: dict[str, Any],
    *,
    repo_generation: int,
    source_manifest_digest: str,
    label: str,
) -> None:
    """Refuse a write bound to a superseded source generation or manifest.

    Generation is checked before the digest so the operator reads the coarser
    fact first. `label` is the caller's own prefix and is already part of the
    refusal text the caller's tests assert.
    """
    if int(repo.get("active_generation", 0) or 0) != repo_generation:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{label} repository generation is stale",
        )
    if str(repo.get("source_manifest_digest", "") or "") != source_manifest_digest:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{label} source manifest digest is stale",
        )


def _reject_unknown_fields(payload: dict[str, Any], allowed_fields: set[str], *, entity_name: str) -> None:
    unknown_fields = sorted(key for key in payload if key not in allowed_fields)
    if unknown_fields:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{entity_name} does not accept fields: {', '.join(unknown_fields)}",
        )


def _coerce_int(value: Any, *, field_name: str) -> int:
    # A bool and a float are both rejected rather than truncated: an operator
    # who sent one meant something the column cannot hold.
    if not isinstance(value, (bool, float)):
        try:
            return int(value)
        except (TypeError, ValueError):
            pass
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=f"{field_name} must be an integer",
    )


def _require_strict_positive_id(value: Any, *, field_name: str) -> int:
    if type(value) is not int or value <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{field_name} must be a positive integer",
        )
    return value


def _coerce_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# Marks a `cwe_coverage` entry the backend wrote at closeout for a family the
# closeout did not name (`code_analysis._with_unreviewed_families`).
CLOSEOUT_RECORDED_BY = "closeout"


def _merge_cwe_entry(existing: dict[str, Any], entry: dict[str, Any]) -> None:
    """Merge one CWE coverage entry using the same max/sum rules everywhere.

    A closeout-recorded entry says only that nobody reviewed the family, so it
    adds nothing to a reviewed one, and a reviewed entry replaces it whole.
    """
    if entry.get("recorded_by") == CLOSEOUT_RECORDED_BY:
        return
    if existing.get("recorded_by") == CLOSEOUT_RECORDED_BY:
        existing.clear()
        existing.update(entry)
        return
    if _is_cwe_entry_not_applicable(entry):
        if _is_cwe_entry_not_applicable(existing):
            existing["not_applicable"] = True
            existing["disposition"] = entry.get("disposition", "not_applicable")
            if entry.get("notes"):
                existing["notes"] = entry.get("notes")
        return

    existing.pop("not_applicable", None)
    if _is_cwe_entry_not_applicable(existing):
        existing.pop("disposition", None)
    if entry.get("disposition"):
        existing["disposition"] = entry.get("disposition")

    if _coerce_float(entry.get("effort", 0)) > _coerce_float(existing.get("effort", 0)):
        existing["effort"] = entry.get("effort", 0)

    existing_chains = _safe_int(existing.get("entry_chains_traced", 0))
    new_chains = _safe_int(entry.get("entry_chains_traced", 0))
    existing["entry_chains_traced"] = existing_chains + new_chains

    for merge_key in ("functions_analyzed", "total_entry_chains"):
        new_val = _safe_int(entry.get(merge_key, 0))
        old_val = _safe_int(existing.get(merge_key, 0))
        if new_val > old_val:
            existing[merge_key] = new_val

    new_notes = entry.get("notes", "")
    if new_notes:
        existing["notes"] = new_notes


def _is_cwe_entry_not_applicable(entry: dict[str, Any]) -> bool:
    if entry.get("not_applicable") is True:
        return True
    disposition = str(entry.get("disposition", entry.get("status", ""))).strip().lower()
    return disposition in {"not_applicable", "not-applicable", "n/a", "na"}


def _closeout_not_applicable_families(coverage: Any) -> frozenset[str]:
    """The families a closeout's own coverage marks not applicable.

    The closeout is the review's answer for the file, so a family it says cannot
    occur there is answered whatever a receipt scored for it
    (`_merge_file_effort_entry`).
    """
    if not isinstance(coverage, list):
        return frozenset()
    return frozenset(
        str(entry.get("family"))
        for entry in coverage
        if isinstance(entry, dict) and entry.get("family") and _is_cwe_entry_not_applicable(entry)
    )


def _merge_file_effort_entry(
    file_efforts: dict[int, dict[str, float]],
    file_not_applicable: dict[int, set[str]],
    file_closeout_only: dict[int, set[str]],
    file_id: int,
    entry: dict[str, Any],
    *,
    closeout_not_applicable: frozenset[str] = frozenset(),
) -> None:
    """Fold one coverage entry into a file's per-family effort.

    A closeout-recorded entry (`recorded_by: closeout`) only says nobody named
    the family, so it counts as effort 0 while nothing else records the family
    and gives way, in either merge order, to any reviewed entry — an effort or
    a not_applicable disposition. *file_closeout_only* tracks which recorded
    efforts are such placeholders. A family in *closeout_not_applicable*
    (`_closeout_not_applicable_families` of the attempt's closeout) is not
    applicable whatever any entry scored for it, so the coverage harness, the
    depth floor and a trigger's review basis read the closeout's answer alike.
    """
    family = entry.get("family", "")
    if not family:
        return
    closeout_only = file_closeout_only.setdefault(file_id, set())
    if family in closeout_not_applicable:
        file_efforts[file_id].pop(family, None)
        closeout_only.discard(family)
        file_not_applicable[file_id].add(family)
        return
    if entry.get("recorded_by") == CLOSEOUT_RECORDED_BY:
        if family not in file_efforts[file_id] and family not in file_not_applicable[file_id]:
            file_efforts[file_id][family] = 0.0
            closeout_only.add(family)
        return
    if family in closeout_only:
        closeout_only.discard(family)
        del file_efforts[file_id][family]
    if _is_cwe_entry_not_applicable(entry):
        if family not in file_efforts[file_id]:
            file_not_applicable[file_id].add(family)
        return
    file_not_applicable[file_id].discard(family)
    effort = _coerce_float(entry.get("effort", 0))
    if family not in file_efforts[file_id] or effort > file_efforts[file_id][family]:
        file_efforts[file_id][family] = effort


def _merge_cwe_coverage_entries(
    cwe_by_file: dict[int, dict[str, dict[str, Any]]],
    file_id: int,
    entries: list[dict[str, Any]],
) -> None:
    if file_id not in cwe_by_file:
        cwe_by_file[file_id] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        family = entry.get("family", "")
        if not family:
            continue
        existing = cwe_by_file[file_id].get(family)
        if existing is None:
            cwe_by_file[file_id][family] = dict(entry)
        else:
            _merge_cwe_entry(existing, entry)


# Where an engagement keeps its sealed snapshots, relative to the engagement root.
_ENGAGEMENT_SNAPSHOTS_ROOT = ("tools", "analysis-state", "code-snapshots")


def _engagement_local_sealed_paths(
    payload: dict[str, Any], engagement_root: str | os.PathLike[str] | None
) -> None:
    """Read the sealed snapshot paths under the engagement's current root.

    A refresh records the absolute ``repo_path`` and ``snapshot_manifest_path``
    of the engagement as it was then; after the engagement moves they name the
    old location. Each one whose tail is this repository's
    ``<repo_key>/<snapshot_digest>/source`` (or ``/manifest.json``) is read
    under the current root, and the stored value stays readable as
    ``recorded_repo_path`` / ``recorded_snapshot_manifest_path`` when it
    differs. Nothing stored changes; a path that names no sealed snapshot of
    this repository is returned as recorded.
    """
    if not engagement_root:
        return
    repo_key = str(payload.get("repo_key") or "")
    digest = str(payload.get("snapshot_digest") or "")
    if not repo_key or not digest:
        return
    snapshot = Path(engagement_root).resolve().joinpath(
        *_ENGAGEMENT_SNAPSHOTS_ROOT, repo_key, digest
    )
    for field, leaf in (("repo_path", "source"), ("snapshot_manifest_path", "manifest.json")):
        recorded = str(payload.get(field) or "")
        if not recorded or Path(recorded).parts[-3:] != (repo_key, digest, leaf):
            continue
        local = snapshot / leaf
        # The same directory reached through a symlinked prefix is not a move.
        if os.path.realpath(recorded) != str(local):
            payload[f"recorded_{field}"] = recorded
            payload[field] = str(local)


def _hydrate_code_repo(
    row: Any, *, engagement_root: str | os.PathLike[str] | None = None
) -> dict[str, Any]:
    payload = dict(row)
    _engagement_local_sealed_paths(payload, engagement_root)
    payload["lsp_config"] = _json_decode(payload.get("lsp_config_json"), {})
    payload["git_churn"] = _json_decode(payload.get("git_churn_json"), {})
    payload["threat_model"] = _json_decode(payload.get("threat_model_json"), {})
    payload["structural_degraded_file_paths"] = _json_decode(
        payload.get("structural_degraded_file_paths_json"), []
    )
    payload["structural_artifact_truncated_file_paths"] = _json_decode(
        payload.get("structural_artifact_truncated_file_paths_json"), []
    )
    payload["structural_analysis_status_counts"] = _json_decode(
        payload.get("structural_analysis_status_counts_json"), {}
    )
    if payload.get("worktree_dirty") is not None:
        payload["worktree_dirty"] = bool(payload["worktree_dirty"])
    return payload


def _hydrate_code_file(row: Any) -> dict[str, Any]:
    payload = dict(row)
    payload["slot_types"] = _json_decode(payload.get("slot_types_json"), [])
    payload["context_tags"] = _json_decode(payload.get("context_tags_json"), [])
    # '' is a classification that recorded no tags, not one recording none.
    payload["context_tags_recorded"] = bool(payload.get("context_tags_json"))
    payload["structural_unavailable_dimensions"] = _json_decode(
        payload.get("structural_unavailable_dimensions_json"), []
    )
    payload["structural_truncated_dimensions"] = _json_decode(
        payload.get("structural_truncated_dimensions_json"), []
    )
    payload["structural_signal_counts"] = _json_decode(
        payload.get("structural_signal_counts_json"), {}
    )
    payload["structural_artifact_truncated"] = bool(
        payload.get("structural_artifact_truncated")
    )
    return payload


def _hydrate_code_analysis_result(row: Any) -> dict[str, Any]:
    payload = dict(row)
    payload["supersedes"] = payload.pop("supersedes_result_id", None)
    payload["audit_metadata"] = _json_decode(payload.get("audit_metadata_json"), {})
    payload["cwe_coverage"] = _json_decode(payload.get("cwe_coverage_json"), [])
    payload["cross_file_triggers"] = _json_decode(payload.get("cross_file_triggers_json"), [])
    payload["callable_refs"] = _json_decode(payload.get("callable_refs_json"), [])
    payload["reviewed_spans"] = _json_decode(payload.get("reviewed_spans_json"), [])
    return payload


def _normalize_analysis_receipt_anchors(
    connection,
    *,
    engagement_id: int,
    queue_row: dict[str, Any],
    queue_file: dict[str, Any],
    receipt_kind: str,
    callable_refs: Any,
    reviewed_spans: Any,
) -> tuple[list[dict[str, Any]], list[int], list[dict[str, Any]], str]:
    if receipt_kind not in {"file", "call_chain"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="receipt_kind must be file or call_chain",
        )
    if not isinstance(callable_refs, list) or not isinstance(reviewed_spans, list):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="callable_refs and reviewed_spans must be lists",
        )
    if not callable_refs and not reviewed_spans:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="analysis result requires callable_refs or reviewed_spans",
        )
    all_file_ids: set[int] = set()
    for anchor in [*callable_refs, *reviewed_spans]:
        if not isinstance(anchor, dict) or type(anchor.get("file_id")) is not int:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="every source receipt anchor requires an exact integer file_id",
            )
        all_file_ids.add(int(anchor["file_id"]))
    file_rows = _get_file_rows(connection, engagement_id, all_file_ids)
    repo_id = int(queue_file["repo_id"])
    if any(int(row["repo_id"]) != repo_id for row in file_rows.values()):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="grouped source receipt cannot cross repository snapshots",
        )
    claimed_file_id = int(queue_file["id"])
    claimed_file = (
        f"file_id {claimed_file_id} ({queue_file.get('file_path', '')}, "
        f"queue item {int(queue_row['id'])})"
    )
    if receipt_kind == "file" and all_file_ids != {claimed_file_id}:
        foreign = ", ".join(str(value) for value in sorted(all_file_ids - {claimed_file_id}))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "file receipt anchors must all belong to the claimed queue file "
                f"{claimed_file}; this receipt cites file_id {foreign}. Cite "
                "other files along a chain with receipt_kind call_chain."
            ),
        )
    if claimed_file_id not in all_file_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"grouped source receipt must include the claimed queue file {claimed_file}"
            ),
        )

    repo_generation = int(queue_row["repo_generation"])
    source_manifest_digest = str(
        connection.execute(
            "SELECT source_manifest_digest FROM code_repos WHERE id = ?",
            (repo_id,),
        ).fetchone()[0]
    )
    canonical_refs: list[dict[str, Any]] = []
    callable_ids: list[int] = []
    seen_callable_ids: set[int] = set()
    unmatched_refs: list[str] = []
    for raw in callable_refs:
        _reject_unknown_fields(
            raw,
            {"file_id", "name", "qualified_name", "start_line", "end_line"},
            entity_name="structural callable reference",
        )
        file_id = int(raw["file_id"])
        row = connection.execute(
            """
            SELECT callables.*, files.file_path
            FROM code_structural_callables AS callables
            JOIN code_files AS files
              ON files.id = callables.file_id
             AND files.engagement_id = callables.engagement_id
            WHERE callables.engagement_id = ? AND callables.repo_id = ?
              AND callables.repo_generation = ?
              AND callables.source_manifest_digest = ?
              AND callables.file_id = ? AND callables.file_sha256 = ?
              AND callables.name = ? AND callables.qualified_name = ?
              AND callables.start_line = ? AND callables.end_line = ?
            """,
            (
                engagement_id,
                repo_id,
                repo_generation,
                source_manifest_digest,
                file_id,
                str(file_rows[file_id]["file_hash"]),
                raw.get("name"),
                raw.get("qualified_name"),
                raw.get("start_line"),
                raw.get("end_line"),
            ),
        ).fetchone()
        if row is None:
            unmatched_refs.append(
                _unmatched_callable_ref_problem(
                    connection,
                    engagement_id=engagement_id,
                    repo_id=repo_id,
                    repo_generation=repo_generation,
                    file_row=file_rows[file_id],
                    raw=raw,
                )
            )
            continue
        callable_id = int(row["id"])
        if callable_id in seen_callable_ids:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="structural callable references must be unique within a receipt",
            )
        seen_callable_ids.add(callable_id)
        callable_ids.append(callable_id)
        canonical_refs.append(
            {
                "callable_key": str(row["callable_key"]),
                "file_id": file_id,
                "file_path": str(row["file_path"]),
                "name": str(row["name"]),
                "qualified_name": str(row["qualified_name"]),
                "start_line": int(row["start_line"]),
                "end_line": int(row["end_line"]),
            }
        )
    if unmatched_refs:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"{len(unmatched_refs)} structural callable reference(s) do not match "
                "the current structural index: " + " | ".join(unmatched_refs)
            ),
        )

    if reviewed_spans:
        callable_publication = connection.execute(
            """
            SELECT 1
            FROM code_structural_callable_publications
            WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
            """,
            (engagement_id, repo_id, repo_generation),
        ).fetchone()
        if callable_publication is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "reviewed spans require a sealed callable registry publication "
                    "before they can prove non-callable source coverage"
                ),
            )
    canonical_spans: list[dict[str, Any]] = []
    seen_spans: set[tuple[int, int, int, str]] = set()
    span_problems: list[str] = []
    for raw in reviewed_spans:
        _reject_unknown_fields(
            raw,
            {"file_id", "start_line", "end_line", "label"},
            entity_name="reviewed span",
        )
        file_id = int(raw["file_id"])
        start_line = raw.get("start_line")
        end_line = raw.get("end_line")
        label = str(raw.get("label") or "")
        if (
            type(start_line) is not int
            or type(end_line) is not int
            or start_line < 1
            or end_line < start_line
            or end_line > int(file_rows[file_id]["loc"])
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="reviewed span must fall within the sealed file",
            )
        # A segment the receipt cites is proven by reference, so a span over it
        # is a highlight; only uncited segments bound what a span must cover.
        # The obligation itself is read from every segment, as the coverage
        # gate reads it.
        top_level_rows = [
            (int(row["id"]), int(row["start_line"]), int(row["end_line"]))
            for row in connection.execute(
                """
                SELECT id, start_line, end_line
                FROM code_structural_callables
                WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
                  AND file_id = ? AND name = ?
                """,
                (
                    engagement_id,
                    repo_id,
                    repo_generation,
                    file_id,
                    TOP_LEVEL_CALLABLE_NAME,
                ),
            ).fetchall()
        ]
        obligation = structural_review_obligation(
            file_rows[file_id], tuple((start, end) for _id, start, end in top_level_rows)
        )
        requirement = replace(
            obligation,
            top_level_spans=tuple(
                (start, end)
                for callable_id, start, end in top_level_rows
                if callable_id not in seen_callable_ids
            ),
        ).span_requirement(int(file_rows[file_id]["loc"]))
        span_file = f"file_id {file_id} ({file_rows[file_id]['file_path']})"
        if requirement is not None and (
            start_line > requirement[0][0] or end_line < requirement[0][1]
        ):
            (first, last), reason = requirement
            span_problems.append(
                f"{reason}: {span_file} needs one reviewed span over lines "
                f"{first}-{last}"
                + (
                    " (the file's sealed loc, `file.loc` on the claimed item)"
                    if (first, last) == (1, int(file_rows[file_id]["loc"]))
                    else ""
                )
                + f"; got {start_line}-{end_line}"
            )
        identity = (file_id, start_line, end_line, label)
        if identity in seen_spans:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="reviewed spans must be unique within a receipt",
            )
        overlapped = [
            row
            for row in connection.execute(
                """
                SELECT id, name, qualified_name, start_line, end_line
                FROM code_structural_callables
                WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
                  AND file_id = ? AND start_line <= ? AND end_line >= ?
                  AND name != ?
                ORDER BY start_line, end_line, id
                """,
                (
                    engagement_id,
                    repo_id,
                    repo_generation,
                    file_id,
                    end_line,
                    start_line,
                    TOP_LEVEL_CALLABLE_NAME,
                ),
            ).fetchall()
            if int(row["id"]) not in seen_callable_ids
        ]
        if overlapped:
            span_problems.append(
                f"reviewed span lines {start_line}-{end_line} of {span_file} overlaps "
                f"{len(overlapped)} registered structural callable(s) this receipt does "
                "not cite; submit each as an exact callable_ref, or narrow the span off "
                "them: "
                + _callable_ref_listing(
                    overlapped, file_id=file_id, repo_id=repo_id
                )
            )
        seen_spans.add(identity)
        canonical_spans.append(
            {
                "file_id": file_id,
                "file_path": str(file_rows[file_id]["file_path"]),
                "start_line": start_line,
                "end_line": end_line,
                "label": label,
            }
        )
    if span_problems:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=" | ".join(span_problems),
        )
    binding_status = "structural" if canonical_refs else "source_span"
    return canonical_refs, callable_ids, canonical_spans, binding_status


# A refusal lists this many callables; a minified bundle can register thousands.
_REFUSAL_CALLABLE_LISTING_LIMIT = 20


def _callable_ref_text(row: Any, *, file_id: int) -> str:
    """The exact `callable_ref` object a receipt submits for *row*, as JSON."""
    return json.dumps(
        {
            "file_id": file_id,
            "name": str(row["name"]),
            "qualified_name": str(row["qualified_name"]),
            "start_line": int(row["start_line"]),
            "end_line": int(row["end_line"]),
        }
    )


def _structural_index_pointer(repo_id: int) -> str:
    return (
        "the repository's structural index (structural_index_manifest_path on "
        f"`vigil assess fetch code/repos/{repo_id}`)"
    )


def _callable_ref_listing(rows: Sequence[Any], *, file_id: int, repo_id: int) -> str:
    """Each row's exact callable_ref, capped, naming what the cap leaves out."""
    listed = [
        _callable_ref_text(row, file_id=file_id)
        for row in rows[:_REFUSAL_CALLABLE_LISTING_LIMIT]
    ]
    omitted = len(rows) - len(listed)
    if omitted > 0:
        listed.append(
            f"... {omitted} more not shown; every callable of file_id {file_id} is in "
            f"{_structural_index_pointer(repo_id)}"
        )
    return "; ".join(listed)


def _unmatched_callable_ref_problem(
    connection,
    *,
    engagement_id: int,
    repo_id: int,
    repo_generation: int,
    file_row: dict[str, Any],
    raw: dict[str, Any],
) -> str:
    """Why one submitted callable_ref matches nothing, with the refs that would.

    The candidates are the file's current callables sharing the submitted name
    or qualified_name; failing those, the ones overlapping the submitted lines.
    """
    file_id = int(file_row["id"])
    submitted = json.dumps(
        {
            key: raw.get(key)
            for key in ("file_id", "name", "qualified_name", "start_line", "end_line")
        }
    )
    columns = """
        SELECT name, qualified_name, start_line, end_line
        FROM code_structural_callables
        WHERE engagement_id = ? AND repo_id = ? AND repo_generation = ?
          AND file_id = ? AND file_sha256 = ?
    """
    scope = (engagement_id, repo_id, repo_generation, file_id, str(file_row["file_hash"]))
    candidates = connection.execute(
        columns + " AND (name = ? OR qualified_name = ?) ORDER BY start_line, id",
        (*scope, raw.get("name"), raw.get("qualified_name")),
    ).fetchall()
    basis = "sharing its name or qualified_name"
    start_line, end_line = raw.get("start_line"), raw.get("end_line")
    if not candidates and type(start_line) is int and type(end_line) is int:
        candidates = connection.execute(
            columns + " AND start_line <= ? AND end_line >= ? ORDER BY start_line, id",
            (*scope, end_line, start_line),
        ).fetchall()
        basis = f"overlapping lines {start_line}-{end_line}"
    if not candidates:
        return (
            f"{submitted}: file_id {file_id} ({file_row['file_path']}) registers no "
            "current callable by that name or over those lines; every callable of the "
            f"file is in {_structural_index_pointer(repo_id)}"
        )
    return (
        f"{submitted}: the current callables of file_id {file_id} {basis} are "
        + _callable_ref_listing(candidates, file_id=file_id, repo_id=repo_id)
    )


def _analysis_result_row(connection, result_id: int) -> Any:
    return connection.execute(
        f"""
        SELECT
            results.*,
            findings.status AS finding_workflow_status,
            findings.verification_status AS finding_verification_status,
            {_REPLACED_BY_RESULT_ID_SQL} AS replaced_by_result_id
        FROM code_analysis_results AS results
        LEFT JOIN assessment_findings AS findings
          ON findings.engagement_id = results.engagement_id
         AND findings.slug = results.finding_slug
        WHERE results.id = ?
        """,
        (result_id,),
    ).fetchone()


def _get_repo_row_raw(connection, engagement_id: int, repo_id: int) -> dict[str, Any]:
    row = connection.execute(
        "SELECT * FROM code_repos WHERE engagement_id = ? AND id = ?",
        (engagement_id, repo_id),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Code repo not found")
    return dict(row)


def _get_published_repo_row(connection, engagement_id: int, repo_id: int) -> dict[str, Any]:
    row = _get_repo_row_raw(connection, engagement_id, repo_id)
    if int(row.get("active_generation", 0)) == 0:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Code repo not found")
    return row


def _get_repo_rows(connection, engagement_id: int, repo_ids: set[int]) -> dict[int, dict[str, Any]]:
    if not repo_ids:
        return {}
    placeholders = ",".join("?" for _ in repo_ids)
    rows = connection.execute(
        f"""
        SELECT * FROM code_repos
        WHERE engagement_id = ? AND active_generation > 0
          AND id IN ({placeholders})
        """,
        (engagement_id, *sorted(repo_ids)),
    ).fetchall()
    found = {int(row["id"]): dict(row) for row in rows}
    if len(found) != len(repo_ids):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Code repo not found")
    return found


def _get_file_rows(connection, engagement_id: int, file_ids: set[int]) -> dict[int, dict[str, Any]]:
    if not file_ids:
        return {}
    rows = connection.execute(
        """
        SELECT files.*
        FROM code_files AS files
        JOIN code_repos AS repos
          ON repos.id = files.repo_id
         AND repos.engagement_id = files.engagement_id
         AND repos.active_generation > 0
        WHERE files.engagement_id = ? AND files.retired_at IS NULL
          AND files.id IN (SELECT value FROM json_each(?))
        """,
        (engagement_id, json.dumps(sorted(file_ids))),
    ).fetchall()
    found = {int(row["id"]): dict(row) for row in rows}
    if len(found) != len(file_ids):
        missing = sorted(file_ids - set(found))
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                "Code file not found: file_id "
                + ", ".join(str(file_id) for file_id in missing)
                + " names no admitted file of a published repo in this engagement"
            ),
        )
    return found


def _get_queue_rows(connection, engagement_id: int, item_ids: set[int]) -> dict[int, dict[str, Any]]:
    if not item_ids:
        return {}
    placeholders = ",".join("?" for _ in item_ids)
    rows = connection.execute(
        f"""
        SELECT queue.*
        FROM code_analysis_queue AS queue
        JOIN code_files AS files
          ON files.id = queue.file_id
         AND files.engagement_id = queue.engagement_id
        JOIN code_repos AS repos
          ON repos.id = files.repo_id
         AND repos.engagement_id = files.engagement_id
         AND repos.active_generation > 0
        WHERE queue.engagement_id = ? AND queue.id IN ({placeholders})
        """,
        (engagement_id, *sorted(item_ids)),
    ).fetchall()
    found = {int(row["id"]): dict(row) for row in rows}
    if len(found) != len(item_ids):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Queue item not found")
    return found


_QUEUE_ACTIVE_STATUSES = frozenset({"pending", "processing"})


def _queue_lane_sql() -> str:
    """Each analysis-repository file's latest current attempt and its lane.

    The single owner of the queue's status lanes: ``queue_stats`` counts these
    rows and ``list_queue_items(current_only=True)`` pages them. ``lane`` is the
    attempt's status, or ``invalid_active_history`` (an older attempt is still
    active) / ``invalid_active_identity`` (a pending attempt holds a lease or a
    processing one lacks it) for a latest attempt ``fetch`` cannot serve. Older
    attempts are history and are not listed. Selects ``attempt_id, file_id,
    repo_id, lane`` and takes the engagement id.
    """
    active = ", ".join(f"'{value}'" for value in sorted(_QUEUE_ACTIVE_STATUSES))
    return f"""
        SELECT attempt_id, file_id, repo_id,
               CASE
                   WHEN active_count > (CASE WHEN status IN ({active}) THEN 1 ELSE 0 END)
                       THEN 'invalid_active_history'
                   WHEN (status = 'pending' AND (assigned_agent != '' OR lease_token != ''))
                     OR (status = 'processing' AND (assigned_agent = '' OR lease_token = ''))
                       THEN 'invalid_active_identity'
                   ELSE status
               END AS lane
        FROM (
            SELECT queue.id AS attempt_id, queue.file_id, files.repo_id, queue.status,
                   COALESCE(queue.assigned_agent, '') AS assigned_agent,
                   COALESCE(queue.lease_token, '') AS lease_token,
                   ROW_NUMBER() OVER (
                       PARTITION BY queue.file_id
                       ORDER BY queue.id DESC
                   ) AS attempt_rank,
                   SUM(CASE WHEN queue.status IN ({active}) THEN 1 ELSE 0 END) OVER (
                       PARTITION BY queue.file_id
                   ) AS active_count
            FROM code_analysis_queue AS queue
            JOIN code_files AS files
              ON files.id = queue.file_id
             AND files.engagement_id = queue.engagement_id
            JOIN code_repos AS repos
              ON repos.id = files.repo_id
             AND repos.engagement_id = files.engagement_id
             AND repos.active_generation > 0
            WHERE queue.engagement_id = ?
              AND queue.repo_generation = repos.active_generation
              AND {_analysis_repo_sql("repos")}
              AND queue.source_superseded_at IS NULL
        )
        WHERE attempt_rank = 1
    """


def _canonical_queue_attempt_state(
    current_rows: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    """Return latest/active rows and quarantine malformed active history.

    Callers supply one file's current-generation attempts ordered by ascending
    queue id. A single active row is valid only when it is also the latest
    attempt; otherwise fetch cannot claim it and no writer may mutate or bind
    to it.
    """
    if not current_rows:
        return None, None, None
    latest = current_rows[-1]
    active_rows = [
        row
        for row in current_rows
        if str(row.get("status", "")) in _QUEUE_ACTIVE_STATUSES
    ]
    if len(active_rows) > 1:
        return latest, None, "multiple-active"
    active = active_rows[0] if active_rows else None
    if active is not None and int(active["id"]) != int(latest["id"]):
        return latest, active, "superseded-active"
    return latest, active, None


def _require_queue_status(
    queue_rows: dict[int, dict[str, Any]],
    *,
    expected_status: str,
    action: str,
) -> None:
    invalid = {
        item_id: str(row.get("status", ""))
        for item_id, row in queue_rows.items()
        if str(row.get("status", "")) != expected_status
    }
    if not invalid:
        return
    if len(invalid) == 1:
        item_id, row_status = next(iter(invalid.items()))
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Cannot {action} queue item {item_id} unless it is "
                f"{expected_status}; current status is {row_status or 'unknown'}"
            ),
        )
    details = ", ".join(
        f"{item_id}={row_status or 'unknown'}"
        for item_id, row_status in sorted(invalid.items())
    )
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=f"Cannot {action} queue items unless they are {expected_status}: {details}",
    )


def _queue_lease_mismatch(
    connection, item_id: int, row: dict[str, Any], *, agent_name: str, lease_token: str
) -> str | None:
    holder = str(row.get("assigned_agent") or "")
    current = str(row.get("lease_token") or "")
    if holder == agent_name and current == lease_token:
        return None
    if not holder and not current:
        return (
            f"queue item {item_id} has no active lease (status {row.get('status') or 'unknown'}); "
            "it was reset, completed or never claimed"
        )
    if current == lease_token:
        return (
            f"queue item {item_id} lease is held by agent {holder!r}, but you passed {agent_name!r}; "
            "pass the dispatch agent id the lease was fetched under, not the role name"
        )
    if lease_token in _attempt_lease_tokens(row)[1:]:
        return f"lease {lease_token!r} on queue item {item_id} was adopted by agent {holder!r}"
    if connection.execute(
        "SELECT 1 FROM code_analysis_results WHERE queue_item_id = ? AND lease_token = ? LIMIT 1",
        (item_id, lease_token),
    ).fetchone():
        return (
            f"lease {lease_token!r} on queue item {item_id} was reset and the item reclaimed "
            f"by agent {holder!r}"
        )
    # A token the row has never seen is either mistyped or lost — the second is
    # ordinary after a context boundary, a client restart or a subagent that did
    # not persist it. Both are recovered by the same read-only verb, so name it
    # rather than leaving the reader to query the database directly.
    recovery = (
        f" The active lease identity for this item is readable with "
        f"`code-dispatch progress {item_id}`, or `code-dispatch list "
        "--show-tokens`."
    )
    if sorted(lease_token) == sorted(current):
        return (
            f"no lease with token {lease_token!r} exists for queue item {item_id}; it differs from "
            f"the current lease held by agent {holder!r} only in character order, so check for a typo."
            + recovery
        )
    return (
        f"no lease with token {lease_token!r} exists for queue item {item_id}; its current lease is "
        f"held by agent {holder!r} since {row.get('consumed_at') or 'an unknown time'}. Check the "
        "token for a typo; if you fetched before that time, your lease was reset and reclaimed."
        + recovery
    )


def _require_queue_lease(
    connection,
    queue_rows: dict[int, dict[str, Any]],
    *,
    agent_name: str,
    lease_token: str,
    action: str,
) -> None:
    problems = [
        problem
        for item_id, row in sorted(queue_rows.items())
        if (problem := _queue_lease_mismatch(
            connection, item_id, row, agent_name=agent_name, lease_token=lease_token
        ))
    ]
    if problems:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot {action}: " + "; ".join(problems),
        )


def _require_queue_generation(
    connection, engagement_id: int, queue_rows: dict[int, dict[str, Any]], *, action: str,
    lock: bool = True,
) -> None:
    """Require the canonical current attempt, locking for mutations."""
    if not queue_rows:
        return
    if lock and not getattr(connection, "in_transaction", False):
        connection.execute("BEGIN IMMEDIATE")
    placeholders = ",".join("?" for _ in queue_rows)
    current_rows = connection.execute(
        f"""
        SELECT queue.id, repos.active_generation
        FROM code_analysis_queue AS queue
        JOIN code_files AS files
          ON files.id = queue.file_id
         AND files.engagement_id = queue.engagement_id
        JOIN code_repos AS repos
          ON repos.id = files.repo_id
         AND repos.engagement_id = files.engagement_id
        WHERE queue.engagement_id = ? AND queue.id IN ({placeholders})
        """,
        (engagement_id, *sorted(queue_rows)),
    ).fetchall()
    current_generations = {
        int(row["id"]): int(row["active_generation"] or 0) for row in current_rows
    }
    stale = [
        item_id
        for item_id, row in queue_rows.items()
        if int(row.get("repo_generation", 0) or 0) != current_generations.get(item_id, 0)
    ]
    if stale:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Cannot {action}: repository generation changed for queue items "
                f"{', '.join(str(item_id) for item_id in sorted(stale))}; refetch and retry"
            ),
        )

    invalid: list[int] = []
    state_cache: dict[tuple[int, int], tuple[dict[str, Any] | None, str | None]] = {}
    for item_id, queue_row in queue_rows.items():
        file_id = int(queue_row["file_id"])
        repo_generation = int(queue_row["repo_generation"])
        state_key = (file_id, repo_generation)
        if state_key not in state_cache:
            attempts = [
                dict(row)
                for row in connection.execute(
                    """
                    SELECT *
                    FROM code_analysis_queue
                    WHERE engagement_id = ? AND file_id = ? AND repo_generation = ?
                    ORDER BY id ASC
                    """,
                    (engagement_id, file_id, repo_generation),
                ).fetchall()
            ]
            latest, _, issue = _canonical_queue_attempt_state(attempts)
            state_cache[state_key] = (latest, issue)
        latest, issue = state_cache[state_key]
        if (
            issue is not None
            or latest is None
            or int(latest["id"]) != item_id
        ):
            invalid.append(item_id)
    if invalid:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Cannot {action}: queue items {', '.join(str(item_id) for item_id in sorted(invalid))} "
                "are not the sole canonical latest attempts; reconcile queue history first"
            ),
        )


def _sync_file_analysis_status(
    connection, engagement_id: int, file_id: int, *, deferred_modules: set[int] | None = None
) -> None:
    queue_row = connection.execute(
        """
        WITH current_attempts AS (
            SELECT queue.id AS attempt_id, queue.status,
                   ROW_NUMBER() OVER (ORDER BY queue.id DESC) AS attempt_rank,
                   SUM(CASE WHEN queue.status IN ('pending', 'processing')
                            THEN 1 ELSE 0 END) OVER () AS active_count
            FROM code_analysis_queue AS queue
            JOIN code_files AS files
              ON files.id = queue.file_id
             AND files.engagement_id = queue.engagement_id
            JOIN code_repos AS repos
              ON repos.id = files.repo_id
             AND repos.engagement_id = files.engagement_id
            WHERE queue.engagement_id = ? AND queue.file_id = ?
              AND queue.repo_generation = repos.active_generation
              AND queue.source_superseded_at IS NULL
        )
        SELECT attempt_id, status, active_count
        FROM current_attempts
        WHERE attempt_rank = 1
        """,
        (engagement_id, file_id),
    ).fetchone()
    queue_counts = {} if queue_row is None else {str(queue_row["status"]): 1}
    latest_is_active = (
        queue_row is not None
        and str(queue_row["status"]) in _QUEUE_ACTIVE_STATUSES
    )
    invalid_active_history = (
        queue_row is not None
        and int(queue_row["active_count"] or 0) > (1 if latest_is_active else 0)
    )
    pending_queue = queue_counts.get("pending", 0)
    processing_queue = queue_counts.get("processing", 0)
    done_queue = queue_counts.get("done", 0)
    error_queue = queue_counts.get("error", 0)
    queue_needs_context = queue_counts.get("needs_context", 0)

    # The projection above already selected the canonical current attempt.
    # Start from its receipts so retained history is not revalidated row by row
    # (each validation also searches that history). Keep all currency guards.
    direct_result_counts = connection.execute(
        f"""
        SELECT results.disposition, COUNT(*) AS total
        FROM code_analysis_results AS results
             INDEXED BY idx_code_analysis_results_queue_receipt
        JOIN code_analysis_queue AS result_queue
          ON result_queue.id = results.queue_item_id
        JOIN code_files AS files
          ON files.id = results.file_id
        JOIN code_repos AS repos
          ON repos.id = files.repo_id
         AND repos.engagement_id = files.engagement_id
        WHERE results.engagement_id = ? AND results.file_id = ?
          AND results.queue_item_id = ?
          AND ({_current_result_receipt_sql(
              "results", "result_queue", "files", "repos", allow_processing=True
          )})
        GROUP BY results.disposition
        """,
        (engagement_id, file_id, None if queue_row is None else int(queue_row["attempt_id"])),
    ).fetchall()
    direct_counts = {str(row["disposition"]): int(row["total"]) for row in direct_result_counts}
    direct_total = sum(direct_counts.values())
    direct_needs_context = direct_counts.get("needs_context", 0)

    # File-direct mode: a direct analysis record without queue state is still
    # durable analysis. Queue state takes precedence when work is active.
    if invalid_active_history:
        next_status = "in_progress"
    elif not queue_counts:
        if direct_needs_context > 0:
            next_status = "needs_context"
        elif direct_total > 0:
            next_status = "analyzed"
        else:
            return
    elif queue_needs_context > 0:
        next_status = "needs_context"
    elif pending_queue == 0 and processing_queue == 0 and done_queue > 0:
        next_status = "analyzed"
    elif processing_queue > 0 or error_queue > 0:
        next_status = "in_progress"
    elif pending_queue > 0:
        next_status = "queued"
    elif direct_needs_context > 0:
        next_status = "needs_context"
    elif direct_total > 0:
        next_status = "analyzed"
    else:
        next_status = "classified"

    connection.execute(
        """
        UPDATE code_files
        SET analysis_status = ?, updated_at = CURRENT_TIMESTAMP
        WHERE engagement_id = ? AND id = ?
        """,
        (next_status, engagement_id, file_id),
    )
    module_row = connection.execute(
        "SELECT module_id FROM code_files WHERE engagement_id = ? AND id = ?",
        (engagement_id, file_id),
    ).fetchone()
    module_id = None if module_row is None else module_row["module_id"]
    if module_id is not None:
        if deferred_modules is None:
            _sync_module_rollup(connection, engagement_id, int(module_id))
        else:
            deferred_modules.add(int(module_id))


def _derive_module_analysis_status(status_counts: dict[str, int]) -> str:
    if not status_counts:
        return "pending"
    analyzed_total = status_counts.get("analyzed", 0) + status_counts.get("done", 0)
    total_files = sum(status_counts.values())
    if status_counts.get("needs_context", 0) > 0:
        return "needs_context"
    if total_files > 0 and analyzed_total == total_files:
        return "analyzed"
    if status_counts.get("in_progress", 0) > 0 or analyzed_total > 0:
        return "in_progress"
    if status_counts.get("queued", 0) > 0:
        return "queued"
    if status_counts.get("classified", 0) > 0:
        return "classified"
    return "pending"


def _sync_module_rollup(connection, engagement_id: int, module_id: int) -> None:
    status_rows = connection.execute(
        """
        SELECT analysis_status, COUNT(*) AS total
        FROM code_files
        WHERE engagement_id = ? AND module_id = ? AND retired_at IS NULL
        GROUP BY analysis_status
        """,
        (engagement_id, module_id),
    ).fetchall()
    status_counts = {str(row["analysis_status"]): int(row["total"]) for row in status_rows}
    file_count = sum(status_counts.values())
    critical_file_count = _scalar_row(
        connection,
        """
        SELECT COUNT(*)
        FROM code_files
        WHERE engagement_id = ? AND module_id = ? AND classification = 'critical'
          AND retired_at IS NULL
        """,
        (engagement_id, module_id),
    )
    connection.execute(
        """
        UPDATE code_modules
        SET file_count = ?,
            critical_file_count = ?,
            analysis_status = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE engagement_id = ? AND id = ?
        """,
        (
            file_count,
            critical_file_count,
            _derive_module_analysis_status(status_counts),
            engagement_id,
            module_id,
        ),
    )


# Per-family effort each reviewed tier is measured against. `low` is absent on
# purpose: build and test infrastructure is admitted and accounted, not held to
# a review-depth floor. `effort` is a number the reviewing agent writes into its
# own `cwe_coverage` entry and nothing but a float parse stands behind it, so
# ADR 0001 decision 3 (left standing by ADR 0012) bars it from carrying a gate
# on its own: under pressure a hard block on self-attested signal gets gamed,
# forced or mass-deferred into false confidence. Every measured shortfall, on
# every tier, is reported through `effort_warnings` — the harness channel that
# reaches readiness `quality_gate.warnings` and every review-quality rendering —
# and no warning is itself a gate reason. On a critical or high file a
# shortfall the closeout records is routed to work instead of trusted or
# refused: `code_analysis._record_depth_floor_triggers` raises a `depth_floor`
# trigger per short family, which the gate names until a directed pass that
# reaches the floor (`trigger_review_basis`) or a recorded resolution settles
# it (ADR 0046 decision 4). The structural blocks built on
# durable state (an untouched, undeferred high-value unit;
# `uncovered_high_risk_files`) are unaffected.
EFFORT_THRESHOLDS = {"critical": 70, "high": 50, "medium": 30}


_TRIGGER_STATUS_PENDING = "pending"
_TRIGGER_STATUS_QUEUED = "queued"
_TRIGGER_STATUS_RESOLVED = "resolved"
_TRIGGER_STATUS_EXTERNAL_CONTEXT = "external_context_unavailable"
_TRIGGER_STATUS_SOURCE_EQUIVALENT = "source_equivalent_analyzed"
_TRIGGER_STATUS_NOT_APPLICABLE = "not_applicable"
# The operator's judgement that a family left below its depth floor was read
# at depth all the same (the recorded effort understates the review). It
# settles only a `depth_floor` trigger, with the reason as its note; a
# cross-file hypothesis is not answered by how deeply this file was read.
_TRIGGER_STATUS_DEPTH_SUFFICIENT = "reviewed_at_sufficient_depth"
# `code_analysis_triggers.origin` of a family a critical/high closeout left
# below its depth floor (`code_analysis._record_depth_floor_triggers`); every
# other trigger is a reviewer's hypothesis about another file (`cross_file`,
# the column default).
TRIGGER_ORIGIN_DEPTH_FLOOR = "depth_floor"
TRIGGER_ORIGIN_CROSS_FILE = "cross_file"


def _valid_nonempty_json_array_sql(expression: str) -> str:
    return (
        f"CASE WHEN json_valid({expression}) "
        f"THEN json_type({expression}) = 'array' "
        f"AND json_array_length({expression}) > 0 "
        f"AND NOT EXISTS ("
        f"SELECT 1 FROM json_each({expression}) AS coverage_entry "
        f"WHERE CASE WHEN coverage_entry.type != 'object' THEN 1 "
        f"ELSE CASE WHEN json_type(coverage_entry.value, '$.family') = 'text' "
        f"AND trim(json_extract(coverage_entry.value, '$.family')) != '' "
        f"THEN 0 ELSE 1 END END = 1"
        f") ELSE 0 END"
    )


def _finding_binding_matches_sql(
    finding_alias: str, generation_sql: str, digest_sql: str
) -> str:
    """The finding's `provenance.code_snapshot` names this generation and digest."""
    return f"""(
                  json_type(
                      {finding_alias}.provenance_json,
                      '$.code_snapshot.repo_generation'
                  ) = 'integer'
                  AND json_extract(
                      {finding_alias}.provenance_json,
                      '$.code_snapshot.repo_generation'
                  ) = {generation_sql}
                  AND json_type(
                      {finding_alias}.provenance_json,
                      '$.code_snapshot.source_manifest_digest'
                  ) = 'text'
                  AND json_extract(
                      {finding_alias}.provenance_json,
                      '$.code_snapshot.source_manifest_digest'
                  ) = {digest_sql}
              )"""


def _valid_current_root_finding_result_sql(
    queue_alias: str,
    result_alias: str,
    *,
    as_of_promotion: bool = False,
) -> str:
    """The receipt's finding is a reportable root file finding bound to this repository.

    Bound to the active generation, as a current review needs. ``as_of_promotion``
    judges an attempt of an earlier generation as it stood when that generation
    was replaced: the finding may be bound to the attempt's own generation, or
    to the active one when it has since been re-bound there.
    """
    reportable_statuses = ", ".join(
        f"'{status_value}'"
        for status_value in sorted(_REPORTABLE_FINDING_STATUSES)
    )
    active_binding = _finding_binding_matches_sql(
        "linked_finding",
        "reviewed_repo.active_generation",
        "reviewed_repo.source_manifest_digest",
    )
    if as_of_promotion:
        attempt_digest = (
            "(SELECT attempt_generation.source_manifest_digest"
            " FROM code_source_generations AS attempt_generation"
            " WHERE attempt_generation.engagement_id = reviewed_file.engagement_id"
            " AND attempt_generation.repo_id = reviewed_file.repo_id"
            f" AND attempt_generation.repo_generation = {queue_alias}.repo_generation)"
        )
        attempt_binding = _finding_binding_matches_sql(
            "linked_finding", f"{queue_alias}.repo_generation", attempt_digest
        )
        binding = f"({active_binding} OR {attempt_binding})"
    else:
        binding = active_binding
    return f"""
        trim({result_alias}.finding_slug) != ''
        AND EXISTS (
            SELECT 1
            FROM assessment_findings AS linked_finding
            JOIN code_files AS reviewed_file
              ON reviewed_file.engagement_id = {queue_alias}.engagement_id
             AND reviewed_file.id = {queue_alias}.file_id
            JOIN code_repos AS reviewed_repo
              ON reviewed_repo.engagement_id = reviewed_file.engagement_id
             AND reviewed_repo.id = reviewed_file.repo_id
             AND reviewed_repo.active_generation > 0
             AND reviewed_repo.source_snapshot_quality = 'verified'
            WHERE linked_finding.engagement_id = {result_alias}.engagement_id
              AND linked_finding.slug = {result_alias}.finding_slug
              AND linked_finding.status IN ({reportable_statuses})
              AND substr(ltrim(linked_finding.canonical_location), 1, 5) = 'file:'
              AND NOT EXISTS (
                  SELECT 1
                  FROM assessment_finding_links AS variant_link
                  WHERE variant_link.engagement_id = linked_finding.engagement_id
                    AND variant_link.finding_id = linked_finding.id
                    AND variant_link.link_kind = 'variant_of'
                    AND variant_link.target_kind = 'finding'
                    AND variant_link.retired_at IS NULL
              )
              AND CASE WHEN json_valid(linked_finding.provenance_json) THEN (
                  json_type(
                      linked_finding.provenance_json,
                      '$.code_snapshot.repo_id'
                  ) = 'integer'
                  AND json_extract(
                      linked_finding.provenance_json,
                      '$.code_snapshot.repo_id'
                  ) = reviewed_file.repo_id
                  AND {binding}
              ) ELSE 0 END
        )
    """


def queue_file_repo_join_sql(
    *,
    queue_alias: str = "queue",
    files_alias: str = "files",
    repos_alias: str = "repos",
    repo_join_predicates: tuple[str, ...] = (),
) -> str:
    """The queue -> file -> repository join every queue read walks.

    `repo_join_predicates` carries whatever else a site constrains the
    repository join on, so a caller that admits only published or only
    analysis-role repositories still says so at its own site.
    """
    repo_join_predicates = tuple(repo_join_predicates)
    extra = "".join(f"\n         AND {predicate}" for predicate in repo_join_predicates)
    return f"""FROM code_analysis_queue AS {queue_alias}
        JOIN code_files AS {files_alias}
          ON {files_alias}.id = {queue_alias}.file_id
         AND {files_alias}.engagement_id = {queue_alias}.engagement_id
        JOIN code_repos AS {repos_alias}
          ON {repos_alias}.id = {files_alias}.repo_id
         AND {repos_alias}.engagement_id = {files_alias}.engagement_id{extra}"""


def canonical_current_attempt_sql(queue_alias: str, repos_alias: str) -> str:
    """This attempt is the file's current one under the published generation.

    The quartet every queue read applies together: the attempt belongs to the
    repository's active generation, its source has not been superseded, it is
    the latest current attempt on the file, and no superseded active attempt
    shadows it. Written once so no reader can apply three of the four.
    """
    return f"""{queue_alias}.repo_generation = {repos_alias}.active_generation
                  AND {queue_alias}.source_superseded_at IS NULL
                  AND ({_latest_current_queue_attempt_sql(queue_alias, repos_alias)})
                  AND ({_no_superseded_active_attempt_sql(queue_alias, repos_alias)})"""


def _valid_claimed_terminal_attempt_sql(queue_alias: str) -> str:
    return f"""
        trim({queue_alias}.assigned_agent) != ''
        AND trim({queue_alias}.lease_token) != ''
        AND {queue_alias}.consumed_at IS NOT NULL
        AND trim({queue_alias}.consumed_at) != ''
        AND {queue_alias}.completed_at IS NOT NULL
        AND trim({queue_alias}.completed_at) != ''
    """


def _lease_activity_sql(queue_alias: str) -> str:
    """The one expression that says when a lease last proved it was alive.

    `reset-stale`, the queue listing's heartbeat age and `--stale-minutes`
    filter, and lease adoption all measure abandonment from here, so the same
    window always means the same thing across them. (The two recovery verbs
    then apply their own canonical-attempt guards on top.) `consumed_at` is the
    fallback because a lease claimed but not yet heartbeated has proven life
    once.
    """
    return f"COALESCE({queue_alias}.last_heartbeat_at, {queue_alias}.consumed_at)"


def _lease_activity_age_seconds_sql(queue_alias: str) -> str:
    """Age of that proof of life in whole seconds, on the database clock.

    The comparison has to use the same clock the stored timestamps came from —
    a caller's wall clock would drift against the SQLite `datetime('now')` that
    `reset-stale` selects with. NULL for a row that never held a lease.
    """
    return (
        "CAST(ROUND((julianday('now') - julianday("
        f"{_lease_activity_sql(queue_alias)})) * 86400.0) AS INTEGER)"
    )


def _attempt_owned_result_sql(
    queue_alias: str,
    result_alias: str,
    *,
    match_author: bool,
) -> str:
    """True when a result row belongs to an owner of this queue attempt.

    Ordinarily that owner is the row's current lease. Adoption transfers a
    still-open attempt to a replacement agent *without* discarding the receipts
    the dead lease already wrote, so every adopted lease stays an owner of this
    attempt's receipts — otherwise preserving them would be pointless, since
    coverage, readiness and closeout all match receipts to the queue lease.
    `adopted_leases_json` is '[]' on every row that was never adopted, which
    makes the second branch inert there.

    `match_author` additionally requires the receipt's `agent_name` to be the
    agent that held the matched lease. Callers that already demanded an
    attributable author pass True; callers that only ever matched the lease
    token pass False, so neither gains a requirement it did not have.
    """
    author_clause = (
        f"\n                AND {result_alias}.agent_name = {queue_alias}.assigned_agent"
        if match_author
        else ""
    )
    adopted_author_clause = (
        "\n                      AND json_extract(adopted_lease.value, '$.agent_name')"
        f"\n                          = {result_alias}.agent_name"
        if match_author
        else ""
    )
    return f"""
        (
            (
                {result_alias}.lease_token = {queue_alias}.lease_token{author_clause}
            )
            OR (
                json_valid({queue_alias}.adopted_leases_json)
                AND EXISTS (
                    SELECT 1
                    FROM json_each({queue_alias}.adopted_leases_json) AS adopted_lease
                    WHERE json_extract(adopted_lease.value, '$.lease_token')
                          = {result_alias}.lease_token{adopted_author_clause}
                )
            )
        )
    """


def _current_attempt_result_count_sql(queue_alias: str) -> str:
    """Count the receipts this attempt currently carries.

    Exactly the rows `reset-stale` would supersede, so the number answers the
    question that decides between recovering an abandoned lease and discarding
    it: how much durable work is stranded in this row.
    """
    return f"""
        SELECT COUNT(*)
        FROM code_analysis_results AS attempt_result
        WHERE attempt_result.engagement_id = {queue_alias}.engagement_id
          AND attempt_result.queue_item_id = {queue_alias}.id
          AND attempt_result.superseded_at IS NULL
          AND ({_result_not_replaced_sql("attempt_result")})
    """


def _attempt_lease_tokens(queue_row: dict[str, Any]) -> list[str]:
    """The lease tokens whose receipts belong to this attempt, current first.

    The Python-side counterpart of :func:`_attempt_owned_result_sql`, for the
    closeout queries that bind an explicit token list. A row that was never
    adopted yields exactly its own token, so those checks are unchanged for it.
    """
    tokens = [str(queue_row.get("lease_token") or "")]
    for entry in _json_decode(queue_row.get("adopted_leases_json"), []):
        if not isinstance(entry, dict):
            continue
        token = str(entry.get("lease_token") or "")
        if token and token not in tokens:
            tokens.append(token)
    return tokens


def _valid_claimed_result_receipt_sql(
    queue_alias: str,
    result_alias: str,
) -> str:
    return f"""
        trim({result_alias}.agent_name) != ''
        AND trim({result_alias}.lease_token) != ''
        AND ({_attempt_owned_result_sql(
            queue_alias, result_alias, match_author=True
        )})
        AND trim({result_alias}.result_fingerprint) != ''
        AND {result_alias}.receipt_binding_status NOT IN (
            'legacy_ambiguous', 'legacy_missing', 'legacy_unbound'
        )
    """


# The receipt that replaced this one, as every listing projects it under
# `replaced_by_result_id`. Written once so the three readers cannot disagree
# about what replacement means. Correlates against the alias `results`.
_REPLACED_BY_RESULT_ID_SQL = """(
            SELECT replacement.id
            FROM code_analysis_results AS replacement
            WHERE replacement.supersedes_result_id = results.id
        )"""


def _result_not_replaced_sql(result_alias: str) -> str:
    return f"""
        NOT EXISTS (
            SELECT 1
            FROM code_analysis_results AS replacement_result
            WHERE replacement_result.supersedes_result_id = {result_alias}.id
        )
    """


def receipt_current_at_promotion_sql(result_alias: str) -> str:
    """The receipt was current when its source generation was replaced.

    Promotion (`code_analysis._record_source_generation`) stamps every receipt
    of the replaced generation with one instant, as ``source_superseded_at``
    and as ``superseded_at`` where that was still unset; a receipt superseded
    earlier keeps its own earlier instant. So equal stamps under the
    generation-replacement reason mean nothing but promotion retired it.
    """
    return f"""(
            {result_alias}.source_supersession_reason = 'source_generation_replaced'
            AND {result_alias}.superseded_at IS NOT NULL
            AND {result_alias}.superseded_at = {result_alias}.source_superseded_at
        )"""


def _successful_terminal_review_row_sql(
    queue_alias: str,
    *,
    include_superseded_results: bool = False,
    as_of_promotion: bool = False,
) -> str:
    """A done attempt whose disposition its own current receipts back.

    A finding receipt takes precedence over a suspicious one, so only a
    `suspicious` row is contradicted by a held finding receipt (and a `clean`
    row by either). A suspicious receipt beside a `finding` row is a lead
    awaiting a verdict (`_suspicious_awaiting_verdict_sql`), not a
    contradiction of the review.

    ``as_of_promotion`` asks the same question of an attempt of a replaced
    generation as that generation stood just before promotion: its receipts
    count when promotion alone retired them (`receipt_current_at_promotion_sql`),
    which is how `code-carry` reads the attempt it would copy.
    """
    valid_coverage = _valid_nonempty_json_array_sql(
        f"{queue_alias}.cwe_coverage_json"
    )
    def result_is_current(result_alias: str) -> str:
        if include_superseded_results:
            return "1 = 1"
        if as_of_promotion:
            return (
                f"{receipt_current_at_promotion_sql(result_alias)} "
                f"AND ({_result_not_replaced_sql(result_alias)})"
            )
        return (
            f"{result_alias}.superseded_at IS NULL "
            f"AND ({_result_not_replaced_sql(result_alias)})"
        )

    def attempt_receipt(alias: str) -> str:
        """Correlate one receipt to this attempt, and require it current and claimed.

        Every receipt test below starts here; each one's own disposition and
        evidence predicates follow it at its site.
        """
        return f"""{alias}.engagement_id = {queue_alias}.engagement_id
                      AND {alias}.queue_item_id = {queue_alias}.id
                      AND {alias}.file_id = {queue_alias}.file_id
                      AND {alias}.repo_generation = {queue_alias}.repo_generation
                      AND ({result_is_current(alias)})
                      AND ({_valid_claimed_result_receipt_sql(queue_alias, alias)})"""

    return f"""
        {queue_alias}.status = 'done'
        AND {queue_alias}.disposition IN ('clean', 'finding', 'suspicious')
        AND ({_valid_claimed_terminal_attempt_sql(queue_alias)})
        AND ({valid_coverage})
        AND (
            (
                {queue_alias}.disposition = 'clean'
                AND trim({queue_alias}.analysis_notes) != ''
                AND NOT EXISTS (
                    SELECT 1
                    FROM code_analysis_results AS contradictory_result
                    WHERE {attempt_receipt("contradictory_result")}
                      AND contradictory_result.disposition IN ('finding', 'suspicious')
                )
            )
            OR (
                {queue_alias}.disposition IN ('finding', 'suspicious')
                AND EXISTS (
                    SELECT 1
                    FROM code_analysis_results AS completed_result
                    WHERE {attempt_receipt("completed_result")}
                      AND completed_result.disposition = {queue_alias}.disposition
                      AND (
                          trim(completed_result.evidence) != ''
                          OR trim(completed_result.evidence_ref) != ''
                      )
                      AND (
                          {queue_alias}.disposition = 'suspicious'
                          OR (
                              {queue_alias}.disposition = 'finding'
                              AND ({_valid_current_root_finding_result_sql(
                                  queue_alias, "completed_result",
                                  as_of_promotion=as_of_promotion,
                              )})
                          )
                      )
                )
                AND NOT (
                    {queue_alias}.disposition = 'suspicious'
                    AND EXISTS (
                        SELECT 1
                        FROM code_analysis_results AS contradictory_result
                        WHERE {attempt_receipt("contradictory_result")}
                          AND contradictory_result.disposition = 'finding'
                    )
                )
            )
        )
        AND EXISTS (
                SELECT 1
                FROM code_analysis_results AS source_receipt
                WHERE {attempt_receipt("source_receipt")}
                  AND source_receipt.disposition = {queue_alias}.disposition
                  AND (
                      (source_receipt.receipt_binding_status = 'empty_file'
                       AND EXISTS (
                           SELECT 1 FROM code_files AS empty_source
                           WHERE empty_source.id = {queue_alias}.file_id
                             AND empty_source.engagement_id = {queue_alias}.engagement_id
                             AND empty_source.loc = 0
                             AND empty_source.file_hash = '{hashlib.sha256(b'').hexdigest()}'
                       ))
                      OR
                      EXISTS (
                          SELECT 1
                          FROM code_analysis_result_callables AS source_link
                          WHERE source_link.result_id = source_receipt.id
                            AND source_link.file_id = {queue_alias}.file_id
                      )
                      OR EXISTS (
                          SELECT 1 FROM json_each(source_receipt.reviewed_spans_json) AS source_span
                          WHERE CAST(json_extract(source_span.value, '$.file_id') AS INTEGER)
                                = {queue_alias}.file_id
                      )
                  )
            )
    """


def _latest_current_queue_attempt_sql(
    queue_alias: str, repos_alias: str, *, files_alias: str | None = None
) -> str:
    # When a caller already equates the attempt to an outer file, correlate
    # latest-id lookup with that file so SQLite evaluates it once per file,
    # rather than once for every historical candidate attempt.
    identity_alias = files_alias or queue_alias
    file_column = "id" if files_alias is not None else "file_id"
    return f"""
        {queue_alias}.id = (
            SELECT MAX(latest_attempt.id)
            FROM code_analysis_queue AS latest_attempt
            WHERE latest_attempt.engagement_id = {identity_alias}.engagement_id
              AND latest_attempt.file_id = {identity_alias}.{file_column}
              AND latest_attempt.repo_generation = {repos_alias}.active_generation
              AND latest_attempt.source_superseded_at IS NULL
        )
    """


def _no_superseded_active_attempt_sql(queue_alias: str, repos_alias: str) -> str:
    return f"""
        NOT EXISTS (
            SELECT 1
            FROM code_analysis_queue AS superseded_active
            WHERE superseded_active.engagement_id = {queue_alias}.engagement_id
              AND superseded_active.file_id = {queue_alias}.file_id
              AND superseded_active.repo_generation = {repos_alias}.active_generation
              AND superseded_active.source_superseded_at IS NULL
              AND superseded_active.status IN ('pending', 'processing')
              AND superseded_active.id != {queue_alias}.id
        )
    """


def _invalid_active_history_exists_sql(files_alias: str) -> str:
    return f"""
        EXISTS (
            SELECT 1
            FROM code_analysis_queue AS superseded_active
            JOIN code_repos AS active_repo
              ON active_repo.id = {files_alias}.repo_id
             AND active_repo.engagement_id = {files_alias}.engagement_id
            WHERE superseded_active.engagement_id = {files_alias}.engagement_id
              AND superseded_active.file_id = {files_alias}.id
              AND superseded_active.repo_generation = active_repo.active_generation
              AND superseded_active.source_superseded_at IS NULL
              AND superseded_active.status IN ('pending', 'processing')
              AND superseded_active.id != (
                  SELECT MAX(latest_attempt.id)
                  FROM code_analysis_queue AS latest_attempt
                  WHERE latest_attempt.engagement_id = {files_alias}.engagement_id
                    AND latest_attempt.file_id = {files_alias}.id
                    AND latest_attempt.repo_generation = active_repo.active_generation
                    AND latest_attempt.source_superseded_at IS NULL
              )
        )
    """


# Receipts recorded before receipts were bound to the structural index. Indexing
# binds the ones that name exactly one callable (``legacy_bound``) and marks the
# rest ``legacy_ambiguous`` / ``legacy_missing``; none of these is current.
_UNBOUND_LEGACY_RECEIPT = "legacy_unbound"
_UNMATCHED_LEGACY_RECEIPTS = ("legacy_ambiguous", "legacy_missing")


def _current_result_receipt_sql(
    result_alias: str,
    queue_alias: str,
    files_alias: str,
    repos_alias: str,
    *,
    allow_processing: bool,
    bound_receipts_only: bool = True,
) -> str:
    binding_clause = f"""
        AND {result_alias}.receipt_binding_status NOT IN (
            'legacy_ambiguous', 'legacy_missing', 'legacy_unbound'
        )""" if bound_receipts_only else ""
    if allow_processing:
        status_clause = (
            f"({queue_alias}.status = 'processing' OR "
            f"({queue_alias}.status = 'done' "
            f"AND {queue_alias}.disposition = {result_alias}.disposition))"
        )
    else:
        status_clause = (
            f"{queue_alias}.status = 'done' "
            f"AND {queue_alias}.disposition = {result_alias}.disposition"
        )
    return f"""
        {result_alias}.superseded_at IS NULL
        AND {result_alias}.source_superseded_at IS NULL
        AND ({_result_not_replaced_sql(result_alias)}){binding_clause}
        AND {result_alias}.engagement_id = {queue_alias}.engagement_id
        AND {result_alias}.queue_item_id = {queue_alias}.id
        AND {result_alias}.file_id = {queue_alias}.file_id
        AND ({_attempt_owned_result_sql(
            queue_alias, result_alias, match_author=False
        )})
        AND {result_alias}.repo_generation = {queue_alias}.repo_generation
        AND {queue_alias}.source_superseded_at IS NULL
        AND {queue_alias}.file_id = {files_alias}.id
        AND {queue_alias}.engagement_id = {files_alias}.engagement_id
        AND {files_alias}.repo_id = {repos_alias}.id
        AND {files_alias}.engagement_id = {repos_alias}.engagement_id
        AND {repos_alias}.active_generation > 0
        AND {result_alias}.repo_generation = {repos_alias}.active_generation
        AND ({_latest_current_queue_attempt_sql(queue_alias, repos_alias)})
        AND ({_no_superseded_active_attempt_sql(queue_alias, repos_alias)})
        AND ({status_clause})
    """


def _analysis_repo_sql(repos_alias: str) -> str:
    """Restrict an already-joined ``code_repos`` alias to obligation-owning repos."""
    return f"{repos_alias}.repo_role = '{ANALYSIS_REPO_ROLE}'"


def _analysis_repo_files_sql(files_alias: str) -> str:
    """Restrict a ``code_files`` alias to files that carry review obligations.

    For queries that never join ``code_repos`` and would otherwise have to grow
    one just to read the role.
    """
    return (
        f"{files_alias}.repo_id IN ("
        "SELECT id FROM code_repos"
        f" WHERE engagement_id = {files_alias}.engagement_id"
        f" AND {_analysis_repo_sql('code_repos')})"
    )


# Registered on the connection that runs a glob-scoped query. fnmatchcase is the
# dialect queue submission matches globs with, so a glob scopes listing and
# claims exactly as it selects files to queue.
PATH_GLOB_SQL_FUNCTION = "vigil_path_glob"


def _path_glob_matches(path: Any, pattern: Any) -> int:
    if path is None or pattern is None:
        return 0
    return int(fnmatchcase(str(path), str(pattern)))


def register_path_scope_functions(connection) -> None:
    """Make ``_file_path_scope_sql``'s glob predicate callable on ``connection``."""
    connection.create_function(
        PATH_GLOB_SQL_FUNCTION, 2, _path_glob_matches, deterministic=True
    )


def _path_scope_values(values: Any, *, field_name: str) -> list[str]:
    if values is None:
        return []
    normalized: list[str] = []
    for value in values:
        text = str(value)
        if not text.strip() or text.startswith("/"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"{field_name} values must be non-empty repository-relative "
                    f"paths; got {value!r}"
                ),
            )
        normalized.append(text)
    return sorted(set(normalized))


def _file_path_scope_sql(
    files_alias: str,
    prefix: Any = None,
    glob: Any = None,
) -> tuple[str, list[Any]]:
    """Scope a ``code_files`` alias to a source subtree, or ``("", [])`` when unscoped.

    The single owner of path scoping for queue listing, claims and per-directory
    coverage. A prefix matches whole path segments (``src/auth`` covers
    ``src/auth`` and ``src/auth/...`` but never ``src/auth_extra``) and compares
    bytes exactly, which SQLite ``LIKE`` cannot: it folds ASCII case. A glob is
    the case-sensitive fnmatch dialect queue submission uses. Repeated values of
    one kind are alternatives; prefixes and globs must both match. The caller
    registers ``register_path_scope_functions`` before running a glob scope.
    """
    prefixes = [
        value.rstrip("/")
        for value in _path_scope_values(prefix, field_name="path_prefix")
    ]
    globs = _path_scope_values(glob, field_name="path_glob")
    clauses: list[str] = []
    params: list[Any] = []
    if prefixes:
        alternatives: list[str] = []
        for value in prefixes:
            alternatives.append(
                f"({files_alias}.file_path = ?"
                f" OR substr({files_alias}.file_path, 1, ?) = ?)"
            )
            params.extend([value, len(value) + 1, f"{value}/"])
        clauses.append(f"({' OR '.join(alternatives)})")
    if globs:
        clauses.append(
            "("
            + " OR ".join(
                f"{PATH_GLOB_SQL_FUNCTION}({files_alias}.file_path, ?) = 1"
                for _ in globs
            )
            + ")"
        )
        params.extend(globs)
    return " AND ".join(clauses), params


def accounted_skip_row_sql(queue_alias: str) -> str:
    """A done attempt that accounted for its file with a structured skip.

    It explains an exclusion and proves no source review; all-file accounting
    and `code-carry` count it terminal, semantic review never does.
    """
    return f"""(
            {queue_alias}.status = 'done'
            AND {queue_alias}.disposition = 'skipped'
            AND trim({queue_alias}.skip_reason) != ''
        )"""


def _current_terminal_review_exists_sql(
    *, allow_accounted_skip: bool, carried_only: bool = False
) -> str:
    accounted_skip = (
        f"\n        OR {accounted_skip_row_sql('completed_review')}\n"
        if allow_accounted_skip else ""
    )
    successful_review = _successful_terminal_review_row_sql("completed_review")
    carried = (
        "\n              AND completed_review.carried_from_generation IS NOT NULL"
        if carried_only
        else ""
    )
    return f"""
        EXISTS (
            SELECT 1
            FROM code_analysis_queue AS completed_review
            JOIN code_repos AS completed_review_repo
              ON completed_review_repo.id = files.repo_id
             AND completed_review_repo.engagement_id = files.engagement_id
            WHERE completed_review.engagement_id = files.engagement_id
              AND completed_review.file_id = files.id
              AND completed_review.status = 'done'{carried}
              AND completed_review.repo_generation = completed_review_repo.active_generation
              AND completed_review.source_superseded_at IS NULL
              AND ({_latest_current_queue_attempt_sql(
                  "completed_review", "completed_review_repo", files_alias="files"
              )})
              AND ({_no_superseded_active_attempt_sql(
                  "completed_review", "completed_review_repo"
              )})
              AND ({_valid_claimed_terminal_attempt_sql("completed_review")})
              AND (
                  ({successful_review})
                  {accounted_skip}
              )
        )
    """


# Semantic review is intentionally stricter than all-file accounting: a
# structured skip explains exclusion, but cannot prove a high-risk or degraded
# file received source review.
_CURRENT_SUCCESSFUL_REVIEW_EXISTS_SQL = _current_terminal_review_exists_sql(
    allow_accounted_skip=False
)
_CURRENT_ACCOUNTED_FILE_EXISTS_SQL = _current_terminal_review_exists_sql(
    allow_accounted_skip=True
)
# The analyzed files whose current successful review is a `generation-carry`
# attempt: counted inside every `analyzed` total and named beside it as
# `analyzed_carried`, so carried coverage is never read as reviewed-now.
_CURRENT_CARRIED_REVIEW_EXISTS_SQL = _current_terminal_review_exists_sql(
    allow_accounted_skip=False, carried_only=True
)


def current_attempt_carried_from_sql(files_alias: str) -> str:
    """The generation a ``files`` row's current attempt was carried from, else NULL."""
    return f"""(
            SELECT carried_attempt.carried_from_generation
            FROM code_analysis_queue AS carried_attempt
            JOIN code_repos AS carried_attempt_repo
              ON carried_attempt_repo.id = {files_alias}.repo_id
             AND carried_attempt_repo.engagement_id = {files_alias}.engagement_id
            WHERE carried_attempt.engagement_id = {files_alias}.engagement_id
              AND carried_attempt.file_id = {files_alias}.id
              AND {canonical_current_attempt_sql("carried_attempt", "carried_attempt_repo")}
        )"""


# Every bucket `_current_analysis_status_sql` can yield, in workflow order.
CURRENT_ANALYSIS_STATUSES: tuple[str, ...] = (
    "analyzed",
    "queued",
    "in_progress",
    "needs_context",
    "classified",
    "pending",
)


def _latest_attempt_in_status_exists_sql(status_clause: str) -> str:
    return f"""
        EXISTS (
            SELECT 1
            FROM code_analysis_queue AS current_queue
            JOIN code_repos AS current_queue_repo
              ON current_queue_repo.id = files.repo_id
             AND current_queue_repo.engagement_id = files.engagement_id
            WHERE current_queue.engagement_id = files.engagement_id
              AND current_queue.file_id = files.id
              AND current_queue.repo_generation = current_queue_repo.active_generation
              AND current_queue.source_superseded_at IS NULL
              AND ({_latest_current_queue_attempt_sql(
                  "current_queue", "current_queue_repo"
              )})
              AND current_queue.{status_clause}
        )
    """


def _current_analysis_status_sql() -> str:
    """One file's coverage status bucket, over a ``code_files`` alias ``files``.

    The single owner of the status split the coverage summary and the
    per-directory breakdown report, so a directory table always sums to the
    summary. Overlapping active history reads as in progress: it is work the
    queue has not settled, whatever the latest attempt says.
    """
    return f"""
        CASE
            WHEN ({_invalid_active_history_exists_sql("files")}) THEN 'in_progress'
            WHEN {_latest_attempt_in_status_exists_sql("status = 'needs_context'")}
            THEN 'needs_context'
            WHEN {_latest_attempt_in_status_exists_sql("status IN ('processing', 'error')")}
            THEN 'in_progress'
            WHEN {_latest_attempt_in_status_exists_sql("status = 'pending'")} THEN 'queued'
            WHEN ({_CURRENT_SUCCESSFUL_REVIEW_EXISTS_SQL}) THEN 'analyzed'
            WHEN files.classification != 'unclassified' THEN 'classified'
            ELSE 'pending'
        END
    """


# Every label `review_depth_label` can yield, deepest first.
REVIEW_DEPTHS: tuple[str, ...] = ("deep", "wide_only", "none")


def _review_depth_sql() -> str:
    """Per-file review passes and how deep they went, over the current generation.

    The single owner of review depth. A pass is a successful terminal review
    (`_successful_terminal_review_row_sql`) of the file's active source
    generation, whichever attempt it was: the queue keeps every closed attempt,
    so a reanalysis adds a pass instead of replacing one. A pass is deep when
    it was a reanalysis, ran under a dispatch recorded ``deep-manual``, or ran
    under a prompt packet whose ``hunt_scope`` is ``deep`` once trimmed and
    lowercased; first passes and trigger requeues are wide. The dispatch is
    the one whose ``agent_id`` holds the attempt's lease. Depth is a pointer
    for planning the next lane: it is derived only from these receipts, grants
    no coverage credit and never enters a gate.

    Selects ``file_id, review_passes, deep_passes, review_dispatches,
    signal_passes`` (passes that concluded ``finding`` or ``suspicious``) for
    files with at least one pass. Its bound parameters are the engagement id
    twice, as `review_depth_params` returns them. The deep packets
    are one bound set read once per query, so each packet's JSON is parsed once
    however many review rows ran under its dispatch.
    """
    successful_review = _successful_terminal_review_row_sql("depth_review")
    deep_pass = """
        depth_review.queue_mode = 'reanalysis'
        OR depth_dispatch.dispatch_mode = 'deep-manual'
        OR depth_dispatch.id IN (
            SELECT deep_packet.dispatch_id
            FROM assessment_dispatch_prompt_packets AS deep_packet
            WHERE deep_packet.engagement_id = ?
              AND json_valid(deep_packet.context_json)
              AND lower(trim(json_extract(deep_packet.context_json, '$.hunt_scope'))) = 'deep'
        )
    """
    return f"""
        SELECT depth_review.file_id,
               COUNT(DISTINCT depth_review.id) AS review_passes,
               COUNT(DISTINCT CASE WHEN {deep_pass} THEN depth_review.id END) AS deep_passes,
               COUNT(DISTINCT CASE
                   WHEN trim(depth_review.assigned_agent) != ''
                   THEN depth_review.assigned_agent
               END) AS review_dispatches,
               COUNT(DISTINCT CASE
                   WHEN depth_review.disposition IN ('finding', 'suspicious')
                   THEN depth_review.id
               END) AS signal_passes
        FROM code_analysis_queue AS depth_review
        JOIN code_files AS depth_files
          ON depth_files.id = depth_review.file_id
         AND depth_files.engagement_id = depth_review.engagement_id
        JOIN code_repos AS depth_repo
          ON depth_repo.id = depth_files.repo_id
         AND depth_repo.engagement_id = depth_files.engagement_id
         AND depth_repo.active_generation > 0
        LEFT JOIN assessment_dispatches AS depth_dispatch
          ON depth_dispatch.engagement_id = depth_review.engagement_id
         AND depth_dispatch.agent_id = depth_review.assigned_agent
        WHERE depth_review.engagement_id = ?
          AND depth_review.repo_generation = depth_repo.active_generation
          AND depth_review.source_superseded_at IS NULL
          AND ({successful_review})
        GROUP BY depth_review.file_id
    """


def review_depth_params(engagement_id: int) -> tuple[int, ...]:
    """The bound parameters `_review_depth_sql` takes, in its placeholder order."""
    return (engagement_id, engagement_id)


def review_depth_label(review_passes: Any, deep_passes: Any) -> str:
    """``deep`` with a deep pass, ``wide_only`` with passes but none deep, else ``none``."""
    if int(deep_passes or 0) > 0:
        return "deep"
    return "wide_only" if int(review_passes or 0) > 0 else "none"


def review_depth_projection(row: Any) -> dict[str, Any]:
    """One file's depth fields from a row joined to `_review_depth_sql`."""
    passes = int(row["review_passes"] or 0)
    deep = int(row["deep_passes"] or 0)
    return {
        "depth": review_depth_label(passes, deep),
        "passes": passes,
        "deep_passes": deep,
        "dispatches": int(row["review_dispatches"] or 0),
        "signal_passes": int(row["signal_passes"] or 0),
    }


# A degraded, unsupported or truncated structural reading left the index
# unable to vouch for a ``files`` row.
_STRUCTURAL_INDEX_UNVOUCHED_SQL = """
    (
        files.structural_analysis_status IN ('degraded', 'unsupported')
        OR files.structural_artifact_truncated = 1
    )
"""


def _structural_debt_sql() -> str:
    """True for a ``files`` row that is unreviewed structural-analysis debt.

    Only a successful source review clears a file the index cannot vouch for.
    Readiness blocks on these rows and the per-directory breakdown counts them
    through this one predicate.
    """
    return f"""
        (
            {_STRUCTURAL_INDEX_UNVOUCHED_SQL}
            AND NOT ({_CURRENT_SUCCESSFUL_REVIEW_EXISTS_SQL})
        )
    """


def _reviewed_structural_debt_sql() -> str:
    """True for a ``files`` row reviewed while the index could not vouch for it.

    The complement of `_structural_debt_sql` among unvouched files: the review
    counts, and coverage names these files so a review over a degraded,
    unsupported or truncated index never reads as a fully indexed one.
    """
    return f"""
        (
            {_STRUCTURAL_INDEX_UNVOUCHED_SQL}
            AND ({_CURRENT_SUCCESSFUL_REVIEW_EXISTS_SQL})
        )
    """


# `code/files?structural_debt=<value>` pages exactly the files each predicate holds.
STRUCTURAL_DEBT_FILE_FILTERS = {
    "unreviewed": _structural_debt_sql,
    "reviewed": _reviewed_structural_debt_sql,
}


def _open_lead_beside_finding_sql(queue_alias: str, result_alias: str) -> str:
    """Whether suspicious receipt ``result_alias`` is an open lead on finding row ``queue_alias``.

    A `finding` close leaves each suspicious receipt of the attempt awaiting a
    verdict until something answers it: a later successful review of the file,
    or a correction that replaces the receipt. So the receipt counts while it
    is evidenced, owned by the attempt, and unreplaced.
    """
    return f"""
        {queue_alias}.disposition = 'finding'
        AND {result_alias}.disposition = 'suspicious'
        AND {result_alias}.engagement_id = {queue_alias}.engagement_id
        AND {result_alias}.queue_item_id = {queue_alias}.id
        AND {result_alias}.file_id = {queue_alias}.file_id
        AND {result_alias}.repo_generation = {queue_alias}.repo_generation
        AND ({_valid_claimed_result_receipt_sql(queue_alias, result_alias)})
        AND (trim({result_alias}.evidence) != '' OR trim({result_alias}.evidence_ref) != '')
        AND ({_result_not_replaced_sql(result_alias)})
    """


def _suspicious_awaiting_verdict_sql(*, file_scoped: bool = False) -> str:
    """Attempts whose file still awaits a verdict on a suspicious review.

    The single owner of "suspicious, awaiting a verdict": per file of an
    analysis repository, the latest successful terminal review of the current
    generation concluded ``suspicious``, or concluded ``finding`` while holding
    an unreplaced suspicious receipt beside the finding
    (`_open_lead_beside_finding_sql`). A queued, running, or failed re-review
    does not resolve it; only a later successful review does, or, for a lead
    beside a finding, a correction that replaces it. The readiness obligation
    counts these attempts and the operator results page lists the receipts
    behind them. Selects ``repo_id, file_id, attempt_id`` and takes the
    engagement id; ``file_scoped`` also takes a JSON array of file ids and
    reads only those files' attempts, which is the same answer for them because
    the window ranks attempts per file.
    """
    file_clause = (
        "AND semantic_attempt.file_id IN (SELECT value FROM json_each(?))"
        if file_scoped
        else ""
    )
    semantic_review = _successful_terminal_review_row_sql(
        "semantic_attempt",
        include_superseded_results=True,
    )
    return f"""
        SELECT repo_id, file_id, attempt_id
        FROM (
            SELECT files.repo_id,
                   semantic_attempt.file_id,
                   semantic_attempt.id AS attempt_id,
                   CASE
                       WHEN semantic_attempt.disposition = 'suspicious' THEN 1
                       WHEN EXISTS (
                           SELECT 1 FROM code_analysis_results AS open_lead
                           WHERE {_open_lead_beside_finding_sql("semantic_attempt", "open_lead")}
                       ) THEN 1
                       ELSE 0
                   END AS awaits_verdict,
                   ROW_NUMBER() OVER (
                       PARTITION BY semantic_attempt.file_id
                       ORDER BY semantic_attempt.id DESC
                   ) AS semantic_rank
            FROM code_analysis_queue AS semantic_attempt
            JOIN code_files AS files
              ON files.id = semantic_attempt.file_id
             AND files.engagement_id = semantic_attempt.engagement_id
            JOIN code_repos AS semantic_repo
              ON semantic_repo.id = files.repo_id
             AND semantic_repo.engagement_id = files.engagement_id
             AND semantic_repo.active_generation > 0
             AND {_analysis_repo_sql("semantic_repo")}
            WHERE semantic_attempt.engagement_id = ?
              {file_clause}
              AND semantic_attempt.repo_generation = semantic_repo.active_generation
              AND semantic_attempt.source_superseded_at IS NULL
              AND ({semantic_review})
        )
        WHERE semantic_rank = 1 AND awaits_verdict = 1
    """


def _current_suspicious_analysis_counts(
    connection,
    engagement_id: int,
) -> dict[int, int]:
    rows = connection.execute(
        f"""
        SELECT repo_id, COUNT(*) AS suspicious_count
        FROM ({_suspicious_awaiting_verdict_sql()})
        GROUP BY repo_id
        ORDER BY repo_id
        """,
        (engagement_id,),
    ).fetchall()
    return {
        int(row["repo_id"]): int(row["suspicious_count"])
        for row in rows
    }


_TERMINAL_TRIGGER_RESOLUTION_STATUSES = frozenset(
    {
        _TRIGGER_STATUS_EXTERNAL_CONTEXT,
        _TRIGGER_STATUS_SOURCE_EQUIVALENT,
        _TRIGGER_STATUS_NOT_APPLICABLE,
        _TRIGGER_STATUS_DEPTH_SUFFICIENT,
    }
)
_TRIGGER_STATUSES = frozenset(
    {
        _TRIGGER_STATUS_PENDING,
        _TRIGGER_STATUS_QUEUED,
        _TRIGGER_STATUS_RESOLVED,
        *_TERMINAL_TRIGGER_RESOLUTION_STATUSES,
    }
)


def _has_current_successful_review(connection, engagement_id: int, file_id: int) -> bool:
    row = connection.execute(
        f"""
        SELECT 1
        FROM code_files AS files
        WHERE files.engagement_id = ? AND files.id = ?
          AND files.retired_at IS NULL
          AND ({_CURRENT_SUCCESSFUL_REVIEW_EXISTS_SQL})
        """,
        (engagement_id, file_id),
    ).fetchone()
    return row is not None


def _trigger_status_for_file(connection, engagement_id: int, file_id: int) -> str:
    trigger_rows = connection.execute(
        f"""
        SELECT triggers.status, COUNT(*) AS total
        FROM code_analysis_triggers AS triggers
        JOIN code_repos AS repos
          ON repos.id = triggers.repo_id
         AND repos.engagement_id = triggers.engagement_id
         AND repos.active_generation > 0
        WHERE triggers.engagement_id = ? AND triggers.target_file_id = ?
          AND triggers.repo_generation = repos.active_generation
          AND triggers.source_superseded_at IS NULL
          AND triggers.status NOT IN ({','.join('?' for _ in _TERMINAL_TRIGGER_RESOLUTION_STATUSES)})
        GROUP BY triggers.status
        """,
        (
            engagement_id,
            file_id,
            *_TERMINAL_TRIGGER_RESOLUTION_STATUSES,
        ),
    ).fetchall()
    trigger_counts = {str(row["status"]): int(row["total"]) for row in trigger_rows}
    if trigger_counts.get(_TRIGGER_STATUS_PENDING, 0) > 0:
        return _TRIGGER_STATUS_PENDING
    if trigger_counts.get(_TRIGGER_STATUS_QUEUED, 0) > 0:
        return _TRIGGER_STATUS_QUEUED
    if trigger_counts.get(_TRIGGER_STATUS_RESOLVED, 0) > 0:
        return _TRIGGER_STATUS_RESOLVED

    queue_row = connection.execute(
        """
        WITH current_attempts AS (
            SELECT queue.status,
                   ROW_NUMBER() OVER (ORDER BY queue.id DESC) AS attempt_rank,
                   SUM(CASE WHEN queue.status IN ('pending', 'processing')
                            THEN 1 ELSE 0 END) OVER () AS active_count
            FROM code_analysis_queue AS queue
            JOIN code_files AS files
              ON files.id = queue.file_id
             AND files.engagement_id = queue.engagement_id
            JOIN code_repos AS repos
              ON repos.id = files.repo_id
             AND repos.engagement_id = files.engagement_id
            WHERE queue.engagement_id = ? AND queue.file_id = ?
              AND queue.repo_generation = repos.active_generation
              AND queue.source_superseded_at IS NULL
        )
        SELECT status, active_count
        FROM current_attempts
        WHERE attempt_rank = 1
        """,
        (engagement_id, file_id),
    ).fetchone()
    if queue_row is not None:
        latest_status = str(queue_row["status"])
        latest_is_active = latest_status in _QUEUE_ACTIVE_STATUSES
        if int(queue_row["active_count"] or 0) > (1 if latest_is_active else 0):
            return _TRIGGER_STATUS_QUEUED
    else:
        latest_status = ""
    if latest_status in {"pending", "processing", "needs_context"}:
        return _TRIGGER_STATUS_QUEUED
    if _has_current_successful_review(connection, engagement_id, file_id):
        return _TRIGGER_STATUS_RESOLVED
    return _TRIGGER_STATUS_PENDING


def _queue_row_carries_trigger(queue_triggers_json: Any, trigger_id: int) -> bool:
    return any(
        isinstance(entry, dict)
        and type(entry.get("trigger_id")) is int
        and int(entry["trigger_id"]) == trigger_id
        and entry.get("source") == "code_analysis_trigger"
        for entry in _json_decode(queue_triggers_json, [])
    )


# A trigger row written before its creation time carried sub-second precision
# holds a whole-second CURRENT_TIMESTAMP; it may have been raised anywhere in
# that second, so a lease counts as later only from the next second on.
_TRIGGER_CREATED_AT_BOUND_SQL = (
    "julianday(triggers.created_at, CASE WHEN instr(triggers.created_at, 'T') = 0 "
    "THEN '+1 second' ELSE '+0 seconds' END)"
)


# The queue statuses of an attempt still under way: a trigger bound to one is
# `queued` (`_bound_trigger_status`).
_TRIGGER_HOLDING_QUEUE_STATUSES = frozenset({"pending", "processing", "needs_context"})


def trigger_review_basis(
    connection, engagement_id: int, trigger_id: int, queue_item_id: int
) -> Literal["carried", "covered", "at_floor"] | None:
    """How attempt *queue_item_id* on the trigger's target addressed the trigger.

    ``carried``: its queue row carried the trigger (the packet put the
    hypothesis in front of the reviewer; a trigger entry is only ever written
    onto an unleased row, so that lease was claimed after the trigger existed).
    ``covered``: its lease was claimed after the trigger was raised AND its
    coverage scores the trigger's vuln_class -- that exact class, no broader
    family -- with effort above zero and not `not_applicable`. ``None``: a
    review that never scored the class, marked it not applicable, or was
    already under way when the hypothesis was raised did not test it.

    A `depth_floor` trigger owes depth, not attention, so only depth answers
    it: ``at_floor`` when the attempt's merged effort for the family reaches
    the floor of the file's tier (`EFFORT_THRESHOLDS`; real effort on a tier
    with none) or marks it not applicable, which is the rule
    `_record_depth_floor_triggers` raises and resolves the trigger by. Being
    carried holds it only while that attempt is still under way; a carried
    pass that closes short, and a review that scored the family below the
    floor whenever it was claimed, leave it owed.
    """
    row = connection.execute(
        f"""
        SELECT triggers.vuln_class, triggers.origin, queue.id AS queue_item_id,
               queue.status AS queue_status, files.classification,
               queue.cross_file_triggers_json, queue.cwe_coverage_json,
               CASE WHEN julianday(queue.consumed_at) > {_TRIGGER_CREATED_AT_BOUND_SQL}
                    THEN 1 ELSE 0 END AS claimed_after_trigger
        FROM code_analysis_triggers AS triggers
        JOIN code_analysis_queue AS queue
          ON queue.engagement_id = triggers.engagement_id
         AND queue.id = ?
        JOIN code_files AS files
          ON files.id = queue.file_id
         AND files.engagement_id = queue.engagement_id
        WHERE triggers.engagement_id = ? AND triggers.id = ?
          AND (triggers.target_file_id IS NULL OR triggers.target_file_id = queue.file_id)
        """,
        (queue_item_id, engagement_id, trigger_id),
    ).fetchone()
    if row is None:
        return None
    carried = _queue_row_carries_trigger(row["cross_file_triggers_json"], trigger_id)
    depth_floor = str(row["origin"]) == TRIGGER_ORIGIN_DEPTH_FLOOR
    if carried and not (
        depth_floor and str(row["queue_status"]) not in _TRIGGER_HOLDING_QUEUE_STATUSES
    ):
        return "carried"
    if not depth_floor and not bool(row["claimed_after_trigger"]):
        return None
    vuln_class = str(row["vuln_class"])
    efforts: dict[int, dict[str, float]] = {queue_item_id: {}}
    not_applicable: dict[int, set[str]] = {queue_item_id: set()}
    closeout_only: dict[int, set[str]] = {}
    coverage_lists = [_json_decode(row["cwe_coverage_json"], [])]
    coverage_lists.extend(
        _json_decode(result["cwe_coverage_json"], [])
        for result in connection.execute(
            """
            SELECT cwe_coverage_json
            FROM code_analysis_results
            WHERE engagement_id = ? AND queue_item_id = ? AND superseded_at IS NULL
            """,
            (engagement_id, queue_item_id),
        ).fetchall()
    )
    # The attempt's closeout is the first list; its not-applicable families are
    # answered whatever a receipt scored (`_merge_file_effort_entry`).
    closeout_not_applicable = _closeout_not_applicable_families(coverage_lists[0])
    for coverage in coverage_lists:
        for entry in coverage if isinstance(coverage, list) else []:
            if isinstance(entry, dict) and entry.get("family") == vuln_class:
                _merge_file_effort_entry(
                    efforts, not_applicable, closeout_only, queue_item_id, entry,
                    closeout_not_applicable=closeout_not_applicable,
                )
    answered_not_applicable = vuln_class in not_applicable[queue_item_id]
    effort = efforts[queue_item_id].get(vuln_class, 0.0)
    if depth_floor:
        floor = EFFORT_THRESHOLDS.get(str(row["classification"]), 0)
        if answered_not_applicable or (effort > 0 and effort >= floor):
            return "at_floor"
        return None
    if not answered_not_applicable and effort > 0:
        return "covered"
    return None


def _only_trigger_attempts_follow_sql(queue_alias: str, repos_alias: str) -> str:
    """Every later current attempt on the file is a `trigger` requeue, and no
    earlier one is still active.

    A trigger requeue adds depth on a file for the triggers it carries; it
    leaves the verdict of the review before it standing. A reanalysis or a
    metadata-refresh review replaces that verdict instead, so either one after
    the attempt ends what the attempt resolved (a reanalysis carries those
    resolutions to itself, `_carry_trigger_bindings_forward`).
    """
    return f"""
        NOT EXISTS (
            SELECT 1
            FROM code_analysis_queue AS later_attempt
            WHERE later_attempt.engagement_id = {queue_alias}.engagement_id
              AND later_attempt.file_id = {queue_alias}.file_id
              AND later_attempt.repo_generation = {repos_alias}.active_generation
              AND later_attempt.source_superseded_at IS NULL
              AND later_attempt.id > {queue_alias}.id
              AND later_attempt.queue_mode != 'trigger'
        )
        AND NOT EXISTS (
            SELECT 1
            FROM code_analysis_queue AS earlier_active
            WHERE earlier_active.engagement_id = {queue_alias}.engagement_id
              AND earlier_active.file_id = {queue_alias}.file_id
              AND earlier_active.repo_generation = {repos_alias}.active_generation
              AND earlier_active.source_superseded_at IS NULL
              AND earlier_active.id < {queue_alias}.id
              AND earlier_active.status IN ('pending', 'processing')
        )
    """


def _bound_trigger_status(
    connection,
    engagement_id: int,
    trigger_id: int,
    file_id: int,
    queue_item_id: int | None,
) -> tuple[str, bool]:
    """The status a trigger bound to *queue_item_id* holds, and whether to unbind it.

    The binding is in force while its attempt is the file's latest current
    attempt, or while it is a successful review that addressed the trigger and
    only trigger requeues followed it: a sibling trigger's new attempt does not
    reopen what the review before it resolved.
    """
    if queue_item_id is None:
        return _TRIGGER_STATUS_PENDING, False
    successful_review = _successful_terminal_review_row_sql("queue")
    row = connection.execute(
        f"""
        SELECT queue.status,
               CASE WHEN ({successful_review}) THEN 1 ELSE 0 END AS successful_review
        FROM code_analysis_queue AS queue
        JOIN code_files AS files
          ON files.id = queue.file_id
         AND files.engagement_id = queue.engagement_id
        JOIN code_repos AS repos
          ON repos.id = files.repo_id
         AND repos.engagement_id = files.engagement_id
         AND repos.active_generation > 0
        WHERE queue.engagement_id = ? AND queue.id = ? AND queue.file_id = ?
          AND queue.repo_generation = repos.active_generation
          AND queue.source_superseded_at IS NULL
          AND (
              (
                  ({_latest_current_queue_attempt_sql("queue", "repos")})
                  AND ({_no_superseded_active_attempt_sql("queue", "repos")})
              )
              OR (
                  ({successful_review})
                  AND ({_only_trigger_attempts_follow_sql("queue", "repos")})
              )
          )
        """,
        (engagement_id, queue_item_id, file_id),
    ).fetchone()
    if row is None:
        return _TRIGGER_STATUS_PENDING, True
    if trigger_review_basis(connection, engagement_id, trigger_id, queue_item_id) is None:
        return _TRIGGER_STATUS_PENDING, True
    if str(row["status"]) in _TRIGGER_HOLDING_QUEUE_STATUSES:
        return _TRIGGER_STATUS_QUEUED, False
    if bool(row["successful_review"]):
        return _TRIGGER_STATUS_RESOLVED, False
    return _TRIGGER_STATUS_PENDING, False


def _sync_trigger_status_for_file(connection, engagement_id: int, file_id: int) -> None:
    file_row = _get_file_rows(connection, engagement_id, {file_id})[file_id]
    terminal_placeholders = ",".join("?" for _ in _TERMINAL_TRIGGER_RESOLUTION_STATUSES)
    trigger_rows = connection.execute(
        f"""
        SELECT id, resolved_queue_item_id
        FROM code_analysis_triggers
        WHERE engagement_id = ?
          AND source_superseded_at IS NULL
          AND repo_generation = (
              SELECT active_generation
              FROM code_repos
              WHERE id = code_analysis_triggers.repo_id
                AND engagement_id = code_analysis_triggers.engagement_id
                AND active_generation > 0
          )
          AND status NOT IN ({terminal_placeholders})
          AND (
              target_file_id = ?
              OR (
                  target_file_id IS NULL
                  AND target_file_path = ?
                  AND source_file_id IN (
                      SELECT id
                      FROM code_files
                      WHERE engagement_id = ? AND repo_id = ?
                  )
              )
          )
        """,
        (
            engagement_id,
            *_TERMINAL_TRIGGER_RESOLUTION_STATUSES,
            file_id,
            str(file_row["file_path"]),
            engagement_id,
            int(file_row["repo_id"]),
        ),
    ).fetchall()
    for trigger_row in trigger_rows:
        next_status, clear_invalid_binding = _bound_trigger_status(
            connection,
            engagement_id,
            int(trigger_row["id"]),
            file_id,
            int(trigger_row["resolved_queue_item_id"])
            if trigger_row["resolved_queue_item_id"] is not None
            else None,
        )
        connection.execute(
            """
            UPDATE code_analysis_triggers
            SET target_file_id = ?, status = ?,
                resolved_queue_item_id = CASE
                    WHEN ? THEN NULL ELSE resolved_queue_item_id END,
                updated_at = CURRENT_TIMESTAMP
            WHERE engagement_id = ? AND id = ?
            """,
            (
                file_id,
                next_status,
                1 if clear_invalid_binding else 0,
                engagement_id,
                int(trigger_row["id"]),
            ),
        )


# =========================================================================
# Operator UI read projections
# =========================================================================


def structural_index_state(repo: dict[str, Any]) -> dict[str, Any]:
    """Explain whether a repository's structural index is bound to its snapshot.

    The single owner of the stale-index rule: ``current`` is what the readiness
    gate (``structural_index_stale``) and source-bound proof prerequisites
    check; ``reasons`` names which conditions failed so an operator can tell
    a re-index from a rebuild.
    """
    active_generation = int(repo.get("active_generation", 0) or 0)
    generation = repo.get("structural_index_generation")
    if generation is None:
        return {
            "current": False,
            "reasons": [
                {
                    "code": "never_indexed",
                    "message": "No code index has been built for this repository snapshot.",
                }
            ],
        }
    reasons: list[dict[str, str]] = []
    if int(generation) != active_generation:
        reasons.append(
            {
                "code": "snapshot_mismatch",
                "message": (
                    f"The code index was built for snapshot {int(generation)}; "
                    f"the current snapshot is {active_generation}."
                ),
            }
        )
    schema = str(repo.get("structural_index_schema") or "")
    if schema != STRUCTURAL_INDEX_SCHEMA:
        reasons.append(
            {
                "code": "format_outdated",
                "message": (
                    f"The code index uses format {schema or 'unknown'}; "
                    f"the current format is {STRUCTURAL_INDEX_SCHEMA}."
                ),
            }
        )
    if not repo.get("structural_index_manifest_path"):
        reasons.append(
            {
                "code": "manifest_missing",
                "message": "The code index manifest location is not recorded.",
            }
        )
    return {"current": not reasons, "reasons": reasons}


def code_track_enabled(engagement: Any, *, has_repositories: bool) -> bool:
    """Whether code review applies to the engagement at all.

    True when the engagement's durable track state enables the code track
    (``engagement_tracks`` owns that rule, including older type-only scopes)
    or a repository snapshot exists. Readiness reports it so a web or incident
    engagement is not shown code blockers as owed work.
    """
    return has_repositories or has_track(Path(engagement.engagement_root), "code")


_FINISHED_NOT_REVIEWED_MESSAGES: dict[str, str] = {
    "legacy_receipts": (
        "{count} finished review(s) only have receipts recorded before receipts were "
        "tied to the code index, so those files do not count as reviewed. Rebuilding "
        "the code index binds the receipts that name a single indexed function."
    ),
    "legacy_unmatched_receipts": (
        "{count} finished review(s) only have receipts recorded before receipts were "
        "tied to the code index that could not be matched to one indexed function; "
        "re-review those files."
    ),
    "skipped": (
        "{count} finished job(s) recorded a skip; a skip with a reason accounts for "
        "the file but is not a review."
    ),
    "carried_finding_not_current": (
        "{count} carried review(s) concluded `finding` on a finding still bound to an "
        "earlier source generation, so those files do not count as reviewed until the "
        "finding is rebound to the active generation (`vigil assess finding rebind`) "
        "or re-verified."
    ),
    "receipt_requirements": (
        "{count} finished review(s) lack what a counted review needs: a current "
        "receipt bound to the reviewed source with evidence, CWE coverage, and notes "
        "for a clean result."
    ),
}


def _identical_content_repos(connection, engagement_id: int) -> dict[int, list[dict[str, Any]]]:
    """For each active analysis repository, the other active analysis repositories
    holding the same file hashes.

    A byte-identical copy ingested under a new repo key as analysis owes the
    whole review again, so readers name the copies. A reference copy owes
    nothing (that is the remedy readers name), so it is never listed. Content is
    the multiset of admitted file hashes: paths are ignored, so a copy ingested
    from another root still matches. A repository with no admitted file matches
    nothing.
    """
    contents: dict[int, list[str]] = {}
    identities: dict[int, dict[str, Any]] = {}
    for row in connection.execute(
        """
        SELECT repos.id AS repo_id, repos.repo_key, repos.repo_role, files.file_hash
        FROM code_files AS files
        JOIN code_repos AS repos
          ON repos.id = files.repo_id AND repos.engagement_id = files.engagement_id
        WHERE files.engagement_id = ? AND repos.active_generation > 0
          AND files.retired_at IS NULL
        ORDER BY repos.id, files.file_hash
        """,
        (engagement_id,),
    ).fetchall():
        if str(row["repo_role"] or ANALYSIS_REPO_ROLE) != ANALYSIS_REPO_ROLE:
            continue
        repo = int(row["repo_id"])
        contents.setdefault(repo, []).append(str(row["file_hash"]))
        identities.setdefault(repo, {
            "repo_id": repo,
            "repo_key": str(row["repo_key"]),
            "repo_role": str(row["repo_role"] or ANALYSIS_REPO_ROLE),
        })
    groups: dict[tuple[str, ...], list[int]] = {}
    for repo, hashes in contents.items():
        groups.setdefault(tuple(hashes), []).append(repo)
    return {
        repo: [identities[other] for other in members if other != repo]
        for members in groups.values()
        if len(members) > 1
        for repo in members
    }


def repo_review_progress(
    connection, engagement_id: int, *, repo_id: int | None = None
) -> list[dict[str, Any]]:
    """Admitted, queued, finished, and reviewed file counts per active repository.

    "Reviewed" is the readiness/coverage definition (a current successful
    terminal review); "finished" is the queue's done lane and ``queue_lanes``
    every lane (``_queue_lane_sql``, what ``analysis-queue/stats`` counts), so
    ``queued_files`` below ``admitted_files`` is a repository nobody queued and
    ``finished_files`` of zero one nobody hunted. ``identical_content_repos``
    names every other active analysis repository with the same file hashes
    (`_identical_content_repos`). ``finished_not_reviewed`` says
    why a finished file does not count, so the gap between the two is explained.
    Reference repositories are listed with their role so a caller never
    presents them as owed work; they have no lanes. *repo_id* keeps one row.
    """
    repo_filter = "" if repo_id is None else " AND repos.id = ?"
    repo_params: tuple[int, ...] = () if repo_id is None else (repo_id,)
    rows = connection.execute(
        f"""
        SELECT repos.id AS repo_id, repos.repo_role, repos.repo_key, repos.name,
               COUNT(files.id) AS admitted_files,
               COALESCE(SUM(
                   CASE WHEN files.id IS NOT NULL
                         AND ({_CURRENT_SUCCESSFUL_REVIEW_EXISTS_SQL})
                   THEN 1 ELSE 0 END
               ), 0) AS reviewed_files,
               COALESCE(SUM(
                   CASE WHEN files.id IS NOT NULL
                         AND ({_CURRENT_CARRIED_REVIEW_EXISTS_SQL})
                   THEN 1 ELSE 0 END
               ), 0) AS analyzed_carried
        FROM code_repos AS repos
        LEFT JOIN code_files AS files
          ON files.repo_id = repos.id
         AND files.engagement_id = repos.engagement_id
         AND files.retired_at IS NULL
        WHERE repos.engagement_id = ? AND repos.active_generation > 0{repo_filter}
        GROUP BY repos.id
        ORDER BY repos.id
        """,
        (engagement_id, *repo_params),
    ).fetchall()
    lanes: dict[int, dict[str, int]] = {}
    for row in connection.execute(
        f"""
        SELECT lanes.repo_id, lanes.lane, COUNT(*) AS total
        FROM ({_queue_lane_sql()}) AS lanes
        JOIN code_files AS files ON files.id = lanes.file_id
        WHERE files.retired_at IS NULL
        GROUP BY lanes.repo_id, lanes.lane
        ORDER BY lanes.repo_id, lanes.lane
        """,
        (engagement_id,),
    ).fetchall():
        lanes.setdefault(int(row["repo_id"]), {})[str(row["lane"])] = int(row["total"])
    identical = _identical_content_repos(connection, engagement_id)
    live_receipt = (
        "receipt.engagement_id = attempt.engagement_id"
        " AND receipt.queue_item_id = attempt.id"
        " AND receipt.file_id = attempt.file_id"
        " AND receipt.superseded_at IS NULL"
        f" AND ({_result_not_replaced_sql('receipt')})"
    )
    finished: dict[int, int] = {}
    reasons: dict[int, dict[str, int]] = {}
    for row in connection.execute(
        f"""
        SELECT repo_id, reviewed, disposition, carried, receipts, unbound, unmatched,
               COUNT(*) AS total
        FROM (
            SELECT lanes.repo_id,
                   ({_CURRENT_SUCCESSFUL_REVIEW_EXISTS_SQL}) AS reviewed,
                   attempt.disposition,
                   attempt.carried_from_generation IS NOT NULL AS carried,
                   (SELECT COUNT(*) FROM code_analysis_results AS receipt
                     WHERE {live_receipt}) AS receipts,
                   (SELECT COUNT(*) FROM code_analysis_results AS receipt
                     WHERE {live_receipt} AND receipt.receipt_binding_status = ?) AS unbound,
                   (SELECT COUNT(*) FROM code_analysis_results AS receipt
                     WHERE {live_receipt} AND receipt.receipt_binding_status IN (?, ?)) AS unmatched
            FROM ({_queue_lane_sql()}) AS lanes
            JOIN code_analysis_queue AS attempt ON attempt.id = lanes.attempt_id
            JOIN code_files AS files
              ON files.id = lanes.file_id
             AND files.engagement_id = attempt.engagement_id
            WHERE lanes.lane = 'done' AND files.retired_at IS NULL
        )
        GROUP BY repo_id, reviewed, disposition, carried, receipts, unbound, unmatched
        """,
        (_UNBOUND_LEGACY_RECEIPT, *_UNMATCHED_LEGACY_RECEIPTS, engagement_id),
    ).fetchall():
        repo_id, total = int(row["repo_id"]), int(row["total"])
        finished[repo_id] = finished.get(repo_id, 0) + total
        if row["reviewed"]:
            continue
        receipts, unbound, unmatched = int(row["receipts"]), int(row["unbound"]), int(row["unmatched"])
        if row["disposition"] == "skipped":
            code = "skipped"
        elif row["carried"] and row["disposition"] == "finding":
            code = "carried_finding_not_current"
        elif receipts and unbound + unmatched == receipts:
            code = "legacy_unmatched_receipts" if unmatched else "legacy_receipts"
        else:
            code = "receipt_requirements"
        repo_reasons = reasons.setdefault(repo_id, {})
        repo_reasons[code] = repo_reasons.get(code, 0) + total
    return [
        {
            "repo_id": int(row["repo_id"]),
            "repo_role": str(row["repo_role"] or ANALYSIS_REPO_ROLE),
            "repo_key": str(row["repo_key"]),
            "name": str(row["name"] or ""),
            "admitted_files": int(row["admitted_files"]),
            "queued_files": sum(lanes.get(int(row["repo_id"]), {}).values()),
            "queue_lanes": lanes.get(int(row["repo_id"]), {}),
            "identical_content_repos": identical.get(int(row["repo_id"]), []),
            "reviewed_files": int(row["reviewed_files"]),
            # The reviewed files whose current review a `code-carry` copied
            # from an earlier generation (`carried_from_generation`).
            "analyzed_carried": int(row["analyzed_carried"]),
            "finished_files": finished.get(int(row["repo_id"]), 0),
            "finished_not_reviewed": [
                {
                    "code": code,
                    "count": count,
                    "message": _FINISHED_NOT_REVIEWED_MESSAGES[code].format(count=count),
                }
                for code in _FINISHED_NOT_REVIEWED_MESSAGES
                if (count := reasons.get(int(row["repo_id"]), {}).get(code, 0))
            ],
        }
        for row in rows
    ]


MAX_ANALYSIS_RESULT_PAGE = 200
DEFAULT_ANALYSIS_RESULT_PAGE = 25
# Open questions first, then settled receipts; unknown dispositions sort last.
ANALYSIS_RESULT_DISPOSITION_ORDER: tuple[str, ...] = (
    "finding",
    "suspicious",
    "needs_context",
    "clean",
    "skipped",
)
# The projection the Code view renders. The full listing keeps every column
# (and its raw ``*_json`` twin) for the assess CLI; the page drops what the
# view never shows.
_ANALYSIS_RESULT_PAGE_COLUMNS = (
    "id",
    "queue_item_id",
    "file_id",
    "agent_name",
    "producer_dispatch_id",
    "receipt_kind",
    "receipt_binding_status",
    "function_name",
    "hypothesis",
    "evidence",
    "disposition",
    "confidence",
    "finding_slug",
    "cwe_id",
    "slot_type",
    "notes",
    "superseded_at",
    "created_at",
)


def _like_sql(expression: str) -> str:
    return f"COALESCE({expression}, '') LIKE ? ESCAPE '\\'"


_ANALYSIS_RESULT_SOURCE_JOINS = """
        FROM code_analysis_results AS results
        LEFT JOIN assessment_findings AS findings
          ON findings.engagement_id = results.engagement_id
         AND findings.slug = results.finding_slug
        JOIN code_analysis_queue AS result_queue
          ON result_queue.id = results.queue_item_id
         AND result_queue.engagement_id = results.engagement_id
        JOIN code_files AS files
          ON files.id = results.file_id
         AND files.engagement_id = results.engagement_id
        JOIN code_repos AS repos
          ON repos.id = files.repo_id
         AND repos.engagement_id = files.engagement_id
         AND repos.active_generation > 0
        WHERE results.engagement_id = ?
"""


def _current_analysis_results_sql(*, bound_receipts_only: bool = True) -> str:
    # The single owner of "current analysis receipts": the operator page and
    # ``code_analysis.list_analysis_results`` (without superseded rows) both
    # select from it. Callers append ``AND`` filters after its WHERE clause.
    return f"""{_ANALYSIS_RESULT_SOURCE_JOINS}
          AND ({_current_result_receipt_sql(
              "results", "result_queue", "files", "repos",
              allow_processing=True, bound_receipts_only=bound_receipts_only,
          )})
    """


def awaiting_verdict_attempt_ids(
    connection, engagement_id: int, file_ids: Iterable[int] | None = None
) -> str:
    """The attempt ids of ``_suspicious_awaiting_verdict_sql`` as a JSON array.

    Read once per request: the window over every attempt is the expensive
    part, and a page uses the set in several queries. ``file_ids`` limits the
    window to those files, for a caller that needs only their attempts.
    """
    if file_ids is None:
        sql, params = _suspicious_awaiting_verdict_sql(), (engagement_id,)
    else:
        sql = _suspicious_awaiting_verdict_sql(file_scoped=True)
        params = (engagement_id, json.dumps(sorted({int(file_id) for file_id in file_ids})))
    return json.dumps([
        int(row[0])
        for row in connection.execute(f"SELECT attempt_id FROM ({sql})", params).fetchall()
    ])


def open_lead_receipts_by_file(
    connection, engagement_id: int, file_ids: set[int]
) -> dict[int, list[dict[str, Any]]]:
    """The suspicious receipts awaiting a verdict on each of ``file_ids``.

    The receipts `_awaiting_verdict_receipt_sql` lists for the file's latest
    successful review: what a targeted re-review of the file exists to settle,
    so every claim of the file hands them over with its anchors and evidence.
    """
    if not file_ids:
        return {}
    placeholders = ",".join("?" for _ in file_ids)
    rows = connection.execute(
        f"""
        SELECT results.file_id, results.id, results.queue_item_id, results.hypothesis,
               results.evidence, results.evidence_ref, results.cwe_id,
               results.confidence, results.callable_refs_json, results.reviewed_spans_json
        FROM code_analysis_results AS results
        JOIN code_analysis_queue AS result_queue
          ON result_queue.id = results.queue_item_id
         AND result_queue.engagement_id = results.engagement_id
        WHERE results.engagement_id = ?
          AND results.file_id IN ({placeholders})
          AND ({_awaiting_verdict_receipt_sql()})
        ORDER BY results.file_id, results.id
        """,
        (
            engagement_id,
            *sorted(file_ids),
            awaiting_verdict_attempt_ids(connection, engagement_id, file_ids),
        ),
    ).fetchall()
    by_file: dict[int, list[dict[str, Any]]] = {}
    for row in rows:
        by_file.setdefault(int(row["file_id"]), []).append({
            "id": int(row["id"]),
            "queue_item_id": int(row["queue_item_id"]),
            "hypothesis": str(row["hypothesis"] or ""),
            "evidence": str(row["evidence"] or ""),
            "evidence_ref": str(row["evidence_ref"] or ""),
            "cwe_id": str(row["cwe_id"] or ""),
            "confidence": str(row["confidence"] or ""),
            "callable_refs": _json_decode(row["callable_refs_json"], []),
            "reviewed_spans": _json_decode(row["reviewed_spans_json"], []),
        })
    return by_file


def _awaiting_verdict_results_sql() -> str:
    """Receipts behind each attempt in ``_suspicious_awaiting_verdict_sql``.

    These are the receipts that let the attempt count as a successful
    suspicious review, or the open leads beside a finding review, so every
    counted file lists at least one; they stay listed while a re-review is
    queued, running, or failed. Takes the
    engagement id, then ``awaiting_verdict_attempt_ids``.
    """
    return f"""{_ANALYSIS_RESULT_SOURCE_JOINS}
          AND ({_awaiting_verdict_receipt_sql()})
    """


def _awaiting_verdict_receipt_sql() -> str:
    """Whether receipt ``results`` (of attempt ``result_queue``) backs an
    attempt awaiting a verdict; takes ``awaiting_verdict_attempt_ids``. The
    single owner shared by the ``awaiting_verdict`` scope and the per-row
    ``awaiting_verdict`` flag."""
    return f"""
        results.disposition = 'suspicious'
        AND result_queue.id IN (SELECT value FROM json_each(?))
        AND results.file_id = result_queue.file_id
        AND results.repo_generation = result_queue.repo_generation
        AND ({_valid_claimed_result_receipt_sql("result_queue", "results")})
        AND (trim(results.evidence) != '' OR trim(results.evidence_ref) != '')
        AND (
            result_queue.disposition != 'finding'
            OR ({_open_lead_beside_finding_sql("result_queue", "results")})
        )
    """


# The operator results page scopes; the route validates against this alias.
AnalysisResultScope = Literal["current", "awaiting_verdict"]


def _analysis_result_source(engagement_id: int, scope: str, awaiting_ids: str) -> tuple[str, list[Any]]:
    if scope == "awaiting_verdict":
        return _awaiting_verdict_results_sql(), [engagement_id, awaiting_ids]
    return _current_analysis_results_sql(), [engagement_id]


@dataclass(frozen=True, slots=True)
class AnalysisResultFilters:
    """The operator page's filters; ``position`` applies the same ones."""

    scope: AnalysisResultScope = "current"
    dispositions: tuple[str, ...] = ()
    confidences: tuple[str, ...] = ()
    workflow_statuses: tuple[str, ...] = ()
    cwe: str | None = None
    agent: str | None = None
    slot: str | None = None
    file: str | None = None
    function: str | None = None
    terms: tuple[str, ...] = ()


def _json_array_sql(column: str) -> str:
    return f"CASE WHEN json_valid({column}) THEN {column} ELSE '[]' END"


def _analysis_result_clauses(filters: AnalysisResultFilters) -> list[tuple[str, str, list[Any]]]:
    """``(facet, clause, params)`` per active filter; ``facet`` is "" for the
    filters no facet counts, so a facet can ignore exactly its own filter."""
    clauses: list[tuple[str, str, list[Any]]] = []

    def add_in(facet: str, expression: str, values: tuple[str, ...]) -> None:
        wanted = [value for value in values if value]
        if wanted:
            clauses.append((facet, f"{expression} IN ({','.join('?' for _ in wanted)})", wanted))

    def add_like(expression: str, value: str | None) -> None:
        if value and value.strip():
            clauses.append(("", _like_sql(expression), [like_contains(value.strip())]))

    add_in("disposition", "results.disposition", filters.dispositions)
    add_in("confidence", "results.confidence", filters.confidences)
    add_in("workflow_status", "findings.status", filters.workflow_statuses)
    add_like("results.cwe_id", filters.cwe)
    add_like("results.agent_name", filters.agent)
    add_like("results.slot_type", filters.slot)
    add_like("files.file_path", filters.file)
    if filters.function and filters.function.strip():
        clauses.append((
            "",
            f"""EXISTS (
                SELECT 1 FROM json_each({_json_array_sql("results.callable_refs_json")}) AS ref
                WHERE {_like_sql(
                    "COALESCE(json_extract(ref.value, '$.name'), '') || ' ' || "
                    "COALESCE(json_extract(ref.value, '$.qualified_name'), '')"
                )}
            )""",
            [like_contains(filters.function.strip())],
        ))
    # Every free-text term must match one of the fields the view renders.
    corpus = " || ' ' || ".join(
        f"COALESCE({expression}, '')"
        for expression in (
            "results.receipt_kind",
            "results.receipt_binding_status",
            "files.file_path",
            "results.hypothesis",
            "results.evidence",
            "results.notes",
            "results.agent_name",
            "results.finding_slug",
            "results.cwe_id",
            "results.slot_type",
            "results.disposition",
            "results.confidence",
            "findings.status",
            "findings.verification_status",
        )
    )
    callable_text = (
        "COALESCE(json_extract(ref.value, '$.name'), '') || ' ' || "
        "COALESCE(json_extract(ref.value, '$.qualified_name'), '') || ' ' || "
        "COALESCE(json_extract(ref.value, '$.file_path'), '')"
    )
    span_text = (
        "COALESCE(json_extract(span.value, '$.file_path'), '') || ' ' || "
        "COALESCE(json_extract(span.value, '$.label'), '')"
    )
    for term in filters.terms:
        term = term.strip()
        if not term:
            continue
        clauses.append((
            "",
            f"""({_like_sql(corpus)}
                OR EXISTS (
                    SELECT 1 FROM json_each({_json_array_sql("results.callable_refs_json")}) AS ref
                    WHERE {_like_sql(callable_text)}
                )
                OR EXISTS (
                    SELECT 1 FROM json_each({_json_array_sql("results.reviewed_spans_json")}) AS span
                    WHERE {_like_sql(span_text)}
                ))""",
            [like_contains(term)] * 3,
        ))
    return clauses


def _filter_sql(clauses: list[tuple[str, str, list[Any]]], *, skip: str = "") -> tuple[str, list[Any]]:
    kept = [(clause, params) for facet, clause, params in clauses if not skip or facet != skip]
    return "".join(f"\n AND {clause}" for clause, _ in kept), [param for _, params in kept for param in params]


def _analysis_result_order_sql() -> tuple[str, list[Any]]:
    cases = " ".join(f"WHEN ? THEN {index}" for index in range(len(ANALYSIS_RESULT_DISPOSITION_ORDER)))
    return (
        f"CASE results.disposition {cases} ELSE {len(ANALYSIS_RESULT_DISPOSITION_ORDER)} END, results.id DESC",
        list(ANALYSIS_RESULT_DISPOSITION_ORDER),
    )


def _awaiting_verdict_column_sql() -> str:
    """The ``awaiting_verdict`` flag of a listed receipt; takes
    ``awaiting_verdict_attempt_ids``."""
    return f"COALESCE(({_awaiting_verdict_receipt_sql()}), 0) AS awaiting_verdict"


def _analysis_page_rows(connection, sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for row in connection.execute(sql, params).fetchall():
        item = dict(row)
        item["callable_refs"] = _json_decode(item.pop("callable_refs_json"), [])
        item["reviewed_spans"] = _json_decode(item.pop("reviewed_spans_json"), [])
        item["callable_ref_count"] = len(item["callable_refs"])
        item["awaiting_verdict"] = bool(item["awaiting_verdict"])
        items.append(item)
    return items


def _analysis_page_select_sql() -> str:
    columns = ", ".join(f"results.{column}" for column in _ANALYSIS_RESULT_PAGE_COLUMNS)
    return f"""
        SELECT {columns},
               results.callable_refs_json, results.reviewed_spans_json,
               files.repo_id, files.file_path,
               findings.status AS finding_workflow_status,
               findings.verification_status AS finding_verification_status,
               {_awaiting_verdict_column_sql()}
    """


def _unlisted_legacy_receipts(
    connection,
    engagement_id: int,
    filter_sql: str = "",
    filter_params: Sequence[Any] = (),
) -> list[dict[str, Any]]:
    """Receipts that would be current but predate receipt binding.

    ``filter_sql`` is the listing's active filters (`_filter_sql`), so the count
    explains exactly the rows that listing leaves out.
    """
    rows = connection.execute(
        f"""
        SELECT results.receipt_binding_status AS binding, COUNT(*) AS total
        {_current_analysis_results_sql(bound_receipts_only=False)}
          AND results.receipt_binding_status IN (?, ?, ?){filter_sql}
        GROUP BY results.receipt_binding_status
        """,
        (engagement_id, _UNBOUND_LEGACY_RECEIPT, *_UNMATCHED_LEGACY_RECEIPTS, *filter_params),
    ).fetchall()
    counts = {str(row["binding"]): int(row["total"]) for row in rows}
    unbound = counts.get(_UNBOUND_LEGACY_RECEIPT, 0)
    unmatched = sum(counts.get(status, 0) for status in _UNMATCHED_LEGACY_RECEIPTS)
    reasons: list[dict[str, Any]] = []
    if unbound:
        reasons.append({
            "code": "legacy_receipts",
            "count": unbound,
            "message": (
                f"{unbound} receipt(s) were recorded before receipts were tied to the code "
                "index, so they are not listed. Rebuilding the code index binds the ones "
                "that name a single indexed function."
            ),
        })
    if unmatched:
        reasons.append({
            "code": "legacy_unmatched_receipts",
            "count": unmatched,
            "message": (
                f"{unmatched} receipt(s) recorded before receipts were tied to the code index "
                "could not be matched to one indexed function, so they are not listed. "
                "Re-reviewing the file replaces them."
            ),
        })
    return reasons


def analysis_result_page(
    connection,
    engagement_id: int,
    filters: AnalysisResultFilters = AnalysisResultFilters(),
    *,
    limit: int = DEFAULT_ANALYSIS_RESULT_PAGE,
    offset: int = 0,
) -> dict[str, Any]:
    """One page of analysis receipts, with facet counts and why rows are missing.

    ``scope="current"`` lists current receipts; ``"awaiting_verdict"`` lists
    the receipts behind every file still awaiting a verdict on a suspicious
    review (the readiness obligation). Each facet counts under every other
    filter but its own. ``awaiting_verdict`` always summarises that scope;
    ``not_listed`` names receipts no scope lists and, on the current scope, the
    receipts awaiting a verdict it leaves out.
    """
    awaiting_ids = awaiting_verdict_attempt_ids(connection, engagement_id)
    source_sql, source_params = _analysis_result_source(engagement_id, filters.scope, awaiting_ids)
    clauses = _analysis_result_clauses(filters)
    filter_sql, filter_params = _filter_sql(clauses)
    counts = connection.execute(
        f"SELECT COUNT(*) AS total, COUNT(DISTINCT results.file_id) AS files {source_sql}{filter_sql}",
        (*source_params, *filter_params),
    ).fetchone()
    total = int(counts["total"])
    order_sql, order_params = _analysis_result_order_sql()
    items = _analysis_page_rows(
        connection,
        f"""
        {_analysis_page_select_sql()}
        {source_sql}{filter_sql}
        ORDER BY {order_sql}
        LIMIT ? OFFSET ?
        """,
        (awaiting_ids, *source_params, *filter_params, *order_params, limit, offset),
    )

    facets: dict[str, dict[str, int]] = {}
    for name, expression in (
        ("disposition", "results.disposition"),
        ("confidence", "results.confidence"),
        ("workflow_status", "findings.status"),
    ):
        facet_sql, facet_params = _filter_sql(clauses, skip=name)
        facets[name] = {
            str(row["value"]): int(row["total"])
            for row in connection.execute(
                f"""
                SELECT {expression} AS value, COUNT(*) AS total
                {source_sql}{facet_sql}
                  AND COALESCE({expression}, '') != ''
                GROUP BY {expression}
                ORDER BY {expression}
                """,
                (*source_params, *facet_params),
            ).fetchall()
        }
    awaiting_sql, awaiting_params = _analysis_result_source(engagement_id, "awaiting_verdict", awaiting_ids)
    awaiting = connection.execute(
        f"SELECT COUNT(DISTINCT results.file_id) AS files, COUNT(*) AS results {awaiting_sql}",
        tuple(awaiting_params),
    ).fetchone()
    not_listed = _unlisted_legacy_receipts(connection, engagement_id, filter_sql, filter_params)
    if filters.scope == "current":
        # Receipts awaiting a verdict that are not current ones: the scope that
        # lists them is named where they are left out.
        current_sql, current_params = _analysis_result_source(engagement_id, "current", awaiting_ids)
        outside = int(connection.execute(
            f"""
            SELECT COUNT(*) AS total {awaiting_sql}
              AND results.id NOT IN (SELECT results.id {current_sql}){filter_sql}
            """,
            (*awaiting_params, *current_params, *filter_params),
        ).fetchone()["total"])
        if outside:
            not_listed.append({
                "code": "awaiting_verdict_not_current",
                "count": outside,
                "message": (
                    f"{outside} result(s) awaiting a verdict are not current results (a "
                    "suspicious lead left open beside a finding, or a suspicious review "
                    "whose file is queued again), so this listing leaves them out; the "
                    "Needs attention scope (scope=awaiting_verdict) lists them."
                ),
            })
    return {
        "scope": filters.scope,
        "total": total,
        "file_total": int(counts["files"]),
        "offset": offset,
        "count": len(items),
        "has_more": offset + len(items) < total,
        "items": items,
        "facets": facets,
        "awaiting_verdict": {"files": int(awaiting["files"]), "results": int(awaiting["results"])},
        "not_listed": not_listed,
    }


def analysis_result_position(
    connection,
    engagement_id: int,
    result_id: int,
    filters: AnalysisResultFilters = AnalysisResultFilters(),
) -> dict[str, Any]:
    """Where one receipt sits in the page order under ``filters``.

    ``{index, total, previous, next}``: ``previous`` / ``next`` are page rows;
    ``index`` is null (and both neighbours null) when the receipt is not in
    the filtered results. Uses the page's exact source, filters, and order.
    """
    exists = connection.execute(
        "SELECT 1 FROM code_analysis_results WHERE id = ? AND engagement_id = ?",
        (result_id, engagement_id),
    ).fetchone()
    if exists is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="analysis result not found")
    awaiting_ids = awaiting_verdict_attempt_ids(connection, engagement_id)
    source_sql, source_params = _analysis_result_source(engagement_id, filters.scope, awaiting_ids)
    filter_sql, filter_params = _filter_sql(_analysis_result_clauses(filters))
    total = _scalar_row(
        connection, f"SELECT COUNT(*) {source_sql}{filter_sql}", (*source_params, *filter_params)
    )
    order_sql, order_params = _analysis_result_order_sql()
    ranked = connection.execute(
        f"""
        WITH ranked AS (
            SELECT results.id AS id, ROW_NUMBER() OVER (ORDER BY {order_sql}) - 1 AS position
            {source_sql}{filter_sql}
        ),
        target AS (SELECT position FROM ranked WHERE id = ?)
        SELECT ranked.id, ranked.position
        FROM ranked, target
        WHERE ranked.position BETWEEN target.position - 1 AND target.position + 1
        """,
        (*order_params, *source_params, *filter_params, result_id),
    ).fetchall()
    positions = {int(row["id"]): int(row["position"]) for row in ranked}
    index = positions.get(result_id)
    neighbours: dict[int, dict[str, Any]] = {}
    neighbour_ids = [row_id for row_id in positions if row_id != result_id]
    if neighbour_ids:
        neighbours = {
            int(item["id"]): item
            for item in _analysis_page_rows(
                connection,
                f"""
                {_analysis_page_select_sql()}
                {source_sql}{filter_sql}
                  AND results.id IN ({','.join('?' for _ in neighbour_ids)})
                """,
                (awaiting_ids, *source_params, *filter_params, *neighbour_ids),
            )
        }
    by_position = {position: row_id for row_id, position in positions.items()}
    return {
        "index": index,
        "total": total,
        "previous": None if index is None else neighbours.get(by_position.get(index - 1, -1)),
        "next": None if index is None else neighbours.get(by_position.get(index + 1, -1)),
    }


# ``code_analysis`` remains the service's public import surface.  Include the
# private helpers as well because its existing workflows resolve them as module
# globals, while callers and tests retain their established import paths.
__all__ = [name for name in globals() if not name.startswith("__")]
