"""Immutable, staged submission packages shared by the CLI and web UI."""
from __future__ import annotations

import hashlib
import heapq
import io
import json
import os
import re
import secrets
import stat
import zipfile
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping

from fastapi import HTTPException, status

from ..db import get_connection
from . import activity as activity_service
from . import artifact_index, state_manager
from .engagement_tracks import has_track
from .events import _engagement_or_404
from .state_manager.proofs import proof_evidence_health_issues_for_finding
from .state_manager.report_readiness import report_readiness
from .state_manager.repro_currentness import reproduction_sha256
from .sql_like import like_contains
from .timestamps import parse_utc


SUBMISSION_PLATFORMS = frozenset({"bugcrowd", "hackerone", "direct", "ghsa"})
ACTOR_SURFACES = frozenset({"vigil-assess", "web-ui"})
WORKSPACE_MARKDOWN_MAX_BYTES = 4 * 1024 * 1024
WORKSPACE_CONTEXT_MAX_BYTES = 2 * 1024 * 1024
ATTACHMENT_MAX_BYTES = 64 * 1024 * 1024
ATTACHMENTS_TOTAL_MAX_BYTES = 256 * 1024 * 1024
DEFAULT_ATTACHMENT_PAGE_LIMIT = 100
MAX_ATTACHMENT_PAGE_LIMIT = 500
DEFAULT_SUBMISSION_PAGE_LIMIT = 100
MAX_SUBMISSION_PAGE_LIMIT = 500
PACKAGE_MAX_BYTES = (
    WORKSPACE_MARKDOWN_MAX_BYTES + ATTACHMENTS_TOTAL_MAX_BYTES + 2 * 1024 * 1024
)
_SHA256_LENGTH = 64
_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
_ATTACHMENT_BASENAME_MAX_LENGTH = 120
_REPORTABLE_STATUSES = frozenset(
    {"active", "blocked", "exploited", "contained", "eradicated", "recovered", "reported"}
)
_EXPORTABLE_VERIFICATION_STATUSES = frozenset({"confirmed", "downgraded"})
_TRIAGE_REQUIRED_SEVERITIES = frozenset({"medium", "high", "critical"})
ATTACHMENT_SCOPES = frozenset({"finding", "engagement"})
# One queue state per finding on the submissions desk, in precedence order.
LISTING_STATES = ("filed", "not_candidate", "needs_draft", "exported", "ready", "blocked")
_ACTIONABLE_STATES = frozenset({"needs_draft", "exported", "ready", "blocked"})
LISTING_FILTERS = frozenset(
    {*LISTING_STATES, "actionable", "incomplete_exports", "all"}
)
# The submission workspace itself (the renderer's three files), blind-triage
# packets, reply drafts, and immutable version packages are internal records of
# the submission flow, never evidence to attach to it.
_INTERNAL_WORKSPACE_PATH_SQL = """(
    relative_path GLOB 'submissions/*'
    AND (
        (
            relative_path NOT GLOB 'submissions/*/*/*'
            AND (
                relative_path GLOB 'submissions/*/submission.md'
                OR relative_path GLOB 'submissions/*/submission-body.md'
                OR relative_path GLOB 'submissions/*/submission-context.json'
            )
        )
        OR relative_path GLOB 'submissions/*/blind-triage/*'
        OR relative_path GLOB 'submissions/*/replies/*'
        OR relative_path GLOB 'submissions/*/versions/*'
    )
)"""
_ELIGIBLE_ATTACHMENT_SQL = f"""
    present = 1 AND scratch = 0 AND length(sha256) = 64
    AND kind NOT IN ('submission', 'submission-version')
    AND NOT {_INTERNAL_WORKSPACE_PATH_SQL}
"""
# Explicit projection: attachment pickers never need indexed/preview text,
# which can be megabytes per row.
_ATTACHMENT_COLUMNS = (
    "id, relative_path, kind, media_type, size_bytes, sha256, present, "
    "related_finding_slug, integrity_status, created_at, updated_at"
)


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Blocker:
    """One export blocker: a stable ``code`` that selects its guidance, and the
    message that says what is wrong. Readiness payloads keep ``blockers`` as the
    messages and add the code to each ``items`` row."""

    code: str
    message: str

    def __str__(self) -> str:
        return self.message


class _MissingFile(HTTPException):
    """``_read_stable_file`` found no file at the path, as opposed to one it refused."""


def _normalize_package_relative_path(path_value: str) -> str:
    """Validate an internal package path without resolving away its leaf."""
    value = str(path_value or "").strip()
    components = value.split("/")
    if (
        not value
        or value.startswith("/")
        or any(component in {"", ".", ".."} for component in components)
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission package reservation contains an unsafe path",
        )
    return "/".join(components)


def _json_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    try:
        decoded = json.loads(str(value or "[]"))
    except json.JSONDecodeError:
        return []
    return decoded if isinstance(decoded, list) else []


def _json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    try:
        decoded = json.loads(str(value or "{}"))
    except json.JSONDecodeError:
        return {}
    return decoded if isinstance(decoded, dict) else {}


def _page_metadata(*, offset: int, limit: int, returned: int, total: int) -> dict[str, Any]:
    next_offset = offset + returned
    has_more = next_offset < total
    return {
        "offset": offset,
        "limit": limit,
        "returned": returned,
        "total": total,
        "has_more": has_more,
        "next_offset": next_offset if has_more else None,
    }


def _validate_offset_page(*, offset: int, limit: int, label: str) -> None:
    if offset < 0:
        raise HTTPException(status_code=400, detail=f"{label}_offset must be non-negative")
    if limit < 1 or limit > MAX_SUBMISSION_PAGE_LIMIT:
        raise HTTPException(
            status_code=400,
            detail=(
                f"{label}_limit must be between 1 and "
                f"{MAX_SUBMISSION_PAGE_LIMIT}"
            ),
        )


def _iter_staging_relative_paths(root: Path) -> Iterable[str]:
    submissions = root / "submissions"
    if not submissions.exists() or submissions.is_symlink():
        return
    try:
        finding_directories = submissions.iterdir()
        for finding_directory in finding_directories:
            if finding_directory.is_symlink() or not finding_directory.is_dir():
                continue
            staging = finding_directory / "versions" / ".staging"
            if not staging.exists() or staging.is_symlink() or not staging.is_dir():
                continue
            for path in staging.iterdir():
                if path.is_symlink() or not path.is_file():
                    continue
                try:
                    yield path.relative_to(root).as_posix()
                except ValueError:
                    continue
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"submission staging tree could not be scanned safely: {exc}",
        ) from exc


def _orphaned_staging_page(
    root: Path,
    known_staging: set[str],
    *,
    after: str,
    limit: int,
) -> tuple[list[str], dict[str, Any]]:
    if limit < 1 or limit > MAX_SUBMISSION_PAGE_LIMIT:
        raise HTTPException(
            status_code=400,
            detail=(
                "orphan_limit must be between 1 and "
                f"{MAX_SUBMISSION_PAGE_LIMIT}"
            ),
        )
    candidates = (
        relative
        for relative in _iter_staging_relative_paths(root)
        if relative not in known_staging and (not after or relative > after)
    )
    selected = heapq.nsmallest(limit + 1, candidates)
    has_more = len(selected) > limit
    paths = selected[:limit]
    return paths, {
        "limit": limit,
        "returned": len(paths),
        "has_more": has_more,
        "next_after": paths[-1] if has_more else None,
    }


def _read_stable_file(
    root: Path,
    relative_path: str,
    *,
    max_bytes: int,
    label: str,
    package_path: bool = False,
) -> tuple[str, bytes]:
    normalized = (
        _normalize_package_relative_path(relative_path)
        if package_path
        else artifact_index._normalize_relative_path(root, relative_path)
    )
    descriptor = artifact_index._open_registered_artifact(root, normalized)
    if descriptor is None:
        raise _MissingFile(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{label} is missing: {normalized}",
        )
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{label} must be a regular file: {normalized}",
            )
        if before.st_size > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"{label} exceeds the {max_bytes}-byte limit: {normalized}",
            )
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(descriptor)
        if len(data) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"{label} exceeds the {max_bytes}-byte limit: {normalized}",
            )
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or len(data) != after.st_size
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"{label} changed while it was being read: {normalized}",
            )
        return normalized, data
    finally:
        os.close(descriptor)


def _load_context(data: bytes) -> dict[str, Any]:
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        decoded = json.loads(data, object_pairs_hook=reject_duplicate_keys)
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"submission context is invalid JSON: {exc}",
        ) from exc
    if not isinstance(decoded, dict):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission context must be a JSON object",
        )
    return decoded


def _target_readiness_blockers(
    engagement_id: int,
    slug: str,
    report: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Report-readiness blockers naming ``slug``.

    ``report`` lets one listing pass share a single engagement-wide
    ``report_readiness`` evaluation across every finding it classifies.
    """
    readiness = (
        report if report is not None else report_readiness(engagement_id)
    )
    blockers = readiness.get("blockers", [])
    result: list[dict[str, Any]] = []
    for blocker in blockers if isinstance(blockers, list) else []:
        if not isinstance(blocker, dict):
            continue
        slugs = blocker.get("slugs", [])
        matches_many = isinstance(slugs, list) and slug in {str(item) for item in slugs}
        if str(blocker.get("slug") or blocker.get("finding_slug") or "") == slug or matches_many:
            result.append(blocker)
    return result


def _workspace_artifact(
    engagement_id: int,
    *,
    relative_path: str,
    finding_slug: str,
    sha256: str,
) -> dict[str, Any]:
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT * FROM assessment_artifacts
            WHERE engagement_id = ? AND relative_path = ?
            """,
            (engagement_id, relative_path),
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission workspace is not registered as an artifact",
        )
    record = dict(row)
    if not bool(record.get("present")):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission workspace artifact is indexed as missing",
        )
    if str(record.get("kind") or "") != "submission":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission workspace artifact must use kind='submission'",
        )
    if str(record.get("related_finding_slug") or "") != finding_slug:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission workspace artifact is not linked to this finding",
        )
    if str(record.get("sha256") or "") != sha256:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission workspace changed since artifact registration",
        )
    return record


def _workspace_state(
    engagement_id: int,
    slug: str,
    *,
    submission_path: str,
    context_path: str,
    require_registered: bool,
    report: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    root = Path(engagement.engagement_root).expanduser().resolve()
    finding = state_manager.get_finding(engagement_id, slug)
    normalized_submission, markdown = _read_stable_file(
        root,
        submission_path,
        max_bytes=WORKSPACE_MARKDOWN_MAX_BYTES,
        label="submission workspace",
    )
    normalized_context, context_bytes = _read_stable_file(
        root,
        context_path,
        max_bytes=WORKSPACE_CONTEXT_MAX_BYTES,
        label="submission context",
    )
    try:
        markdown_text = markdown.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission workspace Markdown must be valid UTF-8",
        ) from exc
    expected_context = (
        PurePosixPath(normalized_submission).parent / "submission-context.json"
    ).as_posix()
    if normalized_context != expected_context:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission context must be adjacent to submission.md",
        )
    markdown_sha256 = _sha256(markdown)
    context = _load_context(context_bytes)
    blockers: list[Blocker] = []
    guidance = context.get("recipient_guidance")
    if guidance is not None and (
        not isinstance(guidance, dict)
        or guidance.get("authority") != "presentation-only"
        or not isinstance(guidance.get("text"), str)
        or _sha256(guidance["text"].encode("utf-8")) != guidance.get("sha256")
    ):
        raise HTTPException(status_code=409, detail="invalid recipient guidance capture or digest")
    platform_fields = context.get("platform_fields")
    if platform_fields is not None and not isinstance(platform_fields, dict):
        raise HTTPException(status_code=409, detail="invalid platform fields capture")
    platform_fields_sha256 = _sha256(_canonical_json(platform_fields).encode("utf-8")) if platform_fields is not None else None
    body_path = (PurePosixPath(normalized_submission).parent / "submission-body.md").as_posix()
    try:
        _, external_body = _read_stable_file(
            root, body_path, max_bytes=WORKSPACE_MARKDOWN_MAX_BYTES,
            label="external submission body",
        )
    except HTTPException as exc:
        external_body = b""
        blockers.append(Blocker("external_body_unreadable", str(exc.detail)))
    if str(context.get("slug") or "") != slug:
        blockers.append(Blocker("workspace_unbound", "submission context names a different finding"))
    if str(context.get("submission_path") or "") != normalized_submission:
        blockers.append(Blocker("workspace_unbound", "submission context names a different Markdown path"))
    if str(context.get("submission_sha256") or "") != markdown_sha256:
        blockers.append(Blocker("workspace_unbound", "submission context does not bind the current Markdown bytes"))
    if str(context.get("external_body_sha256") or "") != _sha256(external_body):
        blockers.append(Blocker(
            "workspace_unbound", "submission context does not bind the current external body bytes",
        ))
    if str(context.get("mode") or "") != "final":
        blockers.append(Blocker(
            "draft_render", "workspace is a draft render; create a final render before export",
        ))
    source = context.get("source_finding")
    if not isinstance(source, dict):
        blockers.append(Blocker("workspace_unbound", "submission context has no source finding snapshot"))
        source = {}
    expected_source = {
        "id": finding.get("id"),
        "row_version": finding.get("row_version"),
        "updated_at": finding.get("updated_at"),
        "workflow_status": finding.get("workflow_status"),
        "verification_status": finding.get("verification_status"),
    }
    if any(source.get(key) != value for key, value in expected_source.items()):
        blockers.append(Blocker(
            "workspace_stale", "submission workspace is stale relative to the current finding",
        ))
    if finding.get("workflow_status") not in _REPORTABLE_STATUSES:
        blockers.append(Blocker(
            "finding_not_reportable",
            f"finding workflow_status={finding.get('workflow_status')!r} is not reportable",
        ))
    if finding.get("verification_status") not in {"confirmed", "downgraded"}:
        blockers.append(Blocker(
            "finding_unverified", "finding is not currently verified as confirmed or downgraded",
        ))
    if context.get("missing") != []:
        blockers.append(Blocker(
            "missing_fields", "submission context still has proof-critical missing fields",
        ))
    proof = context.get("proof")
    if not isinstance(proof, dict) or proof.get("has_durable_proof") is not True:
        blockers.append(Blocker("no_durable_proof", "submission context has no durable proof"))
    if context.get("hygiene_warnings") != []:
        blockers.append(Blocker("hygiene_warnings", "submission context still has hygiene warnings"))
    if context.get("readiness_blockers") != [] or str(
        context.get("readiness_error") or ""
    ):
        blockers.append(Blocker(
            "render_readiness_blockers", "submission context still has readiness blockers",
        ))
    audit = finding.get("verification_audit")
    if not isinstance(audit, dict) or int(audit.get("proof_receipt_total") or 0) < 1:
        blockers.append(Blocker(
            "no_proof_receipt", "finding has no current verification proof receipt",
        ))
    if isinstance(audit, dict) and audit.get("claim_review_pending"):
        blockers.append(Blocker(
            "claim_review_pending",
            "finding claim change awaits an independent equivalence review or new verification",
        ))
    with get_connection() as connection:
        proof_issues = proof_evidence_health_issues_for_finding(
            connection, engagement_id, int(finding["id"])
        )
    if proof_issues:
        blockers.append(Blocker("unhealthy_proof", "finding has unhealthy required proof evidence"))
    for row in _target_readiness_blockers(engagement_id, slug, report):
        detail = str(row.get("detail") or row.get("kind") or "readiness blocker")
        blockers.append(Blocker("report_readiness", f"report readiness: {detail}"))

    artifact = None
    if require_registered:
        artifact = _workspace_artifact(
            engagement_id,
            relative_path=normalized_submission,
            finding_slug=slug,
            sha256=markdown_sha256,
        )
    return {
        "finding": finding,
        "submission_path": normalized_submission,
        "context_path": normalized_context,
        "markdown": markdown,
        "markdown_text": markdown_text,
        "external_body": external_body,
        "external_body_sha256": _sha256(external_body),
        "recipient_guidance_sha256": (guidance or {}).get("sha256"),
        "platform_fields_sha256": platform_fields_sha256,
        "submission_sha256": markdown_sha256,
        "context": context,
        "context_sha256": _sha256(context_bytes),
        "workspace_artifact": artifact,
        "blockers": list(dict.fromkeys(blockers)),
    }


def _read_attachment(
    engagement_id: int,
    root: Path,
    artifact_id: int,
    *,
    record_mismatch: bool,
) -> tuple[dict[str, Any], bytes]:
    """Re-read and re-hash one registered attachment.

    Only the export write path passes ``record_mismatch=True`` to persist an
    integrity mismatch; previews and readiness reads report it and write
    nothing.
    """
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND id = ?",
            (engagement_id, artifact_id),
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"attachment artifact {artifact_id} was not found in this engagement",
        )
    record = dict(row)
    if not bool(record.get("present")):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"attachment artifact {artifact_id} is indexed as missing",
        )
    relative_path, data = _read_stable_file(
        root,
        str(record.get("relative_path") or ""),
        max_bytes=ATTACHMENT_MAX_BYTES,
        label=f"attachment artifact {artifact_id}",
    )
    digest = _sha256(data)
    if (
        len(str(record.get("sha256") or "")) != _SHA256_LENGTH
        or str(record.get("sha256") or "") != digest
        or int(record.get("size_bytes") or 0) != len(data)
    ):
        if record_mismatch:
            with get_connection() as connection:
                connection.execute(
                    """
                    UPDATE assessment_artifacts
                    SET integrity_status = 'mismatch', updated_at = ?
                    WHERE engagement_id = ? AND id = ?
                    """,
                    (_utcnow_iso(), engagement_id, artifact_id),
                )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"attachment artifact {artifact_id} changed since registration",
        )
    archive_path = (
        f"attachments/{artifact_id}-{_portable_attachment_basename(relative_path)}"
    )
    return (
        {
            "artifact_id": artifact_id,
            "archive_path": archive_path,
            "original_relative_path": relative_path,
            "media_type": str(record.get("media_type") or "application/octet-stream"),
            "size_bytes": len(data),
            "sha256": digest,
        },
        data,
    )


def _portable_attachment_basename(relative_path: str) -> str:
    basename = PurePosixPath(relative_path).name
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "-", basename)
    sanitized = re.sub(r"\.{2,}", "-", sanitized)
    sanitized = re.sub(r"[-_]{2,}", "-", sanitized).strip("._-")
    sanitized = sanitized[:_ATTACHMENT_BASENAME_MAX_LENGTH].rstrip("._-")
    return sanitized or "artifact"


def _blind_triage_required(finding: Mapping[str, Any]) -> bool:
    return str(finding.get("severity") or "").lower() in _TRIAGE_REQUIRED_SEVERITIES


def _latest_decision(
    engagement_id: int,
    kind: str,
    slug: str,
    connection: Any | None = None,
) -> dict[str, Any] | None:
    """The newest dispatch decision of ``kind`` for one finding."""
    with nullcontext(connection) if connection is not None else get_connection() as current:
        row = current.execute(
            """
            SELECT id, payload_json, created_at FROM assessment_dispatch_decisions
            WHERE engagement_id = ? AND kind = ?
              AND json_extract(payload_json, '$.finding_slug') = ?
              AND superseded_by_id IS NULL
            ORDER BY id DESC LIMIT 1
            """,
            (engagement_id, kind, slug),
        ).fetchone()
    return dict(row) if row is not None else None


def _packet_attachment_identities(
    packet_attachments: list[Any],
) -> list[tuple[int, str, int]] | None:
    """Sorted (artifact id, sha256, bytes) a packet reviewed, or None when a
    row does not name a registered artifact (e.g. a pre-v2 packet row)."""
    identities: list[tuple[int, str, int]] = []
    for row in packet_attachments:
        if not isinstance(row, dict):
            return None
        try:
            identities.append(
                (int(row["artifact_id"]), str(row["sha256"]), int(row["bytes"]))
            )
        except (KeyError, TypeError, ValueError):
            return None
    return sorted(identities)


# Decision kinds that bind a review to one content-addressed triage packet,
# and the label each one's export blockers carry.
_PACKET_REVIEW_LABELS = {
    "blind_triage_verdict": "blind triage",
    "submission_qc_verdict": "submission QC",
}
# The blocker code each review's currency causes carry, per decision kind.
_REVIEW_BLOCKER_CODES = {
    "blind_triage_verdict": {
        "missing": "blind_triage_missing",
        "not_accepted": "blind_triage_not_accepted",
        "packet_invalid": "blind_triage_packet_invalid",
        "package_changed": "blind_triage_package_changed",
        "brief_unreadable": "blind_triage_brief_unreadable",
        "brief_changed": "blind_triage_brief_changed",
        "rubric_unreadable": "blind_triage_rubric_unreadable",
        "rubric_changed": "blind_triage_rubric_changed",
    },
    "submission_qc_verdict": {
        "missing": "submission_qc_missing",
        "not_accepted": "submission_qc_not_accepted",
        "packet_invalid": "submission_qc_packet_invalid",
        "package_changed": "submission_qc_package_changed",
        "brief_unreadable": "submission_qc_brief_unreadable",
        "brief_changed": "submission_qc_brief_changed",
    },
}
_RUBRIC_PATH = "agent/skills/blind-triage/SKILL.md"
_RUBRIC_VERSION = re.compile(r"[1-9][0-9]*")


def _rubric_version(rubric: bytes) -> str | None:
    """The positive-integer ``rubric_version`` in the rubric's frontmatter, else None.

    The same rule as ``export triage-packet``'s ``rubric_version``, which records
    the value in each packet under ``inputs.verdict_rubric.rubric_version``.
    """
    try:
        lines = rubric.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return None
    if not lines or lines[0].strip() != "---":
        return None
    for line in lines[1:]:
        if line.strip() == "---":
            return None
        key, separator, value = line.partition(":")
        if separator and key.strip() == "rubric_version":
            value = value.strip()
            return value if _RUBRIC_VERSION.fullmatch(value) else None
    return None


def submission_qc_required(root: Path) -> bool:
    """Every offensive submission owes an independent report-writer QC review."""
    return not has_track(root, "blue")


def _packet_manifest(
    root: Path, slug: str, packet_id: str, label: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """The verified manifest of one finding's triage packet, or why it is unusable."""
    if not re.fullmatch(r"[0-9a-f]{64}", packet_id):
        return None, f"latest {label} verdict has no content-addressed packet"
    try:
        _, raw = _read_stable_file(
            root,
            f"submissions/{slug}/blind-triage/{packet_id}/manifest.json",
            max_bytes=WORKSPACE_CONTEXT_MAX_BYTES,
            label="blind triage packet manifest",
        )
        manifest = json.loads(raw)
    except (HTTPException, ValueError) as exc:
        return None, f"{label} packet manifest is unavailable or invalid: {exc}"
    if not isinstance(manifest, dict) or manifest.get("packet_id") != packet_id:
        return None, f"{label} packet manifest does not match its verdict"
    identity = {key: value for key, value in manifest.items() if key not in {"packet_id", "outputs"}}
    if _sha256(_canonical_json(identity).encode("utf-8")) != packet_id:
        return None, f"{label} packet identity is invalid"
    if manifest.get("finding_slug") != slug:
        return None, f"{label} packet belongs to a different finding"
    return manifest, None


def triage_packet_issue(engagement_id: int, slug: str, packet_id: str) -> str | None:
    """Why ``packet_id`` names no verified triage packet of ``slug``, else None."""
    _, issue = _packet_manifest(
        _engagement_root(engagement_id), slug, packet_id, "submission QC",
    )
    return issue


def _packet_review_issue(
    engagement_id: int,
    slug: str,
    root: Path,
    workspace: dict[str, Any],
    platform: str,
    attachments: list[tuple[dict[str, Any], bytes]],
    connection: Any | None = None,
    *,
    decision_kind: str = "blind_triage_verdict",
) -> Blocker | None:
    """The export blocker a required packet review leaves for this package."""
    if decision_kind == "submission_qc_verdict":
        if not submission_qc_required(root):
            return None
    elif not _blind_triage_required(workspace["finding"]):
        return None
    decision = _latest_decision(engagement_id, decision_kind, slug, connection)
    return _packet_currency_issue(
        decision, slug, root, workspace, platform, attachments, decision_kind=decision_kind,
    )


def _packet_currency_issue(
    decision: Mapping[str, Any] | None,
    slug: str,
    root: Path,
    workspace: Mapping[str, Any],
    platform: str,
    attachments: list[tuple[dict[str, Any], bytes]],
    *,
    decision_kind: str,
) -> Blocker | None:
    """Compare the latest verdict with the exact external package being exported."""
    is_qc = decision_kind == "submission_qc_verdict"
    label = _PACKET_REVIEW_LABELS[decision_kind]
    codes = _REVIEW_BLOCKER_CODES[decision_kind]
    if decision is None:
        return Blocker(codes["missing"], f"{label} has no verdict for the current finding")
    payload = json.loads(decision["payload_json"])
    accepted = (
        payload.get("verdict") == "pass" if is_qc
        else bool(re.fullmatch(r"Accept@P[1-5]", str(payload.get("verdict") or "")))
    )
    if not accepted:
        return Blocker(codes["not_accepted"], f"latest {label} verdict does not accept this finding")
    manifest, issue = _packet_manifest(root, slug, str(payload.get("packet_id") or ""), label)
    if manifest is None:
        return Blocker(codes["packet_invalid"], str(issue))
    inputs = manifest.get("inputs")
    if not isinstance(inputs, dict):
        return Blocker(codes["packet_invalid"], f"{label} packet inputs are missing")
    if (
        manifest.get("platform") != platform
        or (inputs.get("submission") or {}).get("sha256") != workspace["external_body_sha256"]
    ):
        return Blocker(
            codes["package_changed"], f"{label} verdict covers a different submission body or platform",
        )
    if (inputs.get("recipient_guidance") or {}).get("sha256") != workspace.get("recipient_guidance_sha256"):
        return Blocker(codes["package_changed"], f"{label} verdict covers different recipient guidance")
    if (inputs.get("platform_fields") or {}).get("sha256") != workspace.get("platform_fields_sha256"):
        return Blocker(codes["package_changed"], f"{label} verdict covers different platform fields")
    selected = sorted(
        (int(row["artifact_id"]), str(row["sha256"]), int(row["size_bytes"]))
        for row, _ in attachments
    )
    packet_attachments = inputs.get("attachments")
    if not isinstance(packet_attachments, list):
        return Blocker(codes["packet_invalid"], f"{label} packet does not declare selected attachments")
    reviewed = _packet_attachment_identities(packet_attachments)
    if reviewed is None:
        return Blocker(
            codes["packet_invalid"], f"{label} packet attachments do not identify registered artifacts",
        )
    if selected != reviewed:
        return Blocker(codes["package_changed"], f"{label} verdict covers different external attachments")
    try:
        _, brief = _read_stable_file(
            root, "ENGAGEMENT.md", max_bytes=WORKSPACE_MARKDOWN_MAX_BYTES,
            label="program brief",
        )
    except HTTPException as exc:
        return Blocker(codes["brief_unreadable"], str(exc.detail))
    if (inputs.get("program_brief") or {}).get("sha256") != _sha256(brief):
        return Blocker(
            codes["brief_changed"],
            f"{label} verdict covers an older program brief (ENGAGEMENT.md changed after the review)",
        )
    if is_qc:
        # QC reviews against the report-writer checklist, not this rubric.
        return None
    return _rubric_currency_issue(payload, inputs.get("verdict_rubric"), codes, label)


def _rubric_currency_issue(
    payload: Mapping[str, Any],
    packet_rubric: Any,
    codes: Mapping[str, str],
    label: str,
) -> Blocker | None:
    """Whether a blind-triage verdict still covers the installed rubric.

    A packet that records ``rubric_version`` is current while the installed
    rubric declares the same version: a rubric edit that could change a verdict
    bumps the version, and other edits leave reviews current. A packet built
    before the version existed keeps the byte comparison, applied (as before)
    only to verdicts that name their reviewer dispatch: stored pre-attribution
    Accepts retain their original rubric when the exact external package and
    program brief still match, because an upgrade must not fabricate audit history.
    """
    packet_rubric = packet_rubric if isinstance(packet_rubric, dict) else {}
    recorded_version = packet_rubric.get("rubric_version")
    if recorded_version is None and not payload.get("reviewer_dispatch_agent_id"):
        return None
    prompt_root = Path(__file__).resolve().parents[4]
    try:
        _, rubric = _read_stable_file(
            prompt_root, _RUBRIC_PATH,
            max_bytes=WORKSPACE_MARKDOWN_MAX_BYTES, label="blind triage verdict rubric",
        )
    except HTTPException as exc:
        return Blocker(codes["rubric_unreadable"], str(exc.detail))
    if recorded_version is None:
        if packet_rubric.get("sha256") != _sha256(rubric):
            return Blocker(
                codes["rubric_changed"],
                f"{label} verdict covers an older blind-triage rubric ({_RUBRIC_PATH} changed "
                "after the review, and the packet predates rubric_version)",
            )
        return None
    installed_version = _rubric_version(rubric)
    if installed_version is None:
        return Blocker(
            codes["rubric_unreadable"],
            f"the installed blind-triage rubric ({_RUBRIC_PATH}) declares no rubric_version",
        )
    if str(recorded_version) != installed_version:
        return Blocker(
            codes["rubric_changed"],
            f"{label} verdict was reviewed under blind-triage rubric_version {recorded_version}; "
            f"the installed rubric is rubric_version {installed_version}",
        )
    return None


def _reproduction_issue(
    engagement_id: int, slug: str, finding: dict[str, Any],
    connection: Any | None = None,
) -> Blocker | None:
    """A report can only publish the reproduction last checked by a tester."""
    decision = _latest_decision(engagement_id, "repro_rehearsal", slug, connection)
    if decision is None:
        return Blocker("reproduction_unchecked", "reproduction has no independent check")
    payload = json.loads(decision["payload_json"])
    if payload.get("verdict") not in {"followed", "equivalent"}:
        return Blocker(
            "reproduction_not_confirmed", "latest reproduction check did not confirm the authored steps",
        )
    if payload.get("reproduction_sha256") != reproduction_sha256(finding):
        return Blocker(
            "reproduction_changed", "reproduction steps changed after the latest independent check",
        )
    return None


def _zip_member(name: str, data: bytes) -> tuple[zipfile.ZipInfo, bytes]:
    info = zipfile.ZipInfo(name, date_time=_ZIP_TIMESTAMP)
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    info.flag_bits = 0
    return info, data


def _build_package(
    slug: str,
    markdown: bytes,
    attachments: list[tuple[dict[str, Any], bytes]],
) -> tuple[bytes, str, str, dict[str, Any]]:
    if not attachments:
        return markdown, "markdown", "text/markdown", {}
    submission_sha256 = _sha256(markdown)
    manifest = {
        "schema": "vigil-submission-attachment-manifest/v1",
        "finding_slug": slug,
        "submission_sha256": submission_sha256,
        "attachments": [row for row, _data in attachments],
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", allowZip64=True) as archive:
        for name, data in (
            ("submission.md", markdown),
            ("attachment-manifest.json", manifest_bytes),
            *((row["archive_path"], data) for row, data in attachments),
        ):
            info, content = _zip_member(str(name), data)
            archive.writestr(info, content)
    package = stream.getvalue()
    if len(package) > PACKAGE_MAX_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"submission package exceeds the {PACKAGE_MAX_BYTES}-byte limit",
        )
    return package, "zip", "application/zip", manifest


def _ensure_parent(root: Path, relative_path: str) -> Path:
    normalized = _normalize_package_relative_path(relative_path)
    candidate = root.joinpath(*PurePosixPath(normalized).parts)
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptors: list[int] = []
    current_path = root
    try:
        current = os.open(root, directory_flags)
        descriptors.append(current)
        for part in PurePosixPath(normalized).parts[:-1]:
            created = False
            try:
                child = os.open(part, directory_flags, dir_fd=current)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=current)
                    created = True
                except FileExistsError:
                    pass
                child = os.open(part, directory_flags, dir_fd=current)
            except OSError as exc:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"submission package parent is unsafe: {normalized}",
                ) from exc
            descriptors.append(child)
            if created:
                _fsync_parent_directory(current, current_path)
            current = child
            current_path = current_path / part
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"submission package parent could not be opened safely: {normalized}",
        ) from exc
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
    return candidate


def _stage_package(root: Path, relative_path: str, package: bytes, expected_sha256: str) -> None:
    path = _ensure_parent(root, relative_path)
    if path.exists() or path.is_symlink():
        _normalized, existing = _read_stable_file(
            root,
            relative_path,
            max_bytes=PACKAGE_MAX_BYTES,
            label="staged submission package",
            package_path=True,
        )
        if _sha256(existing) != expected_sha256:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="staged submission package does not match its durable reservation",
            )
        return
    transient = path.with_name(f"{path.name}.writing-{secrets.token_hex(8)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(transient, flags, 0o600)
    try:
        created_stat = os.fstat(descriptor)
    except OSError as exc:
        try:
            os.close(descriptor)
        finally:
            try:
                current = transient.lstat()
                if stat.S_ISREG(current.st_mode):
                    transient.unlink()
                    _fsync_directory(transient.parent)
            except FileNotFoundError:
                pass
            except OSError as cleanup_exc:
                raise OSError(
                    f"{exc}; transient cleanup failed: {cleanup_exc}"
                ) from exc
        raise
    try:
        try:
            view = memoryview(package)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError("could not write staged submission package")
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        _fsync_directory(transient.parent)
        transient_relative = transient.relative_to(root).as_posix()
        _normalized, staged = _read_stable_file(
            root,
            transient_relative,
            max_bytes=PACKAGE_MAX_BYTES,
            label="transient staged submission package",
            package_path=True,
        )
        if len(staged) != len(package) or _sha256(staged) != expected_sha256:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="transient staged submission package failed byte verification",
            )
        try:
            os.link(transient, path, follow_symlinks=False)
        except FileExistsError:
            cleanup_error = _cleanup_transient_stage(transient, created_stat)
            if cleanup_error:
                raise OSError(cleanup_error)
            _normalized, existing = _read_stable_file(
                root,
                relative_path,
                max_bytes=PACKAGE_MAX_BYTES,
                label="staged submission package",
                package_path=True,
            )
            if _sha256(existing) != expected_sha256:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "staged submission package conflicts with its durable "
                        "reservation"
                    ),
                )
            return
        _fsync_directory(path.parent)
        cleanup_error = _cleanup_transient_stage(transient, created_stat)
        if cleanup_error:
            raise OSError(cleanup_error)
    except (HTTPException, OSError) as exc:
        cleanup_error = _cleanup_transient_stage(transient, created_stat)
        if not cleanup_error:
            raise
        if isinstance(exc, HTTPException):
            raise HTTPException(
                status_code=exc.status_code,
                detail=f"{exc.detail}; transient cleanup failed: {cleanup_error}",
            ) from exc
        raise OSError(f"{exc}; transient cleanup failed: {cleanup_error}") from exc


def _cleanup_transient_stage(path: Path, created_stat: os.stat_result) -> str:
    try:
        current = path.lstat()
    except FileNotFoundError:
        return ""
    except OSError as exc:
        return f"could not inspect transient stage {path}: {exc}"
    if (
        not stat.S_ISREG(current.st_mode)
        or current.st_dev != created_stat.st_dev
        or current.st_ino != created_stat.st_ino
    ):
        return f"transient stage changed identity and was left in place: {path}"
    try:
        path.unlink()
    except OSError as exc:
        return f"could not remove transient stage {path}: {exc}"
    try:
        _fsync_directory(path.parent)
    except OSError as exc:
        return f"removed transient stage but could not fsync {path.parent}: {exc}"
    return ""


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(
        path,
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _fsync_parent_directory(descriptor: int, path: Path) -> None:
    """Persist one newly-created child entry through its already-pinned parent."""
    del path
    os.fsync(descriptor)


def _atomic_publish(
    root: Path,
    staging_relative_path: str,
    relative_path: str,
    expected_sha256: str,
) -> None:
    destination = _ensure_parent(root, relative_path)
    normalized_staging = _normalize_package_relative_path(staging_relative_path)
    staging = root.joinpath(*PurePosixPath(normalized_staging).parts)
    if destination.exists() or destination.is_symlink():
        _normalized, existing = _read_stable_file(
            root,
            relative_path,
            max_bytes=PACKAGE_MAX_BYTES,
            label="published submission package",
            package_path=True,
        )
        if _sha256(existing) != expected_sha256:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="published submission package conflicts with its durable reservation",
            )
        if staging.exists() or staging.is_symlink():
            _normalized, staged = _read_stable_file(
                root,
                normalized_staging,
                max_bytes=PACKAGE_MAX_BYTES,
                label="staged submission package",
                package_path=True,
            )
            if _sha256(staged) != expected_sha256:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "staged submission package conflicts with its durable "
                        "reservation"
                    ),
                )
            staging.unlink()
            _fsync_directory(staging.parent)
        return
    _normalized, staged = _read_stable_file(
        root,
        normalized_staging,
        max_bytes=PACKAGE_MAX_BYTES,
        label="staged submission package",
        package_path=True,
    )
    if _sha256(staged) != expected_sha256:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="staged submission package failed pre-publish verification",
        )
    os.replace(staging, destination)
    _normalized, published = _read_stable_file(
        root,
        relative_path,
        max_bytes=PACKAGE_MAX_BYTES,
        label="published submission package",
        package_path=True,
    )
    if _sha256(published) != expected_sha256:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="published submission package failed byte verification",
        )
    descriptor = os.open(
        destination,
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _fsync_directory(destination.parent)
    if staging.parent != destination.parent:
        _fsync_directory(staging.parent)


def _serialize_version(row: Mapping[str, Any], *, idempotent_replay: bool = False) -> dict[str, Any]:
    attachments = _json_list(row.get("attachment_ids_json"))
    return {
        "id": int(row["id"]),
        "finding_id": int(row["finding_id"]),
        "version_number": int(row["version_number"]),
        "status": str(row["status"]),
        "platform": str(row["platform"]),
        "package_format": str(row["package_format"]),
        "actor_surface": str(row["actor_surface"]),
        "relative_path": str(row["relative_path"]),
        "media_type": str(row["media_type"]),
        "size_bytes": int(row["size_bytes"]),
        "sha256": str(row["sha256"]),
        "submission_sha256": str(row["submission_sha256"]),
        "source_finding_row_version": int(row["source_finding_row_version"]),
        "source_finding_updated_at": str(row["source_finding_updated_at"]),
        "attachment_ids": [int(value) for value in attachments],
        "attachment_count": len(attachments),
        "manifest": _json_object(row.get("manifest_json")),
        "sources": _json_object(row.get("sources_json")),
        "artifact_id": row.get("artifact_id"),
        "failure_reason": str(row.get("failure_reason") or ""),
        "created_at": str(row["created_at"]),
        "completed_at": row.get("completed_at"),
        "stale": int(row["source_finding_row_version"])
        != int(row.get("current_finding_row_version") or row["source_finding_row_version"]),
        "idempotent_replay": idempotent_replay,
    }


def _serialize_pending_version(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "finding_slug": str(row["finding_slug"]),
        "version_number": int(row["version_number"]),
        "status": str(row["status"]),
        "failure_reason": str(row.get("failure_reason") or ""),
        "staging_relative_path": str(row["staging_relative_path"]),
        "relative_path": str(row["relative_path"]),
    }


def _version_row(version_id: int) -> dict[str, Any]:
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT versions.*, findings.row_version AS current_finding_row_version
            FROM assessment_submission_versions AS versions
            JOIN assessment_findings AS findings ON findings.id = versions.finding_id
            WHERE versions.id = ?
            """,
            (version_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="submission version not found",
        )
    return dict(row)


def _verify_published_package(root: Path, row: Mapping[str, Any]) -> bytes:
    _normalized, package = _read_stable_file(
        root,
        str(row["relative_path"]),
        max_bytes=PACKAGE_MAX_BYTES,
        label="published submission package",
        package_path=True,
    )
    if len(package) != int(row["size_bytes"]) or _sha256(package) != str(row["sha256"]):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="published submission package no longer matches its immutable metadata",
        )
    return package


def _reserve_version(
    engagement_id: int,
    finding: Mapping[str, Any],
    *,
    platform: str,
    package_format: str,
    actor_surface: str,
    media_type: str,
    size_bytes: int,
    sha256: str,
    submission_sha256: str,
    attachment_ids: list[int],
    manifest: Mapping[str, Any],
    sources: Mapping[str, Any],
    request_sha256: str,
) -> tuple[dict[str, Any], bool]:
    finding_id = int(finding["id"])
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute(
            """
            SELECT * FROM assessment_submission_versions
            WHERE engagement_id = ? AND finding_id = ? AND request_sha256 = ?
            """,
            (engagement_id, finding_id, request_sha256),
        ).fetchone()
        if existing is not None:
            existing_row = dict(existing)
            if existing_row["status"] == "failed":
                connection.execute(
                    """
                    UPDATE assessment_submission_versions
                    SET status = 'staging', failure_reason = ''
                    WHERE id = ?
                    """,
                    (int(existing_row["id"]),),
                )
                existing_row["status"] = "staging"
                existing_row["failure_reason"] = ""
            return existing_row, True
        next_number = int(
            connection.execute(
                """
                SELECT COALESCE(MAX(version_number), 0) + 1
                FROM assessment_submission_versions
                WHERE engagement_id = ? AND finding_id = ?
                """,
                (engagement_id, finding_id),
            ).fetchone()[0]
        )
        extension = "md" if package_format == "markdown" else "zip"
        relative_path = (
            f"submissions/{finding['slug']}/versions/{next_number:04d}/"
            f"submission.{extension}"
        )
        staging_relative_path = (
            f"submissions/{finding['slug']}/versions/.staging/"
            f"{next_number:04d}-{request_sha256}.tmp"
        )
        cursor = connection.execute(
            """
            INSERT INTO assessment_submission_versions (
                engagement_id, finding_id, version_number, status, platform,
                package_format, actor_surface, relative_path,
                staging_relative_path, media_type, size_bytes, sha256,
                submission_sha256, source_finding_row_version,
                source_finding_updated_at, attachment_ids_json, manifest_json,
                sources_json, request_sha256
            ) VALUES (?, ?, ?, 'staging', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement_id,
                finding_id,
                next_number,
                platform,
                package_format,
                actor_surface,
                relative_path,
                staging_relative_path,
                media_type,
                size_bytes,
                sha256,
                submission_sha256,
                int(finding["row_version"]),
                str(finding["updated_at"]),
                _canonical_json(attachment_ids),
                _canonical_json(manifest),
                _canonical_json(sources),
                request_sha256,
            ),
        )
        row = connection.execute(
            "SELECT * FROM assessment_submission_versions WHERE id = ?",
            (int(cursor.lastrowid),),
        ).fetchone()
    assert row is not None
    return dict(row), False


def _complete_version(engagement_id: int, row: Mapping[str, Any]) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    root = Path(engagement.engagement_root).expanduser().resolve()
    _verify_published_package(root, row)
    sources = _json_object(row["sources_json"])
    finding_source = sources.get("finding")
    if not isinstance(finding_source, dict) or not finding_source.get("slug"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission version reservation has no source finding identity",
        )
    with get_connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        finding = connection.execute(
            """
            SELECT *
            FROM assessment_findings
            WHERE engagement_id = ? AND id = ?
            """,
            (engagement_id, int(row["finding_id"])),
        ).fetchone()
        source_matches = bool(
            finding is not None
            and int(finding_source.get("id") or 0) == int(finding["id"])
            and str(finding_source.get("slug") or "") == str(finding["slug"])
            and int(finding_source.get("row_version") or 0)
            == int(finding["row_version"])
            and str(finding_source.get("updated_at") or "")
            == str(finding["updated_at"])
            and str(finding_source.get("workflow_status") or "")
            == str(finding["status"])
            and str(finding_source.get("verification_status") or "")
            == str(finding["verification_status"])
        )
        if not source_matches:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "finding changed while the submission version was being finalized; "
                    "render and review a fresh final workspace"
                ),
            )
        proof_issues = proof_evidence_health_issues_for_finding(
            connection, engagement_id, int(row["finding_id"])
        )
        if proof_issues:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "finding proof evidence changed while the submission version "
                    "was being finalized; capture healthy proof and render a fresh "
                    "final workspace"
                ),
            )
        readiness_blockers = _target_readiness_blockers(
            engagement_id, str(finding["slug"])
        )
        if readiness_blockers:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "finding readiness changed while the submission version was "
                    "being finalized; resolve the current blockers and render a "
                    "fresh final workspace"
                ),
            )
        workspace_source = sources.get("workspace")
        attachment_sources = sources.get("attachments")
        if not isinstance(workspace_source, dict) or not isinstance(attachment_sources, list) or any(
            not isinstance(item, dict) for item in attachment_sources
        ):
            raise HTTPException(status_code=409, detail="submission reservation has incomplete review sources")
        reviewed_workspace = {
            "finding": dict(finding),
            "external_body_sha256": workspace_source.get("external_body_sha256"),
            "recipient_guidance_sha256": workspace_source.get("recipient_guidance_sha256"),
            "platform_fields_sha256": workspace_source.get("platform_fields_sha256"),
        }
        reviewed_attachments = [(item, b"") for item in attachment_sources]
        review_issues = [
            _packet_review_issue(
                engagement_id, str(finding["slug"]), root, reviewed_workspace,
                str(row["platform"]), reviewed_attachments, connection,
                decision_kind=decision_kind,
            )
            for decision_kind in _PACKET_REVIEW_LABELS
        ]
        review_issues.append(_reproduction_issue(
            engagement_id, str(finding["slug"]), dict(finding), connection,
        ))
        if any(review_issues):
            raise HTTPException(
                status_code=409,
                detail="submission review changed during finalization: " + "; ".join(
                    issue.message for issue in review_issues if issue
                ),
            )
        artifact = artifact_index.register_artifact(
            engagement_id,
            path=str(row["relative_path"]),
            kind="submission-version",
            media_type=str(row["media_type"]),
            related_finding_slug=str(finding["slug"]),
        )
        if (
            not bool(artifact.get("present"))
            or int(artifact.get("size_bytes") or 0) != int(row["size_bytes"])
            or str(artifact.get("sha256") or "") != str(row["sha256"])
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "published submission package changed while version metadata "
                    "was finalized; recover from the verified staging package"
                ),
            )
        completed_at = _utcnow_iso()
        connection.execute(
            """
            UPDATE assessment_submission_versions
            SET status = 'complete', artifact_id = ?, completed_at = ?, failure_reason = ''
            WHERE id = ? AND status != 'complete'
            """,
            (int(artifact["id"]), completed_at, int(row["id"])),
        )
    return _version_row(int(row["id"]))


def _export_sources(
    slug: str,
    workspace: Mapping[str, Any],
    workspace_artifact_id: int,
    attachment_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """The exact inputs an export binds; equal sources and platform replay a version."""
    finding = workspace["finding"]
    return {
        "finding": {
            "id": int(finding["id"]),
            "slug": slug,
            "row_version": int(finding["row_version"]),
            "updated_at": str(finding["updated_at"]),
            "workflow_status": str(finding["workflow_status"]),
            "verification_status": str(finding["verification_status"]),
        },
        "workspace": {
            "artifact_id": workspace_artifact_id,
            "submission_path": workspace["submission_path"],
            "submission_sha256": workspace["submission_sha256"],
            "external_body_sha256": workspace["external_body_sha256"],
            "recipient_guidance_sha256": workspace.get("recipient_guidance_sha256"),
            "platform_fields_sha256": workspace.get("platform_fields_sha256"),
            "platform_fields": workspace["context"].get("platform_fields"),
            "context_path": workspace["context_path"],
            "context_sha256": workspace["context_sha256"],
        },
        "attachments": attachment_rows,
    }


def export_version(
    engagement_id: int,
    slug: str,
    *,
    platform: str,
    submission_path: str,
    context_path: str,
    attachment_ids: Iterable[int],
    actor_surface: str,
) -> dict[str, Any]:
    if platform not in SUBMISSION_PLATFORMS:
        raise HTTPException(status_code=400, detail=f"unsupported submission platform: {platform}")
    if actor_surface not in ACTOR_SURFACES:
        raise HTTPException(status_code=400, detail=f"unsupported actor surface: {actor_surface}")
    ids = [int(value) for value in attachment_ids]
    if len(ids) != len(set(ids)):
        raise HTTPException(status_code=400, detail="attachment_ids must not contain duplicates")
    ids.sort()
    workspace = _workspace_state(
        engagement_id,
        slug,
        submission_path=submission_path,
        context_path=context_path,
        require_registered=True,
    )
    if str(workspace["context"].get("platform") or "") != platform:
        workspace["blockers"].append(
            Blocker("platform_mismatch", "submission platform differs from its rendered context")
        )
    if workspace["blockers"]:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission export is not final-ready: " + "; ".join(
                blocker.message for blocker in workspace["blockers"]
            ),
        )
    engagement = _engagement_or_404(engagement_id)
    root = Path(engagement.engagement_root).expanduser().resolve()
    attachments: list[tuple[dict[str, Any], bytes]] = []
    attachment_bytes = 0
    for artifact_id in ids:
        attachment = _read_attachment(
            engagement_id, root, artifact_id, record_mismatch=True,
        )
        attachment_bytes += len(attachment[1])
        if attachment_bytes > ATTACHMENTS_TOTAL_MAX_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=(
                    "selected attachments exceed the "
                    f"{ATTACHMENTS_TOTAL_MAX_BYTES}-byte total limit"
                ),
            )
        attachments.append(attachment)
    for decision_kind in _PACKET_REVIEW_LABELS:
        review_issue = _packet_review_issue(
            engagement_id, slug, root, workspace, platform, attachments,
            decision_kind=decision_kind,
        )
        if review_issue:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="submission export is not final-ready: " + review_issue.message,
            )
    reproduction_issue = _reproduction_issue(engagement_id, slug, workspace["finding"])
    if reproduction_issue:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission export is not final-ready: " + reproduction_issue.message,
        )
    package, package_format, media_type, manifest = _build_package(
        slug, workspace["external_body"], attachments
    )
    package_sha256 = _sha256(package)
    sources = _export_sources(
        slug,
        workspace,
        int(workspace["workspace_artifact"]["id"]),
        [row for row, _data in attachments],
    )
    request_sha256 = _sha256(
        _canonical_json(
            {
                "schema": "vigil-submission-export-request/v1",
                "platform": platform,
                "package_format": package_format,
                "package_sha256": package_sha256,
                "sources": sources,
            }
        ).encode("utf-8")
    )
    row, replay = _reserve_version(
        engagement_id,
        workspace["finding"],
        platform=platform,
        package_format=package_format,
        actor_surface=actor_surface,
        media_type=media_type,
        size_bytes=len(package),
        sha256=package_sha256,
        submission_sha256=workspace["external_body_sha256"],
        attachment_ids=ids,
        manifest=manifest,
        sources=sources,
        request_sha256=request_sha256,
    )
    if row["status"] == "complete":
        _verify_published_package(root, row)
        return _serialize_version(_version_row(int(row["id"])), idempotent_replay=True)
    try:
        _stage_package(root, str(row["staging_relative_path"]), package, package_sha256)
        _atomic_publish(
            root,
            str(row["staging_relative_path"]),
            str(row["relative_path"]),
            package_sha256,
        )
        completed = _complete_version(engagement_id, row)
    except HTTPException:
        raise
    except OSError as exc:
        with get_connection() as connection:
            connection.execute(
                "UPDATE assessment_submission_versions SET failure_reason = ? WHERE id = ?",
                (str(exc), int(row["id"])),
            )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=(
                f"submission version {row['version_number']} remains staged for recovery: {exc}"
            ),
        ) from exc
    return _serialize_version(completed, idempotent_replay=replay)


def list_versions(
    engagement_id: int,
    slug: str,
    *,
    limit: int = DEFAULT_SUBMISSION_PAGE_LIMIT,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    _validate_offset_page(offset=offset, limit=limit, label="version")
    finding = state_manager.get_finding(engagement_id, slug)
    with get_connection() as connection:
        total = int(
            connection.execute(
                """
                SELECT COUNT(*) FROM assessment_submission_versions
                WHERE engagement_id = ? AND finding_id = ? AND status = 'complete'
                """,
                (engagement_id, int(finding["id"])),
            ).fetchone()[0]
        )
        rows = connection.execute(
            """
            SELECT versions.*, findings.row_version AS current_finding_row_version
            FROM assessment_submission_versions AS versions
            JOIN assessment_findings AS findings ON findings.id = versions.finding_id
            WHERE versions.engagement_id = ? AND versions.finding_id = ?
              AND versions.status = 'complete'
            ORDER BY versions.version_number DESC
            LIMIT ? OFFSET ?
            """,
            (engagement_id, int(finding["id"]), limit, offset),
        ).fetchall()
    serialized = [_serialize_version(dict(row)) for row in rows]
    return serialized, _page_metadata(
        offset=offset,
        limit=limit,
        returned=len(serialized),
        total=total,
    )


def _workspace_paths(slug: str) -> tuple[str, str]:
    base = f"submissions/{slug}"
    return f"{base}/submission.md", f"{base}/submission-context.json"


def _engagement_root(engagement_id: int) -> Path:
    return Path(_engagement_or_404(engagement_id).engagement_root).expanduser().resolve()


def _workspace_or_error(
    engagement_id: int,
    slug: str,
    report: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, Blocker | None]:
    """The rendered workspace for ``slug``, or the blocker that says why it cannot be read."""
    submission_path, context_path = _workspace_paths(slug)
    try:
        workspace = _workspace_state(
            engagement_id,
            slug,
            submission_path=submission_path,
            context_path=context_path,
            require_registered=False,
            report=report,
        )
    except _MissingFile as exc:
        return None, Blocker("workspace_missing", str(exc.detail))
    except HTTPException as exc:
        return None, Blocker("workspace_unreadable", str(exc.detail))
    return workspace, None


def _serialize_attachment_row(row: Mapping[str, Any]) -> dict[str, Any]:
    data = dict(row)
    data["present"] = bool(data.get("present"))
    if "internal" in data:
        data["internal"] = bool(data["internal"])
    return data


def _eligible_attachment_rows(
    connection: Any,
    engagement_id: int,
    *,
    finding_slug: str | None,
    query: str,
    offset: int,
    limit: int,
) -> tuple[list[dict[str, Any]], int]:
    """One newest-first page of attachable artifacts.

    ``finding_slug`` narrows to artifacts linked to that finding (served from
    the finding index); ``None`` walks every eligible engagement artifact in
    attachment-eligibility index order. ``query`` is a literal,
    case-insensitive path substring.
    """
    clauses = ["engagement_id = ?", _ELIGIBLE_ATTACHMENT_SQL]
    parameters: list[Any] = [engagement_id]
    # Left to itself the planner walks the eligibility index for a finding's
    # handful of files and reads every engagement row to find them.
    source = "assessment_artifacts"
    if finding_slug is not None:
        source = "assessment_artifacts INDEXED BY idx_assessment_artifacts_finding"
        clauses.append("related_finding_slug = ?")
        parameters.append(finding_slug)
    needle = query.strip()
    if needle:
        clauses.append("relative_path LIKE ? ESCAPE '\\'")
        parameters.append(like_contains(needle))
    where = " AND ".join(clauses)
    if finding_slug is None and not needle:
        total = _engagement_attachment_total(connection, engagement_id)
    else:
        total = int(
            connection.execute(
                f"SELECT COUNT(*) FROM {source} WHERE {where}",
                parameters,
            ).fetchone()[0]
        )
    rows = connection.execute(
        f"""
        SELECT {_ATTACHMENT_COLUMNS} FROM {source}
        WHERE {where}
        ORDER BY updated_at DESC, id DESC
        LIMIT ? OFFSET ?
        """,
        [*parameters, limit, offset],
    ).fetchall()
    return [_serialize_attachment_row(row) for row in rows], total


def _engagement_attachment_total(connection: Any, engagement_id: int) -> int:
    """Every eligible engagement attachment, counted without reading rows.

    The eligibility columns are all in the attachment-eligibility index, so
    the bulk count is index-only; internal workspace files all live under
    ``submissions/`` and are subtracted with a path-index range scan.
    """
    candidates = int(
        connection.execute(
            """
            SELECT COUNT(*) FROM assessment_artifacts
            WHERE engagement_id = ? AND present = 1 AND scratch = 0
              AND length(sha256) = 64
              AND kind NOT IN ('submission', 'submission-version')
            """,
            (engagement_id,),
        ).fetchone()[0]
    )
    internal = int(
        connection.execute(
            f"""
            SELECT COUNT(*) FROM assessment_artifacts
            WHERE engagement_id = ?
              AND relative_path >= 'submissions/' AND relative_path < 'submissions0'
              AND present = 1 AND scratch = 0 AND length(sha256) = 64
              AND kind NOT IN ('submission', 'submission-version')
              AND {_INTERNAL_WORKSPACE_PATH_SQL}
            """,
            (engagement_id,),
        ).fetchone()[0]
    )
    return candidates - internal


def _attachment_rows_by_id(
    connection: Any, engagement_id: int, ids: Iterable[int]
) -> dict[int, dict[str, Any]]:
    """Registration metadata for explicit ids, flagged when internal."""
    wanted = sorted(set(int(value) for value in ids))
    if not wanted:
        return {}
    placeholders = ",".join("?" for _ in wanted)
    rows = connection.execute(
        f"""
        SELECT {_ATTACHMENT_COLUMNS}, {_INTERNAL_WORKSPACE_PATH_SQL} AS internal
        FROM assessment_artifacts
        WHERE engagement_id = ? AND id IN ({placeholders})
        """,
        (engagement_id, *wanted),
    ).fetchall()
    return {int(row["id"]): _serialize_attachment_row(row) for row in rows}


def attachment_page(
    engagement_id: int,
    slug: str,
    *,
    scope: str = "finding",
    query: str = "",
    offset: int = 0,
    limit: int = DEFAULT_ATTACHMENT_PAGE_LIMIT,
) -> dict[str, Any]:
    if scope not in ATTACHMENT_SCOPES:
        raise HTTPException(status_code=400, detail=f"unsupported attachment scope: {scope}")
    if offset < 0:
        raise HTTPException(status_code=400, detail="offset must be non-negative")
    if limit < 1 or limit > MAX_ATTACHMENT_PAGE_LIMIT:
        raise HTTPException(
            status_code=400,
            detail=f"limit must be between 1 and {MAX_ATTACHMENT_PAGE_LIMIT}",
        )
    finding = state_manager.get_finding(engagement_id, slug)
    with get_connection() as connection:
        attachments, total = _eligible_attachment_rows(
            connection,
            engagement_id,
            finding_slug=str(finding["slug"]) if scope == "finding" else None,
            query=query,
            offset=offset,
            limit=limit,
        )
    return {
        "scope": scope,
        "query": query,
        "attachments": attachments,
        "page": _page_metadata(
            offset=offset, limit=limit, returned=len(attachments), total=total,
        ),
    }


def _blind_triage_state(
    engagement_id: int,
    slug: str,
    root: Path,
    finding: Mapping[str, Any],
) -> dict[str, Any]:
    """What the latest packet review covered, for display and default selection.
    Export gating stays in ``_packet_review_issue``.

    ``attachment_ids`` is ``None`` unless the packet manifest is readable and
    every reviewed attachment names a registered artifact.
    """
    state: dict[str, Any] = {
        "required": _blind_triage_required(finding),
        "verdict": None,
        "accepted": False,
        "packet_id": None,
        "decided_at": None,
        "platform": None,
        "reviewed_body_sha256": None,
        "attachments": [],
        "attachment_ids": None,
        "manifest_error": "",
    }
    decision = _latest_decision(engagement_id, "blind_triage_verdict", slug)
    if decision is None:
        return state
    try:
        payload = json.loads(str(decision["payload_json"]))
    except ValueError:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    verdict = str(payload.get("verdict") or "")
    packet_id = str(payload.get("packet_id") or "")
    state.update(
        verdict=verdict or None,
        accepted=bool(re.fullmatch(r"Accept@P[1-5]", verdict)),
        packet_id=packet_id or None,
        decided_at=decision.get("created_at"),
    )
    if not re.fullmatch(r"[0-9a-f]{64}", packet_id):
        state["manifest_error"] = "latest blind triage verdict has no content-addressed packet"
        return state
    try:
        _, raw = _read_stable_file(
            root,
            f"submissions/{slug}/blind-triage/{packet_id}/manifest.json",
            max_bytes=WORKSPACE_CONTEXT_MAX_BYTES,
            label="blind triage packet manifest",
        )
        manifest = json.loads(raw)
    except HTTPException as exc:
        state["manifest_error"] = str(exc.detail)
        return state
    except ValueError as exc:
        state["manifest_error"] = f"blind triage packet manifest is invalid: {exc}"
        return state
    if not isinstance(manifest, dict) or manifest.get("packet_id") != packet_id:
        state["manifest_error"] = "blind triage packet manifest does not match its verdict"
        return state
    inputs = manifest.get("inputs") if isinstance(manifest.get("inputs"), dict) else {}
    submission = inputs.get("submission") if isinstance(inputs.get("submission"), dict) else {}
    state["platform"] = str(manifest.get("platform") or "") or None
    state["reviewed_body_sha256"] = str(submission.get("sha256") or "") or None
    rows = inputs.get("attachments")
    if not isinstance(rows, list):
        state["manifest_error"] = "blind triage packet does not declare selected attachments"
        return state
    state["attachments"] = [
        {
            "artifact_id": row.get("artifact_id") if isinstance(row.get("artifact_id"), int) else None,
            "source_path": str(row.get("source_path") or ""),
            "packet_path": str(row.get("packet_path") or row.get("filename") or ""),
            "media_type": str(row.get("media_type") or ""),
            "bytes": row.get("bytes") if isinstance(row.get("bytes"), int) else None,
            "sha256": str(row.get("sha256") or ""),
        }
        for row in rows
        if isinstance(row, dict)
    ]
    identities = _packet_attachment_identities(rows)
    if identities is None:
        state["manifest_error"] = (
            "blind triage packet attachments do not identify registered artifacts"
        )
    else:
        state["attachment_ids"] = [artifact_id for artifact_id, _sha, _size in identities]
    return state


def _submission_qc_state(
    engagement_id: int,
    slug: str,
    root: Path,
    attachment_ids: list[int],
    workspace: dict[str, Any] | None,
    workspace_error: Blocker | None,
) -> dict[str, Any]:
    """The latest independent QC review, judged against this attachment selection."""
    decision = _latest_decision(engagement_id, "submission_qc_verdict", slug)
    state: dict[str, Any] = {
        "required": submission_qc_required(root),
        "status": "missing", "verdict": None, "packet_id": None,
        "reviewer_dispatch_agent_id": None, "writer_dispatch_agent_id": None,
        "failed_rows": [], "decided_at": None, "issue": "",
    }
    if decision is None:
        return state
    payload = json.loads(decision["payload_json"])
    failed_rows = payload.get("failed_rows")
    state.update(
        verdict=payload.get("verdict"), packet_id=payload.get("packet_id"),
        reviewer_dispatch_agent_id=payload.get("reviewer_dispatch_agent_id"),
        writer_dispatch_agent_id=payload.get("writer_dispatch_agent_id"),
        failed_rows=failed_rows if isinstance(failed_rows, list) else [],
        decided_at=decision["created_at"],
    )
    if payload.get("verdict") != "pass":
        state.update(status="blocked", issue="latest submission QC verdict does not accept this finding")
        return state
    if workspace is None:
        state.update(status="stale", issue=(workspace_error or _WORKSPACE_UNAVAILABLE).message)
        return state
    rows, errors, _total = _resolve_attachments(
        engagement_id, root, attachment_ids, verify_bytes=True,
    )
    issue = errors[0] if errors else _packet_currency_issue(
        decision, slug, root, workspace, str(workspace["context"].get("platform") or ""),
        [(row, b"") for row in rows], decision_kind="submission_qc_verdict",
    )
    state.update(status="stale" if issue else "current", issue=issue.message if issue else "")
    return state


def _resolve_attachments(
    engagement_id: int,
    root: Path,
    ids: list[int],
    *,
    verify_bytes: bool,
) -> tuple[list[dict[str, Any]], list[Blocker], int]:
    """Package rows for ``ids`` plus every problem that would refuse export.

    ``verify_bytes`` re-reads and re-hashes each file without recording a
    mismatch; otherwise the registered metadata stands in for the bytes (a
    listing pre-screen; export always re-hashes).
    """
    rows: list[dict[str, Any]] = []
    errors: list[Blocker] = []
    total = 0
    limit_error = Blocker(
        "attachments_over_limit",
        f"selected attachments exceed the {ATTACHMENTS_TOTAL_MAX_BYTES}-byte total limit",
    )
    if verify_bytes:
        for artifact_id in ids:
            try:
                row, data = _read_attachment(
                    engagement_id, root, artifact_id, record_mismatch=False,
                )
            except HTTPException as exc:
                errors.append(Blocker("attachment_unavailable", str(exc.detail)))
                continue
            total += len(data)
            rows.append(row)
            if total > ATTACHMENTS_TOTAL_MAX_BYTES:
                errors.append(limit_error)
                break
        return rows, errors, total
    with get_connection() as connection:
        registered = _attachment_rows_by_id(connection, engagement_id, ids)
    for artifact_id in ids:
        record = registered.get(artifact_id)
        if record is None:
            errors.append(Blocker(
                "attachment_unavailable",
                f"attachment artifact {artifact_id} was not found in this engagement",
            ))
            continue
        if not record["present"]:
            errors.append(Blocker(
                "attachment_unavailable", f"attachment artifact {artifact_id} is indexed as missing",
            ))
            continue
        if len(str(record.get("sha256") or "")) != _SHA256_LENGTH:
            errors.append(Blocker(
                "attachment_unavailable", f"attachment artifact {artifact_id} changed since registration",
            ))
            continue
        relative_path = str(record["relative_path"])
        total += int(record.get("size_bytes") or 0)
        rows.append(
            {
                "artifact_id": artifact_id,
                "archive_path": (
                    f"attachments/{artifact_id}-{_portable_attachment_basename(relative_path)}"
                ),
                "original_relative_path": relative_path,
                "media_type": str(record.get("media_type") or "application/octet-stream"),
                "size_bytes": int(record.get("size_bytes") or 0),
                "sha256": str(record["sha256"]),
            }
        )
    if total > ATTACHMENTS_TOTAL_MAX_BYTES:
        errors.append(limit_error)
    return rows, errors, total


def _matching_version_number(
    engagement_id: int,
    finding_id: int,
    platform: str,
    sources: Mapping[str, Any],
) -> int | None:
    """The completed version an export of exactly these sources would replay."""
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT version_number FROM assessment_submission_versions
            WHERE engagement_id = ? AND finding_id = ? AND status = 'complete'
              AND platform = ? AND sources_json = ?
            ORDER BY version_number DESC LIMIT 1
            """,
            (engagement_id, finding_id, platform, _canonical_json(sources)),
        ).fetchone()
    return int(row["version_number"]) if row is not None else None


def _captured_version_number(
    latest: Mapping[str, Any] | None,
    workspace: Mapping[str, Any] | None,
    attachment_ids: Iterable[int],
) -> int | None:
    """The completed version that already captured the current body, or None.

    The latest complete version captured it when its external body hash and
    source finding row version are the workspace's current ones and it carries
    exactly ``attachment_ids``. The listing's ``exported`` state and readiness's
    body match both answer from this, so the two reads cannot disagree.
    ``latest`` is a version row (``attachment_ids_json``) or a serialized
    version (``attachment_ids``).
    """
    if latest is None or workspace is None:
        return None
    captured_ids = (
        latest["attachment_ids"] if "attachment_ids" in latest
        else _json_list(latest.get("attachment_ids_json"))
    )
    if (
        str(latest["submission_sha256"]) != workspace["external_body_sha256"]
        or int(latest["source_finding_row_version"]) != int(workspace["finding"]["row_version"])
        or sorted(int(value) for value in captured_ids) != sorted(attachment_ids)
    ):
        return None
    return int(latest["version_number"])


_RENDER_FINAL = "vigil assess export submission {slug} --platform {platform}"
_RENDER_DRAFT = _RENDER_FINAL + " --draft"
_RECORD_DECISION = "vigil assess contract agent decision"
_REBUILD_PACKET = "vigil assess export triage-packet {slug}{attachment_args}"
_QC_REVIEW = (
    "Have a report-writer dispatch separate from the writer review the triage "
    "packet for exactly this body and attachment selection, then record its "
    "submission_qc_verdict. Fixes go back to the writer and need a new packet and review."
)
_BLIND_REVIEW = (
    "Build a blind-triage packet for exactly this body and attachment selection, "
    "then record the independent reviewer's Accept verdict."
)
_BRIEF_UNREADABLE = (
    "Restore the engagement's ENGAGEMENT.md program brief. If its content changed, "
    "build a new triage packet and repeat the review."
)
_REHEARSE = (
    "Have an independent tester rehearse the authored steps and record a "
    "repro_rehearsal decision."
)
_VERIFY = (
    "Verify the finding with healthy durable proof (see Proof work), "
    "then render the final submission again."
)
_RERENDER = (
    "The workspace files no longer match their render or registration. "
    "Render the final submission again so the CLI rewrites and registers them."
)
_REDRAFT = "Render a draft submission, review it, then render the final submission."
_DESELECT = "Deselect the attachment, or register its current bytes again before exporting."
# (fix, command) per blocker code. Commands are formatted with the finding's
# slug, platform, and attachment selection.
_BLOCKER_GUIDANCE: dict[str, tuple[str, str]] = {
    "submission_qc_missing": (_QC_REVIEW, _RECORD_DECISION),
    "submission_qc_not_accepted": (_QC_REVIEW, _RECORD_DECISION),
    "submission_qc_packet_invalid": (_QC_REVIEW, _RECORD_DECISION),
    "submission_qc_package_changed": (_QC_REVIEW, _RECORD_DECISION),
    "submission_qc_brief_unreadable": (_BRIEF_UNREADABLE, _REBUILD_PACKET),
    "submission_qc_brief_changed": (
        "The program brief (ENGAGEMENT.md) changed after the QC review. Build a new "
        "triage packet, then have a report-writer dispatch separate from the writer "
        "review it and record submission_qc_verdict.",
        _REBUILD_PACKET,
    ),
    "blind_triage_missing": (_BLIND_REVIEW, _REBUILD_PACKET),
    "blind_triage_not_accepted": (_BLIND_REVIEW, _REBUILD_PACKET),
    "blind_triage_packet_invalid": (_BLIND_REVIEW, _REBUILD_PACKET),
    "blind_triage_package_changed": (_BLIND_REVIEW, _REBUILD_PACKET),
    "blind_triage_brief_unreadable": (_BRIEF_UNREADABLE, _REBUILD_PACKET),
    "blind_triage_brief_changed": (
        "The program brief (ENGAGEMENT.md) changed after the blind review. Build a new "
        "triage packet, then record an independent blind-reviewer's Accept verdict on it.",
        _REBUILD_PACKET,
    ),
    "blind_triage_rubric_unreadable": (
        f"Restore the installed blind-triage rubric ({_RUBRIC_PATH}) with its "
        "rubric_version frontmatter field, then check readiness again.",
        "",
    ),
    "blind_triage_rubric_changed": (
        "The blind-triage rubric changed in a way that can change a verdict. Build a new "
        "triage packet, which embeds the installed rubric, then record an independent "
        "blind-reviewer's Accept verdict on it.",
        _REBUILD_PACKET,
    ),
    "reproduction_unchecked": (_REHEARSE, _RECORD_DECISION),
    "reproduction_not_confirmed": (_REHEARSE, _RECORD_DECISION),
    "reproduction_changed": (_REHEARSE, _RECORD_DECISION),
    "claim_review_pending": (
        "Record an independent claim-equivalence review, or verify the finding again.",
        _RECORD_DECISION,
    ),
    "report_readiness": (
        "Resolve the report-readiness blocker named for this finding (Overview), "
        "then render the final submission again.",
        _RENDER_FINAL,
    ),
    "render_readiness_blockers": (
        "Resolve the report-readiness blockers the render captured for this finding "
        "(Overview), then render the final submission again.",
        _RENDER_FINAL,
    ),
    "attachment_unavailable": (_DESELECT, ""),
    "attachments_over_limit": (_DESELECT, ""),
    "workspace_missing": (_REDRAFT, _RENDER_DRAFT),
    "workspace_unreadable": (_RERENDER, _RENDER_FINAL),
    "workspace_unregistered": (_RERENDER, _RENDER_FINAL),
    "workspace_unbound": (_RERENDER, _RENDER_FINAL),
    "external_body_unreadable": (_RERENDER, _RENDER_FINAL),
    "draft_render": ("Render the final submission once the draft has no open markers.", _RENDER_FINAL),
    "missing_fields": ("Author the fields the draft marks as missing, then render again.", _RENDER_DRAFT),
    "hygiene_warnings": (
        "Remove the internal identifiers the render flagged, then render again.", _RENDER_DRAFT,
    ),
    "finding_not_reportable": (
        "Move the finding to a reportable workflow status before exporting.",
        "vigil assess contract finding update",
    ),
    "finding_unverified": (_VERIFY, "vigil assess contract finding verify"),
    "no_durable_proof": (_VERIFY, "vigil assess contract finding verify"),
    "no_proof_receipt": (_VERIFY, "vigil assess contract finding verify"),
    "unhealthy_proof": (_VERIFY, "vigil assess contract finding verify"),
    "workspace_stale": (
        "The finding changed after this render. Render the final submission again.", _RENDER_FINAL,
    ),
    "platform_unsupported": (
        "Render the final submission again with a supported --platform.", _RENDER_FINAL,
    ),
    "platform_mismatch": (
        "Export with the platform the submission was rendered for, or render it again "
        "with this --platform.",
        _RENDER_FINAL,
    ),
}
_WORKSPACE_UNAVAILABLE = Blocker("workspace_unreadable", "submission workspace is unavailable")


def _blocker_guidance(
    blocker: Blocker, *, slug: str, platform: str, attachment_ids: list[int],
) -> dict[str, str]:
    """What to do about one export blocker, looked up by its code, with the CLI command."""
    values = {
        "slug": slug,
        "platform": platform or "<bugcrowd|hackerone|direct|ghsa>",
        "attachment_args": "".join(f" --attachment-id {value}" for value in attachment_ids),
    }
    guidance = _BLOCKER_GUIDANCE.get(blocker.code)
    if guidance is None:
        return {
            "code": blocker.code,
            "message": blocker.message,
            "fix": (
                f"No fix is registered for blocker code {blocker.code!r}; "
                "resolve what the message names, then check readiness again."
            ),
            "command": "",
        }
    fix, command = guidance
    return {
        "code": blocker.code,
        "message": blocker.message,
        "fix": fix,
        "command": command.format(**values),
    }


def _publication_readiness(
    engagement_id: int,
    slug: str,
    attachment_ids: list[int],
    *,
    root: Path,
    workspace: Mapping[str, Any] | None,
    workspace_error: Blocker | None,
    verify_bytes: bool,
    latest: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Every gate an export of ``attachment_ids`` would hit, without writing.

    This mirrors ``export_version``'s refusals; export re-checks all of them
    (and records attachment mismatches) inside its own write path.

    ``existing_version_number`` names the version that already holds this
    selection: one an export of exactly these sources would replay
    (``existing_version_match`` ``sources``), else ``latest`` when it captured
    the current body with these attachments (``body``, the listing's
    ``exported`` rule), whatever the other gates now say.
    """
    ids = sorted(attachment_ids)
    blockers: list[Blocker] = []
    platform = ""
    total_bytes = 0
    existing_version_number: int | None = None
    existing_version_match: str | None = None
    if workspace is None:
        blockers.append(workspace_error or _WORKSPACE_UNAVAILABLE)
    else:
        blockers.extend(workspace["blockers"])
        platform = str(workspace["context"].get("platform") or "")
        if platform not in SUBMISSION_PLATFORMS:
            blockers.append(
                Blocker("platform_unsupported", "submission context names no supported platform")
            )
            platform = ""
        artifact: dict[str, Any] | None = None
        try:
            artifact = _workspace_artifact(
                engagement_id,
                relative_path=workspace["submission_path"],
                finding_slug=slug,
                sha256=workspace["submission_sha256"],
            )
        except HTTPException as exc:
            blockers.append(Blocker("workspace_unregistered", str(exc.detail)))
        attachment_rows, attachment_errors, total_bytes = _resolve_attachments(
            engagement_id, root, ids, verify_bytes=verify_bytes,
        )
        blockers.extend(attachment_errors)
        if not attachment_errors:
            for decision_kind in _PACKET_REVIEW_LABELS:
                review_issue = _packet_review_issue(
                    engagement_id, slug, root, dict(workspace), platform,
                    [(row, b"") for row in attachment_rows],
                    decision_kind=decision_kind,
                )
                if review_issue:
                    blockers.append(review_issue)
        reproduction_issue = _reproduction_issue(engagement_id, slug, workspace["finding"])
        if reproduction_issue:
            blockers.append(reproduction_issue)
        if artifact is not None and platform and not attachment_errors:
            existing_version_number = _matching_version_number(
                engagement_id,
                int(workspace["finding"]["id"]),
                platform,
                _export_sources(slug, workspace, int(artifact["id"]), attachment_rows),
            )
        if existing_version_number is not None:
            existing_version_match = "sources"
        else:
            existing_version_number = _captured_version_number(latest, workspace, ids)
            if existing_version_number is not None:
                existing_version_match = "body"
    unique = list(dict.fromkeys(blockers))
    return {
        "attachment_ids": ids,
        "final_ready": not unique,
        "blockers": [blocker.message for blocker in unique],
        "items": [
            _blocker_guidance(item, slug=slug, platform=platform, attachment_ids=ids)
            for item in unique
        ],
        "existing_version_number": existing_version_number,
        "existing_version_match": existing_version_match,
        "attachment_total_bytes": total_bytes,
        "attachment_limit_bytes": ATTACHMENTS_TOTAL_MAX_BYTES,
        "platform": platform or None,
        "external_body_sha256": workspace["external_body_sha256"] if workspace else "",
        "submission_sha256": workspace["submission_sha256"] if workspace else "",
        "finding_row_version": (
            int(workspace["finding"]["row_version"]) if workspace else None
        ),
    }


def publication_readiness(
    engagement_id: int,
    slug: str,
    attachment_ids: Iterable[int] = (),
) -> dict[str, Any]:
    """Blockers for exporting ``slug`` with exactly ``attachment_ids`` (a read)."""
    ids = [int(value) for value in attachment_ids]
    if len(ids) != len(set(ids)):
        raise HTTPException(status_code=400, detail="attachment_ids must not contain duplicates")
    finding = state_manager.get_finding(engagement_id, slug)
    canonical_slug = str(finding["slug"])
    workspace, workspace_error = _workspace_or_error(engagement_id, canonical_slug)
    readiness = _publication_readiness(
        engagement_id,
        canonical_slug,
        ids,
        root=_engagement_root(engagement_id),
        workspace=workspace,
        workspace_error=workspace_error,
        verify_bytes=True,
        latest=_latest_complete_version(engagement_id, int(finding["id"])),
    )
    readiness["submission_qc"] = _submission_qc_state(
        engagement_id, canonical_slug, _engagement_root(engagement_id), ids,
        workspace, workspace_error,
    )
    return {"finding_slug": canonical_slug, **readiness}


def _latest_complete_version(engagement_id: int, finding_id: int) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT versions.*, findings.row_version AS current_finding_row_version
            FROM assessment_submission_versions AS versions
            JOIN assessment_findings AS findings ON findings.id = versions.finding_id
            WHERE versions.engagement_id = ? AND versions.finding_id = ?
              AND versions.status = 'complete'
            ORDER BY versions.version_number DESC LIMIT 1
            """,
            (engagement_id, finding_id),
        ).fetchone()
    return _serialize_version(dict(row)) if row is not None else None


def _supported_platform(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    return text if text in SUBMISSION_PLATFORMS else None


def submission_detail(
    engagement_id: int,
    slug: str,
    *,
    attachment_limit: int = DEFAULT_ATTACHMENT_PAGE_LIMIT,
    version_offset: int = 0,
    version_limit: int = DEFAULT_SUBMISSION_PAGE_LIMIT,
    pending_version_offset: int = 0,
    pending_version_limit: int = DEFAULT_SUBMISSION_PAGE_LIMIT,
) -> dict[str, Any]:
    """One finding's submission desk: documents, review state, and history.

    Readiness is evaluated for the default attachment selection: the set the
    latest blind-triage packet reviewed, else the latest version's set, else
    none. ``publication_readiness`` evaluates any other selection.
    """
    if attachment_limit < 1 or attachment_limit > MAX_ATTACHMENT_PAGE_LIMIT:
        raise HTTPException(
            status_code=400,
            detail=(
                "attachment_limit must be between 1 and "
                f"{MAX_ATTACHMENT_PAGE_LIMIT}"
            ),
        )
    _validate_offset_page(offset=version_offset, limit=version_limit, label="version")
    _validate_offset_page(
        offset=pending_version_offset,
        limit=pending_version_limit,
        label="pending_version",
    )
    finding = state_manager.get_finding(engagement_id, slug)
    canonical_slug = str(finding["slug"])
    root = _engagement_root(engagement_id)
    workspace, workspace_error = _workspace_or_error(engagement_id, canonical_slug)
    triage = _blind_triage_state(engagement_id, canonical_slug, root, finding)
    latest_version = _latest_complete_version(engagement_id, int(finding["id"]))
    if triage["attachment_ids"] is not None:
        default_ids, default_source = list(triage["attachment_ids"]), "blind_triage"
    elif latest_version is not None:
        default_ids, default_source = list(latest_version["attachment_ids"]), "latest_version"
    else:
        default_ids, default_source = [], "none"
    readiness = _publication_readiness(
        engagement_id,
        canonical_slug,
        default_ids,
        root=root,
        workspace=workspace,
        workspace_error=workspace_error,
        verify_bytes=True,
        latest=latest_version,
    )
    readiness["submission_qc"] = _submission_qc_state(
        engagement_id, canonical_slug, root, default_ids, workspace, workspace_error,
    )
    submission_path, context_path = _workspace_paths(canonical_slug)
    if workspace is not None:
        external_body = bytes(workspace["external_body"])
        try:
            external_text = external_body.decode("utf-8")
            external_valid = True
        except UnicodeDecodeError:
            external_text = external_body.decode("utf-8", errors="replace")
            external_valid = False
        workspace_payload = {
            "present": True,
            "submission_path": workspace["submission_path"],
            "context_path": workspace["context_path"],
            "markdown": workspace["markdown_text"],
            "external_body": external_text,
            "external_body_valid_utf8": external_valid,
            "submission_sha256": workspace["submission_sha256"],
            "external_body_sha256": workspace["external_body_sha256"],
            "recipient_guidance_sha256": workspace.get("recipient_guidance_sha256"),
            "platform_fields_sha256": workspace.get("platform_fields_sha256"),
            "platform_fields": workspace["context"].get("platform_fields"),
            "context": workspace["context"],
            "final_ready": readiness["final_ready"],
            "blockers": readiness["blockers"],
        }
    else:
        workspace_payload = {
            "present": False,
            "submission_path": submission_path,
            "context_path": context_path,
            "markdown": "",
            "external_body": "",
            "external_body_valid_utf8": True,
            "submission_sha256": "",
            "external_body_sha256": "",
            "context": {},
            "final_ready": False,
            "blockers": readiness["blockers"],
        }
    with get_connection() as connection:
        eligible, eligible_total = _eligible_attachment_rows(
            connection,
            engagement_id,
            finding_slug=canonical_slug,
            query="",
            offset=0,
            limit=attachment_limit,
        )
        engagement_attachment_total = _engagement_attachment_total(connection, engagement_id)
        default_rows = _attachment_rows_by_id(connection, engagement_id, default_ids)
        pending_version_total = int(
            connection.execute(
                """
                SELECT COUNT(*) FROM assessment_submission_versions
                WHERE engagement_id = ? AND finding_id = ? AND status != 'complete'
                """,
                (engagement_id, int(finding["id"])),
            ).fetchone()[0]
        )
        pending_rows = connection.execute(
            """
            SELECT versions.*, findings.slug AS finding_slug
            FROM assessment_submission_versions AS versions
            JOIN assessment_findings AS findings ON findings.id = versions.finding_id
            WHERE versions.engagement_id = ? AND versions.finding_id = ?
              AND versions.status != 'complete'
            ORDER BY versions.version_number DESC
            LIMIT ? OFFSET ?
            """,
            (
                engagement_id,
                int(finding["id"]),
                pending_version_limit,
                pending_version_offset,
            ),
        ).fetchall()
    versions, versions_page = list_versions(
        engagement_id,
        canonical_slug,
        limit=version_limit,
        offset=version_offset,
    )
    pending_versions = [
        _serialize_pending_version(dict(row)) for row in pending_rows
    ]
    platform = (
        _supported_platform(workspace["context"].get("platform") if workspace else None)
        or _supported_platform(latest_version["platform"] if latest_version else None)
        or _supported_platform(finding.get("submission_platform"))
    )
    return {
        "finding": finding,
        "workspace": workspace_payload,
        "platform": platform,
        "blind_triage": triage,
        "submission_qc": readiness["submission_qc"],
        "latest_version": latest_version,
        "default_attachment_ids": default_ids,
        "default_attachment_source": default_source,
        "default_attachments": [
            default_rows[artifact_id] for artifact_id in default_ids if artifact_id in default_rows
        ],
        "readiness": readiness,
        "eligible_attachments": eligible,
        "eligible_attachments_page": _page_metadata(
            offset=0, limit=attachment_limit, returned=len(eligible), total=eligible_total,
        ),
        "engagement_attachment_total": engagement_attachment_total,
        "versions": versions,
        "versions_page": versions_page,
        "pending_version_count": pending_version_total,
        "pending_versions": pending_versions,
        "pending_versions_page": _page_metadata(
            offset=pending_version_offset,
            limit=pending_version_limit,
            returned=len(pending_versions),
            total=pending_version_total,
        ),
    }


def _classify_submission(
    engagement_id: int,
    row: Mapping[str, Any],
    latest: Mapping[str, Any] | None,
    *,
    root: Path,
    report_cache: dict[str, Any],
) -> tuple[str, str, list[str], str | None]:
    """(queue state, plain reason, export blockers, rendered platform) for one finding.

    Uses the same workspace, triage, and reproduction checks as export, with
    registered attachment metadata standing in for a byte re-hash.
    """
    slug = str(row["slug"])
    submission_status = str(row["submission_status"] or "none")
    if submission_status not in {"", "none"}:
        return "filed", f"Filed · {submission_status.replace('_', ' ')}", [], None
    if row["verification_status"] not in _EXPORTABLE_VERIFICATION_STATUSES:
        return (
            "not_candidate",
            f"Verification is {str(row['verification_status']).replace('_', ' ')}",
            [],
            None,
        )
    if row["workflow_status"] not in _REPORTABLE_STATUSES:
        return (
            "not_candidate",
            f"Workflow status {row['workflow_status']} is not reportable",
            [],
            None,
        )
    submission_path, _context_path = _workspace_paths(slug)
    if not os.path.lexists(root.joinpath(*PurePosixPath(submission_path).parts)):
        return "needs_draft", "No rendered submission yet", [], None
    if "report" not in report_cache:
        report_cache["report"] = report_readiness(engagement_id)
    workspace, workspace_error = _workspace_or_error(
        engagement_id, slug, report_cache["report"]
    )
    if workspace is None:
        error = (workspace_error or _WORKSPACE_UNAVAILABLE).message
        return "blocked", error, [error], None
    platform = _supported_platform(workspace["context"].get("platform"))
    # The selection the submission desk defaults to: the blind-triage packet's
    # reviewed set, else the latest version's, else none.
    triage = _blind_triage_state(engagement_id, slug, root, workspace["finding"])
    if triage["attachment_ids"] is not None:
        ids = list(triage["attachment_ids"])
    elif latest is not None:
        ids = [int(value) for value in _json_list(latest["attachment_ids_json"])]
    else:
        ids = []
    captured = _captured_version_number(latest, workspace, ids)
    if captured is not None:
        return "exported", f"Current body captured as v{captured}", [], platform
    readiness = _publication_readiness(
        engagement_id,
        slug,
        ids,
        root=root,
        workspace=workspace,
        workspace_error=None,
        verify_bytes=False,
        latest=latest,
    )
    if readiness["final_ready"]:
        return "ready", "Ready to export", [], platform
    return "blocked", readiness["blockers"][0], readiness["blockers"], platform


def list_submissions(
    engagement_id: int,
    *,
    limit: int = DEFAULT_SUBMISSION_PAGE_LIMIT,
    offset: int = 0,
    readiness: str = "actionable",
    severities: Iterable[str] = (),
    platforms: Iterable[str] = (),
    query: str = "",
    changed_within_hours: int | None = None,
) -> dict[str, Any]:
    """The submissions desk: every non-merged finding with a server-computed
    queue state, filtered and paged newest-changed first.

    ``counts`` cover every finding; ``facets`` cover the findings that match
    the readiness, search, and recency filters.
    """
    _validate_offset_page(offset=offset, limit=limit, label="finding")
    if readiness not in LISTING_FILTERS:
        raise HTTPException(status_code=400, detail=f"unsupported readiness filter: {readiness}")
    if changed_within_hours is not None and changed_within_hours < 1:
        raise HTTPException(status_code=400, detail="changed_within_hours must be positive")
    root = _engagement_root(engagement_id)
    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT findings.id, findings.slug, findings.title, findings.severity,
                   findings.status AS workflow_status,
                   findings.verification_status, findings.submission_status,
                   findings.submission_platform, findings.submission_ref,
                   findings.submission_url, findings.row_version,
                   findings.created_at, findings.updated_at,
                   COUNT(CASE WHEN versions.status = 'complete' THEN 1 END) AS version_count,
                   COUNT(CASE WHEN versions.status = 'staging' THEN 1 END)
                       AS staging_version_count,
                   COUNT(CASE WHEN versions.status = 'failed' THEN 1 END)
                       AS failed_version_count,
                   MAX(CASE WHEN versions.status = 'complete' THEN versions.version_number END)
                       AS latest_version_number
            FROM assessment_findings AS findings
            LEFT JOIN assessment_submission_versions AS versions
              ON versions.finding_id = findings.id
             AND versions.engagement_id = findings.engagement_id
            WHERE findings.engagement_id = ?
              AND findings.status NOT IN ('merged', 'false_positive')
            GROUP BY findings.id
            ORDER BY findings.updated_at DESC, findings.id DESC
            """,
            (engagement_id,),
        ).fetchall()
        latest_rows = connection.execute(
            """
            SELECT versions.finding_id, versions.version_number, versions.platform,
                   versions.completed_at, versions.submission_sha256,
                   versions.source_finding_row_version, versions.attachment_ids_json
            FROM assessment_submission_versions AS versions
            WHERE versions.engagement_id = ? AND versions.status = 'complete'
              AND versions.version_number = (
                  SELECT MAX(newest.version_number)
                  FROM assessment_submission_versions AS newest
                  WHERE newest.engagement_id = versions.engagement_id
                    AND newest.finding_id = versions.finding_id
                    AND newest.status = 'complete'
              )
            """,
            (engagement_id,),
        ).fetchall()
        staging_count = connection.execute(
            """
            SELECT COUNT(*) FROM assessment_submission_versions
            WHERE engagement_id = ? AND status = 'staging'
            """,
            (engagement_id,),
        ).fetchone()[0]
        failed_count = connection.execute(
            """
            SELECT COUNT(*) FROM assessment_submission_versions
            WHERE engagement_id = ? AND status = 'failed'
            """,
            (engagement_id,),
        ).fetchone()[0]
    latest_by_finding = {int(row["finding_id"]): dict(row) for row in latest_rows}
    report_cache: dict[str, Any] = {}
    findings: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        latest = latest_by_finding.get(int(row["id"]))
        state, reason, blockers, rendered_platform = _classify_submission(
            engagement_id, item, latest, root=root, report_cache=report_cache,
        )
        item.update(
            readiness=state,
            readiness_reason=reason,
            blocker_count=len(blockers),
            first_blocker=blockers[0] if blockers else "",
            latest_version_platform=latest["platform"] if latest else None,
            latest_version_completed_at=latest["completed_at"] if latest else None,
            default_platform=(
                rendered_platform
                or _supported_platform(latest["platform"] if latest else None)
                or _supported_platform(item["submission_platform"])
            ),
        )
        findings.append(item)

    counts = {state: 0 for state in LISTING_STATES}
    for item in findings:
        counts[item["readiness"]] += 1
    counts["incomplete_exports"] = sum(
        1 for item in findings
        if item["staging_version_count"] or item["failed_version_count"]
    )
    counts["actionable"] = sum(counts[state] for state in _ACTIONABLE_STATES)
    counts["all"] = len(findings)

    def matches_state(item: Mapping[str, Any]) -> bool:
        if readiness == "all":
            return True
        if readiness == "actionable":
            return item["readiness"] in _ACTIONABLE_STATES
        if readiness == "incomplete_exports":
            return bool(item["staging_version_count"] or item["failed_version_count"])
        return item["readiness"] == readiness

    needle = query.strip().lower()
    cutoff = (
        datetime.now(timezone.utc).timestamp() - changed_within_hours * 3600
        if changed_within_hours is not None
        else None
    )

    def matches_context(item: Mapping[str, Any]) -> bool:
        if needle and needle not in f"{item['slug']}\n{item['title']}".lower():
            return False
        if cutoff is not None:
            changed = parse_utc(str(item["updated_at"] or "").strip())
            if changed is None or changed.timestamp() < cutoff:
                return False
        return True

    severity_filter = {str(value).lower() for value in severities if str(value).strip()}
    platform_filter = {str(value).lower() for value in platforms if str(value).strip()}
    in_context = [item for item in findings if matches_state(item) and matches_context(item)]
    facets: dict[str, dict[str, int]] = {"severity": {}, "platform": {}}
    for item in in_context:
        severity = str(item["severity"] or "").lower()
        platform = item["default_platform"] or "none"
        facets["severity"][severity] = facets["severity"].get(severity, 0) + 1
        facets["platform"][platform] = facets["platform"].get(platform, 0) + 1
    selected = [
        item
        for item in in_context
        if (not severity_filter or str(item["severity"] or "").lower() in severity_filter)
        and (not platform_filter or (item["default_platform"] or "none") in platform_filter)
    ]
    page = selected[offset:offset + limit]
    return {
        "findings": page,
        "findings_page": _page_metadata(
            offset=offset,
            limit=limit,
            returned=len(page),
            total=len(selected),
        ),
        "counts": counts,
        "facets": facets,
        "staging_count": int(staging_count),
        "failed_count": int(failed_count),
    }


def read_version(
    engagement_id: int, slug: str, version_number: int
) -> tuple[bytes, str, str]:
    finding = state_manager.get_finding(engagement_id, slug)
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT * FROM assessment_submission_versions
            WHERE engagement_id = ? AND finding_id = ? AND version_number = ?
              AND status = 'complete'
            """,
            (engagement_id, int(finding["id"]), version_number),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="completed submission version not found")
    engagement = _engagement_or_404(engagement_id)
    root = Path(engagement.engagement_root).expanduser().resolve()
    _normalized, data = _read_stable_file(
        root,
        str(row["relative_path"]),
        max_bytes=PACKAGE_MAX_BYTES,
        label="submission version",
        package_path=True,
    )
    if len(data) != int(row["size_bytes"]) or _sha256(data) != str(row["sha256"]):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="submission version bytes no longer match immutable metadata",
        )
    filename = Path(str(row["relative_path"])).name
    return data, str(row["media_type"]), filename


def recover_exports(
    engagement_id: int,
    *,
    actor_surface: str,
    orphan_after: str = "",
    orphan_limit: int = DEFAULT_SUBMISSION_PAGE_LIMIT,
    failed_version_offset: int = 0,
    failed_version_limit: int = DEFAULT_SUBMISSION_PAGE_LIMIT,
) -> dict[str, Any]:
    if actor_surface not in ACTOR_SURFACES:
        raise HTTPException(status_code=400, detail=f"unsupported actor surface: {actor_surface}")
    _validate_offset_page(
        offset=failed_version_offset,
        limit=failed_version_limit,
        label="failed_version",
    )
    engagement = _engagement_or_404(engagement_id)
    activity_service.record_activity_entry(
        engagement_id,
        actor_kind="system",
        actor_name=actor_surface,
        title="Submission export recovery",
        action="recover_submission_exports",
        result="recovery requested",
        metadata={
            "actor_surface": actor_surface,
            "orphan_after": orphan_after,
            "orphan_limit": orphan_limit,
            "failed_version_offset": failed_version_offset,
            "failed_version_limit": failed_version_limit,
        },
    )
    root = Path(engagement.engagement_root).expanduser().resolve()
    with get_connection() as connection:
        known_staging = {
            str(row["staging_relative_path"])
            for row in connection.execute(
                """
                SELECT staging_relative_path FROM assessment_submission_versions
                WHERE engagement_id = ?
                """,
                (engagement_id,),
            ).fetchall()
        }
        rows = [
            dict(row)
            for row in connection.execute(
                """
                SELECT * FROM assessment_submission_versions
                WHERE engagement_id = ? AND status = 'staging'
                ORDER BY id
                """,
                (engagement_id,),
            ).fetchall()
        ]
    recovered: list[int] = []
    for row in rows:
        try:
            _atomic_publish(
                root,
                str(row["staging_relative_path"]),
                str(row["relative_path"]),
                str(row["sha256"]),
            )
            _complete_version(engagement_id, row)
        except (HTTPException, OSError) as exc:
            reason = str(exc.detail) if isinstance(exc, HTTPException) else str(exc)
            with get_connection() as connection:
                connection.execute(
                    """
                    UPDATE assessment_submission_versions
                    SET status = 'failed', failure_reason = ?
                    WHERE id = ? AND status = 'staging'
                    """,
                    (reason, int(row["id"])),
                )
        else:
            recovered.append(int(row["id"]))
    orphaned, orphaned_page = _orphaned_staging_page(
        root,
        known_staging,
        after=orphan_after,
        limit=orphan_limit,
    )
    with get_connection() as connection:
        failed_version_total = int(
            connection.execute(
                """
                SELECT COUNT(*) FROM assessment_submission_versions
                WHERE engagement_id = ? AND status = 'failed'
                """,
                (engagement_id,),
            ).fetchone()[0]
        )
        failed_rows = connection.execute(
            """
            SELECT versions.*, findings.slug AS finding_slug
            FROM assessment_submission_versions AS versions
            JOIN assessment_findings AS findings ON findings.id = versions.finding_id
            WHERE versions.engagement_id = ? AND versions.status = 'failed'
            ORDER BY versions.id
            LIMIT ? OFFSET ?
            """,
            (engagement_id, failed_version_limit, failed_version_offset),
        ).fetchall()
    failed_versions = [
        _serialize_pending_version(dict(row)) for row in failed_rows
    ]
    return {
        "actor_surface": actor_surface,
        "recovered_version_ids": recovered,
        "failed_version_ids": [row["id"] for row in failed_versions],
        "failed_versions": failed_versions,
        "failed_versions_page": _page_metadata(
            offset=failed_version_offset,
            limit=failed_version_limit,
            returned=len(failed_versions),
            total=failed_version_total,
        ),
        "orphaned_staging_paths": orphaned,
        "orphaned_staging_page": orphaned_page,
    }
