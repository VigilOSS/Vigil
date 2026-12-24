from __future__ import annotations

import datetime as dt
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
import errno
import hashlib
import json
import mimetypes
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException, status

from ..db import get_connection
from . import activity
from .events import _engagement_or_404
from .search import canonical_finding_alias, expanded_fts_query
from .sql_like import escape_like

PREVIEW_BYTES = 4096
# Verified command-output registration receives a bounded sample from the
# retention owner. Ordinary registered text is indexed in full below; this
# remaining sealed-output boundary is reported as ``index_status=partial``.
VERIFIED_OUTPUT_INDEX_BYTES = 16384
GET_CONTENT_BYTES = 65536


def _utcnow_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _engagement_root(engagement_id: int) -> tuple[Any, Path]:
    engagement = _engagement_or_404(engagement_id)
    return engagement, Path(engagement.engagement_root).resolve()


def _normalize_relative_path(root: Path, path_value: str) -> str:
    value = str(path_value or "").strip()
    if not value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="artifact path is required"
        )
    if "://" in value and urlparse(value).scheme != "file":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="artifact path must be engagement-local",
        )
    raw_path = Path(value)
    candidate = raw_path.expanduser() if raw_path.is_absolute() else root / raw_path
    # Canonicalise platform aliases such as macOS ``/var`` → ``/private/var``
    # for the containment comparison. The returned relative path is then
    # re-opened component-by-component with O_NOFOLLOW, so this resolution is
    # not trusted as the read authorization.
    normalized = candidate.resolve(strict=False)
    try:
        relative = normalized.relative_to(root)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="artifact path must be inside the engagement directory",
        ) from exc
    return relative.as_posix()


def retained_stream_relative_path(root: Path, command, stream: str) -> str | None:
    """Return the stored stream's local path, empty if absent, None if unsafe."""
    path = command[f"{stream}_artifact_ref"]
    if not path and command["route"] != "host_exec":
        path = command[f"{stream}_path"]
    value = str(path or "").strip()
    if not value:
        return ""
    if "\x00" in value:
        return None
    try:
        candidate = Path(value).expanduser()
    except RuntimeError:
        return None
    if candidate.is_absolute():
        prefix = root
        if not candidate.is_relative_to(root):
            # A persisted absolute path may spell the root through a platform
            # alias (/var on macOS). Resolve only up to the root. Resolving a
            # symlink below it would substitute a different registered stream.
            try:
                prefix = next(
                    parent for parent in reversed(candidate.parents)
                    if parent.resolve(strict=False) == root
                )
            except (OSError, ValueError, RuntimeError, StopIteration):
                return None
        candidate = candidate.relative_to(prefix)
    if ".." in candidate.parts:
        return None
    return candidate.as_posix()


def _open_registered_artifact(root: Path | int, relative_path: str) -> int | None:
    """Open one registered path without following any component symlink."""
    parts = Path(relative_path).parts
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    leaf_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    opened: list[int] = []
    try:
        if not parts:
            return os.open(root, leaf_flags)
        current = os.dup(root) if isinstance(root, int) else os.open(root, directory_flags)
        opened.append(current)
        for component in parts[:-1]:
            current = os.open(component, directory_flags, dir_fd=current)
            opened.append(current)
        try:
            return os.open(parts[-1], leaf_flags, dir_fd=current)
        except FileNotFoundError:
            return None
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            detail = "artifact path must not traverse a symlink"
        else:
            detail = "artifact path could not be opened safely"
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=detail,
        ) from exc
    finally:
        for descriptor in reversed(opened):
            os.close(descriptor)


def _mark_absent(data: dict[str, Any]) -> None:
    data["present"] = False
    data["index_status"] = "missing"
    data["absent_since_last_index"] = (
        "the index last saw this file, but it is not on disk now; "
        f"`vigil assess artifact refresh {data.get('id')}` records that"
    )


def _apply_live_presence(root: Path, rows: list[dict[str, Any]]) -> None:
    """Report each row the index holds as present by what is on disk now.

    The stored flag changes only on register and refresh, so a file deleted
    since then would otherwise read present. Read-only: the row is not rewritten.
    """
    if not any(data.get("present") for data in rows):
        return
    try:
        root_descriptor = os.open(
            root, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_DIRECTORY", 0),
        )
    except OSError:
        for data in rows:
            if data.get("present"):
                _mark_absent(data)
        return
    try:
        for data in rows:
            if not data.get("present"):
                continue
            try:
                descriptor = _open_registered_artifact(root_descriptor, str(data["relative_path"]))
            except HTTPException:
                descriptor = None
            if descriptor is None:
                _mark_absent(data)
            else:
                os.close(descriptor)
    finally:
        os.close(root_descriptor)


def _guess_kind(relative_path: str, explicit: str = "") -> str:
    if explicit.strip():
        return explicit.strip()
    path = relative_path.lower()
    if path.startswith("notes/"):
        return "note"
    if path.startswith("findings_payloads/"):
        return "finding-payload"
    if path.startswith("tools/exploit-state/"):
        return "exploit-state"
    if path.startswith("scans/reports/"):
        return "scan-report"
    if path.startswith("downloads/"):
        return "download"
    if path.startswith("ir/alerts/"):
        return "ir-alert"
    if path.startswith("ir/evidence/"):
        return "ir-evidence"
    if path.startswith("ir/reports/"):
        return "ir-report"
    if path.startswith("tmp/"):
        return "tmp-reference"
    if "command-runs" in path:
        return "command-run-output"
    return "artifact"


def _media_type(relative_path: str, explicit: str = "") -> str:
    if explicit.strip():
        return explicit.strip()
    guessed, _ = mimetypes.guess_type(relative_path)
    return guessed or "application/octet-stream"


def _is_textual(media_type: str, sample: bytes) -> bool:
    if media_type.startswith("text/"):
        return True
    if media_type in {"application/json", "application/xml", "application/x-yaml"}:
        return True
    return b"\x00" not in sample[:1024]


def _read_artifact_extent(descriptor: int, expected_size: int) -> Iterator[bytes]:
    """Read one captured extent, with one byte to detect concurrent growth.

    EOF is not a finite budget for a regular file a producer keeps appending to.
    Overflow rejects the observation; it never attests a truncated digest.
    """
    remaining = expected_size
    while True:
        chunk = os.read(descriptor, min(1024 * 1024, remaining + 1))
        if not chunk:
            return
        if len(chunk) > remaining:
            raise HTTPException(status_code=409, detail="artifact content changed")
        remaining -= len(chunk)
        yield chunk


def _file_payload(
    root: Path,
    relative_path: str,
    media_type: str,
    *,
    reject_unsafe_path: bool = False,
) -> dict[str, Any]:
    """Index one registered path. ``present`` is EXISTENCE, not file-ness.

    ``vigil assess artifact register <dir>`` accepts a directory, and specialists
    legitimately point ``evidence_ref`` at a directory holding a whole capture
    set. An ``is_file()`` predicate here reported every one of those as
    ``present=False``, which report-readiness surfaces as "the file is missing on
    disk" against directories full of live evidence. A directory has no single
    body to hash or preview, so those fields stay empty — but it is
    unambiguously present.
    """
    try:
        descriptor = _open_registered_artifact(root, relative_path)
    except HTTPException:
        if reject_unsafe_path:
            raise
        descriptor = None
    if descriptor is None:
        return {
            "present": False,
            "size_bytes": 0,
            "sha256": "",
            "preview_text": "",
            "indexed_text": "",
        }
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            return {
                "present": True,
                "size_bytes": 0,
                "sha256": "",
                "preview_text": "",
                "indexed_text": "",
            }
        digest = hashlib.sha256()
        size = 0
        preview = bytearray()
        indexed = bytearray()
        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            chunks = _read_artifact_extent(descriptor, before.st_size)
            for chunk in chunks:
                digest.update(chunk)
                size += len(chunk)
                if len(preview) < PREVIEW_BYTES:
                    preview.extend(chunk[: PREVIEW_BYTES - len(preview)])
                indexed.extend(chunk)
        except HTTPException:
            if reject_unsafe_path:
                raise
            return {"present": False, "size_bytes": 0, "sha256": "",
                    "preview_text": "", "indexed_text": ""}
        after = os.fstat(descriptor)
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or size != after.st_size
        ):
            if reject_unsafe_path:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="artifact changed while it was being indexed",
                )
            return {
                "present": False,
                "size_bytes": 0,
                "sha256": "",
                "preview_text": "",
                "indexed_text": "",
            }
    finally:
        os.close(descriptor)
    sample = bytes(indexed or preview)
    if not _is_textual(media_type, sample):
        preview_text = ""
        indexed_text = ""
    else:
        preview_text = bytes(preview).decode("utf-8", errors="replace")
        indexed_text = bytes(indexed).decode("utf-8", errors="replace")
    return {
        "present": True,
        "size_bytes": size,
        "sha256": digest.hexdigest(),
        "preview_text": preview_text,
        "indexed_text": indexed_text,
    }


def _serialize_artifact(row, *, compact: bool = False) -> dict[str, Any]:
    data = dict(row)
    data.pop("sensitive", None)
    if "producer_history_json" in data:
        try:
            history = json.loads(data.pop("producer_history_json") or "[]")
        except (TypeError, ValueError):
            history = []
        data["producer_history"] = history if isinstance(history, list) else []
    for key in ("present", "scratch"):
        data[key] = bool(data.get(key))
    indexed_text = str(data.get("indexed_text") or "")
    indexed_bytes = int(data["indexed_bytes"]) if "indexed_bytes" in data else len(indexed_text.encode("utf-8"))
    size_bytes = int(data.get("size_bytes") or 0)
    if not data["present"]:
        index_status = "missing"
    elif indexed_bytes:
        index_status = "partial" if indexed_bytes < size_bytes else "complete"
    elif size_bytes == 0:
        index_status = "complete"
    else:
        index_status = "not_text"
    data["indexed_bytes"] = indexed_bytes
    data["index_status"] = index_status
    if compact:
        data.pop("indexed_text", None)
    return data


def _file_payload_if_changed(
    engagement_id: int,
    root: Path,
    relative_path: str,
    media_type: str,
) -> dict[str, Any]:
    """Build registration metadata from one no-follow file descriptor."""
    del engagement_id
    return _file_payload(
        root,
        relative_path,
        media_type,
        reject_unsafe_path=True,
    )


def _execute_artifact_upsert(
    connection,
    sql: str,
    parameters: tuple[Any, ...],
):
    try:
        return connection.execute(sql, parameters)
    except sqlite3.IntegrityError as exc:
        if "artifact path is reserved from indexing" in str(exc):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="artifact path is reserved from indexing",
            ) from exc
        raise


def malformed_path_problem(value: str) -> str:
    """What makes ``value`` a pattern, a list or prose rather than one path, or ``""``.

    Applied only when nothing exists at the path: a real file whose name holds a
    comma or `` - `` is still that file. KEEP IN SYNC with the CLI mirror
    ``assess.lib.evidence_ref.malformed_path_problem``; pinned by
    test_evidence_ref_malformed_path_mirror.
    """
    stripped = str(value or "").strip()
    if any(char in stripped for char in "*?[]"):
        return "contains glob characters (*, ?, [ ]); name one file, not a pattern"
    if "{" in stripped or "}" in stripped:
        return "is a brace list ({a,b}); register each file as its own path"
    if "<" in stripped or ">" in stripped:
        return "contains a <placeholder>; substitute the real path"
    if "," in stripped:
        return "joins several paths with a comma; register each file as its own path"
    if " - " in stripped:
        return (
            "has a prose tail after ' - '; the path ends before it, and the description "
            "belongs in notes"
        )
    return ""


def _normalize_related_finding_slug(value: str | None) -> str | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    return canonical_finding_alias(raw) or raw


def _registration_producer_fields(
    previous, producer_agent_id: str | None, *, sha256: str, bytes_kept: bool,
) -> tuple[str, str | None]:
    """One registration's attribution folded into the path's producer history.

    Returns ``(producer_history_json, content_producer_agent_id)`` for the
    registration's own upsert, so the row is written once.
    ``producer_history_json`` lists every agent that has registered the path;
    ``content_producer_agent_id`` names the agent that registered the current
    bytes, and is NULL when those bytes arrived with no attribution (an
    unattributed registration or a refresh). Re-registering unchanged bytes
    without attribution keeps the earlier content producer. A registration
    whose bytes the upsert ignores (``bytes_kept``: the file is missing, or the
    row is verified command output) joins the history but produced none of the
    stored bytes, so the earlier content producer stays.
    """
    explicit = producer_agent_id.strip() if isinstance(producer_agent_id, str) else ""
    history: list[str] = []
    if previous is not None:
        try:
            stored = json.loads(previous["producer_history_json"] or "[]")
        except (TypeError, ValueError):
            stored = []
        history = [str(agent) for agent in stored if isinstance(agent, str) and agent]
        for agent in (previous["producer_agent_id"], previous["content_producer_agent_id"]):
            if isinstance(agent, str) and agent and agent not in history:
                history.append(agent)
    if explicit and explicit not in history:
        history.append(explicit)
    content_changed = previous is None or previous["sha256"] != sha256
    if bytes_kept:
        content_producer = None if previous is None else previous["content_producer_agent_id"]
    else:
        content_producer = explicit or (
            None if content_changed or previous is None else previous["content_producer_agent_id"]
        )
    return json.dumps(history), content_producer


def _store_artifact(
    engagement_id: int,
    *,
    relative_path: str,
    kind: str,
    media_type: str,
    file_data: dict[str, Any],
    producer_agent_id: str | None,
    producer_agent_role: str | None,
    producer_command_run_id: int | None,
    related_finding_slug: str | None,
    related_chain_key: str | None,
    related_surface_id: int | None,
    related_request_variant_id: int | None,
    verified_device: int | None = None,
    verified_inode: int | None = None,
    integrity_status: str = "unverified",
    command_capture: bool = False,
    implicit: bool = False,
) -> dict[str, Any]:
    kind_value = _guess_kind(relative_path, kind)
    media_type_value = _media_type(relative_path, media_type)
    now = _utcnow_iso()
    linked_finding = _normalize_related_finding_slug(related_finding_slug)
    content_change = None
    with get_connection() as connection:
        # Capture the predecessor under the same write lock as the upsert and
        # its provenance entry. Concurrent registrations must not skip a digest.
        if not connection.in_transaction:
            connection.execute("BEGIN IMMEDIATE")
        previous = connection.execute(
            "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND relative_path = ?",
            (engagement_id, relative_path),
        ).fetchone()
        if implicit and previous is not None and (
            previous["producer_agent_id"]
            or previous["content_producer_agent_id"]
            or previous["producer_command_run_id"] is not None
            or connection.execute(
                "SELECT EXISTS(SELECT 1 FROM assessment_proof_receipts WHERE artifact_id = ?)",
                (int(previous["id"]),),
            ).fetchone()[0]
        ):
            # A side-effect registration asserts no producer over a row that
            # already has one (or that a receipt cites): it neither re-attributes
            # the bytes, nor relabels the stored producer's role, nor meets the
            # immutable-attribution refusal after the write it rides on has
            # committed.
            producer_agent_id = None
            producer_agent_role = None
            producer_command_run_id = None
        if (
            not command_capture
            and producer_command_run_id is not None
            and previous is not None
            and previous["verified_device"] is None
            and previous["producer_command_run_id"] is not None
            and previous["producer_command_run_id"] != producer_command_run_id
        ):
            original = connection.execute(
                """
                SELECT e.engagement_root, c.route, c.stdout_artifact_ref, c.stderr_artifact_ref,
                       c.stdout_path, c.stderr_path
                FROM assessment_command_runs c JOIN engagements e ON e.id = c.engagement_id
                WHERE c.engagement_id = ? AND c.id = ?
                """,
                (engagement_id, previous["producer_command_run_id"]),
            ).fetchone()
            if original is not None:
                root = Path(original["engagement_root"]).expanduser().resolve()
                if any(
                    retained_stream_relative_path(root, original, stream) == relative_path
                    for stream in ("stdout", "stderr")
                ):
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="only command capture can reassign a retained stream's producer",
                    )
        # Mirrors the upsert's byte CASE: a missing file, or an unverified write
        # over verified command output, keeps the stored bytes.
        bytes_kept = not file_data["present"] or (
            previous is not None
            and previous["verified_device"] is not None
            and verified_device is None
        )
        producer_history_json, content_producer_agent_id = _registration_producer_fields(
            previous,
            producer_agent_id,
            sha256=str(file_data["sha256"]),
            bytes_kept=bytes_kept,
        )
        _execute_artifact_upsert(
            connection,
            """
            INSERT INTO assessment_artifacts (
                engagement_id, relative_path, kind, media_type, size_bytes, sha256,
                preview_text, indexed_text, present, producer_agent_id,
                verified_device, verified_inode, integrity_status,
                producer_agent_role, producer_command_run_id, related_finding_slug,
                related_chain_key, related_surface_id, related_request_variant_id,
                created_at, updated_at, last_indexed_at,
                producer_history_json, content_producer_agent_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(engagement_id, relative_path) DO UPDATE SET
                -- Bind the RAW caller-supplied kind/media_type here, not
                -- excluded.* — excluded.kind carries the _guess_kind() result,
                -- which is never empty, so NULLIF(excluded.kind, '') would
                -- never preserve the stored kind and a bare re-register would
                -- clobber an explicit kind (e.g. verification-narrative).
                kind = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.kind
                    ELSE COALESCE(NULLIF(?, ''), assessment_artifacts.kind)
                END,
                media_type = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.media_type
                    ELSE COALESCE(NULLIF(?, ''), assessment_artifacts.media_type)
                END,
                size_bytes = CASE
                    WHEN (assessment_artifacts.verified_device IS NOT NULL
                      AND excluded.verified_device IS NULL)
                      OR excluded.present = 0
                    THEN assessment_artifacts.size_bytes ELSE excluded.size_bytes END,
                sha256 = CASE
                    WHEN (assessment_artifacts.verified_device IS NOT NULL
                      AND excluded.verified_device IS NULL)
                      OR excluded.present = 0
                    THEN assessment_artifacts.sha256 ELSE excluded.sha256 END,
                preview_text = CASE
                    WHEN (assessment_artifacts.verified_device IS NOT NULL
                      AND excluded.verified_device IS NULL)
                      OR excluded.present = 0
                    THEN assessment_artifacts.preview_text ELSE excluded.preview_text END,
                indexed_text = CASE
                    WHEN (assessment_artifacts.verified_device IS NOT NULL
                      AND excluded.verified_device IS NULL)
                      OR excluded.present = 0
                    THEN assessment_artifacts.indexed_text ELSE excluded.indexed_text END,
                present = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.present ELSE excluded.present END,
                verified_device = COALESCE(excluded.verified_device, assessment_artifacts.verified_device),
                verified_inode = COALESCE(excluded.verified_inode, assessment_artifacts.verified_inode),
                integrity_status = CASE
                    WHEN excluded.verified_device IS NOT NULL
                     AND excluded.verified_inode IS NOT NULL
                    THEN excluded.integrity_status
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.integrity_status
                    WHEN excluded.present = 0 THEN 'missing'
                    ELSE 'unverified'
                END,
                producer_agent_id = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.producer_agent_id
                    WHEN excluded.producer_agent_id IS NOT NULL
                     AND excluded.producer_agent_id IS NOT assessment_artifacts.producer_agent_id
                     AND EXISTS (
                        SELECT 1 FROM assessment_proof_receipts
                        WHERE artifact_id = assessment_artifacts.id
                      )
                    THEN assessment_artifacts.producer_agent_id
                    ELSE COALESCE(excluded.producer_agent_id, assessment_artifacts.producer_agent_id) END,
                producer_agent_role = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.producer_agent_role
                    ELSE COALESCE(excluded.producer_agent_role, assessment_artifacts.producer_agent_role) END,
                producer_command_run_id = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.producer_command_run_id
                    WHEN excluded.producer_command_run_id IS NOT NULL
                     AND excluded.producer_command_run_id IS NOT assessment_artifacts.producer_command_run_id
                     AND EXISTS (
                        SELECT 1 FROM assessment_proof_receipts
                        WHERE artifact_id = assessment_artifacts.id
                      )
                    THEN assessment_artifacts.producer_command_run_id
                    ELSE COALESCE(excluded.producer_command_run_id, assessment_artifacts.producer_command_run_id) END,
                related_finding_slug = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.related_finding_slug
                    WHEN ? THEN COALESCE(assessment_artifacts.related_finding_slug, excluded.related_finding_slug)
                    ELSE COALESCE(excluded.related_finding_slug, assessment_artifacts.related_finding_slug) END,
                related_chain_key = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.related_chain_key
                    WHEN ? THEN COALESCE(assessment_artifacts.related_chain_key, excluded.related_chain_key)
                    ELSE COALESCE(excluded.related_chain_key, assessment_artifacts.related_chain_key) END,
                related_surface_id = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.related_surface_id
                    WHEN ? THEN COALESCE(assessment_artifacts.related_surface_id, excluded.related_surface_id)
                    ELSE COALESCE(excluded.related_surface_id, assessment_artifacts.related_surface_id) END,
                related_request_variant_id = CASE
                    WHEN assessment_artifacts.verified_device IS NOT NULL
                     AND excluded.verified_device IS NULL
                    THEN assessment_artifacts.related_request_variant_id
                    WHEN ? THEN COALESCE(assessment_artifacts.related_request_variant_id, excluded.related_request_variant_id)
                    ELSE COALESCE(excluded.related_request_variant_id, assessment_artifacts.related_request_variant_id) END,
                updated_at = excluded.updated_at,
                last_indexed_at = excluded.last_indexed_at,
                producer_history_json = excluded.producer_history_json,
                content_producer_agent_id = excluded.content_producer_agent_id
            """,
            (
                engagement_id,
                relative_path,
                kind_value,
                media_type_value,
                int(file_data["size_bytes"]),
                str(file_data["sha256"]),
                str(file_data["preview_text"]),
                str(file_data["indexed_text"]),
                1 if file_data["present"] else 0,
                producer_agent_id,
                verified_device,
                verified_inode,
                integrity_status,
                producer_agent_role,
                producer_command_run_id,
                linked_finding,
                related_chain_key,
                related_surface_id,
                related_request_variant_id,
                now,
                now,
                now,
                producer_history_json,
                content_producer_agent_id,
                # DO UPDATE placeholders: the raw explicit kind/media_type,
                # stripped (blank keeps the stored value, so an implicit
                # registration never relabels a row), then the implicit flag
                # once per related_* link column.
                "" if implicit else kind.strip(),
                media_type.strip(),
                *((1 if implicit else 0,) * 4),
            ),
        )
        row = connection.execute(
            "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND relative_path = ?",
            (engagement_id, relative_path),
        ).fetchone()
        assert row is not None
        requested_producer = {
            "producer_agent_id": producer_agent_id,
            "producer_command_run_id": producer_command_run_id,
        }
        producer_mismatch = any(
            value is not None and row[field] != value
            for field, value in requested_producer.items()
        )
        if producer_mismatch and connection.execute(
            "SELECT EXISTS(SELECT 1 FROM assessment_proof_receipts WHERE artifact_id = ?)",
            (int(row["id"]),),
        ).fetchone()[0]:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "artifact producer agent/command attribution is immutable after proof "
                    "registration"
                ),
            )
        if (
            previous is not None
            and previous["verified_device"] is None
            and previous["sha256"]
            and row["present"]
            and previous["sha256"] != row["sha256"]
            and (previous["related_finding_slug"] or row["related_finding_slug"])
        ):
            metadata = {
                "artifact_id": int(row["id"]),
                "relative_path": relative_path,
                "previous_sha256": previous["sha256"],
                "sha256": row["sha256"],
                "previous_size_bytes": previous["size_bytes"],
                "size_bytes": row["size_bytes"],
                "previous_related_finding_slug": previous["related_finding_slug"],
                "related_finding_slug": row["related_finding_slug"],
                "previous_producer_agent_id": previous["producer_agent_id"],
                "producer_agent_id": row["producer_agent_id"],
                "previous_producer_command_run_id": previous["producer_command_run_id"],
                "producer_command_run_id": row["producer_command_run_id"],
            }
            entry = activity.record_activity_entry(
                engagement_id,
                actor_kind="system",
                actor_name=producer_agent_id or producer_agent_role or "operator",
                title="artifact content changed",
                action=relative_path,
                result="Finding-linked artifact bytes changed; review the current package again.",
                artifact_ref=relative_path,
                metadata=metadata,
            )
            content_change = {**metadata, "activity_id": entry["id"]}
    result = _serialize_artifact(row)
    if content_change is not None:
        result["content_change"] = content_change
    return result


def _unrecorded_producer(agent_id: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=(
            f"producer_agent_id {agent_id!r} names no recorded dispatch in this "
            "engagement; pass the registering dispatch's agent_id "
            "(`vigil assess agent list`), or omit it for an operator registration"
        ),
    )


def _named_producer(producer_agent_id: Any) -> str | None:
    """The producer a registration names, stripped once; blank is the operator."""
    if not isinstance(producer_agent_id, str) or not producer_agent_id.strip():
        return None
    return producer_agent_id.strip()


def _require_recorded_producer(
    connection,
    engagement_id: int,
    producer_agent_id: str | None,
    *,
    recorded_producers: frozenset[str] | None = None,
) -> None:
    """Refuse a producer_agent_id that names no dispatch of this engagement.

    The producer is an identity review gates compare against (report QC refuses
    a reviewer in a path's producer history), so it must be someone: a recorded
    dispatch. An omitted producer is an operator registration.
    ``recorded_producers`` is a batch's one lookup of which of its producers are
    recorded; without it the producer is looked up here.
    """
    agent_id = _named_producer(producer_agent_id)
    if agent_id is None:
        return
    if recorded_producers is not None:
        if agent_id not in recorded_producers:
            raise _unrecorded_producer(agent_id)
        return
    row = connection.execute(
        "SELECT 1 FROM assessment_dispatches WHERE engagement_id = ? AND agent_id = ?",
        (engagement_id, agent_id),
    ).fetchone()
    if row is None:
        raise _unrecorded_producer(agent_id)


_PRODUCER_LOOKUP_CHUNK = 500


def _recorded_producers(engagement_id: int, agent_ids: set[str]) -> frozenset[str]:
    """Which of ``agent_ids`` name a recorded dispatch of this engagement."""
    wanted = sorted(agent_ids)
    found: set[str] = set()
    with get_connection() as connection:
        for start in range(0, len(wanted), _PRODUCER_LOOKUP_CHUNK):
            chunk = wanted[start:start + _PRODUCER_LOOKUP_CHUNK]
            found.update(
                str(row["agent_id"])
                for row in connection.execute(
                    "SELECT DISTINCT agent_id FROM assessment_dispatches "
                    f"WHERE engagement_id = ? AND agent_id IN ({', '.join('?' for _ in chunk)})",
                    (engagement_id, *chunk),
                ).fetchall()
            )
    return frozenset(found)


def register_artifact(
    engagement_id: int,
    *,
    path: str,
    kind: str = "",
    media_type: str = "",
    producer_agent_id: str | None = None,
    producer_agent_role: str | None = None,
    producer_command_run_id: int | None = None,
    related_finding_slug: str | None = None,
    related_chain_key: str | None = None,
    related_surface_id: int | None = None,
    related_request_variant_id: int | None = None,
    recorded_producers: frozenset[str] | None = None,
    command_capture: bool = False,
    implicit: bool = False,
) -> dict[str, Any]:
    """Index one engagement-local file and return its row.

    An explicit registration (``POST /artifacts``, ``artifact register``) sets
    the row's kind and finding/chain links, re-pointing any stored ones. An
    ``implicit`` registration is a side effect of another record's write (a
    finding's ``evidence_ref``, a handoff's ``working_artifacts``, a chain's
    evidence): it labels a new row, fills a link that is still unset, and never
    replaces a stored kind or link, so a later write cannot attribute one
    finding's evidence to another. Nor does it assert its producer over a row
    that already has one or that a proof receipt cites, and over verified
    command output it writes nothing and returns the stored row.
    """
    _engagement, root = _engagement_root(engagement_id)
    relative_path = _normalize_relative_path(root, path)
    shape_problem = malformed_path_problem(path)
    if shape_problem and not os.path.lexists(root / relative_path):
        # A pattern, list or prose tail names no file; indexing it would mint a
        # permanent `missing` row (and, from an evidence_ref, link it to a finding).
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"artifact path {path.strip()!r} names no file (nothing exists there): "
                f"it {shape_problem}"
            ),
        )
    # Checked, stored and compared in one spelling, so a padded id is the same
    # dispatch and a blank one is an operator registration.
    producer_agent_id = _named_producer(producer_agent_id)
    with get_connection() as connection:
        _require_recorded_producer(
            connection, engagement_id, producer_agent_id, recorded_producers=recorded_producers,
        )
        reservation = connection.execute(
            """
            SELECT 1 FROM assessment_artifact_path_reservations
            WHERE engagement_id = ? AND relative_path = ?
            """,
            (engagement_id, relative_path),
        ).fetchone()
        if reservation is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="artifact path is reserved from indexing",
            )
        existing = connection.execute(
            """
            SELECT verified_device, verified_inode
            FROM assessment_artifacts
            WHERE engagement_id = ? AND relative_path = ?
            """,
            (engagement_id, relative_path),
        ).fetchone()
    if (
        existing is not None
        and existing["verified_device"] is not None
        and existing["verified_inode"] is not None
    ):
        if implicit:
            with get_connection() as connection:
                stored = connection.execute(
                    "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND relative_path = ?",
                    (engagement_id, relative_path),
                ).fetchone()
            return _serialize_artifact(stored)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="verified command output metadata is internal and immutable",
        )
    media_type_value = _media_type(relative_path, media_type)
    file_data = _file_payload_if_changed(
        engagement_id, root, relative_path, media_type_value
    )
    return _store_artifact(
        engagement_id,
        relative_path=relative_path,
        command_capture=command_capture,
        implicit=implicit,
        kind=kind,
        media_type=media_type,
        file_data=file_data,
        producer_agent_id=producer_agent_id,
        producer_agent_role=producer_agent_role,
        producer_command_run_id=producer_command_run_id,
        related_finding_slug=related_finding_slug,
        related_chain_key=related_chain_key,
        related_surface_id=related_surface_id,
        related_request_variant_id=related_request_variant_id,
    )


def register_artifacts_bulk(
    engagement_id: int, items: list[dict[str, Any]]
) -> dict[str, Any]:
    """Register many engagement-local paths, each in its own savepoint.

    A path the index refuses — outside the engagement directory, reserved
    from indexing, verified command output, or an immutable producer
    attribution — is reported with the reason it was refused instead of
    discarding every other path's work. ``registered`` and ``failed`` sum to
    ``requested`` exactly; ``outcomes`` carries one row per submitted item in
    submission order, and ``artifacts`` the registered rows in that same
    order — the row ``register_artifact`` returns minus ``indexed_text``, in
    the same compact shape ``search_artifacts`` returns.
    """
    outcomes: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    # Deliberately NOT one batch-wide transaction. Each register_artifact opens,
    # reads and digests its file with no size cap, so wrapping 500 of them in a
    # single BEGIN IMMEDIATE would hold the WAL write lock across every one of
    # those reads — up to ~100s, during which every other specialist's write
    # takes the 8s busy_timeout and 503s. Per-path partial success is this
    # endpoint's whole contract, so batch atomicity is an invariant no reader
    # relies on; get_connection()'s depth-0 rollback inside _store_artifact
    # already isolates a path refused after its own upsert.
    # Producer attribution is looked up for the whole batch at once; each path
    # is then refused or registered exactly as a single registration would be.
    named = {agent for agent in (_named_producer(item.get("producer_agent_id")) for item in items) if agent}
    recorded = _recorded_producers(engagement_id, named) if named else frozenset()
    for index, item in enumerate(items):
        try:
            record = register_artifact(engagement_id, **item, recorded_producers=recorded)
        except HTTPException as refused:
            outcomes.append(
                {
                    "index": index,
                    "path": str(item.get("path") or ""),
                    "relative_path": None,
                    "artifact_id": None,
                    "outcome": "failed",
                    "status_code": refused.status_code,
                    "detail": str(refused.detail),
                }
            )
            continue
        outcomes.append(
            {
                "index": index,
                "path": str(item.get("path") or ""),
                "relative_path": record["relative_path"],
                "artifact_id": record["id"],
                "outcome": "registered",
                "status_code": None,
                "detail": "",
            }
        )
        # The receipt does not echo back the files it registered. `indexed_text`
        # is each file's whole text — 32 KB average, 56 MB max on this tree — so
        # a 500-path batch is a ~100 MB response that `artifact register --json`
        # prints to an agent's stdout, text the caller read off its own disk a
        # call earlier. Not ADR 0019 masking: nothing is rewritten or shaped,
        # `indexed_bytes`/`index_status` still report the indexing, and
        # `artifact get` returns the text verbatim. Same row `search_artifacts`
        # already returns.
        record.pop("indexed_text", None)
        artifacts.append(record)
    return {
        "requested": len(items),
        "registered": len(artifacts),
        "failed": len(items) - len(artifacts),
        "outcomes": outcomes,
        "artifacts": artifacts,
    }


def _verified_command_output_relative_path(relative_path: str) -> str:
    path = Path(str(relative_path))
    if (
        path.is_absolute()
        or ".." in path.parts
        or len(path.parts) != 3
        or path.parts[0] != "scans"
        or path.parts[1] not in {"host-exec", "command-runs"}
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "verified command output must be beneath "
                "scans/host-exec or scans/command-runs"
            ),
        )
    return path.as_posix()


def _open_verified_snapshot(root: Path, relative_path: str) -> int:
    """Open a command-run snapshot without following any path component."""
    normalized = _verified_command_output_relative_path(relative_path)
    parts = Path(normalized).parts
    if parts[:2] != ("scans", "command-runs"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="verified artifact no longer points at the snapshot directory",
        )
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    opened: list[int] = []
    try:
        current = os.open(root, directory_flags)
        opened.append(current)
        for component in parts[:-1]:
            current = os.open(component, directory_flags, dir_fd=current)
            opened.append(current)
        descriptor = os.open(parts[-1], file_flags, dir_fd=current)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            os.close(descriptor)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="verified artifact is no longer a regular file",
            )
        return descriptor
    except HTTPException:
        raise
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            detail = "verified artifact path must not traverse a symlink"
        elif exc.errno == errno.ENOENT:
            detail = "verified artifact is missing"
        else:
            detail = "verified artifact could not be opened safely"
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=detail,
        ) from exc
    finally:
        for directory_descriptor in reversed(opened):
            os.close(directory_descriptor)


def _verified_snapshot_payload(
    root: Path,
    relative_path: str,
    *,
    expected_device: int,
    expected_inode: int,
    expected_size: int,
    expected_sha256: str,
) -> dict[str, Any]:
    """Read and verify one immutable snapshot from a single descriptor."""
    descriptor = _open_verified_snapshot(root, relative_path)
    try:
        before = os.fstat(descriptor)
        if (int(before.st_dev), int(before.st_ino)) != (
            int(expected_device),
            int(expected_inode),
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="verified artifact identity changed",
            )
        if before.st_size != expected_size:
            raise HTTPException(status_code=409, detail="verified artifact content changed")
        digest = hashlib.sha256()
        size = 0
        content = bytearray()
        os.lseek(descriptor, 0, os.SEEK_SET)
        for chunk in _read_artifact_extent(descriptor, expected_size):
            digest.update(chunk)
            size += len(chunk)
            if len(content) <= GET_CONTENT_BYTES:
                content.extend(chunk[: GET_CONTENT_BYTES + 1 - len(content)])
        after = os.fstat(descriptor)
        observed_sha = digest.hexdigest() if size else ""
        if (
            (int(after.st_dev), int(after.st_ino))
            != (int(expected_device), int(expected_inode))
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
            or size != int(expected_size)
            or observed_sha != str(expected_sha256)
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="verified artifact content changed",
            )
        return {
            "content_bytes": bytes(content[:GET_CONTENT_BYTES]),
            "content_truncated": size > GET_CONTENT_BYTES,
        }
    finally:
        os.close(descriptor)


def verified_snapshot_evidence_health(
    root: Path,
    relative_path: str,
    *,
    expected_device: int,
    expected_inode: int,
    expected_size: int,
    expected_sha256: str,
) -> str:
    """Check immutable artifact identity and bytes without mutating its index row."""

    try:
        _verified_snapshot_payload(
            root,
            relative_path,
            expected_device=expected_device,
            expected_inode=expected_inode,
            expected_size=expected_size,
            expected_sha256=expected_sha256,
        )
    except HTTPException as exc:
        if exc.detail == "verified artifact is missing":
            return "missing"
        return "stale"
    except OSError:
        return "stale"
    return "healthy"


def _file_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    return (metadata.st_dev, metadata.st_ino, metadata.st_size,
            metadata.st_mtime_ns, metadata.st_ctime_ns)


class _PreparedArtifactHealth:
    """Full hashes before a writer; root-pinned identity checks before commit.

    File descriptors are reopened briefly, as in source snapshot attestation,
    so concurrent decisions do not retain one handle per proof receipt.
    """

    def __init__(self) -> None:
        self.sealed = False
        self.observations: dict[tuple, tuple[os.stat_result, Path, str]] = {}
        self.roots: dict[Path, tuple[int, os.stat_result]] = {}

    def open(self, root: Path, relative_path: str, *, verified: bool) -> int | None:
        if root not in self.roots:
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            descriptor = os.open(root, flags)
            try:
                metadata = os.fstat(descriptor)
            except BaseException:
                os.close(descriptor)
                raise
            self.roots[root] = (descriptor, metadata)
        if verified:
            normalized = _verified_command_output_relative_path(relative_path)
            if Path(normalized).parts[:2] != ("scans", "command-runs"):
                raise HTTPException(status_code=409, detail="verified artifact no longer points at the snapshot directory")
        return _open_registered_artifact(self.roots[root][0], relative_path)

    def health(self, root: Path, relative_path: str, **expected: Any) -> str:
        key = (str(root), relative_path, expected["expected_size"], expected["expected_sha256"],
               expected["verified_device"], expected["verified_inode"])
        if key in self.observations:
            self._check(self.observations[key])
            return "healthy"
        if self.sealed:
            raise HTTPException(status_code=409, detail="proof evidence changed during preparation; retry verification")
        return _registered_snapshot_health(root, relative_path, prepared=(self, key), **expected)

    def _verify_roots(self) -> None:
        for root, (descriptor, before) in self.roots.items():
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            current = os.open(root, flags)
            try:
                pinned = os.fstat(descriptor)
                lexical = os.fstat(current)
                if ((pinned.st_dev, pinned.st_ino) != (before.st_dev, before.st_ino)
                        or (lexical.st_dev, lexical.st_ino) != (before.st_dev, before.st_ino)):
                    raise HTTPException(status_code=409, detail="proof evidence root changed during preparation; retry verification")
            finally:
                os.close(current)

    def _check(self, observation: tuple[os.stat_result, Path, str]) -> None:
        before, root, relative_path = observation
        detail = "proof evidence changed during preparation; retry verification"
        current = _open_registered_artifact(self.roots[root][0], relative_path)
        if current is None:
            raise HTTPException(status_code=409, detail=detail)
        try:
            if _file_identity(os.fstat(current)) != _file_identity(before):
                raise HTTPException(status_code=409, detail=detail)
        finally:
            os.close(current)

    def verify_current(self) -> None:
        try:
            self._verify_roots()
            for observation in self.observations.values():
                self._check(observation)
            self._verify_roots()
        except OSError as exc:
            raise HTTPException(status_code=409, detail="proof evidence changed during preparation; retry verification") from exc

    def close(self) -> None:
        for descriptor, _ in self.roots.values():
            os.close(descriptor)
        self.roots.clear()
        self.observations.clear()


_PREPARED_ARTIFACT_HEALTH: ContextVar[_PreparedArtifactHealth | None] = ContextVar(
    "prepared_artifact_health", default=None
)


@contextmanager
def prepared_artifact_health() -> Iterator[_PreparedArtifactHealth]:
    observations = _PreparedArtifactHealth()
    token = _PREPARED_ARTIFACT_HEALTH.set(observations)
    try:
        yield observations
    finally:
        _PREPARED_ARTIFACT_HEALTH.reset(token)
        observations.close()


def registered_snapshot_evidence_health(
    root: Path,
    relative_path: str,
    *,
    expected_size: int,
    expected_sha256: str,
    verified_device: int | None,
    verified_inode: int | None,
) -> str:
    """Read current bytes safely and compare them with one registered snapshot."""
    expected = dict(expected_size=expected_size, expected_sha256=expected_sha256,
                    verified_device=verified_device, verified_inode=verified_inode)
    observations = _PREPARED_ARTIFACT_HEALTH.get()
    if observations is not None:
        return observations.health(root, relative_path, **expected)
    return _registered_snapshot_health(root, relative_path, **expected)


def _registered_snapshot_health(
    root: Path, relative_path: str, *, expected_size: int, expected_sha256: str,
    verified_device: int | None, verified_inode: int | None,
    prepared: tuple[_PreparedArtifactHealth, tuple] | None = None,
) -> str:
    verified = verified_device is not None or verified_inode is not None
    if verified and (verified_device is None or verified_inode is None):
        return "stale"
    try:
        if prepared is not None:
            descriptor = prepared[0].open(root, relative_path, verified=verified)
        else:
            descriptor = _open_verified_snapshot(root, relative_path) if verified else _open_registered_artifact(root, relative_path)
    except HTTPException as exc:
        return "missing" if exc.detail == "verified artifact is missing" else "stale"
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "stale"
    if descriptor is None:
        return "missing"
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_size != expected_size
                or (verified and (before.st_dev, before.st_ino) != (verified_device, verified_inode))):
            return "stale"
        digest = hashlib.sha256()
        size = 0
        for chunk in _read_artifact_extent(descriptor, expected_size):
            digest.update(chunk)
            size += len(chunk)
        after = os.fstat(descriptor)
        observed_sha256 = "" if verified and size == 0 else digest.hexdigest()
        if (_file_identity(before) != _file_identity(after) or size != expected_size
                or observed_sha256 != expected_sha256):
            return "stale"
        if prepared is not None:
            observations, key = prepared
            observations.observations[key] = (after, root, relative_path)
        return "healthy"
    except (OSError, HTTPException):
        return "stale"
    finally:
        os.close(descriptor)


def read_registered_artifact_bytes(
    root: Path,
    relative_path: str,
    *,
    expected_size: int,
    expected_sha256: str,
) -> bytes:
    """Return the indexed bytes from one no-follow descriptor, or reject drift."""
    path = Path(relative_path)
    if path.is_absolute() or ".." in path.parts:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="invalid artifact path")
    descriptor = _open_registered_artifact(root, relative_path)
    if descriptor is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="artifact file not found")
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size != expected_size:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="artifact content changed")
        digest = hashlib.sha256()
        content = bytearray()
        for chunk in _read_artifact_extent(descriptor, expected_size):
            content.extend(chunk)
            digest.update(chunk)
        after = os.fstat(descriptor)
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
            or len(content) != expected_size
            or digest.hexdigest() != expected_sha256
        ):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="artifact content changed")
        return bytes(content)
    finally:
        os.close(descriptor)


def register_verified_command_output(
    engagement_id: int,
    *,
    relative_path: str,
    size_bytes: int,
    sha256: str,
    sample_bytes: bytes,
    verified_device: int,
    verified_inode: int,
    producer_command_run_id: int,
    producer_agent_role: str,
) -> dict[str, Any]:
    """Index command output already read from a no-follow file descriptor.

    The caller owns path opening and supplies metadata from that same descriptor,
    so artifact indexing never reopens an attacker-swappable pathname.
    """
    normalized = _verified_command_output_relative_path(relative_path)
    media_type_value = _media_type(normalized)
    sample = bytes(sample_bytes[:VERIFIED_OUTPUT_INDEX_BYTES])
    if _is_textual(media_type_value, sample):
        preview_text = sample[:PREVIEW_BYTES].decode("utf-8", errors="replace")
        indexed_text = sample.decode("utf-8", errors="replace")
    else:
        preview_text = ""
        indexed_text = ""
    return _store_artifact(
        engagement_id,
        relative_path=normalized,
        command_capture=True,
        kind="command-run-output",
        media_type=media_type_value,
        file_data={
            "present": True,
            "size_bytes": int(size_bytes),
            "sha256": str(sha256),
            "preview_text": preview_text,
            "indexed_text": indexed_text,
        },
        producer_agent_id=None,
        producer_agent_role=producer_agent_role,
        producer_command_run_id=int(producer_command_run_id),
        related_finding_slug=None,
        related_chain_key=None,
        related_surface_id=None,
        related_request_variant_id=None,
        verified_device=int(verified_device),
        verified_inode=int(verified_inode),
        integrity_status="verified",
    )


def remove_verified_command_output(
    engagement_id: int,
    *,
    relative_path: str,
) -> None:
    """Remove every canonical row for a suppressed host-output pathname.

    Path suppression is authoritative regardless of which older producer or
    finding link registered the unique engagement/path row.
    """
    normalized = _verified_command_output_relative_path(relative_path)
    with get_connection() as connection:
        connection.execute(
            """
            DELETE FROM assessment_artifacts
            WHERE engagement_id = ?
              AND relative_path = ?
            """,
            (engagement_id, normalized),
        )


def reserve_suppressed_command_output(
    engagement_id: int,
    *,
    relative_path: str,
    reason: str,
    command_run_id: int,
) -> None:
    """Durably prevent logical-suppression paths from being re-indexed."""
    normalized = _verified_command_output_relative_path(relative_path)
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO assessment_artifact_path_reservations (
                engagement_id, relative_path, reason, command_run_id
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT(engagement_id, relative_path) DO UPDATE SET
                reason = excluded.reason,
                command_run_id = excluded.command_run_id
            """,
            (
                engagement_id,
                normalized,
                str(reason or "suppressed")[:1024],
                int(command_run_id),
            ),
        )


def refresh_artifacts(
    engagement_id: int, *, artifact_id: int | None = None
) -> dict[str, Any]:
    """Check every registered artifact; reconcile only changed index facts.

    Full filesystem observations happen outside the writer. Identical bytes
    and index text need no upsert: indexing timestamps record actual indexing,
    not repeated checks. Changed observations commit in small row/byte-bounded
    groups, preserving content history and concurrent registration ownership.
    """
    _engagement, root = _engagement_root(engagement_id)
    now = _utcnow_iso()
    content_changes = []
    columns = "id, relative_path, media_type, verified_device, verified_inode, size_bytes, sha256, present, integrity_status, updated_at"
    observed_fields = ("relative_path", "media_type", "sha256", "size_bytes",
                       "verified_device", "verified_inode", "present", "integrity_status", "updated_at")
    with get_connection() as connection:
        rows = connection.execute(
            f"SELECT {columns} FROM assessment_artifacts WHERE engagement_id = ?"
            + (" AND id = ?" if artifact_id is not None else "") + " ORDER BY id",
            (engagement_id, artifact_id) if artifact_id is not None else (engagement_id,),
        ).fetchall()
        if artifact_id is not None and not rows:
            raise HTTPException(status_code=404, detail=f"artifact id={artifact_id} not found")

    present = 0
    missing = 0
    pending: list[dict[str, Any]] = []
    pending_bytes = 0

    def current_row(connection, observation):
        data = observation["file_data"] or {}
        # Compare the complete stored text in SQLite instead of returning its
        # old body to Python. A matching file hash alone cannot prove a partial
        # or corrupt extracted index is correct.
        return connection.execute(
            f"SELECT {columns}, indexed_text IS ? AS same_index, preview_text IS ? AS same_preview "
            "FROM assessment_artifacts WHERE engagement_id = ? AND id = ?",
            (data.get("indexed_text", ""), data.get("preview_text", ""),
             engagement_id, int(observation["row"]["id"])),
        ).fetchone()

    def same_observation(current, observation):
        return current is not None and all(
            current[key] == observation["row"][key] for key in observed_fields
        )

    def same_index(current, observation):
        if (bool(current["present"]) != observation["present"]
                or current["integrity_status"] != observation["integrity_status"]):
            return False
        if observation["verified"]:
            return True
        if current["media_type"] != observation["media_type"]:
            return False
        data = observation["file_data"]
        return not observation["present"] or (
            current["sha256"] == data["sha256"]
            and int(current["size_bytes"]) == data["size_bytes"]
            and bool(current["same_index"]) and bool(current["same_preview"])
        )

    def count_current(current):
        nonlocal present, missing
        exists = current is not None and bool(current["present"])
        present += int(exists)
        missing += int(not exists)

    def reconcile_pending():
        nonlocal present, missing, pending_bytes
        if not pending:
            return
        with get_connection() as connection:
            if not connection.in_transaction:
                connection.execute("BEGIN IMMEDIATE")
            for observation in pending:
                current = current_row(connection, observation)
                if not same_observation(current, observation) or same_index(current, observation):
                    count_current(current)
                    continue
                present += int(observation["present"])
                missing += int(not observation["present"])
                row = observation["row"]
                if observation["verified"]:
                    connection.execute(
                        """UPDATE assessment_artifacts SET present = ?, integrity_status = ?,
                           updated_at = ?, last_indexed_at = ? WHERE id = ?""",
                        (int(observation["present"]), observation["integrity_status"], now, now, int(row["id"])),
                    )
                elif not observation["present"]:
                    # Missing evidence retains its last observed bytes/digest.
                    connection.execute(
                        """UPDATE assessment_artifacts SET media_type = ?, present = 0,
                           integrity_status = 'missing', updated_at = ?, last_indexed_at = ? WHERE id = ?""",
                        (observation["media_type"], now, now, int(row["id"])),
                    )
                else:
                    refreshed = _store_artifact(
                        engagement_id, relative_path=str(row["relative_path"]), kind="",
                        media_type=observation["media_type"], file_data=observation["file_data"],
                        producer_agent_id=None, producer_agent_role=None, producer_command_run_id=None,
                        related_finding_slug=None, related_chain_key=None,
                        related_surface_id=None, related_request_variant_id=None,
                    )
                    if "content_change" in refreshed:
                        content_changes.append({"relative_path": row["relative_path"],
                                                "content_change": refreshed["content_change"]})
        pending.clear()
        pending_bytes = 0

    for row in rows:
        relative_path = str(row["relative_path"])
        media_type = _media_type(relative_path, str(row["media_type"] or ""))
        verified = row["verified_device"] is not None or row["verified_inode"] is not None
        healthy = False
        file_data = None
        if verified:
            if row["verified_device"] is not None and row["verified_inode"] is not None:
                try:
                    _verified_snapshot_payload(
                        root, relative_path, expected_device=int(row["verified_device"]),
                        expected_inode=int(row["verified_inode"]),
                        expected_size=int(row["size_bytes"] or 0), expected_sha256=str(row["sha256"] or ""),
                    )
                    healthy = True
                except HTTPException:
                    pass
            integrity_status = "verified" if healthy else "mismatch"
        else:
            file_data = _file_payload(root, relative_path, media_type)
            healthy = bool(file_data["present"])
            integrity_status = "unverified" if healthy else "missing"
        observation = {"row": row, "file_data": file_data, "media_type": media_type,
                       "verified": verified, "present": healthy, "integrity_status": integrity_status}
        with get_connection() as connection:
            current = current_row(connection, observation)
        if not same_observation(current, observation) or same_index(current, observation):
            count_current(current)
            continue
        payload_bytes = 0 if file_data is None else sum(
            len(str(file_data[field]).encode("utf-8")) for field in ("indexed_text", "preview_text")
        )
        # The budget limits each writer's indexed payload, never admitted
        # evidence size. One large artifact is reconciled intact on its own.
        if pending and pending_bytes + payload_bytes > 2 * 1024 * 1024:
            reconcile_pending()
        pending.append(observation)
        pending_bytes += payload_bytes
        if len(pending) >= 32 or pending_bytes >= 2 * 1024 * 1024:
            reconcile_pending()
    reconcile_pending()
    result: dict[str, Any] = {"refreshed": len(rows), "present": present, "missing": missing}
    if content_changes:
        result["content_changes"] = content_changes
    return result


def clear_finding_link(engagement_id: int, *, artifact_id: int) -> dict[str, Any]:
    """Clear only the artifact/finding association, preserving artifact bytes and proof."""
    _engagement_root(engagement_id)
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND id = ?",
            (engagement_id, artifact_id),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"artifact id={artifact_id} not found",
            )
        connection.execute(
            "UPDATE assessment_artifacts SET related_finding_slug = NULL, updated_at = ? "
            "WHERE engagement_id = ? AND id = ?",
            (_utcnow_iso(), engagement_id, artifact_id),
        )
        connection.execute(
            "UPDATE assessment_findings SET evidence_artifact_id = NULL "
            "WHERE engagement_id = ? AND evidence_artifact_id = ?",
            (engagement_id, artifact_id),
        )
        connection.commit()
        updated = connection.execute(
            "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND id = ?",
            (engagement_id, artifact_id),
        ).fetchone()
    assert updated is not None
    return _serialize_artifact(updated)


# Characters that can only appear in a COMPOSITE or prose reference, never in
# one engagement-local path: the semicolon/pipe list joiners and any control
# whitespace. A ref carrying these describes several things (or a sentence), so
# there is no single path an artifact row could ever point at.
_COMPOSITE_REF_CHARS = (";", "|", "\n", "\r", "\t", "\x00")


def _path_ref(value: Any) -> str | None:
    """Return *value* when it looks like ONE plausible engagement-local path.

    Used by ``register_reference_if_local`` so a finding/transition/chain
    write with ``evidence_ref`` set automatically lands an artifact row when
    the value is a file path. Rejects sentence-text and multi-path composites
    so callers don't silently create ghost artifact rows: a composite ref
    ("scans/a.out; scans/b.out", "command-runs 56052/56054/56061") minted a
    PERMANENT artifact row for a path that can never exist and then linked it
    as the finding's ``evidence_artifact_id``.

    This is a shape check, not a gate. The finding/transition/chain write itself
    still succeeds — recording a real finding mid-hunt must never be blocked —
    it just does not acquire a bogus artifact link. The CLI
    (``record_finding._normalize_evidence_ref``) mirrors these rules to warn the
    author at record time; keep the two in sync.

    Heuristics (any match → reject):
    - contains ``://`` (URL)
    - empty or whitespace-only
    - no ``/`` or ``.`` (real paths have at least an extension or a directory)
    - two or more consecutive spaces (natural language, not a path)
    - a composite/prose separator (``;``, ``|``, newline, tab)
    - contains a space AND the first token is not itself path-shaped
      ("command-runs 56052/..." — a prose prefix), or a later token carries its
      own ``/`` (a second path root). A single path with a space inside one
      component ("notes/my triage.md") still passes.
    """
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or "://" in stripped:
        return None
    if "/" not in stripped and "." not in stripped:
        return None
    if "  " in stripped:
        return None
    if any(char in stripped for char in _COMPOSITE_REF_CHARS):
        return None
    tokens = stripped.split(" ")
    if len(tokens) > 1:
        if "/" not in tokens[0] and "." not in tokens[0]:
            return None
        if any("/" in token for token in tokens[1:]):
            return None
    return stripped


def search_artifacts(
    engagement_id: int,
    *,
    query: str = "",
    finding: str = "",
    linked_finding: str = "",
    kind: str = "",
    path: str = "",
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    _engagement, _root = _engagement_root(engagement_id)
    where = ["a.engagement_id = ?"]
    params: list[Any] = [engagement_id]
    select_params: list[Any] = []
    join_sql = ""
    canonical_finding = canonical_finding_alias(finding) if finding else None
    fts_terms: list[str] = []
    if query:
        fts_terms.append(expanded_fts_query(query))
    if canonical_finding:
        fts_terms.append(expanded_fts_query(canonical_finding))
    fts_expr = " ".join(term for term in fts_terms if term)
    if fts_expr:
        join_sql = (
            "JOIN assessment_artifacts_fts ON assessment_artifacts_fts.rowid = a.id"
        )
        where.append("assessment_artifacts_fts MATCH ?")
        params.append(fts_expr)
    if canonical_finding:
        # Slugs are validated to canonical `<PREFIX>-NNN` and won't contain
        # LIKE wildcards today; escape defensively in case the validator
        # ever relaxes.
        escaped_slug = escape_like(canonical_finding)
        where.append(
            "(a.related_finding_slug = ? OR a.indexed_text LIKE ? ESCAPE '\\' "
            "OR a.relative_path LIKE ? ESCAPE '\\')"
        )
        params.extend([canonical_finding, f"%{escaped_slug}%", f"%{escaped_slug}%"])
    # ``linked_finding`` is the exact stored link (``related_finding_slug``), for
    # callers that need a finding's linked rows rather than a ranked text match.
    if linked_finding:
        where.append("a.related_finding_slug = ?")
        params.append(_normalize_related_finding_slug(linked_finding))
    # Optional ``kind`` filter (e.g. ``note``, ``ir-alert``, ``scan-report``).
    # No new index — v1 query volumes are small enough that a WHERE on ``kind``
    # is fine even with a full scan per engagement.
    if kind:
        where.append("a.kind = ?")
        params.append(kind)
    # ``path`` is an exact engagement-relative path, for callers that need one
    # registration rather than a ranked text search.
    if path:
        where.append("a.relative_path = ?")
        params.append(path)
    params.extend([int(limit), int(offset)])
    rank_select = ""
    if canonical_finding:
        rank_select += ", CASE WHEN a.related_finding_slug = ? THEN 0 ELSE 1 END AS finding_link_rank"
        select_params.append(canonical_finding)
    if fts_expr:
        rank_select += ", bm25(assessment_artifacts_fts) AS search_rank"
    order_terms: list[str] = []
    if canonical_finding:
        order_terms.append("finding_link_rank ASC")
    if fts_expr:
        order_terms.append("search_rank ASC")
    order_terms.extend(["a.updated_at DESC", "a.id DESC"])
    order_sql = "ORDER BY " + ", ".join(order_terms)
    with get_connection() as connection:
        # Keep the compact projection complete as artifact metadata evolves,
        # without transferring each evidence body into Python just to discard it.
        columns = [str(row["name"]) for row in connection.execute("PRAGMA table_info(assessment_artifacts)")]
        projection = ", ".join(f'a."{name}"' for name in columns if name != "indexed_text")
        sql = (
            f"SELECT {projection}, length(CAST(COALESCE(a.indexed_text, '') AS BLOB)) AS indexed_bytes"
            f"{rank_select} FROM assessment_artifacts a {join_sql} "
            f"WHERE {' AND '.join(where)} {order_sql} LIMIT ? OFFSET ?"
        )
        rows = connection.execute(sql, tuple(select_params + params)).fetchall()
    results = [_serialize_artifact(row, compact=True) for row in rows]
    _apply_live_presence(_root, results)
    return results


def get_artifact(engagement_id: int, artifact_id: int) -> dict[str, Any]:
    _engagement, root = _engagement_root(engagement_id)
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND id = ?",
            (engagement_id, int(artifact_id)),
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="artifact not found"
        )
    data = _serialize_artifact(row)
    data["content"] = ""
    data["content_truncated"] = False
    if row["verified_device"] is not None or row["verified_inode"] is not None:
        try:
            if row["verified_device"] is None or row["verified_inode"] is None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="verified artifact identity metadata is incomplete",
                )
            verified = _verified_snapshot_payload(
                root,
                str(row["relative_path"]),
                expected_device=int(row["verified_device"]),
                expected_inode=int(row["verified_inode"]),
                expected_size=int(row["size_bytes"] or 0),
                expected_sha256=str(row["sha256"] or ""),
            )
        except HTTPException:
            with get_connection() as connection:
                connection.execute(
                    """
                    UPDATE assessment_artifacts
                    SET present = 0, integrity_status = 'mismatch', updated_at = ?
                    WHERE id = ?
                    """,
                    (_utcnow_iso(), int(row["id"])),
                )
            raise
        data["content"] = bytes(verified["content_bytes"]).decode(
            "utf-8", errors="replace"
        )
        data["content_truncated"] = bool(verified["content_truncated"])
        data["present"] = True
        data["integrity_status"] = "verified"
        return data
    if bool(row["present"]):
        descriptor = _open_registered_artifact(root, str(row["relative_path"]))
        if descriptor is None:
            _mark_absent(data)
            return data
        try:
            metadata = os.fstat(descriptor)
            if stat.S_ISREG(metadata.st_mode):
                if metadata.st_size <= GET_CONTENT_BYTES:
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    chunks: list[bytes] = []
                    remaining = GET_CONTENT_BYTES
                    while remaining:
                        chunk = os.read(descriptor, min(1024 * 1024, remaining))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        remaining -= len(chunk)
                    data["content"] = b"".join(chunks).decode(
                        "utf-8", errors="replace"
                    )
                else:
                    data["content_truncated"] = True
        finally:
            os.close(descriptor)
    return data


def set_scratch_under_prefix(
    engagement_id: int,
    *,
    prefix: str,
    scratch: bool = True,
) -> dict[str, Any]:
    """Bulk-mark every indexed artifact whose relative_path starts with ``prefix``.

    For the report-time landslide case: an engagement with 30 unlinked
    `notes/*.md` scratch files can be cleared with one call
    (``--under notes/scratch/``) instead of 30 single-target mark-scratch
    invocations. Returns the affected paths so the caller has an audit
    trail of what changed.
    """
    _engagement, root = _engagement_root(engagement_id)
    # Reuse the normalizer so callers can pass either a relative ("notes/")
    # or an absolute prefix inside the engagement directory. Empty / "."
    # prefixes are rejected because they would silently flag every indexed
    # artifact — `notes/` is the conservative default if the caller wanted
    # "all my markdown notes".
    if prefix in (".", "./", ""):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="prefix is required; pass e.g. 'notes/' to mark every indexed note",
        )
    normalized = _normalize_relative_path(root, prefix)
    # Anchor at a path-segment boundary so "notes/foo" never accidentally
    # matches "notes/foobar".
    if not normalized.endswith("/"):
        normalized = normalized + "/"
    # SQL LIKE treats `%` and `_` as wildcards. Engagement paths can legally
    # contain `_` ("notes/my_scratch/") and could theoretically contain `%`
    # (URL-encoded artifacts). Escape both with a backslash and tell SQLite
    # to use that as the escape character so the prefix matches as a literal
    # path segment.
    escaped_prefix = escape_like(normalized)
    like_pattern = f"{escaped_prefix}%"
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT id, relative_path FROM assessment_artifacts "
            "WHERE engagement_id = ? AND relative_path LIKE ? ESCAPE '\\'",
            (engagement_id, like_pattern),
        ).fetchall()
        if not rows:
            return {"matched": 0, "updated": [], "prefix": normalized}
        ids = [int(r["id"]) for r in rows]
        placeholders = ",".join("?" for _ in ids)
        connection.execute(
            f"UPDATE assessment_artifacts SET scratch = ?, updated_at = ? "
            f"WHERE id IN ({placeholders})",
            (1 if scratch else 0, _utcnow_iso(), *ids),
        )
    return {
        "matched": len(rows),
        "updated": [str(r["relative_path"]) for r in rows],
        "prefix": normalized,
    }


def register_reference_if_local(
    engagement_id: int,
    *,
    path: str,
    **metadata: Any,
) -> dict[str, Any] | None:
    if not _path_ref(path):
        return None
    try:
        return register_artifact(engagement_id, path=path, **metadata)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_400_BAD_REQUEST:
            return None
        raise


def set_scratch_flag(
    engagement_id: int,
    *,
    path: str = "",
    artifact_id: int | None = None,
    scratch: bool = True,
) -> dict[str, Any]:
    """Mark an artifact row as scratch (excluded from report-readiness checks).

    A scratch artifact stays in the FTS index — search and resume-brief still
    surface it — but report-readiness ignores it. When called by path against
    an engagement-local file that has not yet been indexed (e.g., a freshly
    written `notes/triage.md` that hasn't been explicitly registered yet),
    this registers the row inline so the caller doesn't need a separate
    register step. Called by id requires the row to exist.
    """
    _engagement, root = _engagement_root(engagement_id)
    with get_connection() as connection:
        row = None
        if artifact_id is not None:
            row = connection.execute(
                "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND id = ?",
                (engagement_id, int(artifact_id)),
            ).fetchone()
            if row is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="artifact not found"
                )
        elif path:
            relative_path = _normalize_relative_path(root, path)
            row = connection.execute(
                "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND relative_path = ?",
                (engagement_id, relative_path),
            ).fetchone()
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="path or artifact_id is required",
            )
    if row is None:
        # Path-based mark on a path that exists on disk but has not been
        # indexed yet — register inline so the operator does not have to
        # chase a sync before scratching a brand-new note. Refuse the
        # convenience path when nothing exists on disk: scratching
        # a ghost path would leave a row with present=False that future
        # consumers can't act on, and the operator probably mistyped.
        # EXISTENCE, not file-ness: a registered evidence DIRECTORY is a valid
        # artifact here exactly as it is in `_file_payload`.
        on_disk = (root / _normalize_relative_path(root, path)).exists()
        if not on_disk:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"artifact not found for path={path!r} and that path does not exist on disk. "
                    "Register it with `vigil assess artifact register <path>` first, or check the path."
                ),
            )
        row_dict = register_artifact(engagement_id, path=path)
        artifact_id_value = int(row_dict["id"])
    else:
        artifact_id_value = int(row["id"])
    with get_connection() as connection:
        connection.execute(
            "UPDATE assessment_artifacts SET scratch = ?, updated_at = ? WHERE id = ?",
            (1 if scratch else 0, _utcnow_iso(), artifact_id_value),
        )
        updated = connection.execute(
            "SELECT * FROM assessment_artifacts WHERE id = ?",
            (artifact_id_value,),
        ).fetchone()
    assert updated is not None
    return _serialize_artifact(updated)
