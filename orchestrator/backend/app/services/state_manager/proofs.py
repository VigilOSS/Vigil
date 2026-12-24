from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

from fastapi import HTTPException, status

from .. import artifact_index
from . import _common
from ._common import _engagement_or_404


PROOF_EVIDENCE_KINDS = frozenset(
    {
        "source_observation",
        "command",
        "http_exchange",
        "browser_action",
        "oob_event",
        "artifact",
    }
)
EVIDENCE_HEALTH_VALUES = frozenset({"healthy", "missing", "stale", "tombstoned"})
TERMINAL_VERIFICATION_STATUSES = frozenset(
    {"confirmed", "downgraded", "false_positive"}
)
VERIFICATION_AUDIT_RECORD_LIMIT = 100

# The operator-authority terminal verdict. Every receipt route runs through a
# dispatch (``_require_verifier_owned_evidence``), so an operator holding no
# dispatch could not record a correction at all — and a fact that settles a
# finding while sitting OUTSIDE the sealed snapshot (a deployment config, a
# vendor statement) has no receipt in this engagement that could carry it. ADR
# 0043 lets the operator weaken this gate over their own engagement; what it does
# not permit is doing so SILENTLY, so the waiver is a durable stamp naming the
# intel row it rests on, and every verdict projection carries it. The superseded
# key keeps the record when a later dispatch-verified verdict replaces it,
# following the superseded-code-snapshot precedent: the stamp is the record of
# how a verdict was reached, so it is moved aside rather than deleted.
OPERATOR_AUTHORITY_PROVENANCE_KEY = "operator_authority"
SUPERSEDED_OPERATOR_AUTHORITY_PROVENANCE_KEY = "superseded_operator_authority"
OPERATOR_AUTHORITY_KIND = "out_of_snapshot"


def operator_authority_stamp(provenance: Any) -> dict[str, Any] | None:
    """Stored authority waiver; callers qualify it against the verdict status."""

    stamp = _common._json_object(provenance).get(OPERATOR_AUTHORITY_PROVENANCE_KEY)
    return stamp if isinstance(stamp, dict) else None


_COMMAND_OUTPUT_DEGRADED_RETENTION_STATUSES = frozenset(
    {
        "integrity_failure",
        "measurement_conflict",
        "partially_measured",
        "preview_only",
        "suppression_deferred",
        "suppression_pending",
        "unmeasured",
        "untrusted",
    }
)
_COMMAND_OUTPUT_HEALTHY_RETENTION_STATUSES = frozenset(
    {"artifact", "empty", "retained", "suppressed"}
)
_COMMAND_OUTPUT_DEGRADED_CLEANUP_STATUSES = frozenset(
    {"deferred", "pending", "warning"}
)
_COMMAND_OUTPUT_DEGRADED_INTEGRITY_STATUSES = frozenset({"pending", "warning"})
_ARTIFACT_SNAPSHOT_EVIDENCE_KINDS = frozenset(
    {"artifact", "source_observation", "http_exchange", "browser_action", "oob_event"}
)


def _invalid(name: str, value: str, allowed: frozenset[str]) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=f"invalid {name} {value!r}; expected one of {', '.join(sorted(allowed))}",
    )


def _receipt_row(
    connection: sqlite3.Connection,
    engagement_id: int,
    receipt_id: int,
) -> sqlite3.Row:
    row = connection.execute(
        """
        SELECT receipts.*, artifacts.present AS artifact_present,
               artifacts.integrity_status AS artifact_integrity_status,
               artifacts.sha256 AS artifact_current_sha256
        FROM assessment_proof_receipts AS receipts
        LEFT JOIN assessment_artifacts AS artifacts ON artifacts.id = receipts.artifact_id
        WHERE receipts.engagement_id = ? AND receipts.id = ?
        """,
        (engagement_id, receipt_id),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="proof receipt not found",
        )
    return row


def _serialize_receipt(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    record = dict(row)
    legacy_status = str(record.pop("redaction_status", "raw") or "raw")
    legacy_parent_id = record.pop("derivative_of_receipt_id", None)
    artifact_present = record.pop("artifact_present", None)
    integrity_status = str(record.pop("artifact_integrity_status", "") or "")
    artifact_sha256 = str(record.pop("artifact_current_sha256", "") or "")
    recorded_health = str(record.get("recorded_health") or "healthy")
    if record.get("artifact_id") is not None:
        if recorded_health != "healthy":
            record["evidence_health"] = recorded_health
        elif integrity_status == "missing":
            record["evidence_health"] = "missing"
        elif integrity_status == "mismatch":
            record["evidence_health"] = "stale"
        elif not bool(artifact_present):
            record["evidence_health"] = "tombstoned"
        elif not artifact_sha256:
            record["evidence_health"] = "stale"
        elif artifact_sha256 != str(record["evidence_sha256"]):
            record["evidence_health"] = "stale"
        else:
            record["evidence_health"] = "healthy"
    elif record.get("artifact_relative_path"):
        record["evidence_health"] = "tombstoned"
    else:
        record["evidence_health"] = str(record.get("recorded_health") or "healthy")
    if (
        record.get("evidence_kind") == "command"
        and record.get("command_run_id") is None
        and record["evidence_health"] == "healthy"
    ):
        record["evidence_health"] = "stale"
    if (
        record.get("evidence_kind") == "source_observation"
        and record.get("source_read_id") is None
        and record.get("artifact_id") is None
        and record["evidence_health"] == "healthy"
    ):
        record["evidence_health"] = "stale"
    if (
        record.get("evidence_kind")
        in {"artifact", "http_exchange", "browser_action", "oob_event"}
        and record.get("artifact_id") is None
        and record["evidence_health"] == "healthy"
    ):
        record["evidence_health"] = "stale"
    if legacy_status != "raw" or legacy_parent_id is not None:
        record["legacy_derivative_provenance"] = {
            "source_receipt_id": (
                int(legacy_parent_id) if legacy_parent_id is not None else None
            ),
            "exact_bytes_are_historical_derivative": True,
        }
    record.pop("recorded_health", None)
    return record


def _command_output_evidence_healths(
    connection: sqlite3.Connection,
    engagement_id: int,
    command_run_ids: Iterable[int],
) -> dict[int, str]:
    """Derive command-proof health from measured, retained output truth."""

    command_ids = sorted({int(command_id) for command_id in command_run_ids})
    if not command_ids:
        return {}
    placeholders = ",".join("?" for _ in command_ids)
    rows = connection.execute(
        f"""
        SELECT commands.id, commands.status, commands.route,
               commands.output_retention_status,
               commands.output_cleanup_status,
               commands.output_integrity_status,
               commands.stdout_bytes, commands.stderr_bytes,
               commands.stdout_sha256, commands.stderr_sha256,
               commands.stdout_preview, commands.stderr_preview,
               commands.stdout_artifact_ref, commands.stderr_artifact_ref,
               commands.stdout_path, commands.stderr_path,
               engagements.engagement_root
        FROM assessment_command_runs AS commands
        JOIN engagements ON engagements.id = commands.engagement_id
        WHERE commands.engagement_id = ?
          AND commands.id IN ({placeholders})
        """,
        (engagement_id, *command_ids),
    ).fetchall()
    artifacts = connection.execute(
        f"""
        SELECT producer_command_run_id, relative_path, present,
               integrity_status, sha256, size_bytes,
               verified_device, verified_inode
        FROM assessment_artifacts
        WHERE engagement_id = ?
          AND producer_command_run_id IN ({placeholders})
        """,
        (engagement_id, *command_ids),
    ).fetchall()
    artifacts_by_command: dict[int, list[dict[str, Any]]] = {}
    for artifact in artifacts:
        command_id = int(artifact["producer_command_run_id"])
        artifacts_by_command.setdefault(command_id, []).append(dict(artifact))

    result = {command_id: "stale" for command_id in command_ids}
    for row in rows:
        command = dict(row)
        command_id = int(command["id"])
        retention_status = str(command["output_retention_status"] or "")
        if str(command["status"] or "") not in _common.COMMAND_RUN_TERMINAL_STATUSES:
            continue
        if (
            retention_status in _COMMAND_OUTPUT_DEGRADED_RETENTION_STATUSES
            or retention_status not in _COMMAND_OUTPUT_HEALTHY_RETENTION_STATUSES
            or str(command["output_cleanup_status"] or "")
            in _COMMAND_OUTPUT_DEGRADED_CLEANUP_STATUSES
            or str(command["output_integrity_status"] or "")
            in _COMMAND_OUTPUT_DEGRADED_INTEGRITY_STATUSES
        ):
            continue

        stdout_bytes = int(command["stdout_bytes"] or 0)
        stderr_bytes = int(command["stderr_bytes"] or 0)
        if retention_status == "empty" and (
            stdout_bytes != 0 or stderr_bytes != 0
            or command["stdout_preview"] or command["stderr_preview"]
        ):
            continue
        if retention_status == "suppressed":
            result[command_id] = "healthy"
            continue

        root = Path(str(command["engagement_root"])).expanduser().resolve()
        command_artifacts = artifacts_by_command.get(command_id, [])
        artifact_health: list[str] = []
        for stream in ("stdout", "stderr"):
            byte_count = int(command[f"{stream}_bytes"] or 0)
            expected_sha256 = str(command[f"{stream}_sha256"] or "")
            relative_path = artifact_index.retained_stream_relative_path(root, command, stream)
            if relative_path is None:
                artifact_health.append("stale")
                continue
            if relative_path:
                # Registration may relabel a stream. The producer and the path
                # recorded on this command identify its artifact across relabels.
                matching = [
                    artifact
                    for artifact in command_artifacts
                    if artifact["relative_path"] == relative_path
                ]
                if not matching:
                    artifact_health.append("missing")
                    continue
                artifact = matching[0]
                if (
                    str(artifact["integrity_status"] or "") == "missing"
                    or not bool(artifact["present"])
                ):
                    artifact_health.append("missing")
                    continue
                # Command measurements encode zero bytes with an empty digest.
                # The generic artifact index hashes empty files, while verified
                # descriptor snapshots use the same convention as the command.
                if (
                    byte_count == 0
                    and not expected_sha256
                    and artifact["verified_device"] is None
                ):
                    expected_sha256 = hashlib.sha256(b"").hexdigest()
                if (
                    byte_count != int(artifact["size_bytes"] or 0)
                    or (byte_count > 0 and not expected_sha256)
                    or str(artifact["integrity_status"] or "") == "mismatch"
                    or str(artifact["sha256"] or "") != expected_sha256
                ):
                    artifact_health.append("stale")
                else:
                    artifact_health.append(
                        artifact_index.registered_snapshot_evidence_health(
                            root,
                            relative_path,
                            expected_size=byte_count,
                            expected_sha256=expected_sha256,
                            verified_device=(
                                int(artifact["verified_device"])
                                if artifact["verified_device"] is not None
                                else None
                            ),
                            verified_inode=(
                                int(artifact["verified_inode"])
                                if artifact["verified_inode"] is not None
                                else None
                            ),
                        )
                    )
                continue
            if byte_count > 0 and (
                not expected_sha256 or not bool(command[f"{stream}_preview"])
            ):
                artifact_health.append("stale")

        if retention_status == "artifact" and not artifact_health:
            result[command_id] = "missing"
        elif "missing" in artifact_health:
            result[command_id] = "missing"
        elif "stale" not in artifact_health:
            result[command_id] = "healthy"
    return result


def _apply_command_output_health(
    connection: sqlite3.Connection,
    engagement_id: int,
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    command_ids = [
        int(record["command_run_id"])
        for record in records
        if record.get("evidence_kind") == "command"
        and record.get("command_run_id") is not None
    ]
    health_by_command = _command_output_evidence_healths(
        connection, engagement_id, command_ids
    )
    for record in records:
        command_run_id = record.get("command_run_id")
        if (
            record.get("evidence_kind") == "command"
            and command_run_id is not None
            and record.get("evidence_health") == "healthy"
        ):
            record["evidence_health"] = health_by_command.get(
                int(command_run_id), "stale"
            )
    return records


def _apply_artifact_snapshot_health(
    connection: sqlite3.Connection,
    engagement_id: int,
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    artifact_ids = sorted(
        {
            int(record["artifact_id"])
            for record in records
            if record.get("evidence_kind") in _ARTIFACT_SNAPSHOT_EVIDENCE_KINDS
            and record.get("artifact_id") is not None
            and record.get("evidence_health") == "healthy"
        }
    )
    if not artifact_ids:
        return records
    placeholders = ",".join("?" for _ in artifact_ids)
    rows = connection.execute(
        f"""
        SELECT artifacts.id, artifacts.relative_path, artifacts.size_bytes,
               artifacts.verified_device, artifacts.verified_inode,
               engagements.engagement_root
        FROM assessment_artifacts AS artifacts
        JOIN engagements ON engagements.id = artifacts.engagement_id
        WHERE artifacts.engagement_id = ?
          AND artifacts.id IN ({placeholders})
        """,
        (engagement_id, *artifact_ids),
    ).fetchall()
    artifacts = {int(row["id"]): dict(row) for row in rows}
    health_by_artifact: dict[tuple[int, str], str] = {}
    for record in records:
        artifact_id = record.get("artifact_id")
        if (
            record.get("evidence_kind") not in _ARTIFACT_SNAPSHOT_EVIDENCE_KINDS
            or artifact_id is None
            or record.get("evidence_health") != "healthy"
        ):
            continue
        artifact = artifacts.get(int(artifact_id))
        if artifact is None:
            record["evidence_health"] = "stale"
            continue
        health_key = (int(artifact_id), str(record["evidence_sha256"]))
        if health_key in health_by_artifact:
            record["evidence_health"] = health_by_artifact[health_key]
            continue
        record["evidence_health"] = artifact_index.registered_snapshot_evidence_health(
            Path(str(artifact["engagement_root"])).expanduser().resolve(),
            str(artifact["relative_path"]),
            expected_size=int(artifact["size_bytes"] or 0),
            expected_sha256=str(record["evidence_sha256"]),
            verified_device=(
                int(artifact["verified_device"])
                if artifact["verified_device"] is not None
                else None
            ),
            verified_inode=(
                int(artifact["verified_inode"])
                if artifact["verified_inode"] is not None
                else None
            ),
        )
        health_by_artifact[health_key] = record["evidence_health"]
    return records


def _apply_live_evidence_health(
    connection: sqlite3.Connection,
    engagement_id: int,
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    records = _apply_artifact_snapshot_health(connection, engagement_id, records)
    return _apply_command_output_health(connection, engagement_id, records)


def _serialize_receipts(
    connection: sqlite3.Connection,
    engagement_id: int,
    rows: Iterable[sqlite3.Row | dict[str, Any]],
) -> list[dict[str, Any]]:
    return _apply_live_evidence_health(
        connection, engagement_id, [_serialize_receipt(row) for row in rows]
    )


# (wire key, command-run column, SELECT alias) for the bounded command detail a
# run receipt carries when it cites a command run. The projection in
# ``list_run_proof_receipts`` and the ``command_fields`` block in
# ``_serialize_run_receipt`` are both generated from this one list, so an added
# field cannot reach the query without reaching the wire record, or vice versa.
# Three mappings are deliberately irregular and stay spelled out: ``command``
# is aliased ``linked_command_text``, ``argv`` comes from ``argv_json``, and
# ``command_hash`` is aliased ``linked_command_hash`` rather than
# ``linked_command_command_hash``.
_LINKED_COMMAND_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("id", "id", "linked_command_id"),
    ("run_uuid", "run_uuid", "linked_command_run_uuid"),
    ("command", "command", "linked_command_text"),
    ("argv", "argv_json", "linked_command_argv_json"),
    ("tool_name", "tool_name", "linked_command_tool_name"),
    ("agent_name", "agent_name", "linked_command_agent_name"),
    ("phase", "phase", "linked_command_phase"),
    ("status", "status", "linked_command_status"),
    ("return_code", "return_code", "linked_command_return_code"),
    ("timed_out", "timed_out", "linked_command_timed_out"),
    ("success", "success", "linked_command_success"),
    ("started_at", "started_at", "linked_command_started_at"),
    ("completed_at", "completed_at", "linked_command_completed_at"),
    ("duration_ms", "duration_ms", "linked_command_duration_ms"),
    ("command_hash", "command_hash", "linked_command_hash"),
    ("stdout_sha256", "stdout_sha256", "linked_command_stdout_sha256"),
    ("stderr_sha256", "stderr_sha256", "linked_command_stderr_sha256"),
    ("output_retention_status", "output_retention_status", "linked_command_output_retention_status"),
    ("stdout_artifact_ref", "stdout_artifact_ref", "linked_command_stdout_artifact_ref"),
    ("stderr_artifact_ref", "stderr_artifact_ref", "linked_command_stderr_artifact_ref"),
)
_LINKED_COMMAND_SELECT = ",\n".join(
    f"                   commands.{column} AS {alias}"
    for _key, column, alias in _LINKED_COMMAND_FIELDS
)


def _serialize_run_receipt(row: sqlite3.Row) -> dict[str, Any]:
    """Serialize a run receipt with bounded command detail when it cites one."""

    record = _serialize_receipt(row)
    command_fields: dict[str, Any] = {
        key: record.pop(alias, None) for key, _column, alias in _LINKED_COMMAND_FIELDS
    }
    if command_fields["id"] is None:
        record["command"] = None
        return record
    try:
        command_fields["argv"] = json.loads(str(command_fields["argv"] or "[]"))
    except json.JSONDecodeError:
        command_fields["argv"] = []
    command_fields["id"] = int(command_fields["id"])
    command_fields["timed_out"] = bool(command_fields["timed_out"])
    command_fields["success"] = bool(command_fields["success"])
    record["command"] = command_fields
    return record


def _unhashed_artifact_detail(artifact: sqlite3.Row) -> str:
    """Why an artifact has no content SHA-256 to bind, and the registration that has one.

    The index hashes only a present regular file; a present path with no hash is
    a registered directory (or another non-file), which has no single body. The
    single-file remedy carries the directory's own attribution (its producing
    command, else its registered agent), because attribution decides whether a
    verifier can cite the receipt and a file inside the directory inherits none.
    """
    artifact_id = int(artifact["id"])
    relative_path = str(artifact["relative_path"] or "")
    prefix = (
        f"artifact-backed proof receipt requires a current content SHA-256, and "
        f"artifact {artifact_id} ({relative_path}) has none: "
    )
    recapture = (
        "re-capture the observation under your verifier dispatch (kali exec, or "
        "a file you capture and register, with `--agent-id <your dispatch "
        "agent_id>`) and bind that output instead"
    )
    if not bool(artifact["present"]):
        return prefix + f"it is missing on disk; {recapture}"
    register = f"`vigil assess artifact register {relative_path}/<file>"
    command_run_id = artifact["producer_command_run_id"]
    agent_id = str(artifact["producer_agent_id"] or "").strip()
    if command_run_id is not None:
        attribution = (
            f"{register} --command-run-id {int(command_run_id)}` (the directory's "
            "producing command) and bind that artifact id. A verifier can cite the "
            f"receipt only if command run {int(command_run_id)} ran under its own "
            f"dispatch; otherwise {recapture}"
        )
    elif agent_id:
        attribution = (
            f"{register} --agent-id {agent_id}` (the directory's registered "
            "producer) and bind that artifact id. A verifier can cite the receipt "
            f"only if {agent_id!r} is its own dispatch; otherwise {recapture}"
        )
    else:
        return prefix + (
            "it is a directory, which has no single body to hash, and it names no "
            f"producer to carry to a file inside it; {recapture}"
        )
    return prefix + (
        "it is a directory, which has no single body to hash. Register the one "
        f"file inside it that holds the observation with {attribution}"
    )


def create_proof_receipt(
    engagement_id: int,
    *,
    run_id: int,
    evidence_kind: str,
    expected_result: str,
    observed_result: str,
    artifact_id: int | None,
    source_read_id: int | None,
    command_run_id: int | None,
    evidence_sha256: str,
    evidence_health: str,
    tombstone_reason: str,
) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    evidence_kind = str(evidence_kind or "").strip().lower()
    evidence_health = str(evidence_health or "healthy").strip().lower()
    if evidence_kind not in PROOF_EVIDENCE_KINDS:
        raise _invalid("evidence_kind", evidence_kind, PROOF_EVIDENCE_KINDS)
    if evidence_health not in EVIDENCE_HEALTH_VALUES:
        raise _invalid("evidence_health", evidence_health, EVIDENCE_HEALTH_VALUES)
    if evidence_kind == "command" and command_run_id is None:
        raise HTTPException(
            status_code=400,
            detail="command proof receipt requires command_run_id",
        )
    if evidence_kind != "command" and command_run_id is not None:
        raise HTTPException(
            status_code=400,
            detail="command_run_id applies only to command proof receipts",
        )
    if evidence_kind == "source_observation":
        if (source_read_id is None) == (artifact_id is None):
            raise HTTPException(
                status_code=400,
                detail=(
                    "source observation requires exactly one durable source_read_id "
                    "or artifact_id"
                ),
            )
    elif source_read_id is not None:
        raise HTTPException(
            status_code=400,
            detail="source_read_id applies only to source-observation proof receipts",
        )
    if (
        evidence_kind in {"artifact", "http_exchange", "browser_action", "oob_event"}
        and artifact_id is None
    ):
        raise HTTPException(
            status_code=400,
            detail=f"{evidence_kind} proof receipt requires artifact_id",
        )

    with _common.get_connection() as connection:
        run = connection.execute(
            "SELECT * FROM assessment_runs WHERE engagement_id = ? AND id = ?",
            (engagement.id, run_id),
        ).fetchone()
        if run is None:
            raise HTTPException(status_code=404, detail="assessment run not found")
        run_status = str(run["status"])
        if run_status != "running":
            # ``queued`` and ``running`` are the two ACTIVE statuses, so every
            # other value is a genuinely sealed terminal run. Calling a queued
            # run sealed sent the caller at the sealed run's escape — start a
            # replacement — and a scan-purpose run starts queued too, so the same
            # call failed the same way forever.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    (
                        f"assessment run id={run_id} has not started: a scan-purpose "
                        "run is created queued and records no evidence until it is "
                        f"begun. Run `vigil assess proof-run begin {run_id}`, then "
                        "record the receipt — a replacement run would only be queued "
                        "as well."
                    )
                    if run_status == "queued"
                    else (
                        f"assessment run id={run_id} is sealed with status="
                        f"{run_status!r}; proof receipts must be recorded while the "
                        "run is running. To bind new receipts to evidence this run "
                        "already delivered, open a child with `vigil assess proof-run "
                        f"start <new-run-uuid> --resume-from {run_id}` and record them "
                        "there."
                    )
                ),
            )

        if command_run_id is not None:
            command_run = connection.execute(
                """
                SELECT id, status FROM assessment_command_runs
                WHERE engagement_id = ? AND id = ?
                """,
                (engagement.id, command_run_id),
            ).fetchone()
            if command_run is None:
                raise HTTPException(status_code=404, detail="command run not found")
            if str(command_run["status"]) not in _common.COMMAND_RUN_TERMINAL_STATUSES:
                raise HTTPException(
                    status_code=409,
                    detail="command proof receipt requires a terminal command run",
                )

        source_read = None
        if source_read_id is not None:
            source_read = connection.execute(
                """
                WITH RECURSIVE lineage(id) AS (
                    SELECT id FROM assessment_runs
                    WHERE engagement_id = ? AND id = ?
                    UNION ALL
                    SELECT runs.resumed_from_run_id
                    FROM assessment_runs AS runs
                    JOIN lineage ON lineage.id = runs.id
                    WHERE runs.engagement_id = ?
                      AND runs.resumed_from_run_id IS NOT NULL
                )
                SELECT reads.id, reads.read_fingerprint
                FROM assessment_run_source_reads AS reads
                WHERE reads.engagement_id = ? AND reads.id = ?
                  AND reads.run_id IN (SELECT id FROM lineage)
                """,
                (
                    engagement.id,
                    run_id,
                    engagement.id,
                    engagement.id,
                    source_read_id,
                ),
            ).fetchone()
            if source_read is None:
                raise HTTPException(
                    status_code=400,
                    detail="source_read_id must belong to this assessment run lineage",
                )

        artifact_path = ""
        resolved_sha256 = str(evidence_sha256 or "").strip().lower()
        if artifact_id is not None:
            artifact = connection.execute(
                "SELECT * FROM assessment_artifacts WHERE engagement_id = ? AND id = ?",
                (engagement.id, artifact_id),
            ).fetchone()
            if artifact is None:
                raise HTTPException(status_code=404, detail="artifact not found")
            artifact_path = str(artifact["relative_path"] or "")
            resolved_sha256 = str(artifact["sha256"] or "").strip().lower()
            if len(resolved_sha256) != 64 or any(
                character not in "0123456789abcdef"
                for character in resolved_sha256
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=_unhashed_artifact_detail(artifact),
                )
            if not str(artifact["producer_agent_id"] or "").strip() and artifact["producer_command_run_id"] is None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "artifact-backed proof receipt requires producer attribution; "
                        "re-register the artifact with producer agent or command run before binding proof"
                    ),
                )

        if not resolved_sha256:
            canonical = json.dumps(
                {
                    "evidence_kind": evidence_kind,
                    "expected_result": expected_result,
                    "observed_result": observed_result,
                    "run_id": int(run_id),
                    "source_read_id": source_read_id,
                    "command_run_id": command_run_id,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            resolved_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if source_read is not None:
            resolved_sha256 = str(source_read["read_fingerprint"])
        if len(resolved_sha256) != 64 or any(
            character not in "0123456789abcdef" for character in resolved_sha256
        ):
            raise HTTPException(status_code=400, detail="evidence_sha256 must be lowercase SHA-256")

        cursor = connection.execute(
            """
            INSERT INTO assessment_proof_receipts (
                engagement_id, run_id, producer_dispatch_id, evidence_kind,
                expected_result, observed_result, artifact_id,
                source_read_id, command_run_id, artifact_relative_path,
                evidence_sha256, recorded_health, tombstone_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement.id,
                int(run_id),
                int(run["producer_dispatch_id"]),
                evidence_kind,
                str(expected_result or ""),
                str(observed_result or ""),
                artifact_id,
                source_read_id,
                command_run_id,
                artifact_path,
                resolved_sha256,
                evidence_health,
                str(tombstone_reason or ""),
            ),
        )
        receipt_id = int(cursor.lastrowid)
        # Attribution is immutable once a receipt binds its evidence, so a
        # receipt its own dispatch cannot cite is known now. Say so while the
        # run is still open, instead of at finding verify after it is sealed.
        return _with_attribution_issues(
            connection,
            engagement.id,
            _serialize_receipts(
                connection,
                engagement.id,
                [_receipt_row(connection, engagement.id, receipt_id)],
            ),
        )[0]


def get_proof_receipt(engagement_id: int, receipt_id: int) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    with _common.get_connection() as connection:
        return _with_attribution_issues(
            connection,
            engagement.id,
            _serialize_receipts(
                connection,
                engagement.id,
                [_receipt_row(connection, engagement.id, receipt_id)],
            ),
        )[0]


def _with_attribution_issues(
    connection: sqlite3.Connection,
    engagement_id: int,
    receipts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Stamp each receipt with ``verifier_attribution_issue`` (``None`` when citable).

    Every receipt read carries the reason a terminal ``finding verify`` would
    refuse it, computed by the same check the verify runs, so a stored read
    never looks citable while the decision 409s.
    """
    for receipt in receipts:
        receipt["verifier_attribution_issue"] = _verifier_evidence_issue(
            connection, engagement_id, int(receipt["id"])
        )
    return receipts


def list_proof_receipts(
    engagement_id: int,
    *,
    finding_slug: str = "",
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Receipts, newest first; ``finding_slug`` narrows to that finding's receipts.

    A finding's receipts are those its verification cites and those produced by a
    run associated with it (``proof-run start --for-finding`` or ``finding link
    --link-kind proof_run``). Each filtered row names which one it is in
    ``finding_association``: ``verification`` (cited) or ``proof_run`` (associated
    run, not cited), so an associated receipt never reads as decision evidence.
    """
    engagement = _engagement_or_404(engagement_id)
    with _common.get_connection() as connection:
        params: list[Any] = []
        association = ""
        where = "receipts.engagement_id = ?"
        if finding_slug:
            cited = (
                "EXISTS (SELECT 1 FROM assessment_finding_proof_receipts AS cited "
                "WHERE cited.proof_receipt_id = receipts.id AND cited.finding_id = findings.id)"
            )
            association = (
                f", CASE WHEN {cited} THEN 'verification' ELSE 'proof_run' END "
                "AS finding_association"
            )
            where = (
                "receipts.engagement_id = ? AND findings.engagement_id = receipts.engagement_id "
                f"AND findings.slug = ? AND ({cited} OR EXISTS ("
                "SELECT 1 FROM assessment_finding_links AS links "
                "WHERE links.finding_id = findings.id AND links.link_kind = 'proof_run' "
                "AND links.target_kind = 'assessment_run' AND links.retired_at IS NULL "
                "AND links.target_id = receipts.run_id))"
            )
            params.append(str(finding_slug))
        rows = connection.execute(
            f"""
            SELECT receipts.*, artifacts.present AS artifact_present,
                   artifacts.integrity_status AS artifact_integrity_status,
                   artifacts.sha256 AS artifact_current_sha256{association}
            FROM assessment_proof_receipts AS receipts
            {"CROSS JOIN assessment_findings AS findings" if finding_slug else ""}
            LEFT JOIN assessment_artifacts AS artifacts ON artifacts.id = receipts.artifact_id
            WHERE {where}
            ORDER BY receipts.created_at DESC, receipts.id DESC
            LIMIT ? OFFSET ?
            """,
            (engagement.id, *params, limit, offset),
        ).fetchall()
        return _with_attribution_issues(
            connection, engagement.id, _serialize_receipts(connection, engagement.id, rows)
        )


def list_run_proof_receipts(
    engagement_id: int,
    *,
    run_id: int,
    limit: int = 100,
    offset: int = 0,
    evidence_kinds: frozenset[str] | None = None,
) -> dict[str, Any]:
    engagement = _engagement_or_404(engagement_id)
    if evidence_kinds and not evidence_kinds.issubset(PROOF_EVIDENCE_KINDS):
        raise ValueError("run proof receipt filter contains an unknown evidence kind")
    ordered_kinds = sorted(evidence_kinds or ())
    kind_clause = ""
    if ordered_kinds:
        placeholders = ",".join("?" for _ in ordered_kinds)
        kind_clause = f" AND evidence_kind IN ({placeholders})"
    with _common.get_connection() as connection:
        run = connection.execute(
            "SELECT id FROM assessment_runs WHERE engagement_id = ? AND id = ?",
            (engagement.id, run_id),
        ).fetchone()
        if run is None:
            raise HTTPException(status_code=404, detail="assessment run not found")
        lineage_cte = """
            WITH RECURSIVE lineage(id) AS (
                SELECT id FROM assessment_runs
                WHERE engagement_id = ? AND id = ?
                UNION ALL
                SELECT runs.resumed_from_run_id
                FROM assessment_runs AS runs
                JOIN lineage ON lineage.id = runs.id
                WHERE runs.engagement_id = ? AND runs.resumed_from_run_id IS NOT NULL
            )
        """
        total = int(
            connection.execute(
                f"""
                {lineage_cte}
                SELECT COUNT(*) FROM assessment_proof_receipts
                WHERE engagement_id = ? AND run_id IN (SELECT id FROM lineage)
                {kind_clause}
                """,
                (
                    engagement.id,
                    run_id,
                    engagement.id,
                    engagement.id,
                    *ordered_kinds,
                ),
            ).fetchone()[0]
        )
        rows = connection.execute(
            f"""
            {lineage_cte}
            SELECT receipts.*, receipts.run_id AS origin_run_id,
                   dispatches.agent_id AS producer_dispatch_agent_id,
                   dispatches.agent_role AS producer_dispatch_agent_role,
                   artifacts.present AS artifact_present,
                   artifacts.integrity_status AS artifact_integrity_status,
                   artifacts.sha256 AS artifact_current_sha256,
{_LINKED_COMMAND_SELECT}
            FROM assessment_proof_receipts AS receipts
            JOIN assessment_dispatches AS dispatches
              ON dispatches.id = receipts.producer_dispatch_id
            LEFT JOIN assessment_artifacts AS artifacts
              ON artifacts.id = receipts.artifact_id
            LEFT JOIN assessment_command_runs AS commands
              ON commands.id = receipts.command_run_id
            WHERE receipts.engagement_id = ?
              AND receipts.run_id IN (SELECT id FROM lineage)
              {kind_clause}
            ORDER BY receipts.created_at DESC, receipts.id DESC
            LIMIT ? OFFSET ?
            """,
            (
                engagement.id,
                run_id,
                engagement.id,
                engagement.id,
                *ordered_kinds,
                limit,
                offset,
            ),
        ).fetchall()
        serialized = _with_attribution_issues(
            connection,
            engagement.id,
            _apply_live_evidence_health(
                connection,
                engagement.id,
                [_serialize_run_receipt(row) for row in rows],
            ),
        )
        return {
            "items": serialized,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(rows) < total,
        }


def list_run_command_receipts(
    engagement_id: int, *, run_id: int, limit: int = 100, offset: int = 0
) -> dict[str, Any]:
    page = list_run_proof_receipts(
        engagement_id,
        run_id=run_id,
        limit=limit,
        offset=offset,
        evidence_kinds=frozenset({"command"}),
    )
    page["items"] = [
        {**item, "audit_run_id": run_id} for item in page["items"]
    ]
    return page


def list_run_observed_events(
    engagement_id: int, *, run_id: int, limit: int = 100, offset: int = 0
) -> dict[str, Any]:
    page = list_run_proof_receipts(
        engagement_id,
        run_id=run_id,
        limit=limit,
        offset=offset,
        evidence_kinds=frozenset({"http_exchange", "browser_action", "oob_event"}),
    )
    page["items"] = [
        {**item, "audit_run_id": run_id} for item in page["items"]
    ]
    return page


def proof_receipts_for_finding(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding_id: int,
) -> list[dict[str, Any]]:
    return proof_receipts_for_findings(connection, engagement_id, [finding_id])[finding_id]


def proof_receipts_for_findings(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding_ids: Iterable[int],
) -> dict[int, list[dict[str, Any]]]:
    """Current decision receipts, always including live evidence health."""
    result = _current_proof_receipt_records(connection, engagement_id, finding_ids)
    _apply_live_evidence_health(
        connection, engagement_id,
        [record for records in result.values() for record in records],
    )
    return result


def _capture_current_proof_receipts_for_finding(
    connection: sqlite3.Connection, engagement_id: int, finding_id: int,
) -> list[dict[str, Any]]:
    """Writer-only capture; caller must attest these records after commit.

    Capturing before releasing the writer binds the projection to that decision,
    even if another verifier commits before its live evidence check completes.
    These un-attested records must never be returned directly to a caller.
    """
    return _current_proof_receipt_records(connection, engagement_id, [finding_id])[finding_id]


def _current_proof_receipt_records(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding_ids: Iterable[int],
) -> dict[int, list[dict[str, Any]]]:
    """Receipts of the latest decision, including receipt-free authority events.

    Presentation edits do not create decisions and keep the preceding proof.
    Historical links remain in the verification audit, not in this projection.
    """
    ids = sorted(set(finding_ids))
    result: dict[int, list[dict[str, Any]]] = {finding_id: [] for finding_id in ids}
    if not ids:
        return result
    rows = connection.execute(
        """
        SELECT links.finding_id AS linked_finding_id,
               receipts.*, artifacts.present AS artifact_present,
               artifacts.integrity_status AS artifact_integrity_status,
               artifacts.sha256 AS artifact_current_sha256
        FROM assessment_finding_proof_receipts AS links
        JOIN assessment_proof_receipts AS receipts ON receipts.id = links.proof_receipt_id
        JOIN assessment_findings AS findings ON findings.id = links.finding_id
        LEFT JOIN assessment_artifacts AS artifacts ON artifacts.id = receipts.artifact_id
        WHERE links.engagement_id = ?
          AND links.finding_id IN (SELECT value FROM json_each(?))
          AND (
            links.transition_id = (
              SELECT MAX(current_transition.id)
              FROM assessment_finding_transitions AS current_transition
              WHERE current_transition.engagement_id = links.engagement_id
                AND current_transition.finding_id = links.finding_id
                AND current_transition.to_verification_status =
                    findings.verification_status
                AND (
                  json_type(current_transition.metadata_json, '$.operator_authority') = 'object'
                  OR EXISTS (
                    SELECT 1 FROM assessment_finding_proof_receipts AS current_links
                    WHERE current_links.engagement_id = links.engagement_id
                      AND current_links.finding_id = links.finding_id
                      AND current_links.transition_id = current_transition.id
                  )
                )
            )
            OR (
              links.transition_id IS NULL
              AND NOT EXISTS (
                SELECT 1
                FROM assessment_finding_proof_receipts AS mapped_links
                WHERE mapped_links.engagement_id = links.engagement_id
                  AND mapped_links.finding_id = links.finding_id
                  AND mapped_links.transition_id IS NOT NULL
              )
              AND NOT EXISTS (
                SELECT 1 FROM assessment_finding_transitions AS authority_decision
                WHERE authority_decision.engagement_id = links.engagement_id
                  AND authority_decision.finding_id = links.finding_id
                  AND authority_decision.to_verification_status = findings.verification_status
                  AND json_type(authority_decision.metadata_json, '$.operator_authority') = 'object'
              )
            )
          )
        ORDER BY links.finding_id, links.id
        """,
        (engagement_id, json.dumps(ids)),
    ).fetchall()
    raw_records = [dict(row) for row in rows]
    linked_ids = [record.pop("linked_finding_id") for record in raw_records]
    records = [_serialize_receipt(record) for record in raw_records]
    for finding_id, record in zip(linked_ids, records):
        result[int(finding_id)].append(record)
    return result


def _serialize_counterchecks(
    connection: sqlite3.Connection,
    rows: list[sqlite3.Row],
) -> list[dict[str, Any]]:
    receipt_ids: dict[int, list[int]] = {int(row["id"]): [] for row in rows}
    if receipt_ids:
        placeholders = ", ".join("?" for _ in receipt_ids)
        links = connection.execute(
            f"""
            SELECT countercheck_id, proof_receipt_id
            FROM assessment_finding_countercheck_receipts
            WHERE countercheck_id IN ({placeholders})
            ORDER BY countercheck_id, proof_receipt_id
            """,
            tuple(receipt_ids),
        ).fetchall()
        for link in links:
            receipt_ids[int(link["countercheck_id"])].append(
                int(link["proof_receipt_id"])
            )

    records: list[dict[str, Any]] = []
    for row in rows:
        records.append(
            {
                "id": int(row["id"]),
                "transition_id": int(row["transition_id"]),
                "verifier_dispatch_id": int(row["verifier_dispatch_id"]),
                "method": str(row["method"]),
                "expected_result": str(row["expected_result"]),
                "observed_result": str(row["observed_result"]),
                "falsified_claim": str(row["falsified_claim"]),
                "completed": bool(row["completed"]),
                "proof_receipt_ids": receipt_ids[int(row["id"])],
                "created_at": str(row["created_at"]),
            }
        )
    return records


def _serialize_severity_variances(
    rows: list[sqlite3.Row],
) -> list[dict[str, Any]]:
    return [
        {
            "id": int(row["id"]),
            "transition_id": int(row["transition_id"]),
            "normal_band": str(row["normal_band"]),
            "chosen_severity": str(row["chosen_severity"]),
            "actor": str(row["actor"]),
            "reason": str(row["reason"]),
            "proof_receipt_id": int(row["proof_receipt_id"]),
            "created_at": str(row["created_at"]),
        }
        for row in rows
    ]


def _verification_audit_payload(
    proof_receipt_ids: list[int],
    counter_checks: list[dict[str, Any]],
    severity_variances: list[dict[str, Any]],
    *,
    proof_receipt_total: int,
    counter_check_total: int,
    severity_variance_total: int,
) -> dict[str, Any]:
    return {
        "proof_receipt_ids": proof_receipt_ids,
        "proof_receipt_total": proof_receipt_total,
        "counter_checks": counter_checks,
        "counter_check_total": counter_check_total,
        "severity_variances": severity_variances,
        "severity_variance_total": severity_variance_total,
        "record_limit": VERIFICATION_AUDIT_RECORD_LIMIT,
        "truncated": (
            proof_receipt_total > len(proof_receipt_ids)
            or counter_check_total > len(counter_checks)
            or severity_variance_total > len(severity_variances)
        ),
    }


def verification_audit_for_finding(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding_id: int,
) -> dict[str, Any]:
    """Return a bounded point-read summary; full records remain on history pages."""

    totals = connection.execute(
        """
        SELECT
          (SELECT COUNT(*) FROM assessment_finding_proof_receipts
           WHERE engagement_id = ? AND finding_id = ?) AS proof_receipt_total,
          (SELECT COUNT(*) FROM assessment_finding_counterchecks
           WHERE engagement_id = ? AND finding_id = ?) AS counter_check_total,
          (SELECT COUNT(*) FROM assessment_finding_severity_variances
           WHERE engagement_id = ? AND finding_id = ?) AS severity_variance_total
        """,
        (
            engagement_id,
            finding_id,
            engagement_id,
            finding_id,
            engagement_id,
            finding_id,
        ),
    ).fetchone()
    assert totals is not None
    proof_link_rows = connection.execute(
        """
        SELECT proof_receipt_id
        FROM assessment_finding_proof_receipts
        WHERE engagement_id = ? AND finding_id = ?
        ORDER BY COALESCE(transition_id, 0) DESC, id DESC
        LIMIT ?
        """,
        (engagement_id, finding_id, VERIFICATION_AUDIT_RECORD_LIMIT),
    ).fetchall()
    counter_rows = connection.execute(
        """
        SELECT *
        FROM assessment_finding_counterchecks
        WHERE engagement_id = ? AND finding_id = ?
        ORDER BY created_at DESC, id DESC
        LIMIT ?
        """,
        (engagement_id, finding_id, VERIFICATION_AUDIT_RECORD_LIMIT),
    ).fetchall()
    variance_rows = connection.execute(
        """
        SELECT *
        FROM assessment_finding_severity_variances
        WHERE engagement_id = ? AND finding_id = ?
        ORDER BY created_at DESC, id DESC
        LIMIT ?
        """,
        (engagement_id, finding_id, VERIFICATION_AUDIT_RECORD_LIMIT),
    ).fetchall()
    provenance = connection.execute(
        "SELECT slug, provenance_json FROM assessment_findings WHERE engagement_id = ? AND id = ?",
        (engagement_id, finding_id),
    ).fetchone()
    payload = _verification_audit_payload(
        [int(row["proof_receipt_id"]) for row in proof_link_rows],
        _serialize_counterchecks(connection, list(counter_rows)),
        _serialize_severity_variances(list(variance_rows)),
        proof_receipt_total=int(totals["proof_receipt_total"]),
        counter_check_total=int(totals["counter_check_total"]),
        severity_variance_total=int(totals["severity_variance_total"]),
    )
    # The authority behind the CURRENT verdict, beside the receipts that would
    # otherwise be the only thing a reader checks: a verdict carried by the
    # operator's out-of-snapshot evidence has no receipts at all, and an empty
    # receipt list must never read as "nobody recorded the evidence".
    payload[OPERATOR_AUTHORITY_PROVENANCE_KEY] = operator_authority_stamp(
        provenance["provenance_json"] if provenance is not None else None
    )
    payload.update(_linked_proof_runs(
        connection, engagement_id, finding_id,
        str(provenance["slug"]) if provenance is not None else "<slug>",
    ))
    return payload


def _linked_proof_runs(
    connection: sqlite3.Connection, engagement_id: int, finding_id: int, finding_slug: str,
) -> dict[str, Any]:
    """The live proof runs linked to a finding, each with its receipt count.

    Only a terminal verdict cites decision receipts, so the receipts that measured
    a blocked or pending_runtime_proof finding live on these runs: an evidenced
    block and an unevidenced one must not look the same in the point read.
    """
    link_filter = """
        FROM assessment_finding_links AS links
        JOIN assessment_runs AS runs
          ON runs.id = links.target_id AND runs.engagement_id = links.engagement_id
        WHERE links.engagement_id = ? AND links.finding_id = ?
          AND links.link_kind = 'proof_run' AND links.target_kind = 'assessment_run'
          AND links.retired_at IS NULL
    """
    total = int(connection.execute(
        f"SELECT COUNT(DISTINCT runs.id) {link_filter}", (engagement_id, finding_id),
    ).fetchone()[0])
    rows = connection.execute(
        f"""
        SELECT DISTINCT runs.id, runs.status, runs.run_kind,
          (SELECT COUNT(*) FROM assessment_proof_receipts AS receipts
           WHERE receipts.engagement_id = runs.engagement_id
             AND receipts.run_id = runs.id) AS proof_receipt_total
        {link_filter}
        ORDER BY runs.id DESC
        LIMIT ?
        """,
        (engagement_id, finding_id, VERIFICATION_AUDIT_RECORD_LIMIT),
    ).fetchall()
    result: dict[str, Any] = {
        "linked_proof_runs": [
            {
                "run_id": int(row["id"]),
                "status": str(row["status"]),
                "run_kind": str(row["run_kind"]),
                "proof_receipt_total": int(row["proof_receipt_total"]),
            }
            for row in rows
        ],
        "linked_proof_run_total": total,
    }
    if total:
        result["linked_proof_receipts_read"] = (
            f"vigil assess proof-receipt list --finding {finding_slug} "
            "(finding_association proof_run: the run's receipts, not cited by a verdict)"
        )
    if total > len(rows):
        result["linked_proof_runs_omitted"] = (
            f"{total - len(rows)} older linked proof run(s) omitted; this finding's "
            "`links` (link_kind proof_run) lists every one"
        )
    return result


def verification_audit_by_transition(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding_id: int,
    transition_ids: list[int],
) -> dict[int, dict[str, Any]]:
    """Attach each structured decision record to its paginated history event."""

    unique_ids = list(dict.fromkeys(int(value) for value in transition_ids))
    if not unique_ids:
        return {}
    placeholders = ", ".join("?" for _ in unique_ids)
    params = (engagement_id, finding_id, *unique_ids)
    counter_rows = connection.execute(
        f"""
        SELECT *
        FROM assessment_finding_counterchecks
        WHERE engagement_id = ? AND finding_id = ?
          AND transition_id IN ({placeholders})
        ORDER BY created_at DESC, id DESC
        """,
        params,
    ).fetchall()
    variance_rows = connection.execute(
        f"""
        SELECT *
        FROM assessment_finding_severity_variances
        WHERE engagement_id = ? AND finding_id = ?
          AND transition_id IN ({placeholders})
        ORDER BY created_at DESC, id DESC
        """,
        params,
    ).fetchall()
    proof_link_rows = connection.execute(
        f"""
        SELECT transition_id, proof_receipt_id
        FROM assessment_finding_proof_receipts
        WHERE engagement_id = ? AND finding_id = ?
          AND transition_id IN ({placeholders})
        ORDER BY transition_id, id
        """,
        params,
    ).fetchall()
    counters = _serialize_counterchecks(connection, list(counter_rows))
    variances = _serialize_severity_variances(list(variance_rows))
    counters_by_transition: dict[int, list[dict[str, Any]]] = {
        transition_id: [] for transition_id in unique_ids
    }
    variances_by_transition: dict[int, list[dict[str, Any]]] = {
        transition_id: [] for transition_id in unique_ids
    }
    receipts_by_transition: dict[int, list[int]] = {
        transition_id: [] for transition_id in unique_ids
    }
    for row in proof_link_rows:
        receipts_by_transition[int(row["transition_id"])].append(
            int(row["proof_receipt_id"])
        )
    for row in counters:
        counters_by_transition[int(row["transition_id"])].append(row)
    for row in variances:
        variances_by_transition[int(row["transition_id"])].append(row)

    result: dict[int, dict[str, Any]] = {}
    for transition_id in unique_ids:
        transition_counters = counters_by_transition[transition_id]
        transition_variances = variances_by_transition[transition_id]
        transition_receipts = receipts_by_transition[transition_id]
        result[transition_id] = _verification_audit_payload(
            transition_receipts,
            transition_counters,
            transition_variances,
            proof_receipt_total=len(transition_receipts),
            counter_check_total=len(transition_counters),
            severity_variance_total=len(transition_variances),
        )
    return result


def proof_evidence_health_issues_for_finding(
    connection: sqlite3.Connection,
    engagement_id: int,
    finding_id: int,
    *,
    current_receipts: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Return only degraded evidence that a finding's decision depends on."""

    issues: list[dict[str, Any]] = []
    receipts = (
        proof_receipts_for_finding(connection, engagement_id, finding_id)
        if current_receipts is None else current_receipts
    )
    for receipt in receipts:
        receipt_id = int(receipt["id"])
        if receipt["evidence_health"] != "healthy":
            issues.append(
                {
                    "proof_receipt_id": receipt_id,
                    "evidence_health": receipt["evidence_health"],
                }
            )
        legacy = receipt.get("legacy_derivative_provenance")
        parent_id = legacy.get("source_receipt_id") if isinstance(legacy, dict) else None
        if parent_id is None:
            continue
        raw = _serialize_receipts(
            connection,
            engagement_id,
            [_receipt_row(connection, engagement_id, int(parent_id))],
        )[0]
        if raw["evidence_health"] != "healthy":
            issues.append(
                {
                    "proof_receipt_id": receipt_id,
                    "dependent_raw_receipt_id": int(parent_id),
                    "evidence_health": raw["evidence_health"],
                }
            )
    return issues


def _require_verifier_owned_evidence(
    connection: sqlite3.Connection,
    engagement_id: int,
    receipt_id: int,
) -> None:
    """Require the receipt's durable evidence to belong to its named producer."""

    issue = _verifier_evidence_issue(connection, engagement_id, receipt_id)
    if issue is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=issue)


def _verifier_evidence_issue(
    connection: sqlite3.Connection,
    engagement_id: int,
    receipt_id: int,
) -> str | None:
    """Why the receipt's evidence is not its producer dispatch's, or ``None``.

    Dispatch identity is the attribution unit. A command run under a role or
    ``operator`` label carries none: parallel lanes share roles, and an author's
    role-labelled output would otherwise become verifier evidence by
    re-registering it under the verifier's ``--agent-id``. So a producing
    command decides an artifact's attribution, and only an artifact with no
    producing command is attributed by its registered ``producer_agent_id``.
    The reason names the carrier, its actual attribution, and the recovery.
    """

    row = connection.execute(
        """
        SELECT receipts.evidence_kind, receipts.command_run_id,
               receipts.source_read_id, receipts.artifact_id,
               receipts.producer_dispatch_id,
               dispatches.agent_id AS verifier_agent_id,
               commands.agent_name AS command_agent_id,
               source_reads.dispatch_id AS source_dispatch_id,
               artifacts.producer_agent_id AS artifact_agent_id,
               artifacts.producer_command_run_id AS artifact_command_run_id,
               artifact_commands.agent_name AS artifact_command_agent_id
        FROM assessment_proof_receipts AS receipts
        JOIN assessment_dispatches AS dispatches
          ON dispatches.id = receipts.producer_dispatch_id
         AND dispatches.engagement_id = receipts.engagement_id
        LEFT JOIN assessment_command_runs AS commands
          ON commands.id = receipts.command_run_id
         AND commands.engagement_id = receipts.engagement_id
        LEFT JOIN assessment_run_source_reads AS source_reads
          ON source_reads.id = receipts.source_read_id
         AND source_reads.engagement_id = receipts.engagement_id
        LEFT JOIN assessment_artifacts AS artifacts
          ON artifacts.id = receipts.artifact_id
         AND artifacts.engagement_id = receipts.engagement_id
        LEFT JOIN assessment_command_runs AS artifact_commands
          ON artifact_commands.id = artifacts.producer_command_run_id
         AND artifact_commands.engagement_id = receipts.engagement_id
        WHERE receipts.engagement_id = ? AND receipts.id = ?
        """,
        (engagement_id, receipt_id),
    ).fetchone()
    if row is None:
        return "proof receipt attribution is missing"

    evidence_kind = str(row["evidence_kind"])
    verifier = str(row["verifier_agent_id"])
    rerun = (
        f"re-run it under this dispatch with `--agent-id {verifier}` (a role or "
        "operator label is not dispatch identity)"
    )
    reason: str | None
    if evidence_kind == "command":
        command_agent = str(row["command_agent_id"] or "")
        reason = None if command_agent == verifier else (
            f"command run {row['command_run_id']} is attributed to "
            f"{command_agent!r}, not verifier dispatch {verifier!r}; {rerun}, "
            "then record a new receipt"
        )
    elif row["source_read_id"] is not None:
        owned = row["source_dispatch_id"] is not None and int(
            row["source_dispatch_id"]
        ) == int(row["producer_dispatch_id"])
        reason = None if owned else (
            f"source read {row['source_read_id']} belongs to another dispatch"
        )
    elif row["artifact_id"] is not None:
        if row["artifact_command_run_id"] is not None:
            command_agent = str(row["artifact_command_agent_id"] or "")
            reason = None if command_agent == verifier else (
                f"artifact {row['artifact_id']} is bound to producing command run "
                f"{row['artifact_command_run_id']}, attributed to "
                f"{command_agent!r}, not verifier dispatch {verifier!r}; the "
                "producing command decides attribution, so an artifact "
                f"--agent-id cannot override it. To use this observation, {rerun}, "
                "and bind the new output"
            )
        else:
            artifact_agent = str(row["artifact_agent_id"] or "")
            reason = None if artifact_agent == verifier else (
                f"artifact {row['artifact_id']} is attributed to producer agent "
                f"{artifact_agent or '(none)'!r}, not verifier dispatch "
                f"{verifier!r}; register evidence this dispatch produced with "
                f"`--agent-id {verifier}`"
            )
    else:
        reason = "the receipt names no attributable evidence"
    if reason is None:
        return None
    action = "was not executed" if evidence_kind == "command" else "was not produced"
    return (
        f"proof receipt {receipt_id} evidence {action} by the verifier dispatch: "
        f"{reason}"
    )


def _verification_receipts(
    connection: sqlite3.Connection,
    engagement_id: int,
    receipt_ids: list[int],
) -> tuple[list[dict[str, Any]], int]:
    unique_ids = list(dict.fromkeys(receipt_ids))
    if not unique_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="terminal verification requires at least one proof_receipt_id",
        )
    rows = connection.execute(
        """
        SELECT receipts.*, runs.status AS run_status,
               artifacts.present AS artifact_present,
               artifacts.integrity_status AS artifact_integrity_status,
               artifacts.sha256 AS artifact_current_sha256
        FROM assessment_proof_receipts AS receipts
        JOIN assessment_runs AS runs ON runs.id = receipts.run_id
        LEFT JOIN assessment_artifacts AS artifacts ON artifacts.id = receipts.artifact_id
        WHERE receipts.engagement_id = ?
          AND receipts.id IN (SELECT value FROM json_each(?))
        """,
        (engagement_id, json.dumps(unique_ids)),
    ).fetchall()
    rows_by_id = {int(row["id"]): row for row in rows}
    for receipt_id in unique_ids:
        if receipt_id not in rows_by_id:
            raise HTTPException(status_code=400,
                                detail=f"proof_receipt_id {receipt_id} does not belong to this engagement")
    parent_ids = {int(row["derivative_of_receipt_id"]) for row in rows
                  if row["derivative_of_receipt_id"] is not None}
    for parent_id in parent_ids - rows_by_id.keys():
        rows_by_id[parent_id] = _receipt_row(connection, engagement_id, parent_id)
    # One health projection shares each artifact/command attestation across the
    # entire decision, including historical raw parents.
    records = {int(record["id"]): record for record in
               _serialize_receipts(connection, engagement_id, rows_by_id.values())}
    receipts: list[dict[str, Any]] = []
    producer_dispatch_ids: set[int] = set()
    for receipt_id in unique_ids:
        receipt = records[receipt_id]
        run_status = str(receipt.pop("run_status") or "")
        if run_status != "completed":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"proof_receipt_id {receipt_id} belongs to a run that is not completed",
            )
        if receipt["evidence_health"] != "healthy":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"proof receipt {receipt_id} evidence is "
                    f"{receipt['evidence_health']}; capture fresh evidence before a "
                    "terminal verification decision"
                ),
            )
        _require_verifier_owned_evidence(
            connection,
            engagement_id,
            receipt_id,
        )
        legacy = receipt.get("legacy_derivative_provenance")
        legacy_parent_id = (
            legacy.get("source_receipt_id") if isinstance(legacy, dict) else None
        )
        if legacy_parent_id is not None:
            raw = records[int(legacy_parent_id)]
            if raw["evidence_health"] != "healthy":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"proof receipt {receipt_id} depends on raw evidence that is "
                        f"{raw['evidence_health']}"
                    ),
                )
            if int(raw["producer_dispatch_id"]) != int(
                receipt["producer_dispatch_id"]
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"proof receipt {receipt_id} depends on raw evidence from "
                        "a different verifier dispatch"
                    ),
                )
            _require_verifier_owned_evidence(
                connection,
                engagement_id,
                int(raw["id"]),
            )
        producer_dispatch_ids.add(int(receipt["producer_dispatch_id"]))
        receipts.append(receipt)
    if len(producer_dispatch_ids) != 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="one independent verifier dispatch must own all decision proof receipts",
        )
    return receipts, producer_dispatch_ids.pop()


@contextmanager
def finding_write_connection(engagement_id: int, receipt_ids: list[int]):
    """Prepare immutable proof reads before taking the finding writer lock.

    Receipt and ownership checks still run again under the writer. No durable
    claim or verdict can depend on an observation whose pinned identity drifted.
    A caller already in a transaction retains its existing atomic boundary.
    """
    with _common.get_connection() as connection:
        already_writing = connection.in_transaction
    if not receipt_ids or already_writing:
        with _common.get_connection() as connection:
            yield connection
        return
    with artifact_index.prepared_artifact_health() as observations:
        with _common.get_connection() as connection:
            _verification_receipts(connection, engagement_id, receipt_ids)
        observations.sealed = True
        with _common.get_connection() as connection:
            yield connection
            observations.verify_current()


def _refuse_check_problems(
    name: str,
    check: dict[str, Any],
    text_fields: tuple[str, ...],
    *,
    incomplete: str,
    receipts_named: bool,
) -> None:
    """Refuse a confirm or counter check naming every problem at once.

    The request model refuses a missing field; this catches what it lets
    through, so one refusal says everything the verifier has to fix.
    """
    problems = [] if check.get("completed") is True else [incomplete]
    problems.extend(
        f"{name}.{field} is required"
        for field in text_fields
        if not str(check.get(field) or "").strip()
    )
    if not receipts_named:
        problems.append(f"{name} proof_receipt_ids must name the decision proof receipts")
    if problems:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="; ".join(problems))


def record_finding_verification_evidence(
    connection: sqlite3.Connection,
    *,
    engagement_id: int,
    finding: sqlite3.Row | dict[str, Any],
    transition_id: int,
    verification_status: str,
    proof_receipt_ids: list[int],
    counter_check: dict[str, Any] | None,
    confirm_check: dict[str, Any] | None,
    severity_variance: dict[str, Any] | None,
    normal_severity_band: str | None,
    operator_authority: bool = False,
) -> dict[str, Any]:
    """Validate and durably link the evidence behind one verification event."""

    terminal = verification_status in TERMINAL_VERIFICATION_STATUSES
    if not terminal:
        if (
            proof_receipt_ids
            or counter_check is not None
            or confirm_check is not None
            or severity_variance is not None
            or operator_authority
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "proof decision records (proof_receipt_ids, counter_check, "
                    "confirm_check, severity_variance) and operator authority apply "
                    "only to terminal verification statuses (confirmed | downgraded | "
                    f"false_positive); this verification is {verification_status}. Drop "
                    "them and record the verdict: a receipt that measured a blocked or "
                    "pending_runtime_proof finding stays readable through the proof run "
                    "linked to the finding (`proof-run start --for-finding`, or `finding "
                    "link --link-kind proof_run --target-kind assessment_run --target-id "
                    "<run>`), which `finding get` counts under "
                    "verification_audit.linked_proof_runs and `proof-receipt list "
                    "--finding <slug>` lists; name the receipt in block_reason or notes"
                ),
            )
        return {
            "proof_receipts": [],
            "counter_check": None,
            "severity_variance": None,
            "operator_authority": None,
        }

    if operator_authority:
        # The fourth decision branch: the operator's own out-of-snapshot evidence
        # stands in for the decision receipt. The stamp is read back from the
        # STORED provenance rather than trusted from the caller, so the gate is
        # only ever waived for a verdict whose waiver is already durable.
        #
        # A receipt and a structured check are both receipt-bound records, so
        # neither can ride along: ``confirm_check``/``counter_check`` must name
        # the decision receipts, and ``severity_variance`` is keyed to one. A
        # band that departs from the CVSS score therefore records no variance row
        # here; the stamp's reason is its attribution, and report readiness has
        # to show the verdict as operator-authority rather than proven.
        stamp = operator_authority_stamp(finding["provenance_json"])
        if stamp is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "an operator-authority verdict must record its "
                    "provenance.operator_authority stamp; verify with "
                    "`finding verify --operator-authority --intel-id <id>`"
                ),
            )
        carried = [
            name
            for name, value in (
                ("proof_receipt_ids", proof_receipt_ids),
                ("counter_check", counter_check),
                ("confirm_check", confirm_check),
                ("severity_variance", severity_variance),
            )
            if value
        ]
        if carried:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "an operator-authority verdict rests on out-of-snapshot evidence "
                    f"and records no proof receipts, so it cannot carry {', '.join(carried)}; "
                    "verify on the receipt instead, or record the verdict on the "
                    "operator's evidence alone"
                ),
            )
        return {
            "proof_receipts": [],
            "counter_check": None,
            "severity_variance": None,
            "operator_authority": stamp,
        }

    counter_receipt_ids = (
        [int(value) for value in counter_check.get("proof_receipt_ids", [])]
        if counter_check is not None
        else []
    )
    decision_receipt_ids = proof_receipt_ids or counter_receipt_ids
    receipts, verifier_dispatch_id = _verification_receipts(
        connection, engagement_id, decision_receipt_ids
    )
    receipt_id_set = {int(receipt["id"]) for receipt in receipts}
    linked_runs = connection.execute(
        """
        SELECT target_id FROM assessment_finding_links
        WHERE engagement_id = ? AND finding_id = ?
          AND link_kind = 'proof_run' AND target_kind = 'assessment_run'
          AND retired_at IS NULL
        """,
        (engagement_id, int(finding["id"])),
    ).fetchall()
    linked_run_ids = {int(link["target_id"]) for link in linked_runs}
    if not any(int(receipt["run_id"]) in linked_run_ids for receipt in receipts):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "terminal verification requires a decision proof receipt from an "
                "active proof_run link to this finding"
            ),
        )

    provenance = json.loads(str(finding["provenance_json"] or "{}"))
    origin_agent_id = str(provenance.get("agent_id") or "").strip()
    if not origin_agent_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "terminal verification cannot establish an independent verifier: "
                "the finding has no durable author provenance.agent_id"
            ),
        )
    origin = connection.execute(
        "SELECT id FROM assessment_dispatches WHERE engagement_id = ? AND agent_id = ?",
        (engagement_id, origin_agent_id),
    ).fetchone()
    if origin is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "terminal verification cannot establish an independent verifier: "
                "the finding author provenance.agent_id does not resolve to a dispatch"
            ),
        )
    if int(origin["id"]) == verifier_dispatch_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="terminal verification requires an independent verifier dispatch",
        )

    confirm_receipt_ids: set[int] = set()
    if verification_status in {"confirmed", "downgraded"}:
        if confirm_check is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="confirmed/downgraded verification requires a structured confirm_check",
            )
        check_receipt_ids = confirm_check.get("proof_receipt_ids") or []
        confirm_receipt_ids = {int(value) for value in check_receipt_ids}
        _refuse_check_problems(
            "confirm_check",
            confirm_check,
            ("method", "attempted_falsification", "expected_result", "observed_result"),
            incomplete="confirm_check must be completed to establish terminal verification",
            receipts_named=bool(check_receipt_ids) and confirm_receipt_ids <= receipt_id_set,
        )
    elif confirm_check is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="confirm_check applies only to confirmed or downgraded verification",
        )
    if confirm_receipt_ids and not any(
        int(receipt["id"]) in confirm_receipt_ids
        and int(receipt["run_id"]) in linked_run_ids
        for receipt in receipts
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="confirm_check requires a finding-linked decision proof receipt",
        )

    for receipt_id in receipt_id_set:
        existing_link = connection.execute(
            """
            SELECT transition_id
            FROM assessment_finding_proof_receipts
            WHERE finding_id = ? AND proof_receipt_id = ?
              AND relation = 'verification'
            """,
            (int(finding["id"]), receipt_id),
        ).fetchone()
        if existing_link is not None and existing_link["transition_id"] != transition_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"proof_receipt_id {receipt_id} already supports an earlier "
                    "verification event; capture fresh proof for re-verification"
                ),
            )
        connection.execute(
            """
            INSERT OR IGNORE INTO assessment_finding_proof_receipts (
                engagement_id, finding_id, transition_id,
                proof_receipt_id, relation
            ) VALUES (?, ?, ?, ?, 'verification')
            """,
            (engagement_id, int(finding["id"]), transition_id, receipt_id),
        )

    counter_record = None
    if verification_status == "false_positive":
        if counter_check is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="false_positive verification requires a structured counter_check",
            )
        _refuse_check_problems(
            "counter_check",
            counter_check,
            ("method", "expected_result", "observed_result", "falsified_claim"),
            incomplete=(
                "an incomplete counter_check cannot establish false_positive; "
                "record blocked or pending_runtime_proof instead"
            ),
            receipts_named=bool(counter_receipt_ids)
            and set(counter_receipt_ids) <= receipt_id_set,
        )
        cursor = connection.execute(
            """
            INSERT INTO assessment_finding_counterchecks (
                engagement_id, finding_id, transition_id, verifier_dispatch_id,
                method, expected_result, observed_result, falsified_claim, completed
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                engagement_id,
                int(finding["id"]),
                transition_id,
                verifier_dispatch_id,
                str(counter_check["method"]).strip(),
                str(counter_check["expected_result"]).strip(),
                str(counter_check["observed_result"]).strip(),
                str(counter_check["falsified_claim"]).strip(),
            ),
        )
        countercheck_id = int(cursor.lastrowid)
        for receipt_id in counter_receipt_ids:
            connection.execute(
                """
                INSERT INTO assessment_finding_countercheck_receipts (
                    countercheck_id, proof_receipt_id
                ) VALUES (?, ?)
                """,
                (countercheck_id, receipt_id),
            )
        counter_record = {
            "id": countercheck_id,
            **counter_check,
            "verifier_dispatch_id": verifier_dispatch_id,
        }
    elif counter_check is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="counter_check applies only to false_positive verification",
        )

    variance_record = None
    chosen_severity = str(finding["severity"])
    if normal_severity_band is not None and chosen_severity != normal_severity_band:
        # A severity that departs from its CVSS band is an advisory (ADR 0046):
        # without a variance the verdict records as it is, and report readiness
        # names the unattributed divergence as `severity_cvss_mismatch`. With
        # one, only the reason is a human judgment; the band, the chosen
        # severity, the verifier and the decision receipt are this
        # verification's own, so each is derived, and an authored value must
        # agree with it.
        if severity_variance is not None:
            actor_row = connection.execute(
                "SELECT agent_id FROM assessment_dispatches WHERE engagement_id = ? AND id = ?",
                (engagement_id, int(verifier_dispatch_id)),
            ).fetchone()
            verifier_agent_id = (
                str(actor_row["agent_id"]) if actor_row else str(verifier_dispatch_id)
            )
            derived = {
                "normal_band": normal_severity_band,
                "chosen_severity": chosen_severity,
                "actor": verifier_agent_id,
                "proof_receipt_id": min(receipt_id_set),
            }
            authored_actor = severity_variance.get("actor")
            if authored_actor is not None and str(authored_actor).strip() not in {
                verifier_agent_id,
                str(verifier_dispatch_id),
            }:
                # The variance records who approved the departure, and that is
                # the dispatch whose receipts decide this verification; naming
                # anyone else would attribute a judgment they never recorded.
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        f"severity_variance.actor {str(authored_actor)!r} is not the "
                        f"verifier of this verification ({verifier_agent_id}, dispatch "
                        f"{verifier_dispatch_id}, which produced the decision receipts). "
                        "Omit actor and the backend records the verifier."
                    ),
                )
            resolved = {
                **derived,
                **{
                    key: value
                    for key, value in severity_variance.items()
                    if value is not None and key != "actor"
                },
            }
            proof_receipt_id = int(resolved["proof_receipt_id"])
            if (
                str(resolved["normal_band"]) != normal_severity_band
                or str(resolved["chosen_severity"]) != chosen_severity
                or proof_receipt_id not in receipt_id_set
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        "severity_variance must match this verification: normal_band "
                        f"{normal_severity_band}, chosen_severity {chosen_severity}, "
                        f"proof_receipt_id one of {sorted(receipt_id_set)}. Omit those "
                        "fields and the backend derives them; only reason is required."
                    ),
                )
            cursor = connection.execute(
                """
                INSERT INTO assessment_finding_severity_variances (
                    engagement_id, finding_id, transition_id, normal_band,
                    chosen_severity, actor, reason, proof_receipt_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    engagement_id,
                    int(finding["id"]),
                    transition_id,
                    normal_severity_band,
                    chosen_severity,
                    str(resolved["actor"]).strip(),
                    str(resolved["reason"]).strip(),
                    proof_receipt_id,
                ),
            )
            variance_record = {"id": int(cursor.lastrowid), **resolved}
    elif severity_variance is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="severity_variance is only valid when severity departs from its CVSS band",
        )

    return {
        "proof_receipts": receipts,
        "counter_check": counter_record,
        "severity_variance": variance_record,
        # A dispatch-verified verdict supersedes any earlier operator-authority
        # stamp (``findings`` moves it aside on the same write), so the envelope
        # states the authority behind the verdict it just recorded.
        "operator_authority": operator_authority_stamp(finding["provenance_json"]),
    }


_SEVERITY_VARIANCE_DECISION_KEYS = frozenset(
    {"finding_slug", "reason", "actor", "normal_band", "chosen_severity", "proof_receipt_id"}
)


def attach_severity_variance(
    connection: sqlite3.Connection,
    engagement_id: int,
    payload: Any,
) -> dict[str, Any]:
    """Attach a reason for a band departure to the finding's current verification.

    The `severity_variance` decision records only the human judgment, why the
    severity departs from its CVSS band, on a verdict that already stands. The
    band, the chosen severity, the verifier and the decision receipt are the
    current verification's own, so each is derived and an authored value must
    agree with it, exactly as on `finding verify`; no fresh proof is needed
    because nothing about the verdict changes. Returns the stored variance, which
    becomes the decision's payload.
    """
    from .finding_change_policy import cvss_band

    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="severity_variance payload must be an object")
    problems: list[str] = []
    unknown = sorted(set(payload) - _SEVERITY_VARIANCE_DECISION_KEYS)
    if unknown:
        problems.append(
            f"unknown fields {', '.join(repr(key) for key in unknown)}; its fields are "
            + ", ".join(sorted(_SEVERITY_VARIANCE_DECISION_KEYS))
        )
    slug = payload.get("finding_slug")
    reason = payload.get("reason")
    if not isinstance(slug, str) or not slug.strip():
        problems.append("finding_slug is required")
    if not isinstance(reason, str) or not reason.strip():
        problems.append("reason is required: why the severity departs from its CVSS band")
    if problems:
        raise HTTPException(
            status_code=422, detail="severity_variance payload invalid: " + "; ".join(problems)
        )
    finding = connection.execute(
        "SELECT id, severity, verification_status, details_json FROM assessment_findings "
        "WHERE engagement_id = ? AND slug = ?",
        (engagement_id, slug),
    ).fetchone()
    if finding is None:
        raise HTTPException(status_code=404, detail=f"severity_variance finding {slug!r} not found")
    status_value = str(finding["verification_status"])
    current = connection.execute(
        """
        SELECT proof_links.transition_id, MIN(proof_links.proof_receipt_id) AS proof_receipt_id
        FROM assessment_finding_proof_receipts AS proof_links
        JOIN assessment_finding_transitions AS transitions
          ON transitions.id = proof_links.transition_id
        WHERE proof_links.engagement_id = ? AND proof_links.finding_id = ?
          AND transitions.to_verification_status = ?
          AND proof_links.transition_id = (
              SELECT MAX(latest.transition_id)
              FROM assessment_finding_proof_receipts AS latest
              JOIN assessment_finding_transitions AS latest_transitions
                ON latest_transitions.id = latest.transition_id
              WHERE latest.engagement_id = proof_links.engagement_id
                AND latest.finding_id = proof_links.finding_id
                AND latest_transitions.to_verification_status = ?
          )
        GROUP BY proof_links.transition_id
        """,
        (engagement_id, int(finding["id"]), status_value, status_value),
    ).fetchone()
    if status_value not in {"confirmed", "downgraded"} or current is None:
        raise HTTPException(
            status_code=422,
            detail=(
                f"severity_variance attaches to a receipt-backed confirmed or downgraded "
                f"verification; {slug} is {status_value} with no such verification. "
                f"Record the reason with `vigil assess finding verify {slug} ... "
                "--severity-variance-file <path>` when you verify it."
            ),
        )
    details = _common._json_object(finding["details_json"])
    score = details.get("cvss_score")
    chosen_severity = str(finding["severity"])
    normal_band = (
        cvss_band(float(score))
        if isinstance(score, int | float) and not isinstance(score, bool)
        else None
    )
    if normal_band is None or normal_band == chosen_severity:
        raise HTTPException(
            status_code=422,
            detail=(
                f"severity_variance explains a severity that departs from its CVSS band; "
                f"{slug} has severity {chosen_severity} and "
                + (f"cvss_score {score} in the same band" if normal_band else "no cvss_score")
            ),
        )
    transition_id = int(current["transition_id"])
    proof_receipt_id = int(current["proof_receipt_id"])
    receipt_ids = {
        int(row["proof_receipt_id"])
        for row in connection.execute(
            "SELECT proof_receipt_id FROM assessment_finding_proof_receipts "
            "WHERE engagement_id = ? AND finding_id = ? AND transition_id = ?",
            (engagement_id, int(finding["id"]), transition_id),
        ).fetchall()
    }
    verifier = connection.execute(
        """
        SELECT dispatches.id, dispatches.agent_id
        FROM assessment_proof_receipts AS receipts
        JOIN assessment_dispatches AS dispatches
          ON dispatches.id = receipts.producer_dispatch_id
         AND dispatches.engagement_id = receipts.engagement_id
        WHERE receipts.engagement_id = ? AND receipts.id = ?
        """,
        (engagement_id, proof_receipt_id),
    ).fetchone()
    verifier_agent_id = str(verifier["agent_id"]) if verifier else ""
    contradictions: list[str] = []
    for key, expected in (("normal_band", normal_band), ("chosen_severity", chosen_severity)):
        if payload.get(key) is not None and str(payload[key]) != expected:
            contradictions.append(f"{key} {payload[key]!r} (the verification's is {expected!r})")
    authored_receipt = payload.get("proof_receipt_id")
    if authored_receipt is not None and authored_receipt not in receipt_ids:
        contradictions.append(
            f"proof_receipt_id {authored_receipt!r} (the verification's receipts are "
            f"{sorted(receipt_ids)})"
        )
    authored_actor = payload.get("actor")
    if authored_actor is not None and str(authored_actor).strip() not in {
        verifier_agent_id, str(verifier["id"]) if verifier else "",
    }:
        contradictions.append(
            f"actor {str(authored_actor)!r} (the verifier whose receipts decide the "
            f"current verification is {verifier_agent_id or 'unrecorded'})"
        )
    if contradictions:
        raise HTTPException(
            status_code=422,
            detail=(
                "severity_variance contradicts the current verification: "
                + "; ".join(contradictions)
                + ". Omit those fields and the backend derives them; only reason is required."
            ),
        )
    existing = connection.execute(
        "SELECT reason, actor FROM assessment_finding_severity_variances "
        "WHERE engagement_id = ? AND finding_id = ? AND transition_id = ? "
        "ORDER BY id DESC LIMIT 1",
        (engagement_id, int(finding["id"]), transition_id),
    ).fetchone()
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail=(
                f"the current verification of {slug} already carries a severity variance "
                f"by {existing['actor']}: {existing['reason']!r}. A fresh verification "
                "records a new one."
            ),
        )
    resolved = {
        "finding_slug": slug,
        "normal_band": normal_band,
        "chosen_severity": chosen_severity,
        "actor": verifier_agent_id,
        "reason": reason.strip(),
        "proof_receipt_id": (
            int(authored_receipt) if authored_receipt is not None else proof_receipt_id
        ),
        "transition_id": transition_id,
    }
    cursor = connection.execute(
        """
        INSERT INTO assessment_finding_severity_variances (
            engagement_id, finding_id, transition_id, normal_band,
            chosen_severity, actor, reason, proof_receipt_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            engagement_id, int(finding["id"]), transition_id, normal_band,
            chosen_severity, verifier_agent_id, resolved["reason"],
            resolved["proof_receipt_id"],
        ),
    )
    return {**resolved, "severity_variance_id": int(cursor.lastrowid)}
