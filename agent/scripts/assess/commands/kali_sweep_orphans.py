"""vigil assess kali sweep-orphans — reconcile incomplete command-run state.

When a `kali_exec` finalize PATCH fails (network blip, backend restart, host
crash mid-run), the pre-exec audit row stays at ``status=running`` forever.
A run that retried its finalize to exhaustion saved its true outcome in
``scans/kali/<run_uuid>.finalize.json``; this command replays that outcome as
the row's terminal status at any row age (a replay the backend refuses ends the
row ``lost`` with the refusal named). Otherwise it sweeps rows older than
``--max-age-seconds`` and either leaves them alone (the in-container PID is
still alive), finalizes them to ``status=lost`` (the PID is gone or the wrapper
pid file is missing), or skips them when Docker probing itself fails and
liveness is unknown. Younger running rows are counted (``skipped_young``) and
probed, and one whose process is gone is reported, never silently passed over.

The same sweep is the durable owner for a rarer crash window: a host-exec
terminal row whose transaction committed with output cleanup or integrity
still ``pending`` before the request worker died.  Replaying the terminal
PATCH asks the backend to adopt and verify that pending work idempotently.

The wrapper shell in ``kali.py:_build_docker_exec`` writes the in-container
PID to ``/tmp/vigil-pid-<run_uuid>.pid``; a ``kali job``'s wrapper writes its
tool's PID to ``/tmp/vigil-jobs/<uuid>.pid``, and its paired command-run row
carries that uuid. The canonical source of ``run_uuid``
is the DB column on ``assessment_command_runs`` (CLI-generated, written into
the row via the pre-exec POST). The legacy regex parse against ``stdout_path``
(``scans/kali/<run_uuid>.out``) is kept as a fallback for rows written before
the CLI propagated ``run_uuid`` into the POST payload — see
``_resolve_run_uuid``.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlencode

from assess.lib.client import (
    AssessError,
    AssessmentClient,
    default_runtime_container,
    require_command_run_finalize_response,
)
from assess.lib.config import load_config
from assess.lib.kali_audit import (
    _stream_output_truth,
    discard_undelivered_finalize,
    finalize_failure_is_transient,
    read_undelivered_finalize,
)
from assess.lib.kali_jobs import _job_pid_file as _job_pid_file_in_container
from assess.lib.kali_jobs import _read_exit_marker as _read_job_exit_marker
from assess.lib.kali_jobs import finalize_parent_command_run
from assess.lib.kali_jobs import deadline_exceeded, job_status_from_marker
from assess.lib.kali_output import _read_safely
from assess.lib.kali_runtime_exec import (
    _cat_container_pid_file,
    _container_pid_file,
    docker_timeout,
)
from assess.lib.host_processes import reap_registered_processes

_DEFAULT_MAX_AGE_SECONDS = 3600
# The young-row note names a --max-age-seconds only at or above this age: a run
# whose process exited more recently may still be delivering its own finalize
# (five attempts over ~15 s, plus request timeouts).
_YOUNG_RECONCILE_FLOOR_SECONDS = 60
# Cap on the refusal text a refused replay writes into the lost row's preview.
_REFUSAL_NOTE_MAX_CHARS = 1000
_ATTENTION_ID_LIMIT = 20
_OUTPUT_ATTENTION_ACTION = (
    "vigil assess command-run list --output-attention --json --limit 1000"
)

# What `run()` reconciles. ``command-runs`` (default) preserves the original
# behavior byte-for-byte; ``jobs`` reconciles stuck assessment_jobs rows (the
# dtach-supervised async-job lifecycle); ``host-processes`` reaps precisely
# registered host children; ``all`` reconciles all three resource classes.
_VALID_SCOPES = ("command-runs", "jobs", "host-processes", "all")

# Statuses that are still in-flight (worth probing for liveness). Anything else
# is terminal and the row should be skipped silently — its outcome is already
# recorded, so finalizing it again would be a no-op at best and a destructive
# overwrite at worst (e.g., flipping a recorded ``completed`` to ``lost``).
_RUNNING_STATUSES = frozenset({"running", "queued"})
_TERMINAL_COMMAND_STATUSES = frozenset(
    {"completed", "failed", "timed_out", "killed", "lost"}
)
_RECOVERED_CLEANUP_STATUSES = frozenset({"not_required", "deferred", "warning"})
_RECOVERED_INTEGRITY_STATUSES = frozenset(
    {"not_applicable", "verified", "warning"}
)
_DEGRADED_RETENTION_STATUSES = frozenset(
    {
        "integrity_failure",
        "measurement_conflict",
        "partially_measured",
        "preview_only",
        "suppression_deferred",
        "unmeasured",
        "untrusted",
    }
)
_RECOVERED_RETENTION_STATUSES = frozenset(
    {
        "artifact",
        "retained",
        "empty",
        "suppressed",
        *_DEGRADED_RETENTION_STATUSES,
    }
)
_JOB_RECONCILABLE_STATUSES = frozenset({"running", "queued", "stop_failed"})

# stdout_path is recorded as ``<engagement-dir>/scans/kali/<run_uuid>.out``.
# We accept any prefix so tests and engagements with custom mount points still
# match — only the trailing ``scans/kali/<run_uuid>.out`` segment is load-
# bearing for run_uuid extraction.
_RUN_UUID_PATTERN = re.compile(r"scans/kali/(?P<run_uuid>[A-Za-z0-9_-]+)\.out$")


@dataclass(frozen=True)
class _PidReadResult:
    pid: int | None
    reason: str


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "sweep-orphans",
        help=(
            "Reconcile rows stuck in status=running/queued past a threshold age "
            "by probing the in-container PID. Default scope is command-runs; "
            "--scope jobs|host-processes|all also reconciles async jobs and "
            "precisely registered host processes."
        ),
    )
    p.add_argument(
        "--max-age-seconds",
        dest="max_age_seconds",
        type=int,
        default=_DEFAULT_MAX_AGE_SECONDS,
        help=(
            "Rows whose started_at is older than (now - max_age_seconds) are "
            f"candidates. Default: {_DEFAULT_MAX_AGE_SECONDS} (1 hour). Younger "
            "running rows are counted as skipped_young and reported "
            "finalizable/unverifiable when no live process backs them; stderr "
            "names a lower value that reaches only rows probed dead or live, "
            "when one exists. A row with no readable pid file is finalized "
            "lost, so a value below the age of a run that is still starting "
            "finalizes it lost. A run's saved undelivered finalize "
            "(scans/kali/<run_uuid>.finalize.json) is replayed at any age."
        ),
    )
    # Resolve at parse time (not bound to a frozen module constant) so
    # VIGIL_RUNTIME_CONTAINER is read when the parser is built.
    default_container = default_runtime_container()
    p.add_argument(
        "--container-name",
        dest="container_name",
        default=default_container,
        help=(
            f"Docker container to probe for liveness via `docker exec ... kill -0` "
            f"(default: {default_container})."
        ),
    )
    p.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="List candidates and the planned action without writing.",
    )
    p.add_argument(
        "--scope",
        dest="scope",
        choices=list(_VALID_SCOPES),
        default="command-runs",
        help=(
            "What to reconcile: command-runs (default), jobs (async dtach rows), "
            "host-processes (owned host PIDs), or all."
        ),
    )
    p.set_defaults(func=run)


def _utcnow_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_started_at(value: str | None) -> _dt.datetime | None:
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    # Backend serializes timestamps as either ``YYYY-MM-DDTHH:MM:SSZ`` (the
    # CLI-side `_utcnow_iso` shape) or with a ``+00:00`` offset. Normalize both
    # so ``fromisoformat`` accepts the value across Python 3.11+.
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = _dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed


def _row_age_seconds(row: dict, now: _dt.datetime) -> float | None:
    """Compute ``now - started_at`` in seconds; return None if started_at is
    missing or unparseable so the caller can skip without raising."""
    started_at = _parse_started_at(row.get("started_at"))
    if started_at is None:
        return None
    return (now - started_at).total_seconds()


def _pending_output_age_seconds(row: dict, now: _dt.datetime) -> float | None:
    """Age pending work only from the backend-owned recovery observation clock."""
    terminal_at = _parse_started_at(row.get("output_recovery_observed_at"))
    return None if terminal_at is None else (now - terminal_at).total_seconds()


def _pending_recovery_proof(
    recovered: object,
    *,
    row_id: int,
    terminal_status: str,
) -> tuple[bool, bool, str]:
    """Validate the backend's exact adoption proof for pending output work."""
    if not isinstance(recovered, dict):
        return False, False, "response was not an object"
    recovered_id = recovered.get("id")
    if type(recovered_id) is not int or recovered_id != row_id:
        return False, False, "response did not identify the same numeric row"
    recovered_status = str(recovered.get("status") or "").strip().lower()
    if (
        terminal_status not in _TERMINAL_COMMAND_STATUSES
        or recovered_status != terminal_status
    ):
        return False, False, "response did not preserve the terminal status"
    if recovered.get("recovered_pending_output") is not True:
        return False, False, "response did not prove pending-output adoption"
    cleanup_status = str(
        recovered.get("output_cleanup_status") or ""
    ).strip().lower()
    integrity_status = str(
        recovered.get("output_integrity_status") or ""
    ).strip().lower()
    if cleanup_status not in _RECOVERED_CLEANUP_STATUSES:
        return False, False, "response carried an invalid cleanup outcome"
    if integrity_status not in _RECOVERED_INTEGRITY_STATUSES:
        return False, False, "response carried an invalid integrity outcome"
    retention_status = str(
        recovered.get("output_retention_status") or ""
    ).strip().lower()
    if retention_status not in _RECOVERED_RETENTION_STATUSES:
        return False, False, "response carried an invalid or pending retention outcome"
    degraded = (
        cleanup_status in {"deferred", "warning"}
        or integrity_status == "warning"
        or retention_status in _DEGRADED_RETENTION_STATUSES
    )
    return True, degraded, ""


def _remember_attention_id(summary: dict, field: str, row_id: int) -> None:
    ids = summary[field]
    if len(ids) < _ATTENTION_ID_LIMIT:
        ids.append(int(row_id))
    else:
        summary[f"{field}_omitted"] += 1


def _note_mutating_abnormal(summary: dict, row: dict, *, run_id: int, status: str) -> None:
    """Count one destructive run that never reached its trapped EXIT restore."""
    summary["mutating_terminated_abnormally"] += 1
    summary["mutating_terminated_abnormally_warnings"].append(
        _warn_mutating_run_terminated_abnormally(row, run_id=run_id, status=status)
    )


def _note_pending_recovery_failure(summary: dict, row_id: int, message: str) -> None:
    """Count one pending-output row whose recovery could not be verified.

    The row is skipped, counted in both the unverifiable and the
    recovery-failed buckets the resume brief reads, remembered for its
    attention list, and flagged with the operator action that chases it.
    """
    summary["skipped"] += 1
    summary["skipped_unverifiable"] += 1
    summary["pending_recovery_failed"] += 1
    _remember_attention_id(summary, "pending_recovery_failed_ids", row_id)
    summary["output_attention_action"] = _OUTPUT_ATTENTION_ACTION
    print(f"warning: {message}", file=sys.stderr)


def _job_age_seconds(row: dict, now: _dt.datetime) -> float | None:
    """Age queued jobs from creation; running jobs from their actual start."""
    timestamp = row.get("started_at") or row.get("created_at")
    parsed = _parse_started_at(timestamp)
    return None if parsed is None else (now - parsed).total_seconds()


def _run_uuid_from_stdout_path(stdout_path: str | None) -> str | None:
    """Legacy fallback: parse ``run_uuid`` out of ``stdout_path`` (see module
    docstring) for rows written before that column existed.

    Returns None when the path is missing, empty, or does not match the
    expected layout (legacy rows, custom paths). Callers treat None as "pid
    file unknown" — equivalent to a missing pid file (the row is finalized
    as lost rather than left running).
    """
    if not stdout_path:
        return None
    match = _RUN_UUID_PATTERN.search(str(stdout_path))
    if not match:
        return None
    return match.group("run_uuid")


def _resolve_run_uuid(row: dict) -> str | None:
    """Pick ``run_uuid`` from the DB column when present, else fall back to
    parsing ``stdout_path`` (:func:`_run_uuid_from_stdout_path`). The DB column
    is primary because it's independent of the artifact-dir layout — the regex
    returns None for any row whose stdout_path was reconfigured. Once legacy
    rows finalize or are reaped here, the fallback becomes dead code."""
    direct = row.get("run_uuid")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    return _run_uuid_from_stdout_path(row.get("stdout_path"))


def _is_job_parent_row(row: dict) -> bool:
    """True for the command-run row ``start_job`` opens for a kali job.

    That row carries the job's uuid and its ``scans/kali/jobs/<uuid>.out``
    spill, and its process is recorded in the job wrapper's pid file, not the
    exec wrapper's."""
    stdout_path = str(row.get("stdout_path") or "")
    return bool(stdout_path) and Path(stdout_path).parent.parts[-3:] == (
        "scans", "kali", "jobs"
    )


def _row_pid_file(row: dict, run_uuid: str) -> str:
    """The in-container pid file that records a running row's process."""
    if _is_job_parent_row(row):
        return _job_pid_file_in_container(run_uuid)
    return _container_pid_file(run_uuid)


def _read_container_pid_result(container_name: str, row: dict, run_uuid: str) -> _PidReadResult:
    """Read the wrapper-recorded PID, preserving the diagnostic ``reason`` the
    dry-run output keys on. Delegates to the shared
    ``kali_runtime_exec._cat_container_pid_file`` core and re-wraps its
    ``(pid, reason)`` tuple into the local ``_PidReadResult``."""
    pid, reason = _cat_container_pid_file(container_name, _row_pid_file(row, run_uuid))
    return _PidReadResult(pid, reason)


def _pid_alive_in_container(container_name: str, pid: int) -> bool | None:
    """Probe the in-container PID with ``kill -0``. Returns True only when the
    docker exec call succeeded with rc=0, False when the in-container kill
    reports the PID is gone, and None when Docker probing itself failed."""
    try:
        result = subprocess.run(
            ["docker", "exec", container_name, "kill", "-0", str(pid)],
            check=False,
            capture_output=True,
            timeout=docker_timeout(),
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    return None


def _list_command_run_rows(client: AssessmentClient) -> list[dict]:
    """Page every row needed for running-orphan and pending-terminal recovery."""
    rows: list[dict] = []
    limit = 1000
    offset = 0
    while True:
        params = [("limit", str(limit)), ("offset", str(offset))]
        endpoint = "command-runs?" + urlencode(params, quote_via=quote)
        page = client.get(endpoint)
        if not isinstance(page, list):
            raise AssessError(
                "command-run recovery list returned a malformed page; no rows "
                "were reconciled"
            )
        if any(not isinstance(row, dict) for row in page):
            raise AssessError(
                "command-run recovery list returned a malformed row; no rows "
                "were reconciled"
            )
        rows.extend(page)
        if len(page) < limit:
            break
        offset += limit
    return rows


def _command_output_path(raw_path: object, *, engagement_root: Path) -> Path | None:
    """The row's output file, but only if it really is a command-output artifact.

    Same containment rule ``command-run get`` applies when it tails these files:
    inside the engagement, and under ``scans/kali`` or ``scans/host-exec``. A
    ``stdout_path`` is a value the row carries, not a value we may trust.
    """
    if not raw_path:
        return None
    try:
        path = Path(str(raw_path)).resolve()
        root = engagement_root.resolve()
    except OSError:
        return None
    allowed = (root / "scans" / "kali", root / "scans" / "host-exec")
    if not any(path.is_relative_to(candidate) for candidate in allowed):
        return None
    return path


def _recover_on_disk_output(row: dict, *, engagement_root: Path) -> dict:
    """Byte truth for a row whose worker died before its finalize PATCH ran.

    A dead PID means we lost the OUTCOME, not the OUTPUT: the run streamed to a
    file this CLI opened and the bind mount still holds it. Without this the
    ``lost`` PATCH omitted every byte field, the backend left the pre-exec
    placeholders in place, and a completed-but-orphaned scan reported
    ``stdout_bytes 0`` with its whole measurement sitting on disk.

    Bounded and non-raising by construction — the sweep also runs inside resume
    hydration, so it must never become a way for a resume to fail.
    """
    recovered: dict = {}
    for stream in ("stdout", "stderr"):
        path = _command_output_path(
            row.get(f"{stream}_path"), engagement_root=engagement_root
        )
        if path is None:
            continue
        truth = _stream_output_truth(path)
        if truth is None:
            continue
        recovered[f"{stream}_bytes"], recovered[f"{stream}_sha256"] = truth
        if truth[0]:
            recovered[f"{stream}_preview"] = _read_safely(path, run_id=row.get("id"))
    return recovered


def _finalize_lost(
    client: AssessmentClient,
    *,
    run_id: int,
    run_uuid: str,
    now_iso: str,
    recovered: dict | None = None,
) -> dict:
    payload = {
        "status": "lost",
        "ended_at": now_iso,
        "return_code": None,
        "timed_out": False,
        "partial_results": False,
    }
    # Reporting recovered bytes is what makes the backend write a real
    # ``output_retention_status`` (retained/empty) instead of leaving the
    # pre-exec placeholder — a dead PID with 10 KiB on disk and a dead PID with
    # nothing are not the same outcome, and the row should say which it was.
    payload.update(recovered or {})
    response = client.patch(
        f"command-runs/{int(run_id)}", payload, accept_409=True
    )
    return require_command_run_finalize_response(
        response,
        run_id=run_id,
        run_uuid=run_uuid,
        requested_status="lost",
    )


def _warn_mutating_run_terminated_abnormally(row: dict, *, run_id: int, status: str) -> str:
    """Loudly flag a --destructive run finalized without a proven clean exit.

    The audit row cannot establish whether a destructive command ran its trapped
    ``EXIT`` restore. The wrapper may have died before cleanup, or cleanup may
    have completed before a finalize PATCH failed. Both leave cleanup unverified
    until the operator reads target state back.
    """
    argv = row.get("argv")
    command = " ".join(str(token) for token in argv) if isinstance(argv, list) else str(
        row.get("command") or ""
    )
    line = (
        f"mutating_run_terminated_abnormally id={run_id} new_status={status} "
        f"agent={row.get('agent_name') or 'unknown'} "
        f"phase={row.get('phase') or 'unknown'}: this run was dispatched "
        "--destructive and its exit outcome could not be confirmed; its trapped "
        "EXIT restore is UNVERIFIED. Read the target state back before "
        f"continuing. command: {command}"
    )
    print(f"warning: {line}", file=sys.stderr)
    return line


def _sweep_command_runs(
    client: AssessmentClient,
    args,
    now: _dt.datetime,
    now_iso: str,
    max_age: int,
    engagement_root: Path,
) -> dict:
    """Reconcile stale in-flight rows and committed terminal pending output."""
    # ``skipped`` is a conflated union — split into two sub-counters so the
    # resume-brief WARN (resume_brief._orphan_attention) fires ONLY on the
    # genuinely-bad bucket. This sweep intentionally pages all historical rows:
    # terminal host rows can carry crash-recoverable pending output work. Benign
    # terminal rows can reach the thousands and must not drown the actionable
    # signal. ``skipped`` remains the grand total for compatibility.
    #   * skipped_already_terminal — BENIGN: the row's outcome is already
    #     recorded, so re-finalizing would be a no-op (or a destructive
    #     overwrite). Not worth surfacing.
    #   * skipped_unverifiable — genuinely stuck: liveness/pid probe failed, or
    #     the finalize PATCH failed. These are the rows an operator must chase.
    summary = {
        "checked": 0,
        "still_running": 0,
        "finalized": 0,
        "skipped": 0,
        "skipped_already_terminal": 0,
        "skipped_unverifiable": 0,
        "recovered_pending": 0,
        "recovered_degraded": 0,
        "recovered_degraded_ids": [],
        "recovered_degraded_ids_omitted": 0,
        "pending_recovery_failed": 0,
        "pending_recovery_failed_ids": [],
        "pending_recovery_failed_ids_omitted": 0,
        "output_attention_action": "",
        # I-138(d) — a dead PID lost the OUTCOME, not necessarily the OUTPUT.
        "output_recovered": 0,
        # I-180 — a --destructive run that never reached its trapped EXIT
        # restore is a live-tenant safety signal, not a bookkeeping one.
        "mutating_terminated_abnormally": 0,
        "mutating_terminated_abnormally_warnings": [],
        # A run whose finalize PATCH never landed left its true outcome in
        # scans/kali/<run_uuid>.finalize.json; replayed at any row age.
        "replayed_finalize": 0,
        # Running rows younger than --max-age-seconds are not reconciled, but
        # they are counted and probed so a stuck one is reported, not hidden.
        "skipped_young": 0,
        "young_finalizable": 0,
        "young_unverifiable": 0,
        # A saved finalize whose row is already terminal can never apply: it is
        # deleted and named on stderr.
        "stale_finalize_records": 0,
        "max_age_seconds": max_age,
    }
    rows = _list_command_run_rows(client)
    # (age, kind) of each young running row, for the closing note.
    young: list[tuple[float, str]] = []

    for row in rows:
        row_id = row.get("id")
        if row_id is None:
            continue
        existing_status = str(row.get("status") or "").strip().lower()
        run_uuid = _resolve_run_uuid(row)
        pending_output = existing_status not in _RUNNING_STATUSES and any(
            str(row.get(field) or "").strip().lower() == "pending"
            for field in ("output_cleanup_status", "output_integrity_status")
        )
        age_seconds = (
            _pending_output_age_seconds(row, now)
            if pending_output
            else _row_age_seconds(row, now)
        )
        if pending_output and age_seconds is None:
            summary["checked"] += 1
            _note_pending_recovery_failure(
                summary,
                int(row_id),
                "pending-output recovery baseline is missing or "
                f"unparseable for id={row_id}; refusing client-time fallback",
            )
            continue
        if existing_status in _RUNNING_STATUSES and run_uuid and _replay_undelivered(
            client, summary, row, run_uuid=run_uuid, args=args,
            engagement_root=engagement_root, now_iso=now_iso,
        ):
            continue
        if existing_status not in _RUNNING_STATUSES and run_uuid:
            _discard_stale_record(
                summary, row, run_uuid=run_uuid, status=existing_status,
                args=args, engagement_root=engagement_root,
            )
        if age_seconds is None:
            continue
        if age_seconds < max_age:
            if existing_status in _RUNNING_STATUSES:
                young.append(
                    (age_seconds, _report_young_running(summary, row, run_uuid, args, age_seconds))
                )
            continue
        summary["checked"] += 1

        # Terminal rows are immutable except for backend-owned adoption of a
        # committed pending cleanup/integrity operation. All other terminal
        # rows remain benign skips.
        if existing_status not in _RUNNING_STATUSES:
            if pending_output:
                if args.dry_run:
                    summary["recovered_pending"] += 1
                    print(
                        f"would-recover id={row_id} status={existing_status} "
                        "reason=terminal-output-pending"
                    )
                    continue
                try:
                    recovered = client.patch(
                        f"command-runs/{int(row_id)}",
                        {
                            "status": existing_status,
                            "ended_at": row.get("completed_at") or now_iso,
                        },
                        accept_409=True,
                    )
                    recovered = require_command_run_finalize_response(
                        recovered,
                        run_id=int(row_id),
                        run_uuid=str(run_uuid or ""),
                        requested_status=existing_status,
                    )
                except (AssessError, json.JSONDecodeError) as exc:
                    _note_pending_recovery_failure(
                        summary,
                        int(row_id),
                        f"pending-output recovery PATCH failed for id={row_id}: {exc}",
                    )
                    continue
                proved, degraded, proof_error = _pending_recovery_proof(
                    recovered,
                    row_id=int(row_id),
                    terminal_status=existing_status,
                )
                if not proved:
                    _note_pending_recovery_failure(
                        summary,
                        int(row_id),
                        "pending-output recovery was not proven for "
                        f"id={row_id}: {proof_error}",
                    )
                    continue
                summary["recovered_pending"] += 1
                if degraded:
                    summary["recovered_degraded"] += 1
                    _remember_attention_id(
                        summary, "recovered_degraded_ids", int(row_id)
                    )
                    summary["output_attention_action"] = _OUTPUT_ATTENTION_ACTION
                print(
                    f"recovered-pending id={row_id} status={existing_status} "
                    f"degraded={'true' if degraded else 'false'}"
                )
                continue
            summary["skipped"] += 1
            summary["skipped_already_terminal"] += 1
            if args.dry_run:
                print(
                    f"would-skip id={row_id} reason=already-terminal "
                    f"status={existing_status or 'unknown'}"
                )
            continue

        pid_read = _PidReadResult(None, "pid-file-unknown")
        if run_uuid:
            pid_read = _read_container_pid_result(args.container_name, row, run_uuid)
        container_pid = pid_read.pid

        alive: bool | None = False
        if container_pid is not None:
            alive = _pid_alive_in_container(args.container_name, container_pid)

        if alive:
            summary["still_running"] += 1
            print(
                f"still-running id={row_id} age={int(age_seconds)} "
                f"pid={container_pid} run_uuid={run_uuid}"
            )
            continue
        if alive is None or pid_read.reason.startswith("pid-probe-failed"):
            summary["skipped"] += 1
            summary["skipped_unverifiable"] += 1
            print(
                f"skipped id={row_id} age={int(age_seconds)} "
                f"reason={pid_read.reason if container_pid is None else 'liveness-probe-failed'} "
                f"run_uuid={run_uuid or 'unknown'}"
            )
            continue
        if _is_job_parent_row(row) and _read_job_exit_marker(row) is not None:
            # The job published its exit code: the job lifecycle records it on
            # this row, which `lost` would overwrite.
            summary["skipped"] += 1
            summary["skipped_unverifiable"] += 1
            print(
                f"skipped id={row_id} age={int(age_seconds)} reason=job-exit-marker "
                f"run_uuid={run_uuid}: the kali job published its exit code; "
                "`vigil assess kali job list` (or `sweep-orphans --scope jobs`) "
                "records it on this row"
            )
            continue

        # PID file missing OR pid is gone — treat the row as lost, but ask the
        # filesystem what the run actually produced first.
        recovered = _recover_on_disk_output(row, engagement_root=engagement_root)
        recovered_bytes = int(recovered.get("stdout_bytes") or 0) + int(
            recovered.get("stderr_bytes") or 0
        )
        destructive = bool(row.get("destructive"))
        if args.dry_run:
            summary["finalized"] += 1
            if recovered_bytes:
                summary["output_recovered"] += 1
            reason = pid_read.reason if container_pid is None else "pid-dead"
            print(
                f"would-finalize id={row_id} age={int(age_seconds)} "
                f"reason={reason} new_status=lost "
                f"recovered_output_bytes={recovered_bytes}"
            )
            if destructive:
                _note_mutating_abnormal(summary, row, run_id=int(row_id), status="lost")
            continue

        try:
            _finalize_lost(
                client,
                run_id=int(row_id),
                run_uuid=str(run_uuid or ""),
                now_iso=now_iso,
                recovered=recovered,
            )
        except AssessError as exc:
            summary["skipped"] += 1
            summary["skipped_unverifiable"] += 1
            print(
                f"warning: finalize PATCH failed for id={row_id}: {exc}",
                file=sys.stderr,
            )
            continue
        summary["finalized"] += 1
        if recovered_bytes:
            summary["output_recovered"] += 1
        print(
            f"finalized id={row_id} previous_status=running new_status=lost "
            f"age={int(age_seconds)} recovered_output_bytes={recovered_bytes}"
        )
        if destructive:
            _note_mutating_abnormal(summary, row, run_id=int(row_id), status="lost")
    if summary["skipped_young"]:
        print(_young_rows_note(summary, young, max_age), file=sys.stderr)
    return summary


def _young_reconcile_threshold(young: list[tuple[float, str]]) -> int | None:
    """A --max-age-seconds that reaches dead young rows and no row without a pid.

    The aged path finalizes a row with no readable pid file as lost, and a run
    that has only just started has not written its pid file yet, so no
    threshold is safe while any young row reads ``no-pid``. Otherwise every row
    a threshold reaches was probed dead or live (a live one is left running),
    or its probe failed (skipped). Rows that exited under
    ``_YOUNG_RECONCILE_FLOOR_SECONDS`` ago are not reached: their own finalize
    may still be in flight.
    """
    if any(kind == "no-pid" for _age, kind in young):
        return None
    ages = [
        int(age) for age, kind in young
        if kind == "finalizable" and age >= _YOUNG_RECONCILE_FLOOR_SECONDS
    ]
    return min(ages) if ages else None


def _young_rows_note(summary: dict, young: list[tuple[float, str]], max_age: int) -> str:
    gone = summary["young_finalizable"] + summary["young_unverifiable"]
    note = (
        f"note: {summary['skipped_young']} running row(s) started less than "
        f"--max-age-seconds {max_age} ago were not reconciled"
    )
    if gone:
        note += (
            f"; {gone} of them have no confirmed live process (listed above as "
            "finalizable/unverifiable)"
        )
    threshold = _young_reconcile_threshold(young)
    if threshold is not None:
        return note + (
            f". `vigil assess kali sweep-orphans --max-age-seconds {threshold}` "
            f"reconciles the finalizable row(s) aged {threshold}s or more: every "
            "running row it reaches was probed dead or live, and a live one is "
            "left running."
        )
    if any(kind == "no-pid" for _age, kind in young):
        return note + (
            ". Do not lower --max-age-seconds to reach them: a row listed "
            "`unverifiable reason=pid-file-*` may be a run that has just started "
            "and not yet written its pid file, and the sweep finalizes such a row "
            "lost. Run the sweep again in a minute; a run that is starting will "
            "then read live."
        )
    if summary["young_finalizable"]:
        return note + (
            f". A run that exited less than {_YOUNG_RECONCILE_FLOOR_SECONDS}s ago "
            "may still be delivering its own finalize; run the sweep again after "
            "that."
        )
    return note + "."


def _replay_undelivered(
    client: AssessmentClient,
    summary: dict,
    row: dict,
    *,
    run_uuid: str,
    args,
    engagement_root: Path,
    now_iso: str,
) -> bool:
    """Replay the outcome a run saved when its own finalize PATCH never landed.

    Returns True when the row was handled (replayed, would-replay, finalized
    lost after a refused replay, or a failed replay counted as unverifiable),
    False when no record applies.
    """
    record = read_undelivered_finalize(engagement_root, run_uuid)
    if record is None:
        return False
    row_id = int(row["id"])
    if record["run_id"] != row_id:
        print(
            f"warning: scans/kali/{run_uuid}.finalize.json names command run "
            f"{record['run_id']}, not row id={row_id} with the same run_uuid; "
            "not replayed. Inspect it before deleting it.",
            file=sys.stderr,
        )
        return False
    payload = record["payload"]
    status = str(payload.get("status"))
    outcome = f"new_status={status} return_code={payload.get('return_code')}"
    summary["checked"] += 1
    if args.dry_run:
        summary["replayed_finalize"] += 1
        print(f"would-replay id={row_id} {outcome} reason=undelivered-finalize")
        return True
    try:
        response = client.patch(f"command-runs/{row_id}", payload, accept_409=True)
        require_command_run_finalize_response(
            response, run_id=row_id, run_uuid=run_uuid, requested_status=status
        )
    except (AssessError, json.JSONDecodeError) as exc:
        if isinstance(exc, AssessError) and not finalize_failure_is_transient(exc):
            _finalize_refused_replay(
                client, summary, row, run_uuid=run_uuid, payload=payload,
                refusal=exc, engagement_root=engagement_root, now_iso=now_iso,
            )
            return True
        summary["skipped"] += 1
        summary["skipped_unverifiable"] += 1
        print(
            f"warning: replaying the saved finalize for id={row_id} failed: {exc}; "
            f"the outcome stays in scans/kali/{run_uuid}.finalize.json for the "
            "next sweep.",
            file=sys.stderr,
        )
        return True
    discard_undelivered_finalize(engagement_root, run_uuid)
    summary["replayed_finalize"] += 1
    print(f"replayed id={row_id} {outcome} reason=undelivered-finalize")
    if bool(row.get("destructive")) and status != "completed":
        _note_mutating_abnormal(summary, row, run_id=row_id, status=status)
    return True


def _finalize_refused_replay(
    client: AssessmentClient,
    summary: dict,
    row: dict,
    *,
    run_uuid: str,
    payload: dict,
    refusal: AssessError,
    engagement_root: Path,
    now_iso: str,
) -> None:
    """Finalize a row lost when the backend refuses its saved outcome.

    A refusal meets the same payload on every replay, so the record is never
    retried again. The record proves the run ended, so the row is finalized
    ``lost`` now, at any age, with its output recovered from disk and the
    refusal plus the saved outcome at the head of its stderr preview.
    """
    row_id = int(row["id"])
    outcome = f"status={payload.get('status')} return_code={payload.get('return_code')}"
    reason = str(refusal)[:_REFUSAL_NOTE_MAX_CHARS]
    recovered = _recover_on_disk_output(row, engagement_root=engagement_root)
    recovered["stderr_preview"] = (
        f"[vigil sweep-orphans] the backend refused this run's saved finalize "
        f"({reason}); the run recorded {outcome}. Finalized lost.\n"
        + str(recovered.get("stderr_preview") or "")
    )
    try:
        landed = _finalize_lost(
            client, run_id=row_id, run_uuid=run_uuid, now_iso=now_iso,
            recovered=recovered,
        )
    except AssessError as exc:
        summary["skipped"] += 1
        summary["skipped_unverifiable"] += 1
        print(
            f"warning: the backend refused the saved finalize for id={row_id} "
            f"({reason}), and finalizing it lost failed too: {exc}; the outcome "
            f"stays in scans/kali/{run_uuid}.finalize.json for the next sweep.",
            file=sys.stderr,
        )
        return
    discard_undelivered_finalize(engagement_root, run_uuid)
    status = str(landed.get("status") or "lost")
    summary["finalized"] += 1
    print(
        f"finalized id={row_id} previous_status=running new_status={status} "
        f"reason=finalize-refused saved_status={payload.get('status')} "
        f"saved_return_code={payload.get('return_code')}"
    )
    print(
        f"warning: the backend refused the saved finalize for id={row_id} "
        f"({reason}); the row is finalized {status}, with the refusal and the "
        f"outcome the run recorded ({outcome}) in its stderr preview. "
        f"scans/kali/{run_uuid}.finalize.json was removed.",
        file=sys.stderr,
    )
    if bool(row.get("destructive")):
        _note_mutating_abnormal(summary, row, run_id=row_id, status=status)


def _discard_stale_record(
    summary: dict,
    row: dict,
    *,
    run_uuid: str,
    status: str,
    args,
    engagement_root: Path,
) -> None:
    """Delete a saved finalize whose row is already terminal, and name it.

    The backend never rewrites a terminal row, so the record can never apply:
    either the run's own PATCH committed after its response was lost, or
    another finalizer got there first. Its outcome is printed beside the row's
    status so a difference stays visible.
    """
    record = read_undelivered_finalize(engagement_root, run_uuid)
    if record is None or record["run_id"] != int(row["id"]):
        return
    payload = record["payload"]
    summary["stale_finalize_records"] += 1
    verb = "would remove" if args.dry_run else "removed"
    print(
        f"note: scans/kali/{run_uuid}.finalize.json saved status="
        f"{payload.get('status')} return_code={payload.get('return_code')} for "
        f"id={row['id']}, which is already terminal (status={status}); {verb} it.",
        file=sys.stderr,
    )
    if not args.dry_run:
        discard_undelivered_finalize(engagement_root, run_uuid)


def _report_young_running(
    summary: dict, row: dict, run_uuid: str | None, args, age_seconds: float
) -> str:
    """Count a running row too young to reconcile, and say if its process is gone.

    Returns its kind for the closing note: ``alive``, ``finalizable`` (pid
    dead), ``no-pid`` (no readable pid file, which the aged path finalizes
    lost) or ``probe-failed`` (Docker probing failed, which it skips).
    """
    summary["skipped_young"] += 1
    row_id = row.get("id")
    pid_read = _PidReadResult(None, "pid-file-unknown")
    if run_uuid:
        pid_read = _read_container_pid_result(args.container_name, row, run_uuid)
    if pid_read.pid is None:
        # A just-started run may not have written its pid file yet.
        summary["young_unverifiable"] += 1
        print(
            f"unverifiable id={row_id} age={int(age_seconds)} "
            f"reason={pid_read.reason} run_uuid={run_uuid or 'unknown'}"
        )
        return "probe-failed" if pid_read.reason.startswith("pid-probe-failed") else "no-pid"
    alive = _pid_alive_in_container(args.container_name, pid_read.pid)
    if alive:
        return "alive"
    if alive is None:
        summary["young_unverifiable"] += 1
        print(
            f"unverifiable id={row_id} age={int(age_seconds)} "
            f"reason=liveness-probe-failed run_uuid={run_uuid or 'unknown'}"
        )
        return "probe-failed"
    summary["young_finalizable"] += 1
    print(
        f"finalizable id={row_id} age={int(age_seconds)} reason=pid-dead "
        f"pid={pid_read.pid} run_uuid={run_uuid or 'unknown'}"
    )
    return "finalizable"


def _list_running_jobs(client: AssessmentClient) -> list[dict]:
    """Fetch in-flight ``assessment_jobs`` rows.

    Unlike command-runs, the backend filters jobs server-side
    (``list_jobs`` honours ``?status=``), so we ask per pre-terminal status.
    Fetch every page so a long-lived engagement cannot hide stale rows beyond
    the backend's 1000-row request cap.
    """
    rows: list[dict] = []
    for state in sorted(_JOB_RECONCILABLE_STATUSES):
        offset = 0
        while True:
            page = client.get(
                f"jobs?status={state}&limit=1000&offset={offset}"
            )
            if not isinstance(page, list):
                raise AssessError(
                    "job recovery list returned a malformed page; no jobs were "
                    "reconciled"
                )
            if any(not isinstance(row, dict) for row in page):
                raise AssessError(
                    "job recovery list returned a malformed row; no jobs were "
                    "reconciled"
                )
            rows.extend(page)
            if len(page) < 1000:
                break
            offset += len(page)
    return rows


def _finalize_job(
    client: AssessmentClient,
    *,
    job_id: int,
    status_value: str,
    now_iso: str,
    exit_code: int | None = None,
) -> dict:
    payload: dict = {"status": status_value, "ended_at": now_iso}
    if exit_code is not None:
        payload["exit_code"] = int(exit_code)
    return client.patch(f"jobs/{int(job_id)}", payload, accept_409=True)


def _sweep_jobs(
    client: AssessmentClient,
    args,
    now: _dt.datetime,
    now_iso: str,
    max_age: int,
) -> dict:
    """Reconcile stuck ``assessment_jobs`` rows.

    The dtach worker is detached (``dtach -n``) and publishes its real exit code
    to a host-readable marker on completion. This sweep converges any row the
    in-band ``job_status``/``job_stop`` finalizers missed (agent killed before
    polling): marker present -> completed/failed; PID gone with no marker ->
    lost; PID alive -> left running; docker unreachable -> skipped.
    """
    # Same benign-vs-genuine split as _sweep_command_runs so resume-brief warns
    # only on the unverifiable bucket (I-05). The jobs backend DOES honour
    # ?status= (_list_running_jobs), so already-terminal rows are rare here —
    # but the split keeps the two sweeps' summary shape and semantics identical.
    summary = {
        "checked": 0,
        "still_running": 0,
        "finalized": 0,
        "skipped": 0,
        "skipped_already_terminal": 0,
        "skipped_unverifiable": 0,
    }
    rows = _list_running_jobs(client)

    for row in rows:
        row_id = row.get("id")
        if row_id is None:
            continue
        age_seconds = _job_age_seconds(row, now)
        if age_seconds is None or age_seconds < max_age:
            continue
        summary["checked"] += 1

        existing_status = str(row.get("status") or "").strip().lower()
        if existing_status not in _JOB_RECONCILABLE_STATUSES:
            summary["skipped"] += 1
            summary["skipped_already_terminal"] += 1
            if args.dry_run:
                print(
                    f"would-skip job id={row_id} reason=already-terminal "
                    f"status={existing_status or 'unknown'}"
                )
            continue

        # Marker first: read the host-side exit marker with a plain filesystem
        # read (it lives on the /engagements bind mount) — never a docker-exec
        # poll loop (I-012). A present marker is authoritative over PID probing.
        rc = _read_job_exit_marker(row)
        if rc is not None:
            final_status = job_status_from_marker(row, rc)
            # A deadline kill: the job reads failed, its command-run timed_out.
            deadline_note = (
                " deadline_exceeded=true"
                if final_status == "failed" and deadline_exceeded(row)
                else ""
            )
            if args.dry_run:
                summary["finalized"] += 1
                print(
                    f"would-finalize job id={row_id} age={int(age_seconds)} "
                    f"reason=exit-marker exit_code={rc} new_status={final_status}"
                    f"{deadline_note}"
                )
                continue
            try:
                _finalize_job(
                    client,
                    job_id=int(row_id),
                    status_value=final_status,
                    now_iso=now_iso,
                    exit_code=rc,
                )
                finalize_parent_command_run(
                    client,
                    row,
                    status_value=final_status,
                    return_code=rc,
                    ended_at_iso=now_iso,
                )
            except AssessError as exc:
                summary["skipped"] += 1
                summary["skipped_unverifiable"] += 1
                print(
                    f"warning: finalize PATCH failed for job id={row_id}: {exc}",
                    file=sys.stderr,
                )
                continue
            summary["finalized"] += 1
            print(
                f"finalized job id={row_id} previous_status={existing_status} "
                f"new_status={final_status} exit_code={rc} age={int(age_seconds)}"
                f"{deadline_note}"
            )
            continue

        # No marker -> probe the in-container PID. The job pid file lives at
        # /tmp/vigil-jobs/<uuid>.pid; the uuid is the dtach socket stem.
        socket_path = row.get("dtach_socket_path") or ""
        container_pid: int | None = None
        if socket_path:
            uuid_stem = Path(socket_path).stem
            container_pid = _cat_container_pid_file(
                args.container_name, _job_pid_file_in_container(uuid_stem)
            )[0]

        alive: bool | None = False
        if container_pid is not None:
            alive = _pid_alive_in_container(args.container_name, container_pid)

        if alive:
            summary["still_running"] += 1
            print(
                f"still-running job id={row_id} age={int(age_seconds)} "
                f"pid={container_pid}"
            )
            continue
        if alive is None:
            summary["skipped"] += 1
            summary["skipped_unverifiable"] += 1
            print(
                f"skipped job id={row_id} age={int(age_seconds)} "
                f"reason=liveness-probe-failed"
            )
            continue

        # PID gone (or pid file unknown) AND no marker -> the worker died
        # without publishing an exit code. Reconcile to lost (unrecoverable).
        reason = "pid-dead" if container_pid is not None else "pid-file-unknown"
        if args.dry_run:
            summary["finalized"] += 1
            print(
                f"would-finalize job id={row_id} age={int(age_seconds)} "
                f"reason={reason} new_status=lost"
            )
            continue
        try:
            _finalize_job(client, job_id=int(row_id), status_value="lost", now_iso=now_iso)
            finalize_parent_command_run(
                client,
                row,
                status_value="lost",
                return_code=None,
                ended_at_iso=now_iso,
            )
        except AssessError as exc:
            summary["skipped"] += 1
            summary["skipped_unverifiable"] += 1
            print(
                f"warning: finalize PATCH failed for job id={row_id}: {exc}",
                file=sys.stderr,
            )
            continue
        summary["finalized"] += 1
        print(
            f"finalized job id={row_id} previous_status={existing_status} "
            f"new_status=lost reason={reason} age={int(age_seconds)}"
        )
    return summary


def run(args) -> None:
    # getattr keeps pre-scope callers (and existing tests that build args
    # without a scope attr) on the default command-runs path.
    scope = getattr(args, "scope", "command-runs")
    if scope not in _VALID_SCOPES:
        raise AssessError(f"--scope must be one of {', '.join(_VALID_SCOPES)}")
    cfg = load_config(args.engagement_dir)
    max_age = int(args.max_age_seconds)
    if max_age < 0:
        raise AssessError("--max-age-seconds must be >= 0")

    cr_summary: dict | None = None
    job_summary: dict | None = None
    host_summary: dict | None = None
    if scope in ("command-runs", "jobs", "all"):
        with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
            now = _dt.datetime.now(_dt.timezone.utc)
            now_iso = _utcnow_iso()
            # Jobs first: a finished job records its exit code on its paired
            # command-run row, which the command-run sweep then reads terminal.
            if scope in ("jobs", "all"):
                job_summary = _sweep_jobs(client, args, now, now_iso, max_age)
            if scope in ("command-runs", "all"):
                cr_summary = _sweep_command_runs(
                    client, args, now, now_iso, max_age,
                    Path(cfg.engagement_dir),
                )
    if scope in ("host-processes", "all"):
        host_summary = reap_registered_processes(
            cfg.engagement_dir,
            max_age_seconds=max_age,
            dry_run=bool(args.dry_run),
        )

    dry = bool(args.dry_run)
    if scope == "command-runs":
        # Unchanged output shape for the default path.
        print(json.dumps({"summary": cr_summary, "dry_run": dry}, ensure_ascii=False))
    elif scope == "jobs":
        print(json.dumps({"summary": job_summary, "dry_run": dry, "scope": "jobs"}, ensure_ascii=False))
    elif scope == "host-processes":
        print(
            json.dumps(
                {"summary": host_summary, "dry_run": dry, "scope": "host-processes"},
                ensure_ascii=False,
            )
        )
    else:
        print(
            json.dumps(
                {
                    "summary": cr_summary,
                    "jobs_summary": job_summary,
                    "host_processes_summary": host_summary,
                    "dry_run": dry,
                    "scope": "all",
                },
                ensure_ascii=False,
            )
        )
