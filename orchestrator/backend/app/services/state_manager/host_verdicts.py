"""Tested-clean host verdicts: the clean outcome of the web host closeout (ADR 0049).

ADR 0011 requires every in-scope real-application web host to carry an outcome at
the terminal report edge. A host that was tested and yielded nothing records that
outcome here: a ``tested_clean`` verdict citing the probe runs that tested it.

Every cited probe run must exist in the engagement, target the host exactly (its
stored ``target_host``, or, for a probe anchored only by a request variant or a
service, that row's host), and not be a run that never reached the application: a
``blocked`` or ``error`` result, a command run that did not complete successfully,
or a command run a ``waf_challenge`` egress decision names. The write refuses
otherwise, naming each probe run and why. Probe rows can be amended after the
verdict is written (a re-recorded probe replaces its result), so readiness checks
the same rules again on read: a verdict whose evidence no longer holds stops
clearing its host and the report blocker names it.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import HTTPException, status

from ..events import _engagement_or_404
from . import _common
from ._common import _fetch_all, _utcnow_iso_dispatch
from .command_run_queries import COMMAND_RUN_STATUS_MEANINGS, command_run_status
from .coverage_readiness import _coverage_endpoint_host
from .dispatches import CURRENT_DECISION_SQL

HOST_VERDICT_TESTED_CLEAN = "tested_clean"
HOST_VERDICTS = (HOST_VERDICT_TESTED_CLEAN,)

# Probe results that say the probe never reached a verdict on the application.
# Meanings follow ``coverage.py:PROBE_RESULT_STATUSES`` and `record-probe`.
_UNUSABLE_PROBE_RESULTS: dict[str, str] = {
    "blocked": "a WAF, auth or egress wall stopped it",
    "error": "the probe itself failed",
}

_RECORD_COMMAND = (
    "vigil assess host-verdict record --host {host} --probe-run-id <id> "
    "[--probe-run-id <id> ...] --reason \"<what was tested>\" --agent-id <your agent id>"
)


def host_verdict_record_command(host: str) -> str:
    """The exact command that records a tested-clean verdict for ``host``."""
    return _RECORD_COMMAND.format(host=host)


def normalize_verdict_host(value: str) -> str:
    """The bare lowercase host a verdict is keyed on, or "" when ``value`` names none.

    The same normalizer readiness keys routes and findings by, so a URL or
    ``host:port`` collapses onto the host the report blocker names.
    """
    return _coverage_endpoint_host(value or "")


def _probe_target_host(connection, engagement_id: int, probe: dict[str, Any]) -> str:
    stored = normalize_verdict_host(str(probe.get("target_host") or ""))
    if stored:
        return stored
    if probe.get("request_variant_id") is not None:
        row = connection.execute(
            "SELECT host FROM assessment_request_variants WHERE engagement_id = ? AND id = ?",
            (engagement_id, probe["request_variant_id"]),
        ).fetchone()
        if row is not None:
            return normalize_verdict_host(str(row["host"] or ""))
    if probe.get("service_id") is not None:
        row = connection.execute(
            "SELECT endpoint FROM assessment_services WHERE engagement_id = ? AND id = ?",
            (engagement_id, probe["service_id"]),
        ).fetchone()
        if row is not None:
            return normalize_verdict_host(str(row["endpoint"] or ""))
    return ""


def _waf_challenge_decision_id(connection, engagement_id: int, command_run_id: int) -> int | None:
    row = connection.execute(
        "SELECT id FROM assessment_dispatch_decisions "
        f"WHERE engagement_id = ? AND kind = 'egress_decision' AND {CURRENT_DECISION_SQL} "
        "AND json_valid(payload_json) "
        "AND (json_extract(payload_json, '$.subtype') = 'waf_challenge' "
        "     OR json_extract(payload_json, '$.verdict') = 'waf_challenge') "
        "AND CAST(json_extract(payload_json, '$.provenance.command_run_id') AS INTEGER) = ? "
        "ORDER BY id LIMIT 1",
        (engagement_id, command_run_id),
    ).fetchone()
    return int(row["id"]) if row is not None else None


def _probe_problem(connection, engagement_id: int, host: str, probe_run_id: int) -> str | None:
    """Why ``probe_run_id`` cannot back a tested-clean verdict on ``host``, or None."""
    rows = _fetch_all(
        connection,
        "SELECT id, target_host, request_variant_id, service_id, result_status, command_run_id "
        "FROM assessment_probe_runs WHERE engagement_id = ? AND id = ?",
        (engagement_id, probe_run_id),
    )
    if not rows:
        return (
            f"probe run {probe_run_id}: no probe run with that id in this engagement "
            "(list them with `vigil assess fetch probe-runs?target_host=<host>`)"
        )
    probe = rows[0]
    target = _probe_target_host(connection, engagement_id, probe)
    if target != host:
        return (
            f"probe run {probe_run_id} targets {target or 'no recorded host'}, not {host}; "
            "a verdict cites only probe runs whose recorded target is exactly that host"
        )
    result_status = str(probe.get("result_status") or "")
    if result_status in _UNUSABLE_PROBE_RESULTS:
        return (
            f"probe run {probe_run_id} has result_status {result_status} "
            f"({_UNUSABLE_PROBE_RESULTS[result_status]}), so it never reached the "
            "application"
        )
    run_id = probe.get("command_run_id")
    if run_id is None:
        return None
    run = connection.execute(
        "SELECT status, success, timed_out FROM assessment_command_runs "
        "WHERE engagement_id = ? AND id = ?",
        (engagement_id, run_id),
    ).fetchone()
    if run is not None:
        run_status = command_run_status(run)
        if run_status != "completed" or not run["success"]:
            why = (
                COMMAND_RUN_STATUS_MEANINGS.get(run_status, run_status)
                if run_status != "completed"
                else "not marked successful"
            )
            return (
                f"probe run {probe_run_id} reports command run {run_id}, which did not "
                f"complete successfully (status {run_status}: {why})"
            )
    decision_id = _waf_challenge_decision_id(connection, engagement_id, int(run_id))
    if decision_id is not None:
        return (
            f"probe run {probe_run_id} reports command run {run_id}, which met a WAF "
            f"challenge (egress_decision {decision_id}): the response was the edge's, "
            "not the application's"
        )
    return None


def host_verdict_probe_problems(
    connection, engagement_id: int, host: str, probe_run_ids: list[int]
) -> list[str]:
    """Every reason the cited probe runs cannot back a tested-clean verdict on ``host``."""
    problems: list[str] = []
    for probe_run_id in probe_run_ids:
        problem = _probe_problem(connection, engagement_id, host, probe_run_id)
        if problem is not None:
            problems.append(problem)
    return problems


def _unique_ids(values: list[int]) -> list[int]:
    seen: list[int] = []
    for value in values:
        if value not in seen:
            seen.append(int(value))
    return seen


def _serialize(connection, engagement_id: int, row: dict[str, Any]) -> dict[str, Any]:
    try:
        probe_run_ids = [int(value) for value in json.loads(row.get("probe_run_ids_json") or "[]")]
    except (TypeError, ValueError):
        probe_run_ids = []
    host = str(row.get("host") or "")
    problems = (
        host_verdict_probe_problems(connection, engagement_id, host, probe_run_ids)
        if probe_run_ids
        else ["the record cites no readable probe run ids"]
    )
    return {
        "id": int(row["id"]),
        "engagement_id": int(row["engagement_id"]),
        "host": host,
        "verdict": str(row.get("verdict") or ""),
        "probe_run_ids": probe_run_ids,
        "reason": str(row.get("reason") or ""),
        "agent_id": str(row.get("agent_id") or ""),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
        # Re-checked on every read: a verdict clears its host only while every
        # probe run it cites still backs it.
        "clears": not problems,
        "problems": problems,
    }


def record_host_verdict(
    engagement_id: int,
    *,
    host: str,
    probe_run_ids: list[int],
    reason: str,
    agent_id: str,
    verdict: str = HOST_VERDICT_TESTED_CLEAN,
) -> dict[str, Any]:
    """Record a tested-clean verdict for ``host``; refuse (422) naming each bad probe run."""
    engagement = _engagement_or_404(engagement_id)
    normalized_host = normalize_verdict_host(host)
    if not normalized_host:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"host {host!r} names no host; pass the bare hostname the report "
                "blocker names (e.g. app.example.com)"
            ),
        )
    if verdict not in HOST_VERDICTS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"verdict {verdict!r} is not one of: {', '.join(HOST_VERDICTS)}",
        )
    reason_text = (reason or "").strip()
    agent = (agent_id or "").strip()
    if not reason_text or not agent:
        missing = "reason" if not reason_text else "agent_id"
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"a host verdict needs a non-blank {missing}",
        )
    ids = _unique_ids(list(probe_run_ids))
    if not ids:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "probe_run_ids is empty: a tested-clean verdict cites the probe runs "
                "that tested the host. Record them with `vigil assess record-probe` first"
            ),
        )
    now = _utcnow_iso_dispatch()
    with _common.get_connection() as connection:
        problems = host_verdict_probe_problems(connection, engagement.id, normalized_host, ids)
        if problems:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    f"host verdict for {normalized_host} not recorded: "
                    + "; ".join(problems)
                    + ". Cite completed probe runs on this host that reached the "
                    "application, or, if the host could not be tested, record a "
                    "coverage_completeness_deferral instead"
                ),
            )
        cursor = connection.execute(
            "INSERT INTO assessment_host_verdicts "
            "(engagement_id, host, verdict, probe_run_ids_json, reason, agent_id, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (engagement.id, normalized_host, verdict, json.dumps(ids), reason_text, agent, now, now),
        )
        row = _fetch_all(
            connection,
            "SELECT * FROM assessment_host_verdicts WHERE id = ?",
            (cursor.lastrowid,),
        )[0]
        return _serialize(connection, engagement.id, row)


def list_host_verdicts(engagement_id: int, *, host: str = "") -> list[dict[str, Any]]:
    """Every host verdict (oldest first), optionally for one host, each re-checked."""
    engagement = _engagement_or_404(engagement_id)
    clauses = ["engagement_id = ?"]
    params: list[Any] = [engagement.id]
    if host:
        clauses.append("host = ?")
        params.append(normalize_verdict_host(host) or host.strip().lower())
    with _common.get_connection() as connection:
        rows = _fetch_all(
            connection,
            f"SELECT * FROM assessment_host_verdicts WHERE {' AND '.join(clauses)} ORDER BY id",
            tuple(params),
        )
        return [_serialize(connection, engagement.id, row) for row in rows]


def host_verdicts_by_host(engagement_id: int) -> dict[str, list[dict[str, Any]]]:
    """``{host: [verdict, ...]}`` for readiness and the per-host coverage projection."""
    out: dict[str, list[dict[str, Any]]] = {}
    for record in list_host_verdicts(engagement_id):
        out.setdefault(record["host"], []).append(record)
    return out
