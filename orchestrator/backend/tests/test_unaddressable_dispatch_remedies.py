"""Remedies for a dispatch whose agent_id no URL path segment can carry name the
close that reaches it.

A row registered before such ids were refused (`acme/recon-1`) is reached by its
numeric id; a readiness advisory or resume-brief row that printed `agent close
acme/recon-1` sent the operator to the per-agent_id form. Both now carry the
dispatch id, and the text names `agent close --dispatch-id <id>`.
"""
from __future__ import annotations

import datetime as dt

from app import db as db_module
from tests.test_dispatches_api import BASE, _dispatch, _seed


def _rename(engagement_id: int, old: str, new: str) -> None:
    with db_module.get_connection() as connection:
        for table in ("assessment_dispatches", "assessment_dispatch_handoffs"):
            connection.execute(
                f"UPDATE {table} SET agent_id = ? WHERE engagement_id = ? AND agent_id = ?",
                (new, engagement_id, old),
            )


def _slash_dispatch(client, engagement_id: int, *, ready: bool, dispatched_at: str | None = None) -> int:
    created = _dispatch(client, agent_id="ACME-RECON-1", agent_role="recon-specialist",
                        **({"dispatched_at": dispatched_at} if dispatched_at else {}))
    assert created.status_code == 201, created.text
    if ready:
        handoff = client.post(f"{BASE}/dispatch-handoffs", json={
            "agent_id": "ACME-RECON-1", "summary": "Acme recon finished.", "handoff_status": "ready",
        })
        assert handoff.status_code == 201, handoff.text
    _rename(engagement_id, "ACME-RECON-1", "acme/recon-1")
    return int(created.json()["id"])


def test_the_stale_ready_handoff_advisory_names_the_by_id_close(client, isolate_settings) -> None:
    engagement_id = _seed(client, isolate_settings)
    dispatch_id = _slash_dispatch(client, engagement_id, ready=True)

    readiness = client.get(f"{BASE}/report-readiness").json()
    [advisory] = [item for item in readiness["advisories"]
                  if item["kind"] == "stale_dispatch_ready_handoff"]

    assert f"`vigil assess agent close --dispatch-id {dispatch_id}`" in advisory["detail"]
    assert "agent close acme/recon-1" not in advisory["detail"]
    assert advisory["agent_id"] == "acme/recon-1"


def test_resume_brief_rows_carry_the_dispatch_id_their_close_names(client, isolate_settings) -> None:
    engagement_id = _seed(client, isolate_settings)
    idle_since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=40)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    ready_id = _slash_dispatch(client, engagement_id, ready=True)
    idle = _dispatch(client, agent_id="ACME-IDLE-1", agent_role="recon-specialist",
                     dispatched_at=idle_since)
    assert idle.status_code == 201, idle.text
    _rename(engagement_id, "ACME-IDLE-1", "acme/idle-1")

    dispatches = client.get(f"{BASE}/resume-brief").json()["dispatches"]

    closable = {row["agent_id"]: row for row in dispatches["closable_handoffs"]}
    idle_rows = {row["agent_id"]: row for row in dispatches["no_activity_dispatches"]}
    assert closable["acme/recon-1"]["dispatch_id"] == ready_id
    assert idle_rows["acme/idle-1"]["dispatch_id"] == int(idle.json()["id"])
