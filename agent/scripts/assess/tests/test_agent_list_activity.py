"""`agent list` names an in-progress dispatch that nothing has been attributed to.

`agent start` records a dispatch row and a packet; launching the agent is a
separate act. A row whose agent was never launched read `in-progress` exactly
like a working lane, and the only check was the 24-72 hour stale threshold. The
listing stays the backend rows verbatim on stdout; the advisory goes to stderr.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from assess.commands.dispatch import agent as dispatch_agent
from assess.lib.client import AssessError


def _iso(minutes_ago: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()


class _Client:
    def __init__(self, rows, *, handoffs=(), runs=(), leases=(), fail_reads=False):
        self.rows = rows
        self.handoffs = set(handoffs)
        self.runs = set(runs)
        self.leases = set(leases)
        self.fail_reads = fail_reads

    def list_dispatches(self, **_filters):
        return [dict(row) for row in self.rows]

    def get_handoff(self, agent_id):
        return {"agent_id": agent_id} if agent_id in self.handoffs else None

    def get(self, endpoint):
        if self.fail_reads:
            raise AssessError(f"GET {endpoint} failed: HTTP 503")
        parts = urlsplit(endpoint)
        agent_id = parse_qs(parts.query)["agent_name"][0]
        if parts.path == "command-runs":
            return [{"id": 1}] if agent_id in self.runs else []
        held = agent_id in self.leases
        return {"total": int(held), "items": [{"id": 9}] if held else []}

    def close(self):
        pass


def _list(monkeypatch, capsys, client):
    monkeypatch.setattr(dispatch_agent, "_client_for", lambda _args: (client, None))
    dispatch_agent._list_dispatches(SimpleNamespace(
        filter_role=None, dispatch_status=None, filter_since=None, task_q=None, dispatch_limit=None,
    ))
    return capsys.readouterr()


def _row(agent_id, *, minutes_ago=40, status="in-progress", bindings=0):
    return {"agent_id": agent_id, "agent_role": "recon-specialist", "status": status,
            "dispatched_at": _iso(minutes_ago), "client_binding_count": bindings}


def test_only_the_dispatch_with_nothing_attributed_is_named(monkeypatch, capsys):
    rows = [_row("acme-idle"), _row("acme-fresh", minutes_ago=2), _row("acme-ran"),
            _row("acme-leased"), _row("acme-bound", bindings=1), _row("acme-handed-off"),
            _row("acme-done", status="completed")]
    captured = _list(monkeypatch, capsys, _Client(
        rows, handoffs={"acme-handed-off"}, runs={"acme-ran"}, leases={"acme-leased"},
    ))

    # stdout stays the backend rows, one JSON object per line.
    assert [json.loads(line)["agent_id"] for line in captured.out.splitlines()] == [
        row["agent_id"] for row in rows
    ]
    advisories = [line for line in captured.err.splitlines() if line.startswith("ADVISORY")]
    assert len(advisories) == 1
    assert "acme-idle" in advisories[0]
    assert "vigil assess agent close acme-idle --status failed" in advisories[0]


def test_an_unreadable_activity_check_is_named_not_reported_idle(monkeypatch, capsys):
    captured = _list(monkeypatch, capsys, _Client([_row("acme-idle")], fail_reads=True))

    assert "acme-idle" in captured.err
    assert "could not be checked" in captured.err and "HTTP 503" in captured.err
    assert "never launched" not in captured.err


# Every per-id call addresses the dispatch by its agent_id in the URL path
# (`dispatches/<agent-id>`, `dispatch-handoffs/<agent-id>`), and the backend
# decodes an escaped `/` before routing, so an id carrying one registered and
# was then unreachable by close, get, handoff and render. It is refused before
# the row exists.


@pytest.mark.parametrize("agent_id", [
    "acme/lane-1", "acme\\lane", "acme lane", "acme?lane", "acme#lane", "acme%2Flane", "..", ".",
    "acme\nlane",
])
def test_an_agent_id_no_per_id_call_could_address_is_refused_at_registration(agent_id, capsys):
    args = SimpleNamespace(agent_id=agent_id, agent_role="recon-specialist", task="map acme",
                           action="start", no_target_traffic=True)
    with pytest.raises(SystemExit):
        dispatch_agent._build_register_payload(args)
    err = capsys.readouterr().err
    assert "agent_id" in err and "--agent-id" in err


def test_an_ordinary_agent_id_is_accepted(capsys):
    args = SimpleNamespace(agent_id="acme-lane_1.v2", agent_role="recon-specialist",
                           task="map acme", action="start", no_target_traffic=True)
    assert dispatch_agent._build_register_payload(args)["agent_id"] == "acme-lane_1.v2"
