"""A dispatch whose agent_id no URL path segment can carry still closes.

Rows registered before such ids were refused (`acme/hunt-1`) are unreachable by
every per-agent_id route: the router splits on the `/`, answers 404, and the
close used to report "no dispatch for agent_id" for a row that exists. The client
reads such a row by listing, writes it through `PATCH dispatches/by-id/{id}`, and
every remedy that names a close prints `agent close --dispatch-id <id>`, the form
that works for any id. `--dispatch-id` closes the way an agent_id close does.
"""
from __future__ import annotations

import copy
from types import SimpleNamespace
from urllib.parse import parse_qsl

import pytest

from assess.commands import agent
from assess.commands.dispatch import agent as dispatch_agent
from assess.lib.client import AssessError, AssessmentClient

SLASH_ID = "acme/hunt-1"


class _Backend(AssessmentClient):
    """The dispatch and handoff routes, with the router's path-segment matching."""

    def __init__(self, dispatches: list[dict], handoffs: list[dict] = ()) -> None:  # no network
        self.dispatches = [dict(row) for row in dispatches]
        self.handoffs = [copy.deepcopy(row) for row in handoffs]
        self.requests: list[tuple[str, str]] = []
        self.decisions: list[dict] = []

    def close(self) -> None:
        pass

    @staticmethod
    def _segment(path: str, prefix: str) -> str | None:
        rest = path[len(prefix):]
        return rest if path.startswith(prefix) and rest and "/" not in rest else None

    def _missing(self, path: str):
        raise AssessError(f"HTTP 404 from /assessment/{path}: not found")

    def get(self, endpoint: str):  # type: ignore[override]
        self.requests.append(("GET", endpoint))
        path, _, query = endpoint.partition("?")
        params = dict(parse_qsl(query))
        offset, limit = int(params.get("offset", 0)), int(params.get("limit", 100))
        if path == "dispatches":
            rows = [row for row in self.dispatches
                    if not params.get("status") or row["status"] == params["status"]]
            return copy.deepcopy(rows[offset:offset + limit])
        if path == "dispatch-handoffs":
            return copy.deepcopy(self.handoffs[offset:offset + limit])
        if (key := self._segment(path, "dispatches/")) is not None:
            for row in self.dispatches:
                if row["agent_id"] == key:
                    return dict(row)
        if (key := self._segment(path, "dispatch-handoffs/")) is not None:
            for row in self.handoffs:
                if row["agent_id"] == key:
                    return copy.deepcopy(row)
        self._missing(path)

    def patch(self, endpoint: str, payload: dict, *, accept_409: bool = False):  # type: ignore[override]
        self.requests.append(("PATCH", endpoint))
        if endpoint.startswith("dispatches/by-id/"):
            target = [row for row in self.dispatches if row["id"] == int(endpoint.rsplit("/", 1)[1])]
        elif (key := self._segment(endpoint, "dispatches/")) is not None:
            target = [row for row in self.dispatches if row["agent_id"] == key]
        elif (key := self._segment(endpoint, "dispatch-handoffs/")) is not None:
            handoff = next((row for row in self.handoffs if row["agent_id"] == key), None)
            if handoff is None:
                self._missing(endpoint)
            handoff.update(payload, handoff_version=handoff["handoff_version"] + 1)
            handoff.pop("expected_handoff_version", None)
            return copy.deepcopy(handoff)
        else:
            target = []
        if not target:
            self._missing(endpoint)
        target[0].update({key: value for key, value in payload.items() if value is not None})
        return dict(target[0])

    def post(self, endpoint: str, payload: dict, **_kwargs):  # type: ignore[override]
        self.requests.append(("POST", endpoint))
        if endpoint == "dispatch-decisions":
            self.decisions.append(copy.deepcopy(payload))
            return dict(copy.deepcopy(payload), id=len(self.decisions))
        if endpoint == "dispatch-handoffs":
            row = dict(copy.deepcopy(payload), id=50, handoff_version=1)
            self.handoffs.append(row)
            return copy.deepcopy(row)
        raise AssertionError(f"unexpected POST {endpoint}")

    def writes(self) -> list[tuple[str, str]]:
        return [request for request in self.requests if request[0] != "GET"]


def _row(agent_id: str = SLASH_ID, dispatch_id: int = 7, **extra) -> dict:
    return {"id": dispatch_id, "agent_id": agent_id, "agent_role": "code-vuln-hunter",
            "status": "in-progress", "finding_slugs": ["CH-001"],
            "dispatched_at": "2026-01-01T00:00:00Z", **extra}


def _handoff(agent_id: str = SLASH_ID, status: str = "ready", **extra) -> dict:
    return {"id": 30, "agent_id": agent_id, "agent_role": "code-vuln-hunter",
            "handoff_status": status, "handoff_version": 2, "finding_slugs": ["CH-002"],
            **extra}


def _close_args(*ids, **overrides) -> SimpleNamespace:
    values = dict(extra=list(ids), agent_id=None, completed_at=None, close_status=None,
                  reason=None, dispatch_id=None, all_ready=False, quiet=False)
    values.update(overrides)
    return SimpleNamespace(**values)


def _use(monkeypatch, backend: _Backend) -> None:
    monkeypatch.setattr(agent.dispatch, "_client_for", lambda _args: (backend, None))


def _raw_id_paths(backend: _Backend) -> list[str]:
    return [path for _method, path in backend.requests if SLASH_ID in path]


def test_a_slash_id_with_a_ready_handoff_closes_by_agent_id(monkeypatch, capsys):
    backend = _Backend([_row()], [_handoff(closed_dispatch_status="completed")])
    _use(monkeypatch, backend)

    agent._close(_close_args(SLASH_ID))

    assert "no dispatch for agent_id" not in capsys.readouterr().err
    assert backend.writes() == [("PATCH", "dispatches/by-id/7"), ("POST", "dispatch-decisions")]
    assert backend.dispatches[0]["status"] == "completed"
    assert backend.dispatches[0]["finding_slugs"] == ["CH-001", "CH-002"]
    assert backend.decisions[0]["kind"] == "dispatch_closed_from_handoff"
    assert backend.decisions[0]["payload"]["closed_dispatch_status"] == "completed"
    assert _raw_id_paths(backend) == []


@pytest.mark.parametrize("status", ["failed", "blocked"])
def test_a_slash_id_observed_return_closes_through_the_by_id_route(monkeypatch, capsys, status):
    backend = _Backend([_row()])
    _use(monkeypatch, backend)
    reason = "Native worker returned at its context limit; owned commands have ended."

    agent._close(_close_args(SLASH_ID, close_status=status, reason=reason))

    assert backend.writes() == [("PATCH", "dispatches/by-id/7"), ("POST", "dispatch-decisions")]
    assert backend.dispatches[0]["status"] == status
    assert backend.decisions[0]["kind"] == "dispatch_closed_by_id"
    assert backend.decisions[0]["payload"] == {
        "dispatch_id": 7, "agent_id": SLASH_ID, "closed_dispatch_status": status, "reason": reason,
    }
    assert "no recovery handoff" in capsys.readouterr().err
    assert _raw_id_paths(backend) == []


def test_a_slash_id_observed_return_keeps_a_final_handoff_for_the_normal_close(monkeypatch, capsys):
    backend = _Backend([_row()], [_handoff()])
    _use(monkeypatch, backend)

    with pytest.raises(SystemExit) as exc:
        agent._close(_close_args(SLASH_ID, close_status="failed", reason="observed return"))

    assert exc.value.code == 2
    assert "final handoff exists" in capsys.readouterr().err
    assert backend.writes() == []


def test_a_slash_id_checkpoint_names_the_by_id_close_not_an_unreachable_promotion(monkeypatch, capsys):
    backend = _Backend([_row()], [_handoff(status="checkpointed")])
    _use(monkeypatch, backend)

    with pytest.raises(SystemExit) as exc:
        agent._close(_close_args(SLASH_ID))

    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "no dispatch for agent_id" not in err
    assert "agent close --dispatch-id 7 --status" in err
    assert f"agent handoff --agent-id {SLASH_ID}" not in err
    assert f"agent close {SLASH_ID}" not in err
    assert backend.writes() == []


def test_dispatch_id_consumes_a_ready_handoff_like_an_agent_id_close(monkeypatch, capsys):
    backend = _Backend([_row()], [_handoff(closed_dispatch_status="completed")])
    _use(monkeypatch, backend)

    agent._close(_close_args(dispatch_id=7))

    assert backend.writes() == [("PATCH", "dispatches/by-id/7"), ("POST", "dispatch-decisions")]
    assert backend.dispatches[0]["status"] == "completed"
    assert backend.dispatches[0]["finding_slugs"] == ["CH-001", "CH-002"]
    assert backend.decisions[0]["kind"] == "dispatch_closed_from_handoff"
    assert backend.decisions[0]["payload"]["handoff_version"] == 2


def test_dispatch_id_of_an_addressable_row_runs_the_agent_id_close(monkeypatch, capsys):
    backend = _Backend([_row("acme-hunt-2", 8)])
    _use(monkeypatch, backend)

    agent._close(_close_args(dispatch_id=8, close_status="blocked", reason="durable work, scope left"))

    assert backend.writes() == [
        ("POST", "dispatch-handoffs"), ("PATCH", "dispatches/acme-hunt-2"), ("POST", "dispatch-decisions"),
    ]
    assert backend.handoffs[0]["closed_dispatch_status"] == "blocked"
    assert backend.dispatches[0]["status"] == "blocked"


def test_dispatch_id_naming_no_row_is_refused_with_the_listing(monkeypatch, capsys):
    backend = _Backend([_row()])
    _use(monkeypatch, backend)

    with pytest.raises(SystemExit):
        agent._close(_close_args(dispatch_id=99))

    err = capsys.readouterr().err
    assert "99" in err and "vigil assess agent list" in err
    assert backend.writes() == []


def test_the_client_reads_and_writes_a_slash_id_without_splicing_it_into_a_path():
    backend = _Backend([_row()], [_handoff()])

    assert backend.get_dispatch(SLASH_ID)["id"] == 7
    assert backend.get_handoff(SLASH_ID)["handoff_version"] == 2
    assert backend.update_dispatch(SLASH_ID, {"status": "failed"})["status"] == "failed"
    with pytest.raises(AssessError) as refused:
        backend.update_handoff(SLASH_ID, {"handoff_status": "ready"})
    assert "--dispatch-id 7" in str(refused.value)
    assert _raw_id_paths(backend) == []
    assert backend.get_dispatch("acme/absent") is None
    assert backend.get_handoff("acme/absent") is None


def test_reconcile_stale_closes_a_slash_id_and_names_the_by_id_form_for_a_checkpoint(monkeypatch, capsys):
    backend = _Backend(
        [_row(), _row("acme/hunt-2", 9)],
        [_handoff(closed_dispatch_status="completed"), _handoff("acme/hunt-2", status="checkpointed")],
    )
    _use(monkeypatch, backend)
    monkeypatch.setattr(backend, "list_decisions", lambda **_filters: [], raising=False)

    agent._reconcile_stale(SimpleNamespace(max_age_hours=0.0, dry_run=False))

    import json
    rows = {row["agent_id"]: row for row in json.loads(capsys.readouterr().out)}
    assert rows[SLASH_ID]["closed"] is True
    skip = rows["acme/hunt-2"]["skip_reason"]
    assert "agent close --dispatch-id 9 --status" in skip
    assert "agent close acme/hunt-2" not in skip


def test_agent_list_names_the_by_id_close_for_an_idle_slash_id(monkeypatch):
    backend = _Backend([_row()])
    monkeypatch.setattr(backend, "get", _idle_reads(backend.get), raising=False)

    [line] = dispatch_agent._no_activity_advisories(backend, [_row()])

    assert "vigil assess agent close --dispatch-id 7 --status failed" in line
    assert f"agent close {SLASH_ID}" not in line


def _idle_reads(listing):
    def get(endpoint: str):
        if endpoint.startswith("command-runs?"):
            return []
        if endpoint.startswith("code/analysis-queue?"):
            return {"total": 0}
        return listing(endpoint)
    return get


def test_resume_brief_names_the_by_id_close_for_a_slash_id():
    from assess.commands import resume_brief

    out = resume_brief._render_markdown({
        "engagement": {"key": "eng"},
        "dispatches": {
            "closable_handoffs": [{"agent_id": SLASH_ID, "dispatch_id": 7,
                                   "agent_role": "code-vuln-hunter", "handoff_status": "ready"}],
            "no_activity_dispatches": [{"agent_id": "acme/idle-1", "dispatch_id": 8,
                                        "agent_role": "recon-specialist", "age_minutes": 42}],
            "no_activity_grace_minutes": 15,
        },
    })

    assert "action=`vigil assess agent close --dispatch-id 7`" in out
    assert "`vigil assess agent close --dispatch-id 8 --status failed" in out
    assert f"agent close {SLASH_ID}" not in out and "agent close acme/idle-1" not in out


def test_continuing_a_slash_id_names_a_fresh_start_not_a_missing_dispatch(monkeypatch, capsys):
    backend = _Backend([_row(status="failed")])
    monkeypatch.setattr(agent.dispatch, "_client_for",
                        lambda _args: (backend, SimpleNamespace(engagement_dir="/nonexistent")))

    with pytest.raises(SystemExit):
        agent._continue(SimpleNamespace(extra=[SLASH_ID], agent_id="acme-hunt-2", task="Continue"))

    err = capsys.readouterr().err
    assert "dispatch not found" not in err
    assert "vigil assess agent start" in err
    assert _raw_id_paths(backend) == []
