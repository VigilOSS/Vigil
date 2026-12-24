"""A blocked handoff naming a tool that ran says so, without refusing the handoff.

"Blocked" means a tool never executed. A handoff that is `blocked`, or carries a
`blocker`-severity runtime issue, about a tool this dispatch's audited command
runs show executing is a slow, dry or failing tool, not a blocked one. `agent
handoff` counts those runs by `tool_bin` for the dispatch and names them; it is
advisory and never refuses the write.
"""
from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from assess.commands.dispatch import agent as dispatch_agent


@pytest.fixture
def wire(monkeypatch, tmp_path):
    state = {"runs": {}, "queries": [], "error": None, "writes": []}

    class _FakeClient:
        def close(self):
            pass

        def record_handoff(self, payload, *, upsert=False):
            state["writes"].append(payload)
            return {"id": 1, "agent_id": payload["agent_id"], "summary": payload.get("summary"),
                    "handoff_status": payload.get("handoff_status"), "handoff_version": 1}

        def get(self, endpoint):
            state["queries"].append(endpoint)
            if state["error"] is not None:
                raise state["error"]
            query = parse_qs(urlsplit(endpoint).query)
            assert urlsplit(endpoint).path == "command-runs"
            assert query["agent_name"] == ["acme-recon-1"]
            key = query["tool_bin"][0] + (f"+{query['technique'][0]}" if "technique" in query else "")
            return [{"id": run_id} for run_id in state["runs"].get(key, [])]

    monkeypatch.setattr(dispatch_agent, "AssessmentClient", lambda *a, **k: _FakeClient())
    monkeypatch.setattr(dispatch_agent, "load_config", lambda *a, **k: SimpleNamespace(
        base_url="http://backend.invalid", engagement_key="key", engagement_dir=str(tmp_path)))
    return state


def _handoff(tmp_path, **fields):
    payload = {"agent_id": "acme-recon-1", "summary": "Brute pass stopped early.", **fields}
    path = tmp_path / "handoff.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return SimpleNamespace(from_json=str(path), engagement_dir=str(tmp_path), agent_id="acme-recon-1")


def test_a_blocked_handoff_about_a_tool_that_ran_names_its_runs(wire, tmp_path, capsys):
    wire["runs"] = {"puredns": [41, 44]}
    dispatch_agent._record_handoff(_handoff(
        tmp_path, handoff_status="blocked",
        runtime_issues=[{"kind": "tool_failed", "tool_or_target": "puredns",
                         "detail": "resolver list empty", "severity": "warning"}],
    ))

    err = capsys.readouterr().err
    assert len(wire["writes"]) == 1
    [note] = [line for line in err.splitlines() if "puredns" in line]
    assert "2 command run(s)" in note and "41" in note and "44" in note
    assert "not blocked" in note


def test_a_blocker_issue_on_a_checkpoint_is_checked_too(wire, tmp_path, capsys):
    wire["runs"] = {"ffuf": [7]}
    dispatch_agent._record_handoff(_handoff(
        tmp_path, handoff_status="checkpointed",
        runtime_issues=[{"kind": "tool_failed", "tool_or_target": "ffuf", "severity": "blocker"}],
    ))

    assert "ffuf" in capsys.readouterr().err


def test_a_tool_with_no_runs_draws_nothing(wire, tmp_path, capsys):
    dispatch_agent._record_handoff(_handoff(
        tmp_path, handoff_status="blocked",
        runtime_issues=[{"kind": "egress_blocked", "tool_or_target": "passive-dns provider",
                         "severity": "blocker"}],
    ))

    assert "command run(s)" not in capsys.readouterr().err
    assert len(wire["writes"]) == 1


def test_a_ready_handoff_is_not_checked(wire, tmp_path):
    dispatch_agent._record_handoff(_handoff(
        tmp_path, handoff_status="ready",
        runtime_issues=[{"kind": "tool_failed", "tool_or_target": "puredns", "severity": "warning"}],
    ))

    assert wire["queries"] == []


def test_an_unreadable_run_listing_never_fails_the_handoff(wire, tmp_path, capsys):
    wire["error"] = RuntimeError("listing down")
    dispatch_agent._record_handoff(_handoff(
        tmp_path, handoff_status="blocked",
        runtime_issues=[{"kind": "tool_failed", "tool_or_target": "puredns", "severity": "blocker"}],
    ))

    assert len(wire["writes"]) == 1
    assert "listing down" in capsys.readouterr().err


@pytest.mark.parametrize("claimed", ["afl-fuzz", "libFuzzer", "/usr/local/bin/afl-fuzz"])
def test_a_blocked_fuzz_engine_names_the_dispatchs_fuzz_driver_runs(wire, tmp_path, capsys, claimed):
    """`vigil assess fuzz` runs every engine through the shipped driver, recorded
    as tool_bin python3 under technique FUZZ, so an engine claim reads those runs."""
    wire["runs"] = {"python3+FUZZ": [301, 302, 305]}
    dispatch_agent._record_handoff(_handoff(
        tmp_path, handoff_status="blocked",
        runtime_issues=[{"kind": "tool_failed", "tool_or_target": claimed, "severity": "blocker"}],
    ))

    [note] = [line for line in capsys.readouterr().err.splitlines() if "command run(s)" in line]
    assert "3 command run(s)" in note and "301" in note
    assert "--tool-bin python3 --technique FUZZ" in note
