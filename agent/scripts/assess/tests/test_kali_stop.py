"""`vigil assess kali stop <run>` stops one synchronous kali run and nothing else.

It signals the process tree under the run's own recorded in-container PID
(TERM, then KILL after a grace), refuses a run that is not running or that a
different verb owns, and leaves a stop marker so the run's recorder writes
`killed` instead of the signal's exit status.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from assess.commands import kali_stop
from assess.lib import kali
from assess.lib.client import AssessError


class _Client:
    def __init__(self, rows: dict[int, dict], jobs: list[dict] | None = None, page: list[dict] | None = None):
        self.rows = rows
        self.jobs = jobs or []
        self.page = page or []
        self.gets: list[str] = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, endpoint: str):
        self.gets.append(endpoint)
        if endpoint.startswith("command-runs/page"):
            return {"items": [dict(item) for item in self.page]}
        if endpoint.startswith("command-runs/"):
            return dict(self.rows[int(endpoint.rsplit("/", 1)[1])])
        if endpoint.startswith("jobs"):
            return [dict(job) for job in self.jobs]
        raise AssertionError(endpoint)


def _row(tmp_path: Path, **over) -> dict:
    spill = tmp_path / "scans" / "kali" / "abc123.out"
    spill.parent.mkdir(parents=True, exist_ok=True)
    spill.write_text("partial\n", encoding="utf-8")
    row = {
        "id": 41,
        "run_uuid": "abc123",
        "status": "running",
        "route": "kali",
        "stdout_path": str(spill),
    }
    row.update(over)
    return row


@pytest.fixture()
def runtime(monkeypatch, tmp_path):
    """Stub the container: a recorded pid and its process tree, each process
    dying on the signals it does not ignore."""
    state = {"pid": 4242, "signals": [], "dies_on": {"TERM"}, "child_dies_on": None,
             "alive": {4242, 4243}}

    def read_pid(container, run_uuid):
        assert container == "vigil"
        return state["pid"] if run_uuid == "abc123" else None

    def deliver(pid, name):
        dies_on = state["dies_on"] if pid == 4242 else (state["child_dies_on"] or state["dies_on"])
        if name in dies_on:
            state["alive"].discard(pid)

    def signal_tree(container, pid, name):
        state["signals"].append((pid, name))
        # A dead root has no children left to find: they were reparented.
        tree = [pid, 4243] if pid in state["alive"] else []
        for member in tree:
            deliver(member, name)
        return None

    def signal_pids(container, pids, name):
        state["signals"].append((tuple(pids), name))
        for member in pids:
            if member in state["alive"]:
                deliver(member, name)
        return None

    monkeypatch.setattr(kali_stop, "_read_container_pid", read_pid)
    monkeypatch.setattr(kali_stop, "_signal_tree_in_container", signal_tree)
    monkeypatch.setattr(kali_stop, "_signal_pids_in_container", signal_pids)
    monkeypatch.setattr(
        kali_stop, "_container_tree_pids",
        lambda c, p: [member for member in (4243, p) if p in state["alive"]] or None,
    )
    monkeypatch.setattr(
        kali_stop, "_container_pids_alive", lambda c, pids: bool(state["alive"] & set(pids))
    )
    monkeypatch.setattr(kali_stop, "_check_container_running", lambda c: None)
    monkeypatch.setattr(kali_stop, "_STOP_GRACE_SECONDS", 0.01)
    monkeypatch.setattr(kali_stop, "_KILL_GRACE_SECONDS", 0.01)
    monkeypatch.setattr(
        kali_stop,
        "load_config",
        lambda _d: SimpleNamespace(base_url="http://x", engagement_key="e", engagement_dir=str(tmp_path)),
    )
    return state


def _run(monkeypatch, client, run: str):
    monkeypatch.setattr(kali_stop, "AssessmentClient", lambda *a, **k: client)
    kali_stop.run(SimpleNamespace(run=run, engagement_dir=None, container_name="vigil"))


def test_stop_terms_the_runs_tree_and_marks_it_for_its_recorder(monkeypatch, tmp_path, runtime, capsys):
    row = _row(tmp_path)
    _run(monkeypatch, _Client({41: row}), "41")

    assert runtime["signals"] == [(4242, "TERM")]
    out = json.loads(capsys.readouterr().out)
    assert out["command_run_id"] == 41 and out["signals"] == ["TERM"] and out["stopped"] is True
    assert kali.run_stop_marker(Path(row["stdout_path"])).is_file()


def test_stop_escalates_to_kill_when_term_is_ignored(monkeypatch, tmp_path, runtime, capsys):
    runtime["dies_on"] = {"KILL"}
    _run(monkeypatch, _Client({41: _row(tmp_path)}), "41")

    assert [name for _pid, name in runtime["signals"]] == ["TERM", "KILL"]
    assert json.loads(capsys.readouterr().out)["signals"] == ["TERM", "KILL"]


def test_stop_kills_a_child_that_outlives_its_terminated_root(monkeypatch, tmp_path, runtime, capsys):
    # The root exits on TERM; its child ignores TERM and is reparented, so it is
    # out of reach of a walk from the root and is killed by its recorded pid.
    runtime["child_dies_on"] = {"KILL"}
    _run(monkeypatch, _Client({41: _row(tmp_path)}), "41")

    assert runtime["alive"] == set()
    assert runtime["signals"][-1] == ((4243, 4242), "KILL")
    assert json.loads(capsys.readouterr().out)["signals"] == ["TERM", "KILL"]


def test_stop_resolves_a_run_uuid(monkeypatch, tmp_path, runtime, capsys):
    client = _Client({41: _row(tmp_path)}, page=[{"id": 41, "run_uuid": "abc123"}])
    _run(monkeypatch, client, "abc123")

    assert runtime["signals"] == [(4242, "TERM")]
    assert json.loads(capsys.readouterr().out)["run_uuid"] == "abc123"


@pytest.mark.parametrize("status", ["completed", "failed", "timed_out", "killed", "lost"])
def test_stop_refuses_a_run_that_is_not_running(monkeypatch, tmp_path, runtime, status):
    with pytest.raises(AssessError, match=status):
        _run(monkeypatch, _Client({41: _row(tmp_path, status=status)}), "41")
    assert runtime["signals"] == []


def test_stop_points_a_job_run_at_job_stop(monkeypatch, tmp_path, runtime):
    client = _Client({41: _row(tmp_path)}, jobs=[{"id": 9, "parent_command_run_id": 41}])
    with pytest.raises(AssessError, match="kali job stop 9"):
        _run(monkeypatch, client, "41")
    assert runtime["signals"] == []


def test_stop_refuses_a_host_exec_run(monkeypatch, tmp_path, runtime):
    with pytest.raises(AssessError, match="host-exec"):
        _run(monkeypatch, _Client({41: _row(tmp_path, route="host_exec")}), "41")
    assert runtime["signals"] == []


def test_stop_without_a_pid_file_signals_nothing_and_says_why(monkeypatch, tmp_path, runtime):
    runtime["pid"] = None
    with pytest.raises(AssessError, match="/tmp/vigil-pid-abc123.pid"):
        _run(monkeypatch, _Client({41: _row(tmp_path)}), "41")
    assert runtime["signals"] == []


def test_stop_reports_a_run_that_survives_both_signals(monkeypatch, tmp_path, runtime):
    runtime["dies_on"] = set()
    with pytest.raises(AssessError, match="still running"):
        _run(monkeypatch, _Client({41: _row(tmp_path)}), "41")
