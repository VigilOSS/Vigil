"""A finished run's terminal outcome survives a backend that answers 503.

The finalize PATCH is idempotent (a repeat returns the canonical row through
409 and is checked against ``run_uuid``), so a transient 503 or a lost
connection is retried with bounded backoff. When every attempt fails, the true
outcome is written beside the run's output so ``kali sweep-orphans`` can replay
it as the row's terminal status, instead of the row reading ``running`` and
later ``lost`` with its return code gone.
"""
from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_client import StubClient

from assess.commands import kali_sweep_orphans as kso
from assess.lib import kali_audit
from assess.lib.client import AssessError, AssessTransportError


def _finalize_kwargs(**overrides) -> dict:
    kwargs: dict = {
        "run_id": 7,
        "run_uuid": "run-expected",
        "status": "completed",
        "return_code": 0,
        "ended_at_iso": "2026-08-25T09:00:05Z",
        "duration_ms": 5000,
        "stdout_preview": "HTTP/1.1 200 OK",
        "stderr_preview": "",
        "timed_out": False,
        "partial_results": False,
        "peak_rss_bytes": None,
        "cpu_user_seconds": None,
        "cpu_system_seconds": None,
    }
    kwargs.update(overrides)
    return kwargs


class _FlakyClient:
    """Fails the first ``failures`` PATCHes with ``error``, then answers."""

    def __init__(self, failures: int, error: Exception) -> None:
        self.failures = failures
        self.error = error
        self.patches: list[tuple[str, dict]] = []

    def patch(self, endpoint: str, payload: dict, accept_409: bool = False) -> dict:
        self.patches.append((endpoint, payload))
        if len(self.patches) <= self.failures:
            raise self.error
        return {"id": 7, "run_uuid": "run-expected", **payload}


@pytest.fixture
def no_sleep(monkeypatch):
    slept: list[float] = []
    monkeypatch.setattr(kali_audit.time, "sleep", slept.append)
    return slept


@pytest.mark.parametrize(
    "error",
    [
        AssessError("HTTP 503:\nbackend busy"),
        AssessTransportError("Failed after 1 attempts: reset", request_sent=True),
    ],
)
def test_finalize_retries_a_transient_failure_until_the_backend_answers(
    no_sleep, error
) -> None:
    client = _FlakyClient(failures=2, error=error)

    row = kali_audit._patch_finalize(client, **_finalize_kwargs())

    assert row["status"] == "completed"
    assert len(client.patches) == 3
    # Every attempt sends the same terminal payload.
    assert client.patches[0][1] == client.patches[2][1]
    assert len(no_sleep) == 2


def test_finalize_does_not_retry_a_validation_refusal(no_sleep) -> None:
    client = _FlakyClient(failures=5, error=AssessError("HTTP 422 validation error:\nbad"))

    with pytest.raises(kali_audit.FinalizeUndelivered) as exc:
        kali_audit._patch_finalize(client, **_finalize_kwargs())

    assert len(client.patches) == 1
    assert no_sleep == []
    assert exc.value.payload["return_code"] == 0


def test_finalize_gives_up_after_bounded_attempts_and_carries_the_outcome(
    no_sleep,
) -> None:
    client = _FlakyClient(failures=99, error=AssessError("HTTP 503:\nbackend busy"))

    with pytest.raises(kali_audit.FinalizeUndelivered) as exc:
        kali_audit._patch_finalize(client, **_finalize_kwargs(return_code=3, status="failed"))

    assert len(client.patches) == len(kali_audit.FINALIZE_RETRY_DELAYS_SECONDS) + 1
    assert exc.value.attempts == len(client.patches)
    assert exc.value.payload["status"] == "failed"
    assert exc.value.payload["return_code"] == 3


def test_undelivered_outcome_record_round_trips(tmp_path) -> None:
    payload = {"status": "failed", "return_code": 3, "ended_at": "2026-08-25T09:00:05Z"}

    path = kali_audit.write_undelivered_finalize(
        tmp_path, run_id=7, run_uuid="run-expected", payload=payload, error="HTTP 503"
    )

    assert path == tmp_path / "scans" / "kali" / "run-expected.finalize.json"
    record = kali_audit.read_undelivered_finalize(tmp_path, "run-expected")
    assert record == {"run_id": 7, "run_uuid": "run-expected", "payload": payload}
    assert kali_audit.read_undelivered_finalize(tmp_path, "other-run") is None


# --- sweep-orphans ----------------------------------------------------------


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        base_url="http://127.0.0.1:18000",
        engagement_key=tmp_path.name,
        engagement_dir=str(tmp_path),
    )


class _SweepClient(StubClient):
    def __init__(self, rows):
        self._rows = rows
        self.patches: list[tuple[str, dict]] = []

    def get(self, endpoint):
        return self._rows if "offset=0" in endpoint else []

    def patch(self, endpoint, payload, *, accept_409: bool = False):
        self.patches.append((endpoint, payload))
        row = next(r for r in self._rows if endpoint == f"command-runs/{r['id']}")
        return {"id": row["id"], "run_uuid": row["run_uuid"], "status": payload["status"]}


def _running_row(tmp_path: Path, *, row_id=1, run_uuid="a1b2c3", age_seconds=30):
    kali_dir = tmp_path / "scans" / "kali"
    kali_dir.mkdir(parents=True, exist_ok=True)
    (kali_dir / f"{run_uuid}.out").write_bytes(b"HTTP/1.1 200 OK\n")
    (kali_dir / f"{run_uuid}.err").write_bytes(b"")
    started = (
        _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(seconds=age_seconds)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "id": row_id,
        "status": "running",
        "started_at": started,
        "run_uuid": run_uuid,
        "stdout_path": str(kali_dir / f"{run_uuid}.out"),
        "stderr_path": str(kali_dir / f"{run_uuid}.err"),
    }


def _sweep(monkeypatch, tmp_path, rows, *, pid=None, alive=False, dry_run=False):
    fake = _SweepClient(rows)
    monkeypatch.setattr(kso, "load_config", lambda _flag: _cfg(tmp_path))
    monkeypatch.setattr(kso, "AssessmentClient", lambda *a, **k: fake)
    monkeypatch.setattr(
        kso,
        "_read_container_pid_result",
        lambda *a, **k: kso._PidReadResult(pid, "ok" if pid else "pid-file-missing"),
    )
    monkeypatch.setattr(kso, "_pid_alive_in_container", lambda *a, **k: alive)
    kso.run(
        SimpleNamespace(
            scope="command-runs",
            engagement_dir=str(tmp_path),
            max_age_seconds=3600,
            container_name="vigil",
            dry_run=dry_run,
        )
    )
    return fake


def _summary(capsys) -> tuple[dict, str, str]:
    captured = capsys.readouterr()
    summary = json.loads(captured.out.strip().splitlines()[-1])["summary"]
    return summary, captured.out, captured.err


def test_sweep_counts_a_young_running_row_and_names_the_flag(monkeypatch, tmp_path, capsys):
    rows = [_running_row(tmp_path)]

    fake = _sweep(monkeypatch, tmp_path, rows, pid=4242, alive=True)

    summary, _out, err = _summary(capsys)
    assert fake.patches == []
    assert summary["skipped_young"] == 1
    assert "--max-age-seconds" in err


def test_sweep_reports_a_young_row_whose_process_is_gone(monkeypatch, tmp_path, capsys):
    rows = [_running_row(tmp_path)]

    fake = _sweep(monkeypatch, tmp_path, rows, pid=4242, alive=False)

    summary, out, _err = _summary(capsys)
    # Reported, not finalized: a young row is left for the caller to decide.
    assert fake.patches == []
    assert summary["skipped_young"] == 1
    assert summary["young_finalizable"] == 1
    assert "finalizable id=1" in out


def test_sweep_replays_an_undelivered_finalize_regardless_of_age(
    monkeypatch, tmp_path, capsys
):
    rows = [_running_row(tmp_path, run_uuid="a1b2c3")]
    recorded = {"status": "failed", "return_code": 3, "ended_at": "2026-08-25T09:00:05Z"}
    kali_audit.write_undelivered_finalize(
        tmp_path, run_id=1, run_uuid="a1b2c3", payload=recorded, error="HTTP 503"
    )

    fake = _sweep(monkeypatch, tmp_path, rows, pid=4242, alive=False)

    summary, out, _err = _summary(capsys)
    assert fake.patches == [("command-runs/1", recorded)]
    assert summary["replayed_finalize"] == 1
    assert summary["skipped_young"] == 0
    assert "replayed id=1 new_status=failed return_code=3" in out
    assert kali_audit.read_undelivered_finalize(tmp_path, "a1b2c3") is None


def test_sweep_ignores_a_record_bound_to_another_row(monkeypatch, tmp_path, capsys):
    rows = [_running_row(tmp_path, row_id=1, run_uuid="a1b2c3")]
    kali_audit.write_undelivered_finalize(
        tmp_path, run_id=99, run_uuid="a1b2c3", payload={"status": "completed"}, error="x"
    )

    fake = _sweep(monkeypatch, tmp_path, rows, pid=4242, alive=True)

    summary, _out, _err = _summary(capsys)
    assert fake.patches == []
    assert summary["replayed_finalize"] == 0


def test_finalize_marks_a_refusal_as_not_transient(no_sleep) -> None:
    refused = _FlakyClient(failures=5, error=AssessError("HTTP 422 validation error:\nbad"))
    with pytest.raises(kali_audit.FinalizeUndelivered) as exc:
        kali_audit._patch_finalize(refused, **_finalize_kwargs())
    assert exc.value.transient is False

    busy = _FlakyClient(failures=99, error=AssessError("HTTP 503:\nbackend busy"))
    with pytest.raises(kali_audit.FinalizeUndelivered) as exc:
        kali_audit._patch_finalize(busy, **_finalize_kwargs())
    assert exc.value.transient is True


class _RefusingSweepClient(_SweepClient):
    """Refuses every PATCH whose status is in ``refuse`` with ``error``."""

    def __init__(self, rows, *, refuse: set[str], error: Exception):
        super().__init__(rows)
        self.refuse = refuse
        self.error = error

    def patch(self, endpoint, payload, *, accept_409: bool = False):
        if payload["status"] in self.refuse:
            self.patches.append((endpoint, payload))
            raise self.error
        return super().patch(endpoint, payload, accept_409=accept_409)


def _sweep_with(monkeypatch, tmp_path, fake, *, pid_files=None, alive=False, max_age=3600):
    """Run the command-runs sweep; ``pid_files`` maps a container pid file to a pid."""
    probed: list[str] = []

    def _cat(_container, pid_file):
        probed.append(pid_file)
        pid = (pid_files or {}).get(pid_file)
        return (pid, "ok") if pid else (None, "pid-file-missing")

    monkeypatch.setattr(kso, "load_config", lambda _flag: _cfg(tmp_path))
    monkeypatch.setattr(kso, "AssessmentClient", lambda *a, **k: fake)
    monkeypatch.setattr(kso, "_cat_container_pid_file", _cat)
    monkeypatch.setattr(kso, "_pid_alive_in_container", lambda *a, **k: alive)
    kso.run(
        SimpleNamespace(
            scope="command-runs",
            engagement_dir=str(tmp_path),
            max_age_seconds=max_age,
            container_name="vigil",
            dry_run=False,
        )
    )
    return probed


def test_a_refused_replay_finalizes_the_row_lost_and_names_the_refusal(
    monkeypatch, tmp_path, capsys
):
    rows = [_running_row(tmp_path, run_uuid="a1b2c3")]
    recorded = {"status": "completed", "return_code": 0, "ended_at": "2026-08-25T09:00:05Z"}
    kali_audit.write_undelivered_finalize(
        tmp_path, run_id=1, run_uuid="a1b2c3", payload=recorded,
        error="HTTP 422 validation error",
    )
    fake = _RefusingSweepClient(
        rows, refuse={"completed"}, error=AssessError("HTTP 422 validation error:\nbad field")
    )

    _sweep_with(monkeypatch, tmp_path, fake)

    summary, out, err = _summary(capsys)
    assert [payload["status"] for _endpoint, payload in fake.patches] == ["completed", "lost"]
    lost = fake.patches[1][1]
    # The refusal and the outcome the run saved are on the row itself.
    assert "HTTP 422" in lost["stderr_preview"]
    assert "status=completed return_code=0" in lost["stderr_preview"]
    assert summary["finalized"] == 1
    assert summary["skipped_unverifiable"] == 0
    assert "new_status=lost" in out and "finalize-refused" in out
    assert "HTTP 422" in err
    assert kali_audit.read_undelivered_finalize(tmp_path, "a1b2c3") is None


def test_a_transient_replay_failure_keeps_the_record_for_the_next_sweep(
    monkeypatch, tmp_path, capsys
):
    rows = [_running_row(tmp_path, run_uuid="a1b2c3")]
    recorded = {"status": "completed", "return_code": 0, "ended_at": "2026-08-25T09:00:05Z"}
    kali_audit.write_undelivered_finalize(
        tmp_path, run_id=1, run_uuid="a1b2c3", payload=recorded, error="HTTP 503"
    )
    fake = _RefusingSweepClient(
        rows, refuse={"completed"}, error=AssessError("HTTP 503:\nbackend busy")
    )

    _sweep_with(monkeypatch, tmp_path, fake)

    summary, _out, _err = _summary(capsys)
    assert [payload["status"] for _endpoint, payload in fake.patches] == ["completed"]
    assert summary["skipped_unverifiable"] == 1
    assert kali_audit.read_undelivered_finalize(tmp_path, "a1b2c3") is not None


def test_a_record_for_an_already_terminal_row_is_discarded_and_named(
    monkeypatch, tmp_path, capsys
):
    row = _running_row(tmp_path, run_uuid="a1b2c3")
    row["status"] = "completed"
    kali_audit.write_undelivered_finalize(
        tmp_path, run_id=1, run_uuid="a1b2c3",
        payload={"status": "completed", "return_code": 0}, error="transport reset",
    )
    fake = _SweepClient([row])

    _sweep_with(monkeypatch, tmp_path, fake)

    summary, _out, err = _summary(capsys)
    assert fake.patches == []
    assert summary["stale_finalize_records"] == 1
    assert "a1b2c3.finalize.json" in err and "status=completed" in err
    assert kali_audit.read_undelivered_finalize(tmp_path, "a1b2c3") is None


def _job_parent_row(tmp_path: Path, *, row_id=5, job_uuid="feedface01", age_seconds=30):
    jobs_dir = tmp_path / "scans" / "kali" / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    (jobs_dir / f"{job_uuid}.out").write_bytes(b"")
    (jobs_dir / f"{job_uuid}.err").write_bytes(b"")
    started = (
        _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(seconds=age_seconds)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "id": row_id,
        "status": "running",
        "started_at": started,
        "run_uuid": job_uuid,
        "stdout_path": str(jobs_dir / f"{job_uuid}.out"),
        "stderr_path": str(jobs_dir / f"{job_uuid}.err"),
    }


@pytest.mark.parametrize("age_seconds", [30, 7200], ids=["young", "aged"])
def test_a_live_kali_job_row_is_probed_through_the_job_pid_file(
    monkeypatch, tmp_path, capsys, age_seconds
):
    rows = [_job_parent_row(tmp_path, age_seconds=age_seconds)]
    fake = _SweepClient(rows)

    probed = _sweep_with(
        monkeypatch, tmp_path, fake,
        pid_files={"/tmp/vigil-jobs/feedface01.pid": 4242}, alive=True,
    )

    summary, out, err = _summary(capsys)
    assert probed == ["/tmp/vigil-jobs/feedface01.pid"]
    assert fake.patches == []
    assert "unverifiable id=" not in out
    assert summary["young_unverifiable"] == 0
    assert "--max-age-seconds 0" not in err


def test_the_young_row_note_never_suggests_reconciling_a_row_with_no_pid_file(
    monkeypatch, tmp_path, capsys
):
    # One run just started and has not written its pid file yet; another's
    # process is gone. Reconciling now would finalize the first one lost.
    rows = [
        _running_row(tmp_path, row_id=1, run_uuid="starting01", age_seconds=2),
        _running_row(tmp_path, row_id=2, run_uuid="deadrun001", age_seconds=600),
    ]
    fake = _SweepClient(rows)

    _sweep_with(
        monkeypatch, tmp_path, fake,
        pid_files={"/tmp/vigil-pid-deadrun001.pid": 4242}, alive=False,
    )

    summary, _out, err = _summary(capsys)
    assert fake.patches == []
    assert summary["young_finalizable"] == 1
    assert summary["young_unverifiable"] == 1
    assert "--max-age-seconds 0" not in err
    assert "sweep-orphans --max-age-seconds" not in err


def test_the_young_row_note_names_a_threshold_that_reaches_only_dead_rows(
    monkeypatch, tmp_path, capsys
):
    rows = [
        _running_row(tmp_path, row_id=1, run_uuid="liverun001", age_seconds=90),
        _running_row(tmp_path, row_id=2, run_uuid="deadrun001", age_seconds=600),
    ]
    fake = _SweepClient(rows)
    pid_files = {
        "/tmp/vigil-pid-liverun001.pid": 1111,
        "/tmp/vigil-pid-deadrun001.pid": 2222,
    }
    monkeypatch.setattr(kso, "_pid_alive_in_container", lambda _c, pid: pid == 1111)

    def _cat(_container, pid_file):
        pid = pid_files.get(pid_file)
        return (pid, "ok") if pid else (None, "pid-file-missing")

    monkeypatch.setattr(kso, "load_config", lambda _flag: _cfg(tmp_path))
    monkeypatch.setattr(kso, "AssessmentClient", lambda *a, **k: fake)
    monkeypatch.setattr(kso, "_cat_container_pid_file", _cat)
    kso.run(
        SimpleNamespace(
            scope="command-runs", engagement_dir=str(tmp_path), max_age_seconds=3600,
            container_name="vigil", dry_run=False,
        )
    )

    summary, _out, err = _summary(capsys)
    assert summary["young_finalizable"] == 1
    threshold = int(err.split("sweep-orphans --max-age-seconds ", 1)[1].split("`", 1)[0])
    # It reaches the dead row; the live one is probed again and left running.
    assert 60 <= threshold <= 600


def test_an_aged_job_row_whose_job_published_its_exit_code_is_not_marked_lost(
    monkeypatch, tmp_path, capsys
):
    row = _job_parent_row(tmp_path, age_seconds=7200)
    (tmp_path / "scans" / "kali" / "jobs" / "feedface01.exit").write_text("3")
    fake = _SweepClient([row])

    _sweep_with(
        monkeypatch, tmp_path, fake,
        pid_files={"/tmp/vigil-jobs/feedface01.pid": 4242}, alive=False,
    )

    _summary_, out, _err = _summary(capsys)
    assert fake.patches == []
    assert "reason=job-exit-marker" in out and "kali job list" in out


def test_a_policy_refusal_audit_does_not_wait_through_the_finalize_retries(
    monkeypatch, tmp_path, capsys
) -> None:
    """The refusal is already decided; a down backend must not hold it ~15 s."""
    from assess.lib import kali

    sent: list[dict] = []

    class _Client:
        def __init__(self, *_a, **_k) -> None:
            pass

        def close(self) -> None:
            pass

    def _undelivered(_client, **kwargs):
        sent.append(kwargs)
        raise kali_audit.FinalizeUndelivered(
            "HTTP 503:\nbusy",
            payload={"status": kwargs["status"], "return_code": None},
            attempts=1,
            transient=True,
        )

    monkeypatch.setattr(kali, "AssessmentClient", _Client)
    monkeypatch.setattr(kali, "_post_pre_exec_row", lambda *_a, **_k: {"id": 7})
    monkeypatch.setattr(kali, "_patch_finalize", _undelivered)

    kali._audit_execution_policy_refusal(
        cfg=SimpleNamespace(base_url="http://127.0.0.1:18000"),
        eng_key=tmp_path.name, eng_dir=tmp_path, cmd=["curl", "https://acme.example/"],
        tool_name="curl", technique="RECON", intent="probe", probe_kind="fingerprint",
        phase="recon", destructive=False, agent_name="operator", timeout=60,
        run_uuid="policy0001", stdout_path=tmp_path / "o", stderr_path=tmp_path / "e",
        started_at_iso="2026-08-25T09:00:00Z", scope_version="", auth_context="anonymous",
        reason="tool denied by policy",
    )

    assert sent[0]["retry_delays"] == ()
    # The refused outcome is kept for sweep-orphans rather than left to read lost.
    record = kali_audit.read_undelivered_finalize(tmp_path, "policy0001")
    assert record is not None and record["payload"]["status"] == "failed"
