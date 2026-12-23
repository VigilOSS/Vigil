"""A recon run that fails never leaves its digest or job row reading ``running``.

Every stage failure (a raised error, or an exit with only a code) is recorded
on the stage with its message, the pipeline digest reaches a terminal state,
a detached child finalizes its job row and publishes its exit marker, and
``recon-status`` shows the error. A digest still reading ``running`` while its
job has already ended is reported as such instead of as live progress.
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_client import StubClient

from assess.commands import dns_discovery, recon, recon_status, web_discovery
from assess.lib import kali_jobs
from assess.lib.client import AssessError


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        base_url="http://127.0.0.1:18000", engagement_key="eng", engagement_dir=str(tmp_path)
    )


def _args(tmp_path: Path, **over) -> SimpleNamespace:
    base = dict(
        apexes=["acme.example"], engagement_dir=str(tmp_path), brute=True,
        runtime="host", no_crawl=False, no_gau=True, no_js_mining=True,
        resume=False, stage_timeout=1800, background=False, foreground=True, job_id=7,
    )
    base.update(over)
    return SimpleNamespace(**base)


class _JobClient(StubClient):
    def __init__(self, patches: list):
        self.patches = patches

    def patch(self, endpoint, payload, *, accept_409: bool = False):
        self.patches.append((endpoint, payload))
        return {"id": 7, **payload}


def _wire(monkeypatch, tmp_path) -> list:
    patches: list = []
    monkeypatch.setattr(recon, "load_config", lambda d: _cfg(tmp_path))
    monkeypatch.setattr(recon, "_enforce_host_routing", lambda *a, **k: None)
    monkeypatch.setattr(recon, "AssessmentClient", lambda *a, **k: _JobClient(patches))
    monkeypatch.setattr(recon.host_processes, "unregister_process", lambda *a, **k: None)
    monkeypatch.setattr(recon_status, "load_config", lambda d: _cfg(tmp_path))
    return patches


def _status(tmp_path: Path) -> dict:
    return json.loads(recon.status_path(_cfg(tmp_path)).read_text(encoding="utf-8"))


def _marker(tmp_path: Path) -> str:
    return recon._job_log_path(_cfg(tmp_path), 7).with_suffix(".exit").read_text()


def _recon_status(tmp_path: Path, *, as_json: bool, job_id=None):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        recon_status.run(SimpleNamespace(engagement_dir=str(tmp_path), job_id=job_id, as_json=as_json))
    return json.loads(out.getvalue()) if as_json else out.getvalue()


def test_a_stage_that_raises_fails_the_run_and_finalizes_the_job(monkeypatch, tmp_path):
    patches = _wire(monkeypatch, tmp_path)

    def dns_raises(ns):
        raise AssessError("host wordlist does not exist: /usr/share/wordlists/acme.txt")

    monkeypatch.setattr(dns_discovery, "run", dns_raises)

    with pytest.raises(SystemExit) as exc:
        recon.run(_args(tmp_path))
    assert exc.value.code == 1

    status = _status(tmp_path)
    assert status["overall_state"] == "failed"
    dns = status["stages"][0]
    assert dns["state"] == "failed"
    assert dns["exit_code"] == 1
    assert dns["errors"] == [
        "dns-discovery errored (AssessError: host wordlist does not exist: "
        "/usr/share/wordlists/acme.txt)"
    ]
    assert _marker(tmp_path) == "1"
    assert patches[-1][0] == "jobs/7"
    assert patches[-1][1]["status"] == "failed"
    assert patches[-1][1]["exit_code"] == 1

    digest = _recon_status(tmp_path, as_json=True)
    assert digest["overall_state"] == "failed"
    assert digest["error"] == "dns-discovery: " + dns["errors"][0]
    assert "host wordlist does not exist" in _recon_status(tmp_path, as_json=False)


def test_a_fatal_stage_exit_records_what_it_printed(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path)

    def dns_ok(args, cfg):
        path = Path(cfg.engagement_dir) / "scans" / "dns-discovery" / "resolved_hosts.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("www.acme.example\n", encoding="utf-8")
        return 0

    def web_exits(ns):
        print("web-discovery: httpx exited 3; rejected run-scoped output", file=sys.stderr)
        sys.exit(3)

    monkeypatch.setattr(web_discovery, "run", web_exits)
    monkeypatch.setattr(recon, "_STAGE_RUNNERS", {**recon._STAGE_RUNNERS, "dns": dns_ok})

    with pytest.raises(SystemExit) as exc:
        recon.run(_args(tmp_path, brute=False))
    assert exc.value.code == 3

    web = _status(tmp_path)["stages"][1]
    assert web["state"] == "failed"
    assert web["errors"] == [
        "web-discovery exited 3; last output: web-discovery: httpx exited 3; "
        "rejected run-scoped output"
    ]
    assert _marker(tmp_path) == "3"


def test_a_preflight_refusal_in_the_detached_child_finalizes_the_job(monkeypatch, tmp_path):
    patches = _wire(monkeypatch, tmp_path)

    def refuse(args, effective):
        raise AssessError("host routing is REQUIRED for httpx")

    monkeypatch.setattr(recon, "_enforce_host_routing", refuse)

    with pytest.raises(AssessError):
        recon.run(_args(tmp_path))

    status = _status(tmp_path)
    assert status["overall_state"] == "failed"
    assert status["error"] == "recon errored (AssessError: host routing is REQUIRED for httpx)"
    assert [s["state"] for s in status["stages"]] == ["pending", "pending"]
    assert _marker(tmp_path) == "1"
    assert patches[-1][1]["status"] == "failed"
    assert _recon_status(tmp_path, as_json=True)["error"] == status["error"]


def test_recon_status_reports_a_running_digest_whose_job_already_ended(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path)
    status = recon._init_status(
        _cfg(tmp_path), ["acme.example"], _args(tmp_path), 7, recon._build_stages(_args(tmp_path))
    )
    status["stages"][0]["state"] = "running"
    recon._write_json_atomic(recon.status_path(_cfg(tmp_path)), status)
    monkeypatch.setattr(
        kali_jobs, "job_status", lambda job_id, config=None: {"status": "failed", "exit_code": 137}
    )

    digest = _recon_status(tmp_path, as_json=True, job_id=7)

    assert digest["overall_state"] == "running"
    assert digest["job_status"] == "failed"
    log = recon._job_log_path(_cfg(tmp_path), 7)
    assert digest["error"] == (
        "job 7 ended (failed, exit 137) while recon-status.json still reads running: "
        f"the run stopped before recording its outcome; read {log}"
    )


def test_a_failure_before_the_first_stage_still_finalizes_the_job(monkeypatch, tmp_path):
    patches = _wire(monkeypatch, tmp_path)

    def route_fails(args):
        raise AssessError("runtime route could not be resolved")

    monkeypatch.setattr(recon, "_effective_runtime", route_fails)

    with pytest.raises(AssessError):
        recon.run(_args(tmp_path))

    assert _marker(tmp_path) == "1"
    assert patches[-1][0] == "jobs/7"
    assert patches[-1][1]["status"] == "failed"
