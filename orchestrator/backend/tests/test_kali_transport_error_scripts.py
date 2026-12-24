"""The http=000 transport-error status describes ONE probe's exchange.

A shell script that makes several requests mixes their exit code, stderr and
stdout, so one failed step must not relabel the whole run as "no real HTTP
answer". A wrapped single request keeps the guard, and the WAF check still
reads wrapped clients (labelling the run only when its output is one response).
"""

from __future__ import annotations

import importlib
import json
import sys
from types import SimpleNamespace

import pytest


@pytest.fixture(autouse=True)
def _reload_assess_modules():
    for mod in list(sys.modules):
        if mod == "assess" or mod.startswith("assess."):
            sys.modules.pop(mod, None)
    yield


@pytest.fixture
def engagement(tmp_path, monkeypatch):
    eng_dir = tmp_path / "engagements" / "2026-06-13-acme"
    eng_dir.mkdir(parents=True)
    (eng_dir / "scope.json").write_text(
        json.dumps({"hostname": "example.com", "hosts": ["example.com", "app.example.com"]})
    )
    monkeypatch.setenv("ENGAGEMENT_DIR", str(eng_dir))
    monkeypatch.setenv("AGENT_NAME", "vulnerability-analyst")
    monkeypatch.delenv("VIGIL_NO_RESOLVE_PIN", raising=False)
    return eng_dir


class _Client:
    def __init__(self, *_a, **_k):
        self.patches: list = []

    def post(self, endpoint, payload):
        return {"id": 7, "superseded_by_id": None}

    def patch(self, endpoint, payload, *, accept_409: bool = False):
        self.patches.append((endpoint, payload))
        return {"id": 7, "status": payload.get("status")}

    def close(self):
        return None


class _Proc:
    def __init__(self, returncode):
        self.pid = 4242
        self._rc = returncode

    def wait(self, timeout=None):
        return self._rc


def _run(monkeypatch, eng_dir, cmd, *, rc, stdout=b"", stderr=b""):
    kali = importlib.import_module("assess.lib.kali")
    kr = importlib.import_module("assess.lib.kali_resolve")
    rr = importlib.import_module("assess.lib.runtime_route")
    monkeypatch.setattr(
        kali,
        "load_config",
        lambda _flag: SimpleNamespace(
            base_url="http://127.0.0.1:18000",
            engagement_dir=str(eng_dir),
            engagement_key=eng_dir.name,
            agent_root=str(eng_dir.parent.parent),
        ),
    )
    client = _Client()
    monkeypatch.setattr(kali, "AssessmentClient", lambda *a, **k: client)
    monkeypatch.setattr(kali, "_check_container_running", lambda name: None)
    monkeypatch.setattr(kali, "_read_container_pid", lambda *a, **k: None)
    monkeypatch.setattr(kali, "_kill_in_container", lambda *a, **k: None)
    monkeypatch.setattr(kali, "_cleanup_container_pid_file", lambda *a, **k: None)
    rr.reset_runtime_cache()
    docker_desktop = rr.RuntimeInfo(platform="darwin", is_docker_desktop=True, recommended="host")
    monkeypatch.setattr(rr, "detect_runtime", lambda *a, **k: docker_desktop)
    monkeypatch.setattr(kr, "resolve_host_ips", lambda host: ["203.0.113.7"] if host else [])

    def popen(argv, **kwargs):
        kwargs["stdout"].write(stdout)
        kwargs["stderr"].write(stderr)
        return _Proc(rc)

    monkeypatch.setattr(kali.subprocess, "Popen", popen)
    result = kali.kali_exec(
        cmd,
        technique="RECON",
        intent="probe",
        probe_kind="baseline",
        phase="recon",
        timeout=30,
        engagement_dir=eng_dir,
    )
    return result, client


@pytest.mark.parametrize(
    "script",
    [
        "curl -sS -o a.html https://app.example.com/a; curl -sS -o b.html https://example.com/b",
        "for u in https://app.example.com/a https://example.com/b; do curl -sS -o /dev/null $u; done",
    ],
    ids=["sequence", "loop"],
)
def test_one_failed_step_of_a_multi_request_script_is_not_a_transport_error(
    monkeypatch, engagement, script
):
    result, client = _run(
        monkeypatch,
        engagement,
        ["bash", "-lc", script],
        rc=6,
        stderr=b"curl: (6) Could not resolve host: example.com\n",
    )

    assert result.transport_error is False
    assert result.status == "failed"
    assert client.patches[-1][1]["status"] == "failed"


def test_a_wrapped_single_request_keeps_the_transport_error_guard(
    monkeypatch, engagement, capsys
):
    result, _client = _run(
        monkeypatch,
        engagement,
        ["bash", "-lc", "curl -sS https://app.example.com/a | head -c 2000"],
        rc=7,
        stderr=b"curl: (7) Failed to connect to app.example.com port 443: Connection refused\n",
    )

    assert result.transport_error is True
    assert result.status == "transport_error"
    # The recovery it names is a verb that exists.
    assert "vigil assess egress-check --hosts app.example.com" in capsys.readouterr().err


def test_a_multi_request_script_still_gets_the_waf_check(monkeypatch, engagement):
    # Two responses share the output, so the signature is reported without
    # relabelling the run (a single wrapped request is labelled).
    result, _client = _run(
        monkeypatch,
        engagement,
        ["bash", "-lc", "curl -sS https://app.example.com/a; curl -sS https://app.example.com/b"],
        rc=0,
        stdout=b"<html><head><title>Just a moment...</title></head>"
        b"<body>Checking your browser before accessing. cf-chl</body></html>\n",
    )

    assert result.waf_challenge is False
    assert result.status == "completed"
    assert "cloudflare" in result.waf_challenge_detail.lower()
