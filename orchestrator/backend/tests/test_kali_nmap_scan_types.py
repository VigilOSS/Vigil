"""`vigil assess kali nmap-scan --scan-type`: no scan type may silently find nothing.

``-sV`` alone makes nmap fall back to its root default (a raw SYN scan), and raw
SYN probes are not delivered through a userland NAT (Docker Desktop, rootless
Docker). Both used to run and report zero open ports on live hosts.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

_SCRIPTS_ROOT = Path(__file__).resolve().parents[3] / "agent" / "scripts"

_AUDIT = [
    "--technique", "RECON", "--intent", "acme baseline",
    "--probe-kind", "fingerprint", "--phase", "recon", "--timeout", "60",
]


@pytest.fixture(scope="module", autouse=True)
def _scripts_on_path():
    if str(_SCRIPTS_ROOT) not in sys.path:
        sys.path.insert(0, str(_SCRIPTS_ROOT))
    yield


@pytest.fixture(autouse=True)
def _reload_assess_modules():
    for mod in list(sys.modules):
        if mod == "assess" or mod.startswith("assess."):
            sys.modules.pop(mod, None)
    yield


def _import(name: str) -> ModuleType:
    return importlib.import_module(name)


def _wire(monkeypatch, *, docker_desktop: bool, docker_info: str = "") -> dict:
    """Stub the runtime detection and capture the argv nmap-scan would run."""
    runtime_route = _import("assess.lib.runtime_route")
    monkeypatch.setattr(
        runtime_route,
        "detect_runtime",
        lambda **_: SimpleNamespace(
            is_docker_desktop=docker_desktop,
            platform="darwin" if docker_desktop else "linux",
            recommended="host" if docker_desktop else "container",
        ),
    )
    monkeypatch.setattr(runtime_route, "_docker_info_text", lambda runner=None: docker_info)
    kali = _import("assess.lib.kali")
    nmap = _import("assess.commands.kali_nmap")
    captured: dict = {}

    def fake_kali_exec(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        return kali.KaliResult(
            run_id=1, status="completed", return_code=0, stdout_path="/tmp/x.out",
            stderr_path="/tmp/x.err", duration_ms=1, peak_rss_bytes=None,
            stdout_preview="", stderr_preview="", timed_out=False, partial_results=False,
        )

    monkeypatch.setattr(nmap, "kali_exec", fake_kali_exec)
    return captured


def _run(argv: list[str]) -> None:
    cli = _import("assess.cli")
    try:
        cli.main(["kali", "nmap-scan", "--target", "10.0.0.1", *argv, *_AUDIT])
    except SystemExit as exc:
        if exc.code not in (0, None):
            raise


def test_scan_type_sv_keeps_the_tcp_connect_scan(monkeypatch):
    captured = _wire(monkeypatch, docker_desktop=True)
    _run(["--scan-type", "sV"])
    cmd = captured["cmd"]
    assert "-sT" in cmd and "-sV" in cmd
    assert "-sS" not in cmd


def test_scan_type_sv_with_service_detection_passes_sv_once(monkeypatch):
    captured = _wire(monkeypatch, docker_desktop=False)
    _run(["--scan-type", "sV", "--service-detection"])
    assert captured["cmd"].count("-sV") == 1
    assert "-sT" in captured["cmd"]


@pytest.mark.parametrize(
    "docker_desktop,docker_info,reason",
    [
        (True, "", "Docker Desktop"),
        (False, '{"securityoptions":["name=seccomp,profile=builtin","name=rootless"]}', "rootless"),
    ],
)
def test_syn_scan_is_refused_behind_a_userland_nat(
    monkeypatch, capsys, docker_desktop, docker_info, reason
):
    captured = _wire(monkeypatch, docker_desktop=docker_desktop, docker_info=docker_info)
    with pytest.raises(SystemExit) as exc:
        _run(["--scan-type", "sS"])
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "sS" in err and reason in err
    assert "--scan-type sT" in err  # the concrete next step
    assert "cmd" not in captured  # nothing reached the runtime


def test_syn_scan_runs_on_a_bridged_linux_runtime(monkeypatch):
    captured = _wire(
        monkeypatch, docker_desktop=False,
        docker_info='{"securityoptions":["name=seccomp,profile=builtin"]}',
    )
    _run(["--scan-type", "sS"])
    assert "-sS" in captured["cmd"]
