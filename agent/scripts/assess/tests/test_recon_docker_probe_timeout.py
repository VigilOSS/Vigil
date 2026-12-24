"""Recon helpers that ask the runtime something honour VIGIL_DOCKER_TIMEOUT and
say when Docker did not answer, instead of reading a slow daemon as an answer."""
from __future__ import annotations

from pathlib import Path

import pytest

from assess.commands import dns_discovery, kali_asnmap, kali_subfinder


@pytest.fixture(autouse=True)
def _matched_cli_source(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[4] / "src"))


def _slow_docker(monkeypatch, module, seen: list):
    def slow(argv, **kwargs):
        seen.append(kwargs.get("timeout"))
        raise module.subprocess.TimeoutExpired(argv, kwargs.get("timeout"))

    monkeypatch.setenv("VIGIL_DOCKER_TIMEOUT", "42")
    monkeypatch.setattr(module.subprocess, "run", slow)


@pytest.mark.parametrize(
    ("module", "probe"),
    [
        (kali_asnmap, "_runtime_has_pdcp_key"),
        (kali_subfinder, "_runtime_has_subfinder_keys"),
    ],
    ids=["asnmap", "subfinder"],
)
def test_runtime_key_probe_says_docker_did_not_answer(monkeypatch, capsys, module, probe):
    seen: list = []
    _slow_docker(monkeypatch, module, seen)

    assert getattr(module, probe)("vigil") is None

    assert seen == [42.0]
    err = capsys.readouterr().err
    assert "Docker did not answer within 42s" in err


def test_stalled_brute_kill_that_docker_did_not_answer_is_reported(monkeypatch):
    monkeypatch.setattr("assess.lib.client.default_runtime_container", lambda: "vigil")
    seen: list = []
    _slow_docker(monkeypatch, dns_discovery, seen)

    failure = dns_discovery._kill_brute_processes("container", run_uuid="acme-run")

    assert seen and set(seen) == {42.0}
    assert failure and "Docker did not answer within 42s" in failure
