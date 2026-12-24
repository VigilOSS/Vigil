"""`vigil assess kali tool-help`: a tool the runtime does not have is a failure.

docker answers ``docker exec <container> <missing> -h`` with its own OCI error on
stderr and exit 127. That text is not the tool's help, so the verb must not print
it as help and exit 0.
"""
from __future__ import annotations

import argparse
import subprocess

import pytest

from assess.commands import kali_tool_help
from assess.lib.client import AssessError

_OCI_MISSING = (
    "OCI runtime exec failed: exec failed: unable to start container process: "
    'exec: "nosuchtool": executable file not found in $PATH: unknown\n'
)


def _args(tool: str, **over) -> argparse.Namespace:
    base = {"tool": tool, "help_flag": "", "container_name": "acme-runtime"}
    base.update(over)
    return argparse.Namespace(**base)


def _stub(monkeypatch, answers: dict[str, subprocess.CompletedProcess]) -> list[tuple]:
    calls: list[tuple] = []
    monkeypatch.setattr(kali_tool_help, "_check_container_running", lambda name: None)

    def fake_run_help(container, tool, flag):
        calls.append((container, tool, flag))
        return answers[flag]

    monkeypatch.setattr(kali_tool_help, "_run_help", fake_run_help)
    return calls


def test_a_missing_binary_is_a_refusal_naming_the_binary_not_help(monkeypatch, capsys):
    missing = subprocess.CompletedProcess(args=[], returncode=127, stdout="", stderr=_OCI_MISSING)
    calls = _stub(monkeypatch, {"-h": missing, "--help": missing})

    with pytest.raises(AssessError) as exc:
        kali_tool_help.run(_args("nosuchtool"))

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "nosuchtool" in str(exc.value)
    assert "not installed" in captured.err and "acme-runtime" in captured.err
    # The next step names a concrete command to look for the binary.
    assert "vigil assess kali exec" in captured.err
    # A missing binary is not retried under another help flag.
    assert calls == [("acme-runtime", "nosuchtool", "-h")]


def test_help_on_stderr_with_a_nonzero_exit_still_prints(monkeypatch, capsys):
    usage = subprocess.CompletedProcess(
        args=[], returncode=2, stdout="", stderr="Usage: acmetool [flags]\n  -x  extra\n"
    )
    _stub(monkeypatch, {"-h": usage})

    kali_tool_help.run(_args("acmetool"))

    assert "Usage: acmetool" in capsys.readouterr().err
