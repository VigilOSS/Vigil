from __future__ import annotations

import json
import shutil
from types import SimpleNamespace

import pytest

from _fake_client import StubClient
from assess.cli import main
from assess.commands import fetch, list_intel, operator_checkpoint, resume_brief


@pytest.fixture
def read_backend(monkeypatch, tmp_path):
    class Client(StubClient):
        def get(self, endpoint):
            if endpoint == "resume-brief":
                return {"engagement": {"key": "acme"}}
            if endpoint.startswith("operator-checkpoints?"):
                return {"checkpoints": [{"checkpoint_version": 2}], "total_count": 1}
            raise AssertionError(f"unexpected request: {endpoint}")

        def get_engagement(self, endpoint, *, query=""):
            if endpoint == "intel/domains" and query == "limit=2&offset=0":
                return [
                    {"id": 1, "identity": "acme.example"},
                    {"id": 2, "identity": "other.example"},
                ]
            raise AssertionError(f"unexpected request: {endpoint}?{query}")

    def warn_about_orphans(_args):
        print('{"summary":{"still_running":1}}')

    config = SimpleNamespace(
        base_url="http://backend.example", engagement_key="acme", engagement_dir=tmp_path
    )
    monkeypatch.delenv("VIGIL_OPERATOR_MODE", raising=False)
    monkeypatch.setattr(resume_brief.kali_sweep_orphans, "run", warn_about_orphans)
    for command in (fetch, list_intel, operator_checkpoint, resume_brief):
        monkeypatch.setattr(command, "load_config", lambda _path: config)
        monkeypatch.setattr(command, "AssessmentClient", Client)


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is an optional host tool")
@pytest.mark.parametrize(
    ("command", "expression", "expected", "diagnostic"),
    [
        (
            ["resume-brief"], ".engagement.key", "acme",
            "resume-brief observed unreconciled orphans",
        ),
        (["operator-checkpoint", "show", "--all"], ".checkpoints[0].checkpoint_version", 2, ""),
        (
            ["intel", "list", "domain", "--limit", "1"], ".[0].identity", "acme.example",
            "showing 1-1 of at least 2",
        ),
        (["fetch", "resume-brief"], ".engagement.key | debug", "acme", '["DEBUG:","acme"]'),
    ],
    ids=["resume-brief", "checkpoint-history", "intel-page", "jq-diagnostic"],
)
def test_jq_filters_json_read_output(read_backend, capsys, command, expression, expected, diagnostic):
    main([*command, f"--jq={expression}"])

    captured = capsys.readouterr()
    assert json.loads(captured.out) == expected
    assert diagnostic in captured.err


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is an optional host tool")
def test_jq_error_returns_failure_and_keeps_stdout_empty(read_backend, capsys):
    with pytest.raises(SystemExit) as failure:
        main(["resume-brief", "--jq", '1, error("bad filter")'])

    assert failure.value.code == 5
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "bad filter" in captured.err


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is an optional host tool")
def test_jq_treats_dash_prefixed_text_as_a_filter(read_backend, capsys):
    with pytest.raises(SystemExit) as failure:
        main(["fetch", "resume-brief", "--jq=--version"])

    assert failure.value.code == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "compile error" in captured.err


def test_json_reads_work_when_optional_jq_is_unavailable(read_backend, monkeypatch, capsys):
    monkeypatch.setenv("PATH", "")
    main(["resume-brief", "--json"])
    assert json.loads(capsys.readouterr().out)["engagement"]["key"] == "acme"

    with pytest.raises(SystemExit) as failure:
        main(["resume-brief", "--jq", ".engagement.key"])

    assert failure.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "jq` not installed" in captured.err


@pytest.mark.parametrize("options", [[], ["--q", "acme"]], ids=["by-type", "search"])
def test_invalid_intel_type_is_a_stderr_error(read_backend, capsys, options):
    with pytest.raises(SystemExit) as failure:
        main(["intel", "list", "unknown", "--json", *options])

    assert failure.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "unknown intel type 'unknown'" in captured.err
