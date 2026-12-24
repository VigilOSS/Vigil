"""Behavior of the `vigil blue` operator verbs: parse routing, dispatch argv, alert parsing."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import pytest

from vigil_cli import blue


def _blue_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vigil")
    blue.register_blue_parser(parser.add_subparsers(dest="command", required=True))
    return parser


def _blue_subparsers(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    top = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))  # noqa: SLF001
    blue_parser = top.choices["blue"]
    sub = next(a for a in blue_parser._actions if isinstance(a, argparse._SubParsersAction))  # noqa: SLF001
    return dict(sub.choices)


# --------------------------------------------------------------------------- #
# contain: a verb word is never taken as the finding slug
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("verb", ["propose", "Propose", "proposal", "approve"])
def test_contain_refuses_a_verb_word_as_its_finding_slug(
    verb: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        _blue_parser().parse_args(
            ["blue", "contain", verb, "AT-001", "--action", "block_ioc", "--target", "x.example"]
        )
    assert excinfo.value.code == 2
    assert "vigil blue propose-contain" in capsys.readouterr().err


def test_contain_still_accepts_a_real_finding_slug() -> None:
    args = _blue_parser().parse_args(
        ["blue", "contain", "AT-001", "--proposal", "42", "--command-run-id", "7"]
    )
    assert (args.blue_command, args.finding_slug, args.proposal) == ("contain", "AT-001", "42")


def test_propose_contain_still_parses() -> None:
    args = _blue_parser().parse_args(
        [
            "blue", "propose-contain", "AT-001", "--action", "block_ioc", "--target", "x.example",
            "--platform", "gws", "--rollback", "remove rule", "--blast-radius", "multi-user",
        ]
    )
    assert (args.blue_command, args.finding_slug) == ("propose-contain", "AT-001")


def test_blue_help_names_every_registered_verb() -> None:
    parser = _blue_parser()
    top = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))  # noqa: SLF001
    epilog = top.choices["blue"].epilog or ""
    listed = {line.split()[0] for line in epilog.splitlines() if line.startswith("  ") and line.strip()}
    assert set(_blue_subparsers(parser)) <= listed


# --------------------------------------------------------------------------- #
# propose-contain: the proposing agent reaches the decision row
# --------------------------------------------------------------------------- #


def _propose_args(**overrides: object) -> argparse.Namespace:
    base = dict(
        engagement_key="eng", select=False, finding_slug="AT-001", action="block_ioc",
        target="x.example", platform="gws", rollback="remove rule", blast_radius="multi-user",
        note=None, agent_id=None,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _capture_decision_argv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[list[str]]:
    monkeypatch.setattr(blue, "_resolve_blue_engagement", lambda *_a: tmp_path)
    monkeypatch.setattr(blue, "_read_scope", lambda *_a, **_k: {})
    calls: list[list[str]] = []

    def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"id": 9}) + "\n", stderr="")

    monkeypatch.setattr(blue.subprocess, "run", fake_run)
    return calls


def test_propose_contain_records_the_proposing_agent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    calls = _capture_decision_argv(monkeypatch, tmp_path)
    blue._cmd_propose_contain(_propose_args(agent_id="gg-l4-ir-a"), tmp_path)  # noqa: SLF001
    (argv,) = calls
    assert argv[argv.index("--agent-id") + 1] == "gg-l4-ir-a"
    assert json.loads(capsys.readouterr().out)["decision_id"] == 9


def test_propose_contain_without_agent_records_the_operator(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _capture_decision_argv(monkeypatch, tmp_path)
    blue._cmd_propose_contain(_propose_args(), tmp_path)  # noqa: SLF001
    (argv,) = calls
    assert "--agent-id" not in argv


def test_propose_contain_parser_accepts_agent_id() -> None:
    args = _blue_parser().parse_args(
        [
            "blue", "propose-contain", "AT-001", "--action", "block_ioc", "--target", "x.example",
            "--platform", "gws", "--rollback", "r", "--blast-radius", "multi-user",
            "--agent-id", "gg-l4-ir-a",
        ]
    )
    assert args.agent_id == "gg-l4-ir-a"


# --------------------------------------------------------------------------- #
# report / closeout: dispatch options reach `agent start`
# --------------------------------------------------------------------------- #


def _capture_assess(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[list[str]]:
    monkeypatch.setattr(blue, "_resolve_blue_engagement", lambda *_a: tmp_path)
    monkeypatch.setattr(blue, "_read_scope", lambda *_a, **_k: {"customer": "acme"})
    calls: list[list[str]] = []

    def fake_assess(_root: Path, _eng: Path, assess_args: list[str], *, check: bool = True) -> int:
        calls.append(list(assess_args))
        return 0

    monkeypatch.setattr(blue, "_run_assess", fake_assess)
    return calls


def _flag(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


@pytest.mark.parametrize("verb", ["report", "closeout"])
def test_report_dispatch_passes_model_reasoning_and_brief(
    verb: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _capture_assess(monkeypatch, tmp_path)
    brief = tmp_path / "roe.md"
    brief.write_text("Proposals 6355-6361 pending, not executed.\n", encoding="utf-8")
    args = _blue_parser().parse_args(
        [
            "blue", verb, "-k", "eng", "--agent-id", "rw-a", "--model", "gpt-x",
            "--reasoning", "high", "--standing-brief-file", str(brief),
        ]
    )
    blue.run_blue(args, tmp_path)
    start = calls[-1]
    assert start[:2] == ["agent", "start"]
    assert _flag(start, "--agent-id") == "rw-a"
    assert _flag(start, "--model") == "gpt-x"
    assert _flag(start, "--reasoning") == "high"
    assert _flag(start, "--standing-brief-file") == str(brief)


@pytest.mark.parametrize("verb", ["report", "closeout"])
def test_report_dispatch_omits_unset_dispatch_options(
    verb: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _capture_assess(monkeypatch, tmp_path)
    blue.run_blue(_blue_parser().parse_args(["blue", verb, "-k", "eng"]), tmp_path)
    start = calls[-1]
    for flag in ("--model", "--reasoning", "--standing-brief-file"):
        assert flag not in start


@pytest.mark.parametrize("source", ["file", "inline"])
def test_report_prompt_context_overlays_operator_fields(
    source: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _capture_assess(monkeypatch, tmp_path)
    overlay = {"role_specific_additions": "Report proposals 6355-6361 as pending, not executed."}
    if source == "file":
        path = tmp_path / "ctx.json"
        path.write_text(json.dumps(overlay), encoding="utf-8")
        value = str(path)
    else:
        value = json.dumps(overlay)
    blue.run_blue(
        _blue_parser().parse_args(["blue", "report", "-k", "eng", "--prompt-context-json", value]),
        tmp_path,
    )
    context = json.loads(_flag(calls[-1], "--prompt-context-json"))
    assert context["role_specific_additions"] == overlay["role_specific_additions"]
    assert context["authorized_phase"] == "report"


def test_report_prompt_context_must_be_an_object(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _capture_assess(monkeypatch, tmp_path)
    with pytest.raises(SystemExit, match="JSON object"):
        blue.run_blue(
            _blue_parser().parse_args(["blue", "report", "-k", "eng", "--prompt-context-json", "[1]"]),
            tmp_path,
        )
    assert not any(c[:2] == ["agent", "start"] for c in calls)


# --------------------------------------------------------------------------- #
# alert record: Alert Center plaintext paste
# --------------------------------------------------------------------------- #

ALERT_CENTER_PASTE = """\
User reported phishing

Summary: A user reported a suspicious message from a sender at bad.example
Activity date: 2026-12-01T10:04:00Z
Actor: alice@acme.example
Reported by: bob@acme.example
Severity: HIGH
Alert ID: 8f2c-alert-001
See https://admin.example/alerts for details.
"""


def test_alert_center_plaintext_paste_parses_as_key_value() -> None:
    parsed = blue._parse_alert_body(ALERT_CENTER_PASTE)  # noqa: SLF001
    assert parsed is not None
    assert parsed["format"] == "kv"
    assert parsed["fields"] == {
        "summary": "A user reported a suspicious message from a sender at bad.example",
        "activity_date": "2026-12-01T10:04:00Z",
        "actor": "alice@acme.example",
        "reported_by": "bob@acme.example",
        "severity": "HIGH",
        "alert_id": "8f2c-alert-001",
    }


def test_alert_center_paste_with_a_subject_line_is_not_taken_for_an_email() -> None:
    body = "Summary: Phishing reported\nActivity date: 2026-12-01\nSubject: Invoice overdue\n"
    parsed = blue._parse_alert_body(body)  # noqa: SLF001
    assert parsed is not None and parsed["format"] == "kv"
    assert parsed["fields"]["subject"] == "Invoice overdue"


def test_prose_with_one_colon_is_not_key_value() -> None:
    assert blue._parse_alert_body("Heads up: something odd on the mail gateway today.\n") is None  # noqa: SLF001


def test_json_and_eml_sniffing_still_win() -> None:
    assert blue._parse_alert_body('{"alertId": "a1", "type": "x"}')["format"] == "json"  # noqa: SLF001
    eml = "From: alerts@example.com\nTo: soc@acme.example\nSubject: Alert\n\nSummary: x\nActor: y\n"
    parsed = blue._parse_alert_body(eml)  # noqa: SLF001
    assert parsed is not None and parsed["format"] == "eml"
    assert parsed["headers"]["Subject"] == "Alert"


def test_an_eml_pasted_after_a_blank_line_still_parses_its_headers() -> None:
    # Heredoc pastes often start with a newline; the header block still begins
    # at the first non-blank line.
    eml = "\n\nFrom: alerts@example.com\nTo: soc@acme.example\nSubject: Alert\n\nbody\n"
    parsed = blue._parse_alert_body(eml)  # noqa: SLF001
    assert parsed is not None and parsed["format"] == "eml"
    assert parsed["headers"]["From"] == "alerts@example.com"


def _record(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, body: str, **overrides: object) -> dict:
    scope_path = tmp_path / "scope.json"
    scope_path.write_text(json.dumps({"engagement_type": "blue", "alert_metadata": {}}), encoding="utf-8")
    monkeypatch.setattr(blue, "_resolve_blue_engagement", lambda *_a: tmp_path)
    monkeypatch.setattr(blue, "_run_assess", lambda *_a, **_k: 0)
    body_file = tmp_path / "alert.txt"
    body_file.write_text(body, encoding="utf-8")
    args = argparse.Namespace(
        body_file=str(body_file), engagement_key="eng", select=False, external_id=None,
        severity=None, source=None, replace=False,
    )
    for key, value in overrides.items():
        setattr(args, key, value)
    blue._cmd_alert_record(args, tmp_path)  # noqa: SLF001
    return json.loads(scope_path.read_text(encoding="utf-8"))["alert_metadata"]


def test_alert_record_backfills_external_id_and_severity_from_the_paste(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    alert = _record(monkeypatch, tmp_path, ALERT_CENTER_PASTE)
    assert alert["parsed"]["fields"]["actor"] == "alice@acme.example"
    assert alert["external_id"] == "8f2c-alert-001"
    assert alert["severity_hint"] == "high"
    assert Path(alert["raw_path"]).name == "8f2c-alert-001.txt"


def test_alert_record_backfills_external_id_from_alert_center_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    alert = _record(monkeypatch, tmp_path, json.dumps({"alertId": "json-alert-7", "type": "x"}))
    assert alert["external_id"] == "json-alert-7"


def test_alert_record_operator_flags_win_over_parsed_fields(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    alert = _record(monkeypatch, tmp_path, ALERT_CENTER_PASTE, external_id="op-1", severity="critical")
    assert alert["external_id"] == "op-1"
    assert alert["severity_hint"] == "critical"


def test_alert_record_stdout_is_only_the_alert_path_when_helpers_print_receipts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """`vigil assess log` and `artifact register` print receipts on their stdout;
    `alert record`'s stdout stays the bare alert path a caller can capture."""
    scope_path = tmp_path / "scope.json"
    scope_path.write_text(json.dumps({"engagement_type": "blue", "alert_metadata": {}}), encoding="utf-8")
    monkeypatch.setattr(blue, "_resolve_blue_engagement", lambda *_a: tmp_path)
    receipt = '{"id": 7, "actor_kind": "operator", "actor_name": "operator"}'
    monkeypatch.setattr(
        blue, "_build_assess_argv",
        lambda *_a: [sys.executable, "-c", f"print({receipt!r})"],
    )
    body_file = tmp_path / "alert.txt"
    body_file.write_text(ALERT_CENTER_PASTE, encoding="utf-8")
    args = argparse.Namespace(
        body_file=str(body_file), engagement_key="eng", select=False, external_id=None,
        severity=None, source=None, replace=False,
    )

    blue._cmd_alert_record(args, tmp_path)  # noqa: SLF001

    captured = capfd.readouterr()
    raw_path = json.loads(scope_path.read_text(encoding="utf-8"))["alert_metadata"]["raw_path"]
    assert captured.out.splitlines() == [raw_path]
    assert receipt in captured.err


# --------------------------------------------------------------------------- #
# tenant-api: exact, operator-declared tenant API hosts in scope.json
# --------------------------------------------------------------------------- #


def _blue_scope(tmp_path: Path, **extra: object) -> Path:
    eng_dir = tmp_path / "engagements" / "2026-01-05-acme-ir"
    eng_dir.mkdir(parents=True)
    doc = {"engagement_type": "blue", "customer": "acme", "platforms": ["okta"], "hosts": [], **extra}
    (eng_dir / "scope.json").write_text(json.dumps(doc), encoding="utf-8")
    return eng_dir


def _tenant_api(monkeypatch: pytest.MonkeyPatch, eng_dir: Path, argv: list[str]) -> None:
    monkeypatch.setattr(blue, "_resolve_blue_engagement", lambda *_args: eng_dir)
    args = _blue_parser().parse_args(["blue", "tenant-api", *argv])
    blue.run_blue(args, eng_dir.parent.parent)


def _declared(eng_dir: Path) -> object:
    return json.loads((eng_dir / "scope.json").read_text(encoding="utf-8")).get("tenant_api_hosts")


def test_engage_writes_the_platform_default_tenant_api_hosts(tmp_path: Path) -> None:
    from vigil_cli.engagements import CreateEngagementOptions, plan_engagement

    plan = plan_engagement(
        CreateEngagementOptions(
            install_root=tmp_path, engagement_type="blue", customer="acme",
            platforms=["gws", "m365", "okta"], tenant_reference_paths=["a.md", "b.md", "c.md"],
        )
    )

    assert plan.scope["tenant_api_hosts"] == [
        "admin.googleapis.com", "gmail.googleapis.com", "graph.microsoft.com", "oauth2.googleapis.com",
    ]


def test_engage_writes_no_default_for_a_tenant_specific_platform(tmp_path: Path) -> None:
    from vigil_cli.engagements import CreateEngagementOptions, plan_engagement

    plan = plan_engagement(
        CreateEngagementOptions(
            install_root=tmp_path, engagement_type="blue", customer="acme",
            platforms=["okta"], tenant_reference_paths=["c.md"],
        )
    )

    assert plan.scope["tenant_api_hosts"] == []


def test_tenant_api_add_records_the_normalized_exact_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eng_dir = _blue_scope(tmp_path, tenant_api_hosts=["graph.microsoft.com"])

    _tenant_api(monkeypatch, eng_dir, ["add", "ACME.okta.com.", "acme.okta.com"])

    assert _declared(eng_dir) == ["graph.microsoft.com", "acme.okta.com"]
    assert capsys.readouterr().out.split() == ["acme.okta.com", "graph.microsoft.com"]


@pytest.mark.parametrize(
    ("entry", "problem"),
    [
        ("*.okta.com", "wildcard"),
        ("acme*.okta.com", "wildcard"),
        ("https://acme.okta.com", "scheme"),
        ("acme.okta.com/api/v1", "path"),
        ("acme.okta.com:443", "port"),
        ("user@acme.okta.com", "user info"),
        ("192.0.2.1", "IP address"),
        ("[2001:db8::1]", "IP address"),
        ("okta", "single-label"),
        ("acme..okta.com", "not a valid hostname"),
        ("acme okta.com", "not a valid hostname"),
    ],
)
def test_tenant_api_add_refuses_anything_but_an_exact_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry: str, problem: str
) -> None:
    eng_dir = _blue_scope(tmp_path, tenant_api_hosts=["graph.microsoft.com"])

    with pytest.raises(SystemExit, match=problem):
        _tenant_api(monkeypatch, eng_dir, ["add", "acme.okta.com", entry])

    assert _declared(eng_dir) == ["graph.microsoft.com"]


def test_tenant_api_refuses_a_non_blue_engagement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng_dir = _blue_scope(tmp_path, engagement_type="web")

    with pytest.raises(SystemExit, match="only works on blue engagements"):
        _tenant_api(monkeypatch, eng_dir, ["add", "acme.okta.com"])

    assert _declared(eng_dir) is None


def test_tenant_api_list_prints_hosts_and_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eng_dir = _blue_scope(tmp_path, tenant_api_hosts=["graph.microsoft.com", "acme.okta.com"])

    _tenant_api(monkeypatch, eng_dir, ["list"])
    assert capsys.readouterr().out.split() == ["acme.okta.com", "graph.microsoft.com"]

    _tenant_api(monkeypatch, eng_dir, ["list", "--json"])
    assert json.loads(capsys.readouterr().out) == {
        "tenant_api_hosts": ["acme.okta.com", "graph.microsoft.com"],
    }


def test_tenant_api_list_says_when_nothing_is_declared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eng_dir = _blue_scope(tmp_path)

    _tenant_api(monkeypatch, eng_dir, ["list"])

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "vigil blue tenant-api add" in captured.err


def test_tenant_api_remove_drops_the_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng_dir = _blue_scope(tmp_path, tenant_api_hosts=["graph.microsoft.com", "acme.okta.com"])

    _tenant_api(monkeypatch, eng_dir, ["remove", "ACME.okta.com"])

    assert _declared(eng_dir) == ["graph.microsoft.com"]


def test_tenant_api_remove_clears_a_hand_written_invalid_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng_dir = _blue_scope(tmp_path, tenant_api_hosts=["*.okta.com", "graph.microsoft.com"])

    _tenant_api(monkeypatch, eng_dir, ["remove", "*.okta.com"])

    assert _declared(eng_dir) == ["graph.microsoft.com"]


def test_tenant_api_remove_refuses_an_undeclared_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng_dir = _blue_scope(tmp_path, tenant_api_hosts=["graph.microsoft.com"])

    with pytest.raises(SystemExit, match="not declared.*graph.microsoft.com"):
        _tenant_api(monkeypatch, eng_dir, ["remove", "acme.okta.com"])

    assert _declared(eng_dir) == ["graph.microsoft.com"]
