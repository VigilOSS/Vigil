"""`vigil assess host-verdict record|list` — the tested-clean host verdict verb (ADR 0049)."""
from __future__ import annotations

import json

import pytest

from assess import cli
from assess.lib import config, contracts
from assess.lib.client import AssessError, AssessmentClient


def _engagement(tmp_path, monkeypatch):
    (tmp_path / "scope.json").write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(config, "_verify_backend", lambda _cfg: None)
    return tmp_path


def _verdict(**over):
    return {
        "id": 4,
        "engagement_id": 1,
        "host": "app.example.com",
        "verdict": "tested_clean",
        "probe_run_ids": [11, 12],
        "reason": "IDOR and auth probes on every route; no signal.",
        "agent_id": "VA-LANE-1",
        "created_at": "2026-12-01T09:00:00Z",
        "updated_at": "2026-12-01T09:00:00Z",
        "clears": True,
        "problems": [],
        **over,
    }


def test_record_posts_the_verdict_and_prints_the_stored_row(tmp_path, monkeypatch, capsys):
    engagement = _engagement(tmp_path, monkeypatch)
    posted: list[tuple[str, dict]] = []

    def post(_client, endpoint, payload, **_kwargs):
        posted.append((endpoint, payload))
        return _verdict()

    monkeypatch.setattr(AssessmentClient, "post", post)

    cli.main([
        "--engagement-dir", str(engagement),
        "host-verdict", "record",
        "--host", "app.example.com",
        "--probe-run-id", "11", "--probe-run-id", "12",
        "--reason", "IDOR and auth probes on every route; no signal.",
        "--agent-id", "VA-LANE-1",
    ])

    assert posted == [(
        "host-verdicts",
        {
            "host": "app.example.com",
            "verdict": "tested_clean",
            "probe_run_ids": [11, 12],
            "reason": "IDOR and auth probes on every route; no signal.",
            "agent_id": "VA-LANE-1",
        },
    )]
    assert json.loads(capsys.readouterr().out)["id"] == 4


def test_record_requires_a_probe_run(tmp_path, monkeypatch, capsys):
    engagement = _engagement(tmp_path, monkeypatch)

    with pytest.raises(SystemExit) as exc:
        cli.main([
            "--engagement-dir", str(engagement),
            "host-verdict", "record",
            "--host", "app.example.com",
            "--reason", "clean",
            "--agent-id", "VA-LANE-1",
        ])

    assert exc.value.code == 2
    assert "--probe-run-id" in capsys.readouterr().err


def test_record_surfaces_the_backend_refusal(tmp_path, monkeypatch, capsys):
    engagement = _engagement(tmp_path, monkeypatch)

    def post(_client, endpoint, payload, **_kwargs):
        raise AssessError(
            "HTTP 422: host verdict for app.example.com not recorded: probe run 12 "
            "has result_status blocked"
        )

    monkeypatch.setattr(AssessmentClient, "post", post)

    with pytest.raises(SystemExit) as exc:
        cli.main([
            "--engagement-dir", str(engagement),
            "host-verdict", "record",
            "--host", "app.example.com",
            "--probe-run-id", "12",
            "--reason", "clean",
            "--agent-id", "VA-LANE-1",
        ])

    assert exc.value.code != 0
    captured = capsys.readouterr()
    assert "probe run 12 has result_status blocked" in captured.err
    assert captured.out == ""


def test_list_json_filters_by_host(tmp_path, monkeypatch, capsys):
    engagement = _engagement(tmp_path, monkeypatch)
    gets: list[str] = []

    def get(_client, endpoint):
        gets.append(endpoint)
        return [_verdict()]

    monkeypatch.setattr(AssessmentClient, "get", get)

    cli.main([
        "--engagement-dir", str(engagement),
        "host-verdict", "list", "--host", "app.example.com", "--json",
    ])

    assert gets == ["host-verdicts?host=app.example.com"]
    assert json.loads(capsys.readouterr().out) == [_verdict()]


def test_list_text_names_a_verdict_that_no_longer_clears(tmp_path, monkeypatch, capsys):
    engagement = _engagement(tmp_path, monkeypatch)
    stale = _verdict(
        id=5,
        clears=False,
        problems=["probe run 12 has result_status blocked (a WAF, auth or egress wall stopped it)"],
    )
    monkeypatch.setattr(AssessmentClient, "get", lambda _client, endpoint: [_verdict(), stale])

    cli.main(["--engagement-dir", str(engagement), "host-verdict", "list"])

    out = capsys.readouterr().out
    assert "4 | app.example.com | clears | probe runs 11, 12 | VA-LANE-1" in out
    assert "5 | app.example.com | DOES NOT CLEAR" in out
    assert "probe run 12 has result_status blocked" in out
    assert "--json" in out


def test_list_text_says_when_nothing_is_recorded(tmp_path, monkeypatch, capsys):
    engagement = _engagement(tmp_path, monkeypatch)
    monkeypatch.setattr(AssessmentClient, "get", lambda _client, endpoint: [])

    cli.main(["--engagement-dir", str(engagement), "host-verdict", "list"])

    assert "No host verdicts recorded" in capsys.readouterr().out


def test_contract_documents_both_actions():
    contract = contracts.get_contract("host-verdict")

    assert contract is not None
    rendered = contracts.render_contract("host-verdict")
    assert "host-verdict record --host" in rendered
    assert "host-verdict list" in rendered
