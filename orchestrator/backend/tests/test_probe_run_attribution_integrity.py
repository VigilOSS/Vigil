"""A probe row keeps the attribution and verdict it was recorded with.

An auto-emitted probe row (``kali exec`` posting the outcome of a finished run)
is bound to its command run, so a later run never re-attributes or downgrades
another run's row or a deliberate ``record-probe`` row. A deliberate re-record
by the same agent still amends its own row; another agent recording the same
probe gets a row of its own.

Also: ``command-run list --q <host>`` finds a run by its recorded target host.
"""
from __future__ import annotations

import sqlite3

import pytest
from app import db as db_module

from tests.test_engagements_api import write_engagement


ENGAGEMENT_KEY = "2026-07-02-120000-probe-attribution"
BASE = f"/engagements/{ENGAGEMENT_KEY}/assessment"


@pytest.fixture
def seeded_engagement(client, isolate_settings):
    write_engagement(isolate_settings["engagements_dir"], key=ENGAGEMENT_KEY)
    assert client.get(f"/engagements/{ENGAGEMENT_KEY}").status_code == 200


def _command_run(client, **overrides) -> int:
    payload = {
        "command": "curl -i https://app.example.com/search?q=1",
        "argv": ["curl", "-i", "https://app.example.com/search?q=1"],
        "tool_name": "curl",
        "agent_name": "va-sqli",
        "phase": "exploit",
        "return_code": 0,
        "success": True,
        "started_at": "2026-07-02T12:00:00Z",
        "completed_at": "2026-07-02T12:00:01Z",
    }
    payload.update(overrides)
    response = client.post(f"{BASE}/command-runs", json=payload)
    assert response.status_code == 201, response.text
    return int(response.json()["id"])


def _probe(**overrides) -> dict:
    payload = {
        "attack_family": "sqli",
        "tool_name": "curl",
        "input_slot": "unknown",
        "auth_context": "anonymous",
        "target_host": "app.example.com",
        "target_path": "/search",
        "result_status": "tested",
        "agent_name": "va-sqli",
        "evidence_ref": "scans/sqli-a.txt",
    }
    payload.update(overrides)
    return payload


def _post_probe(client, **overrides) -> dict:
    response = client.post(f"{BASE}/probe-runs", json=_probe(**overrides))
    assert response.status_code == 201, response.text
    return response.json()


def _rows(client) -> list[dict]:
    return client.get(f"{BASE}/probe-runs").json()


def test_a_later_failed_run_never_downgrades_an_earlier_covering_row(client, seeded_engagement):
    first_run = _command_run(client)
    second_run = _command_run(client, agent_name="va-other", return_code=28, success=False)

    first = _post_probe(client, command_run_id=first_run)
    second = _post_probe(
        client, command_run_id=second_run, agent_name="va-other",
        result_status="error", evidence_ref="scans/sqli-b.txt",
    )

    assert first["id"] != second["id"]
    by_id = {row["id"]: row for row in _rows(client)}
    assert by_id[first["id"]]["result_status"] == "tested"
    assert by_id[first["id"]]["agent_name"] == "va-sqli"
    assert by_id[first["id"]]["evidence_ref"] == "scans/sqli-a.txt"
    assert by_id[first["id"]]["command_run_id"] == first_run
    assert by_id[second["id"]]["command_run_id"] == second_run


def test_an_auto_emitted_row_never_overwrites_a_deliberate_record(client, seeded_engagement):
    deliberate = _post_probe(client, agent_name="va-verifier", evidence_ref="scans/proof.txt")
    run = _command_run(client, agent_name="va-sqli")

    auto = _post_probe(client, command_run_id=run, result_status="error")

    assert auto["id"] != deliberate["id"]
    row = next(r for r in _rows(client) if r["id"] == deliberate["id"])
    assert row["agent_name"] == "va-verifier"
    assert row["result_status"] == "tested"
    assert row["evidence_ref"] == "scans/proof.txt"
    assert row["command_run_id"] is None


def test_re_posting_the_same_run_amends_its_own_row(client, seeded_engagement):
    run = _command_run(client)

    first = _post_probe(client, command_run_id=run)
    again = _post_probe(client, command_run_id=run, notes="retry")

    assert again["id"] == first["id"]


def test_same_agent_re_record_amends_and_another_agent_gets_its_own_row(client, seeded_engagement):
    original = _post_probe(client, agent_name="va-a", result_status="attempted", evidence_ref="")
    amended = _post_probe(client, agent_name="va-a", result_status="tested")
    other = _post_probe(client, agent_name="va-b", result_status="no-signal", evidence_ref="")
    other_again = _post_probe(client, agent_name="va-b", result_status="blocked", evidence_ref="")

    assert amended["id"] == original["id"]
    assert amended["result_status"] == "tested"
    assert other["id"] != original["id"]
    assert other_again["id"] == other["id"]
    row = next(r for r in _rows(client) if r["id"] == original["id"])
    assert row["agent_name"] == "va-a"
    assert row["result_status"] == "tested"


def test_unknown_command_run_id_is_404(client, seeded_engagement):
    response = client.post(f"{BASE}/probe-runs", json=_probe(command_run_id=999999))
    assert response.status_code == 404, response.text


def test_probe_runs_command_run_id_migration_on_preexisting_db(isolate_settings):
    with sqlite3.connect(str(db_module.database_path())) as connection:
        connection.execute(
            """
            CREATE TABLE engagements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key TEXT NOT NULL UNIQUE,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                engagement_root TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            "INSERT INTO engagements (id, key, target, status, engagement_root) "
            "VALUES (1, 'legacy', 'https://example.com', 'in_progress', '/tmp/legacy')"
        )
        connection.execute(
            """
            CREATE TABLE assessment_probe_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id INTEGER NOT NULL,
                request_variant_id INTEGER,
                service_id INTEGER,
                coverage_item_id INTEGER,
                auth_context TEXT NOT NULL DEFAULT 'anonymous',
                input_slot TEXT NOT NULL DEFAULT 'unknown',
                attack_family TEXT NOT NULL,
                payload_family TEXT NOT NULL DEFAULT '',
                payload_value_hash TEXT NOT NULL DEFAULT '',
                probe_key TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                agent_name TEXT NOT NULL DEFAULT '',
                result_status TEXT NOT NULL DEFAULT 'tested',
                observed_http_status INTEGER,
                signal_type TEXT NOT NULL DEFAULT '',
                evidence_ref TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(engagement_id, probe_key),
                FOREIGN KEY(engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
            )
            """
        )
        connection.execute(
            "INSERT INTO assessment_probe_runs (id, engagement_id, attack_family, probe_key, tool_name) "
            "VALUES (1, 1, 'sqli', 'legacy-key', 'sqlmap')"
        )
        connection.commit()

    db_module.init_db()

    with db_module.get_connection() as connection:
        assert "command_run_id" in db_module._table_columns(connection, "assessment_probe_runs")
        row = connection.execute(
            "SELECT probe_key, command_run_id FROM assessment_probe_runs WHERE id = 1"
        ).fetchone()
        assert row["probe_key"] == "legacy-key"
        assert row["command_run_id"] is None


def test_command_run_search_finds_a_run_by_its_target_host(client, seeded_engagement):
    run = _command_run(
        client,
        command="httpx -l /engagements/acme/scans/live.txt -json",
        argv=["httpx", "-l", "/engagements/acme/scans/live.txt", "-json"],
        tool_name="httpx",
        target_host="api.example.com,portal.example.com",
    )

    rows = client.get(f"{BASE}/command-runs", params={"q": "portal.example.com"}).json()

    assert [row["id"] for row in rows] == [run]


def test_legacy_required_header_status_label_reads_as_already_present(client, seeded_engagement):
    run = _command_run(
        client,
        notes='{"target_facing":true,"required_header_status":"noop"}',
    )

    row = client.get(f"{BASE}/command-runs/{run}").json()

    assert '"required_header_status":"already_present"' in row["notes"]
