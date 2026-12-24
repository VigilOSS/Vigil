"""Resume-brief marks: auto-derived per-input cells and shared-target walls.

A kali run's auto-derived probe row (bound to its command run, slot `unknown`)
reads in the per-input grid like a deliberate per-input probe; the cell says
`auto`. Blocked-technique rows recorded for one technique and target under more
than one technique_key can disagree on their retry state; each such row names
the others, as `list-blocked-techniques` does.
"""
from __future__ import annotations

import sqlite3

from app import db as db_module
from tests.test_artifact_resume_api import BASE, _engagement_row_id, _write_engagement


def _seed(client, isolate_settings) -> int:
    _write_engagement(isolate_settings["engagements_dir"])
    response = client.get(f"/engagements/{BASE.split('/')[2]}")
    assert response.status_code == 200, response.text
    with sqlite3.connect(str(db_module.database_path())) as connection:
        return _engagement_row_id(connection)


def test_auto_derived_cells_and_shared_target_walls_are_marked(client, isolate_settings) -> None:
    engagement_id = _seed(client, isolate_settings)
    with sqlite3.connect(str(db_module.database_path())) as connection:
        for probe_key, slot, run_id in (("auto-1", "unknown", 41), ("manual-1", "query:id", None)):
            connection.execute(
                "INSERT INTO assessment_probe_runs (engagement_id, target_host, target_path, "
                "attack_family, probe_key, tool_name, input_slot, command_run_id, result_status) "
                "VALUES (?, 'app.example', '/api/orders', 'idor', ?, 'curl', ?, ?, 'tested')",
                (engagement_id, probe_key, slot, run_id),
            )
        for key, technique, ref in (
            ("ssrf:host:api", "SSRF", "api.example.com"),
            ("ssrf-egress:api", "ssrf", "API.example.com"),
            ("sqli:host:api", "SQLI", "api.example.com"),
        ):
            connection.execute(
                "INSERT INTO assessment_blocked_techniques (engagement_id, technique_key, "
                "technique, target_kind, target_ref, reason, retry_state, evidence_ref, notes, "
                "provenance_json) VALUES (?, ?, ?, 'host', ?, 'egress wall', 'retryable', '', '', "
                "'{}')",
                (engagement_id, key, technique, ref),
            )
        ids = dict(connection.execute(
            "SELECT technique_key, id FROM assessment_blocked_techniques WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchall())

    brief = client.get(f"{BASE}/resume-brief").json()

    cells = {cell["input_slot"]: cell for cell in brief["per_input_coverage"]["cells"]}
    assert cells["unknown"]["auto"] is True
    assert cells["query:id"]["auto"] is False
    rows = {row["technique_key"]: row for row in brief["attempts"]["blocked_techniques"]}
    assert rows["ssrf:host:api"]["shared_target_ids"] == [ids["ssrf-egress:api"]]
    assert rows["ssrf-egress:api"]["shared_target_ids"] == [ids["ssrf:host:api"]]
    assert rows["sqli:host:api"]["shared_target_ids"] == []
