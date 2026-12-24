"""`code-record classify` computes `analysis_priority` from recorded facts.

The scoring is the code-architecture-mapping table: a tier base, the file's
rank in the repository's churn map, the entry-point distance the architect
records, and its security history, capped inside the tier. The backend holds
the churn ranks and the ingest's security-history flag, so a classification
records only the tier, the hops and (when known) a CVE-naming commit, and the
stored priority, which queue items must equal, is never hand arithmetic.
"""
from __future__ import annotations

import json

from app import db as db_module
from test_code_analysis_api import _create_files, _create_repo, write_engagement


def _seed(client, isolate_settings, engagement_key: str, *, churn: dict[str, int], cve_paths=()):
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    repo = _create_repo(client, engagement_key, repo_key=f"{engagement_key}-repo")
    files = {row["file_path"]: row for row in _create_files(client, engagement_key, int(repo["id"]))}
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE code_repos SET git_churn_json = ? WHERE id = ?",
            (json.dumps({"churn_scores": churn}), int(repo["id"])),
        )
        for path in cve_paths:
            connection.execute(
                "UPDATE code_files SET has_past_cve_fix = 1 WHERE id = ?",
                (int(files[path]["id"]),),
            )
    return files, f"/engagements/{engagement_key}/assessment/code"


def _classify(client, base: str, items: list[dict]):
    return client.post(f"{base}/files/bulk-classify", json={"classifications": items})


def _item(file_row, classification: str, **extra) -> dict:
    return {
        "file_id": int(file_row["id"]),
        "classification": classification,
        "role": "parser",
        "slot_types": ["NETWORK-INPUT"] if classification in {"critical", "high"} else [],
        **extra,
    }


def test_an_omitted_priority_is_computed_and_returned_with_its_components(
    client, isolate_settings
):
    # Rank is the literal position in the churn map: helpers is 1st, parser 2nd.
    files, base = _seed(
        client, isolate_settings, "2026-12-24-acme-priority-computed",
        churn={"src/helpers.py": 9, "src/parser.py": 4},
        cve_paths=("src/parser.py",),
    )
    response = _classify(client, base, [
        _item(files["src/helpers.py"], "critical", entry_point_hops=0, security_history="cve_id"),
        _item(files["src/parser.py"], "high", entry_point_hops=1),
    ])
    assert response.status_code == 200, response.text
    by_path = {row["file_path"]: row for row in response.json()["priorities"]}

    critical = by_path["src/helpers.py"]
    assert critical["source"] == "computed"
    assert critical["components"] == {
        "classification_base": 80,
        "git_churn_bonus": 15,
        "entry_point_proximity": 15,
        "past_cve_bonus": 20,
        "cap": 100,
    }
    assert critical["analysis_priority"] == 100
    high = by_path["src/parser.py"]
    # 50 + churn rank 2 (15) + one hop (10) + the ingest flag (10) = 85, capped at 79.
    assert high["components"]["past_cve_bonus"] == 10
    assert high["analysis_priority"] == 79

    stored = {
        row["file_path"]: row["analysis_priority"]
        for row in client.get(f"{base}/files?limit=100").json()["items"]
    }
    assert stored == {"src/helpers.py": 100, "src/parser.py": 79}


def test_unranked_unflagged_files_score_their_base_and_skip_scores_zero(
    client, isolate_settings
):
    files, base = _seed(client, isolate_settings, "2026-12-24-acme-priority-base", churn={})
    response = _classify(client, base, [
        _item(files["src/parser.py"], "medium"),
        _item(files["src/helpers.py"], "skip", skip_reason="generated-code"),
    ])
    assert response.status_code == 200, response.text
    by_path = {row["file_path"]: row for row in response.json()["priorities"]}
    assert by_path["src/parser.py"]["analysis_priority"] == 20
    assert by_path["src/helpers.py"]["analysis_priority"] == 0


def test_an_explicit_priority_stays_band_checked_and_reports_the_computed_value(
    client, isolate_settings
):
    files, base = _seed(client, isolate_settings, "2026-12-24-acme-priority-explicit", churn={})
    accepted = _classify(client, base, [_item(files["src/parser.py"], "medium", analysis_priority=33)])
    assert accepted.status_code == 200, accepted.text
    (row,) = accepted.json()["priorities"]
    assert row["source"] == "explicit"
    assert row["analysis_priority"] == 33
    assert row["computed_analysis_priority"] == 20

    refused = _classify(client, base, [_item(files["src/parser.py"], "medium", analysis_priority=70)])
    assert refused.status_code == 400, refused.text
    assert "between 20 and 49" in refused.json()["detail"]


def test_entry_point_hops_beyond_two_are_refused(client, isolate_settings):
    files, base = _seed(client, isolate_settings, "2026-12-24-acme-priority-hops", churn={})
    response = _classify(client, base, [_item(files["src/parser.py"], "medium", entry_point_hops=3)])
    assert response.status_code == 422, response.text
