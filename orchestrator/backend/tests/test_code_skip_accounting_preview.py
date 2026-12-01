from test_code_analysis_api import (
    _classify_file,
    _close_queue_item,
    _queue_file,
    _seed_repo_files,
)


def test_skip_accounting_preview_reads_current_classifications_and_attempts(client, isolate_settings):
    key = "2026-11-15-acme-skip-accounting"
    repo, files = _seed_repo_files(client, isolate_settings, key, repo_key="acme")
    parser = next(file for file in files if file["file_path"] == "src/parser.py")
    helper = next(file for file in files if file["file_path"] == "src/helpers.py")
    base = f"/engagements/{key}/assessment/code"
    preview = f"{base}/files/skip-accounting?repo_id={repo['id']}"

    _classify_file(client, key, parser["id"], "skip", 0)
    _classify_file(client, key, helper["id"], "skip", 0)
    queued = _queue_file(client, key, parser["id"], 0)
    assert queued.status_code == 201, queued.text

    response = client.get(f"{preview}&limit=1")
    assert response.status_code == 200, response.text
    assert response.json() == {
        "total": 2, "count": 1, "offset": 0, "has_more": True,
        "items": [{
            "file_id": helper["id"], "repo_id": repo["id"],
            "file_path": "src/helpers.py", "skip_reason": "generated-code",
            "queue_item_id": None, "queue_status": None, "accounting_status": "unqueued",
        }],
    }
    next_page = client.get(f"{preview}&limit=1&offset=1").json()
    assert next_page["has_more"] is False
    (item,) = next_page["items"]
    assert item["file_id"] == parser["id"]
    assert item["queue_status"] == "pending"
    assert item["accounting_status"] == "needs_closeout"

    claimed = client.post(
        f"{base}/analysis-queue/fetch",
        json={"agent_name": "acme-reviewer", "limit": 1},
    )
    assert claimed.status_code == 200, claimed.text
    (attempt,) = claimed.json()
    leased = client.get(preview).json()["items"][1]
    assert leased == {
        **item, "queue_item_id": attempt["id"],
        "queue_status": "processing", "accounting_status": "leased",
    }
    completed = _close_queue_item(
        client, key, attempt, disposition="skipped", skip_reason="generated-code",
        notes="Acme generated input",
    )
    assert completed.status_code == 200, completed.text
    completed_item = client.get(preview).json()["items"][1]
    assert completed_item == {
        **leased, "queue_status": "done", "accounting_status": "accounted",
    }

    followup = client.post(
        f"{base}/analysis-queue",
        json={
            "mode": "reanalysis", "reason": "Acme operator requested a follow-up review",
            "items": [{"file_id": parser["id"], "priority": 0, "supersedes": attempt["id"]}],
        },
    )
    assert followup.status_code == 201, followup.text
    assert followup.json()["reanalysis"] == 1
    followup_item = client.get(preview).json()["items"][1]
    assert followup_item["queue_item_id"] == followup.json()["outcomes"][0]["queue_item_id"]
    assert followup_item["queue_status"] == "pending"
    assert followup_item["accounting_status"] == "review_required"

    _classify_file(client, key, parser["id"], "high", 60)
    assert client.get(preview).json()["items"] == response.json()["items"]
