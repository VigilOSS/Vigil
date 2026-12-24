"""`analysis-queue/stats?repo_id=N` counts one repository's lanes, never the engagement's.

An operator checking one repository's coverage reads these counts as that
repository's; an engagement-wide total under a repo filter is a plausible wrong
answer, and an unknown repository must be refused rather than answered.
"""
from __future__ import annotations

from test_code_analysis_api import (
    _classify_file,
    _create_files,
    _create_repo,
    _queue_file,
    _queue_stats,
    write_engagement,
)


def _base(engagement_key: str) -> str:
    return f"/engagements/{engagement_key}/assessment/code"


def test_queue_stats_count_only_the_requested_repository(client, isolate_settings):
    engagement_key = "2026-12-24-queue-stats-repo-scope"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    queued = _create_repo(client, engagement_key, repo_key="acme-portal")
    for row in _create_files(client, engagement_key, int(queued["id"])):
        _classify_file(client, engagement_key, int(row["id"]), "critical", 80)
        assert _queue_file(client, engagement_key, row["id"], 80).status_code == 201
    unqueued = _create_repo(client, engagement_key, repo_key="acme-widgets")
    _create_files(client, engagement_key, int(unqueued["id"]))
    base = _base(engagement_key)

    assert client.get(f"{base}/analysis-queue/stats").json() == _queue_stats(
        pending=2, total=2, historical_total=2
    )
    scoped = client.get(f"{base}/analysis-queue/stats?repo_id={queued['id']}")
    assert scoped.status_code == 200, scoped.text
    assert scoped.json() == _queue_stats(
        pending=2, total=2, historical_total=2, repo_id=queued["id"]
    )
    empty = client.get(f"{base}/analysis-queue/stats?repo_id={unqueued['id']}")
    assert empty.json() == _queue_stats(repo_id=unqueued["id"])


def test_queue_stats_refuse_an_unknown_repository(client, isolate_settings):
    engagement_key = "2026-12-24-queue-stats-unknown-repo"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    _create_repo(client, engagement_key, repo_key="acme-portal")

    response = client.get(f"{_base(engagement_key)}/analysis-queue/stats?repo_id=99999")

    assert response.status_code == 404
    detail = response.json()["detail"]
    assert "99999" in detail and "vigil assess fetch code/repos" in detail
