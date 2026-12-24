"""The coverage summary names per-repository queue progress and reviewed structural debt.

Two operator-visible gaps: a repository that was ingested but never queued or
hunted was visible only to someone who already suspected its id, and a file
reviewed while its structural index could not vouch for it (degraded,
unsupported or a truncated artifact) dropped out of every debt count the
moment a review landed.
"""
from __future__ import annotations

import sqlite3

from test_code_analysis_api import (
    _create_files,
    _create_repo,
    _seed_reviewed_parser,
    write_engagement,
)


def _base(engagement_key: str) -> str:
    return f"/engagements/{engagement_key}/assessment/code"


def _seed(client, isolate_settings, engagement_key: str):
    repo, parser, _, _ = _seed_reviewed_parser(client, isolate_settings, engagement_key)
    db_path = isolate_settings["data_dir"] / "orchestrator.sqlite3"
    with sqlite3.connect(str(db_path)) as connection:
        connection.execute(
            "UPDATE code_files SET structural_analysis_status = 'degraded' WHERE id = ?",
            (parser["id"],),
        )
        connection.execute(
            "UPDATE code_files SET structural_artifact_truncated = 1"
            " WHERE repo_id = ? AND file_path = 'src/helpers.py'",
            (repo["id"],),
        )
        connection.commit()
    idle = _create_repo(client, engagement_key, repo_key=f"{engagement_key}-idle")
    _create_files(client, engagement_key, int(idle["id"]))
    return repo, idle


def test_coverage_reports_each_repository_queue_progress(client, isolate_settings):
    engagement_key = "2026-12-24-coverage-repo-progress"
    repo, idle = _seed(client, isolate_settings, engagement_key)

    coverage = client.get(f"{_base(engagement_key)}/coverage").json()

    progress = {row["repo_id"]: row for row in coverage["repo_progress"]}
    assert set(progress) == {repo["id"], idle["id"]}
    hunted = progress[repo["id"]]
    assert (hunted["admitted_files"], hunted["queued_files"]) == (2, 1)
    assert (hunted["finished_files"], hunted["reviewed_files"]) == (1, 1)
    assert hunted["queue_lanes"] == {"done": 1}
    assert hunted["repo_key"] == repo["repo_key"]
    never = progress[idle["id"]]
    assert (never["admitted_files"], never["queued_files"], never["reviewed_files"]) == (2, 0, 0)
    assert never["queue_lanes"] == {}

    scoped = client.get(f"{_base(engagement_key)}/coverage?repo_id={idle['id']}").json()
    assert [row["repo_id"] for row in scoped["repo_progress"]] == [idle["id"]]


def test_a_file_reviewed_over_a_degraded_index_stays_counted_and_listable(
    client, isolate_settings
):
    engagement_key = "2026-12-24-coverage-reviewed-structural-debt"
    repo, _ = _seed(client, isolate_settings, engagement_key)
    reference = _create_repo(
        client, engagement_key, repo_key=f"{engagement_key}-ref", repo_role="reference"
    )
    _create_files(client, engagement_key, int(reference["id"]))
    with sqlite3.connect(str(isolate_settings["data_dir"] / "orchestrator.sqlite3")) as connection:
        connection.execute(
            "UPDATE code_files SET structural_analysis_status = 'degraded' WHERE repo_id = ?",
            (reference["id"],),
        )
        connection.commit()
    base = _base(engagement_key)

    reviewed = client.get(f"{base}/coverage").json()["gate"]["reviewed_structural_debt"]

    assert reviewed["count"] == 1
    assert reviewed["by_status"] == {"degraded": 1}
    assert reviewed["artifact_truncated"] == 0
    assert reviewed["by_classification"] == {"high": 1}
    assert [row["file_path"] for row in reviewed["sample"]] == ["src/parser.py"]
    assert reviewed["omitted"] == 0
    assert "structural_debt=reviewed" in reviewed["full_list"]

    listed = client.get(f"{base}/files?structural_debt=reviewed").json()
    assert [row["file_path"] for row in listed["items"]] == ["src/parser.py"]
    # A reference repository owes no review, so its degraded files are no debt.
    unreviewed = client.get(f"{base}/files?structural_debt=unreviewed").json()
    assert [(row["repo_id"], row["file_path"]) for row in unreviewed["items"]] == [
        (repo["id"], "src/helpers.py")
    ]
    assert client.get(f"{base}/files?structural_debt=other").status_code in {400, 422}

    scoped = client.get(f"{base}/coverage?repo_id={repo['id']}").json()
    assert f"repo_id={repo['id']}" in scoped["gate"]["reviewed_structural_debt"]["full_list"]


def test_a_byte_identical_copy_names_the_repository_it_duplicates(
    client, isolate_settings, monkeypatch
):
    """A copy ingested under a new repo key owes the whole review again; both
    copies name each other so the operator can demote one with --role reference."""
    engagement_key = "2026-12-24-coverage-identical-repos"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    original = _create_repo(client, engagement_key, repo_key="acme-portal")
    _create_files(client, engagement_key, int(original["id"]))
    copy = _create_repo(client, engagement_key, repo_key="acme-portal-copy")
    commits: list[dict] = []
    post = client.post

    def _recording_post(url, *args, **kwargs):
        response = post(url, *args, **kwargs)
        if url.endswith("/refresh/commit"):
            commits.append(response.json())
        return response

    monkeypatch.setattr(client, "post", _recording_post)
    _create_files(client, engagement_key, int(copy["id"]))
    monkeypatch.setattr(client, "post", post)
    # The commit receipt names the copy's twin, which is what ingest warns from.
    assert commits[-1]["identical_content_repos"] == [
        {"repo_id": original["id"], "repo_key": "acme-portal", "repo_role": "analysis"}
    ]
    unrelated = _create_repo(client, engagement_key, repo_key="acme-empty")
    base = _base(engagement_key)

    progress = {row["repo_id"]: row for row in client.get(f"{base}/coverage").json()["repo_progress"]}

    assert progress[copy["id"]]["identical_content_repos"] == [
        {"repo_id": original["id"], "repo_key": "acme-portal", "repo_role": "analysis"}
    ]
    assert [row["repo_id"] for row in progress[original["id"]]["identical_content_repos"]] == [
        copy["id"]
    ]
    assert progress[unrelated["id"]]["identical_content_repos"] == []

    [scoped] = client.get(f"{base}/repos/review-progress?repo_id={copy['id']}").json()
    assert scoped["identical_content_repos"][0]["repo_id"] == original["id"]


def test_a_copy_demoted_to_reference_no_longer_reads_as_owed_twice(client, isolate_settings):
    """Only an identical ANALYSIS repository implies a second review: once the copy
    is re-ingested as reference (the remedy), the original names no twin."""
    engagement_key = "2026-12-24-coverage-identical-reference"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    original = _create_repo(client, engagement_key, repo_key="acme-portal")
    _create_files(client, engagement_key, int(original["id"]))
    copy = _create_repo(client, engagement_key, repo_key="acme-portal-copy")
    _create_files(client, engagement_key, int(copy["id"]))
    db_path = isolate_settings["data_dir"] / "orchestrator.sqlite3"
    with sqlite3.connect(str(db_path)) as connection:
        connection.execute(
            "UPDATE code_repos SET repo_role = 'reference' WHERE id = ?", (copy["id"],)
        )
        connection.commit()

    progress = {
        row["repo_id"]: row
        for row in client.get(f"{_base(engagement_key)}/coverage").json()["repo_progress"]
    }
    assert progress[original["id"]]["identical_content_repos"] == []
