"""A refresh commit must not bind one SQL parameter per admitted file.

Promoting a source generation looked up every staged file in a single
``IN (...)`` query. SQLite caps bound parameters per statement
(``SQLITE_MAX_VARIABLE_NUMBER``, 32766 by default), so committing a refresh of
a repository with more admitted files than that failed with "too many SQL
variables" and left the new generation unpublished. The test lowers the cap on
the promoting connection so a small repository exercises the same boundary.
"""
from __future__ import annotations

import sqlite3

from app import db as db_module
from app.services import code_analysis
from tests.test_code_analysis_api import _refresh_repo_files, _seed_repo, _source_hash

_PARAMETER_LIMIT = 40


def _record(path: str, label: str) -> dict[str, object]:
    return {
        "file_path": path,
        "language": "python",
        "loc": 12,
        "file_hash": _source_hash(label),
        "header_snippet": "",
        "git_churn_score": 0,
        "has_past_cve_fix": False,
    }


def test_refresh_commit_promotes_more_files_than_one_statement_can_bind(
    client, isolate_settings, monkeypatch
):
    key = "2026-12-28-refresh-parameter-limit"
    repo = _seed_repo(client, isolate_settings, key, repo_key=f"{key}-repo")
    repo_id = int(repo["id"])
    file_count = _PARAMETER_LIMIT * 3
    records = [_record(f"src/module_{index:04d}.py", f"m{index}") for index in range(file_count)]

    original = code_analysis._record_source_generation

    def limited(connection, **kwargs):
        previous = connection.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, _PARAMETER_LIMIT)
        try:
            return original(connection, **kwargs)
        finally:
            connection.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, previous)

    monkeypatch.setattr(code_analysis, "_record_source_generation", limited)

    rows = _refresh_repo_files(client, key, repo_id, records)

    assert sorted(str(row["file_path"]) for row in rows) == sorted(
        str(record["file_path"]) for record in records
    )
    generation = int(
        client.get(f"/engagements/{key}/assessment/code/repos/{repo_id}").json()[
            "active_generation"
        ]
    )
    with db_module.get_connection() as connection:
        promoted = connection.execute(
            """
            SELECT COUNT(*) FROM code_source_generation_files
            WHERE repo_id = ? AND repo_generation = ?
            """,
            (repo_id, generation),
        ).fetchone()[0]
    assert promoted == file_count
