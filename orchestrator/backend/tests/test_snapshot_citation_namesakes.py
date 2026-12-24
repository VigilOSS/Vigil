"""A citation whose file name several sealed files share names every one of them.

Admin and client trees routinely carry same-named controllers. The nearest
spelling is not evidence of which file holds the cited code, so neither the
readiness blocker nor a refused write may present one namesake as "the
admitted location" and hide the rest.
"""
from __future__ import annotations

import importlib
import sqlite3

from app.services.state_manager import finding_snapshots as snapshots

readiness = importlib.import_module("app.services.state_manager.report_readiness")

_PATHS = (
    "admin/Controllers/OrderController.php",
    "client/Controllers/OrderController.php",
    "client/Models/Order.php",
)


def _roster(paths=_PATHS) -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE code_source_generation_files(engagement_id INTEGER, repo_id INTEGER, "
        "repo_generation INTEGER, file_id INTEGER, file_path TEXT, file_hash TEXT, "
        "language TEXT, loc INTEGER)"
    )
    connection.execute(
        "CREATE TABLE code_analysis_triggers(engagement_id INTEGER, repo_id INTEGER, "
        "target_file_path TEXT, target_file_id INTEGER)"
    )
    connection.executemany(
        "INSERT INTO code_source_generation_files VALUES (1, 1, 1, ?, ?, ?, 'php', 100)",
        [(index, path, "a" * 64) for index, path in enumerate(paths, start=1)],
    )
    return connection


def _finding(citation: str) -> dict[str, object]:
    return {
        "slug": "CH-101",
        "title": "Acme order export",
        "provenance": {
            "code_snapshot": {
                "repo_id": 1,
                "repo_generation": 1,
                "source_manifest_digest": "a" * 64,
            }
        },
        "details": {"sink": citation},
    }


def test_readiness_lists_every_admitted_namesake_and_claims_none() -> None:
    connection = _roster()
    [blocker] = readiness._details_citation_blockers(
        connection, 1, [_finding("export() at app/Controllers/OrderController.php:12")]
    )
    assert blocker["admitted_namesake_count"] == 2
    assert sorted(blocker["admitted_namesakes"]) == [
        "admin/Controllers/OrderController.php",
        "client/Controllers/OrderController.php",
    ]
    for namesake in blocker["admitted_namesakes"]:
        assert namesake in blocker["detail"]
    assert "the admitted location" not in blocker["detail"]


def test_a_single_namesake_is_still_offered_as_the_admitted_location() -> None:
    connection = _roster()
    [blocker] = readiness._details_citation_blockers(
        connection, 1, [_finding("load() at app/Models/Order.php:12")]
    )
    assert blocker["admitted_namesakes"] == ["client/Models/Order.php"]
    assert blocker["admitted_namesake_count"] == 1
    assert blocker["closest_admitted_path"] == "client/Models/Order.php"


def test_a_refused_write_names_every_namesake_and_the_read_that_lists_more() -> None:
    connection = _roster(
        tuple(f"module{index}/Controllers/OrderController.php" for index in range(7))
    )
    _row, reason = snapshots.snapshot_location_problem(
        connection, 1, 1, 1, "app/Controllers/OrderController.php", 12
    )
    assert "7 admitted files share its name" in reason
    assert "closest admitted path" not in reason
    assert "and 2 more" in reason
    assert "path_glob=*/OrderController.php" in reason


def _read_globs(read: str) -> list[str]:
    from urllib.parse import parse_qs, urlsplit

    query = read.split("'", 2)[1]
    return parse_qs(urlsplit(query).query)["path_glob"]


def test_the_namesake_read_matches_bracketed_and_special_names_literally() -> None:
    """A Next.js `[id].tsx` is the dynamic-route name where namesakes are most
    common; the read escapes glob characters and encodes the query, so it lists
    the files named exactly that and nothing else."""
    from fnmatch import fnmatchcase

    read = snapshots.namesakes_list_read(1, "app/posts/[id].tsx")
    globs = _read_globs(read)
    paths = ["app/users/[id].tsx", "[id].tsx", "app/i.tsx", "app/d.tsx"]
    matched = [path for path in paths if any(fnmatchcase(path, glob) for glob in globs)]
    assert matched == ["app/users/[id].tsx", "[id].tsx"]

    special = snapshots.namesakes_list_read(1, "src/a&b #1+c?.py")
    globs = _read_globs(special)
    assert any(fnmatchcase("lib/a&b #1+c?.py", glob) for glob in globs)
    assert not any(fnmatchcase("lib/a&b #1+cX.py", glob) for glob in globs)
