"""Default `code-coverage` shows each repository's queue progress and reviewed structural debt.

A repository ingested but never queued or hunted, and a file reviewed while its
structural index could not vouch for it, were both invisible in the default
view; each now has a line with the command that lists the files behind it.
"""
from __future__ import annotations

from collections import Counter

from assess.commands import code_coverage


def _progress(repo_id: int, name: str, admitted: int, lanes: dict, reviewed: int, **extra) -> dict:
    return {
        "repo_id": repo_id, "repo_role": "analysis", "repo_key": f"{name}-key", "name": name,
        "admitted_files": admitted, "queued_files": sum(lanes.values()), "queue_lanes": lanes,
        "finished_files": lanes.get("done", 0), "reviewed_files": reviewed,
        "finished_not_reviewed": [], **extra,
    }


def test_each_repository_prints_admitted_queued_finished_and_reviewed(capsys):
    code_coverage._print_coverage(
        {
            "total_files": 9,
            "repo_progress": [
                _progress(3, "acme-portal", 4, {"done": 3, "pending": 1}, 3),
                _progress(4, "acme-widgets", 3, {"pending": 3}, 0),
                _progress(5, "acme-admin", 2, {}, 0),
            ],
        },
        structural_debt_by_classification=Counter(),
        include_review_quality=False,
    )
    out = capsys.readouterr().out

    assert "Repository Progress:" in out
    assert (
        "  repo 3 acme-portal: 4 admitted | 4 queued (done 3, pending 1) | 3 finished | 3 reviewed"
        in out
    )
    assert "repo 4 acme-widgets: 3 admitted | 3 queued (pending 3) | 0 finished | 0 reviewed" in out
    assert "no queued file has been reviewed" in out
    assert "repo 5 acme-admin: 2 admitted | 0 queued | 0 finished | 0 reviewed" in out
    assert "2 admitted file(s) have no current queue row" in out
    assert "code/files?accounting=unqueued&repo_id=5" in out


def test_files_reviewed_over_structural_debt_are_counted_with_the_full_list(capsys):
    code_coverage._print_reviewed_structural_debt(
        {
            "gate": {
                "reviewed_structural_debt": {
                    "count": 12,
                    "by_status": {"complete": 1, "degraded": 11},
                    "artifact_truncated": 1,
                    "by_classification": {"critical": 2, "high": 10},
                    "sample": [
                        {"repo_id": 3, "file_path": "web/assets/main-acme.js",
                         "classification": "critical", "loc": 8000,
                         "structural_source_size": 4_000_000,
                         "structural_analysis_status": "degraded",
                         "structural_artifact_truncated": False},
                    ],
                    "omitted": 11,
                    "full_list": "vigil assess fetch 'code/files?structural_debt=reviewed&limit=10000'",
                }
            }
        }
    )
    out = capsys.readouterr().out

    assert "Reviewed Over Structural Debt: 12 reviewed file(s)" in out
    assert "complete 1, degraded 11; artifact truncated 1" in out
    assert "critical 2, high 10" in out
    assert "repo 3: web/assets/main-acme.js critical degraded, 4,000,000 bytes, 8,000 lines" in out
    assert "... +11 more" in out
    assert "Every file: vigil assess fetch 'code/files?structural_debt=reviewed&limit=10000'" in out


def test_debt_summary_labels_truncation_as_artifact_truncation(capsys):
    code_coverage._print_debt_summary(
        {"structural_debt": [{"repo_id": 1, "file_path": "a.js", "classification": "high",
                              "structural_analysis_status": "complete",
                              "structural_artifact_truncated": True}]},
        show_all=False,
    )
    assert "artifact truncated=1" in capsys.readouterr().out


def test_next_gate_names_the_repositories_behind_each_blocker(capsys):
    code_coverage._print_next_gate(
        "verify-variant",
        {
            "target_phase": "verify-variant",
            "transition_ready": False,
            "blockers": [
                {"code": "admitted_files_unaccounted", "repo_id": 5},
                {"code": "admitted_files_unaccounted", "repo_id": 4},
                {"code": "analysis_queue_active", "repo_id": 4},
                {"code": "deliverable_qc"},
            ],
        },
        debt_paths=False,
    )
    out = capsys.readouterr().out

    assert (
        "  blockers: admitted_files_unaccounted (repo 4, 5), analysis_queue_active (repo 4), "
        "deliverable_qc" in out
    )


def test_a_repository_with_identical_content_names_the_copy_and_the_remedy(capsys):
    code_coverage._print_repo_progress(
        {
            "repo_progress": [
                _progress(
                    6, "acme-portal-copy", 2, {}, 0,
                    identical_content_repos=[
                        {"repo_id": 3, "repo_key": "acme-portal", "repo_role": "analysis"}
                    ],
                ),
            ]
        }
    )
    out = capsys.readouterr().out

    assert "same file hashes as repo 3 acme-portal (analysis)" in out
    assert (
        "vigil assess code-ingest <repo-path> --repo-key acme-portal-copy-key --role reference"
        in out
    )
