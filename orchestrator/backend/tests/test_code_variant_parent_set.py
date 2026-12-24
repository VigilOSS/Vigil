"""`code/variant-parents` serves the exact root set a variant dispatch freezes.

`agent start --role code-variant-hunter` must register the current Phase 2
root set for one repository, and the backend refuses any other. This read is
that set, from the same computation dispatch validation applies, so the helper
can freeze it instead of an operator copying it out of a readiness blocker.
"""
from __future__ import annotations

from app.services import code_analysis
from app.services.variant_scopes import variant_parent_finding_set_digest
from test_code_analysis_api import write_engagement
from test_code_readiness_remedies import _complete_ready_repo, _record_code_finding


def test_variant_parent_read_matches_what_dispatch_validation_accepts(
    client, isolate_settings
) -> None:
    engagement_key = "2026-12-24-acme-variant-parent-set"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    repo, _files, base = _complete_ready_repo(client, isolate_settings, engagement_key)
    repo_id = int(repo["id"])

    empty = client.get(f"{base}/variant-parents?repo_id={repo_id}")
    assert empty.status_code == 200, empty.text
    assert empty.json()["parent_finding_slugs"] == []

    _record_code_finding(client, engagement_key, repo_id, "VP-002", "high")
    _record_code_finding(client, engagement_key, repo_id, "VP-001", "medium")
    response = client.get(f"{base}/variant-parents?repo_id={repo_id}")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["repo_id"] == repo_id
    assert payload["parent_finding_slugs"] == ["VP-001", "VP-002"]
    assert payload["parent_finding_set_digest"] == variant_parent_finding_set_digest(
        ["VP-001", "VP-002"]
    )
    engagement_id = int(client.get(f"/engagements/{engagement_key}").json()["id"])
    with code_analysis.get_connection() as connection:
        code_analysis.validate_variant_dispatch_parent_scope(
            connection, engagement_id, payload["parent_finding_slugs"]
        )


def test_variant_parent_read_refuses_an_unknown_repository(client, isolate_settings) -> None:
    engagement_key = "2026-12-24-acme-variant-parent-unknown"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    _repo, _files, base = _complete_ready_repo(client, isolate_settings, engagement_key)
    response = client.get(f"{base}/variant-parents?repo_id=9999")
    assert response.status_code == 404, response.text
    assert "9999" in response.json()["detail"]
