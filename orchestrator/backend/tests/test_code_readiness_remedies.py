"""Every code-track readiness blocker names the verb that clears it.

A blocker that states a condition and no remedy is a dead end, and two of them
are worse than that:

* `code_leads_unresolved` gates the code track's `complete` edge, which
  `transition_phase` refuses to `--force` at all — so an unanswered lead with no
  named clearing verb can leave an engagement unable to finish.
* `analysis_queue_active` counts `error` rows that `reset-stale` cannot touch
  (it sweeps `processing` only), so the only escape an operator could find was
  `--force`, which drops those files' coverage silently.

These pin the remedy, not the prose: each assertion names the verb an operator
has to run, and the active/errored split that says which one applies.
"""
from __future__ import annotations

from app.services import code_analysis
from test_code_analysis_api import (
    _claim_file_for_analysis,
    _classify_file,
    _complete_structural_payload,
    _create_files,
    _create_repo,
    _ensure_finding_author_dispatch,
    _finding_code_snapshot,
    _seed_repo_files,
    _verify_code_finding,
    write_engagement,
)
from test_code_lead_bindings import (
    _bind,
    _blockers_by_code,
    _readiness,
    _record_lead,
    _seed_repo_with_files,
)


def test_unresolved_lead_blocker_names_the_disposition_verb(client, isolate_settings):
    engagement_key = "2026-11-06-code-lead-remedy"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    repo, _files = _seed_repo_with_files(client, engagement_key)
    lead = _record_lead(client, engagement_key, "Unanswered prior art")
    assert _bind(
        client,
        engagement_key,
        note_id=int(lead["id"]),
        repo_id=int(repo["id"]),
        file_path="src/parser.py",
    ).status_code == 201

    blocker = _blockers_by_code(_readiness(client, engagement_key))[
        "code_leads_unresolved"
    ]

    message = blocker["message"]
    assert "vigil assess intel update note" in message
    assert "lead_status" in message
    assert "resolved" in message


def test_errored_queue_blocker_separates_errored_rows_and_names_retry_error(
    client, isolate_settings
):
    engagement_key = "2026-11-06-code-errored-queue-remedy"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    repo = _create_repo(client, engagement_key, repo_key="errored-queue-remedy-repo")
    base = f"/engagements/{engagement_key}/assessment/code"
    files = _create_files(client, engagement_key, int(repo["id"]))
    parser = next(row for row in files if row["file_path"] == "src/parser.py")
    helper = next(row for row in files if row["file_path"] == "src/helpers.py")
    _classify_file(client, engagement_key, int(parser["id"]), "high", 70)
    _classify_file(client, engagement_key, int(helper["id"]), "high", 60)

    pending_claim = _claim_file_for_analysis(
        client, engagement_key, int(helper["id"]), agent_name="hunter-pending"
    )
    assert pending_claim["status"] == "processing"
    errored_claim = _claim_file_for_analysis(
        client, engagement_key, int(parser["id"]), agent_name="hunter-errored"
    )
    errored = client.post(
        f"{base}/analysis-queue/error",
        json={
            "item_ids": [errored_claim["id"]],
            "agent_name": errored_claim["agent_name"],
            "lease_token": errored_claim["lease_token"],
            "notes": "the toolchain was unavailable",
        },
    )
    assert errored.status_code == 200, errored.text

    blocker = _blockers_by_code(_readiness(client, engagement_key, "verify-variant"))[
        "analysis_queue_active"
    ]
    message = blocker["message"]
    # The leading number stays the total the Code view counts, and the split
    # follows it because the two halves need different remedies.
    assert message.startswith("Repository has 2 active or errored")
    assert "1 active, 1 errored" in message
    assert "code-dispatch retry-error" in message
    assert "code-dispatch reset-stale" in message

    retried = client.post(
        f"{base}/analysis-queue/retry-error",
        json={"item_ids": [errored_claim["id"]], "reason": "toolchain restored"},
    )
    assert retried.status_code == 200, retried.text
    cleared = _blockers_by_code(_readiness(client, engagement_key, "verify-variant"))[
        "analysis_queue_active"
    ]["message"]
    assert "errored" not in cleared
    assert cleared.startswith("Repository has 2 active analysis queue item(s)")
    assert "code-dispatch retry-error" not in cleared


# ──────────────────────────────────────────────────────────────
# Blockers carry the items they count (G-07) and the verb that clears them
# ──────────────────────────────────────────────────────────────

def _list_fields(blocker: dict, key: str) -> tuple[list, int, str]:
    return blocker[key], blocker["omitted"], blocker["full_list"]


def _complete_ready_repo(client, isolate_settings, engagement_key: str):
    """A repository whose only `complete` blockers come from what a test adds."""
    repo, files = _seed_repo_files(
        client, isolate_settings, engagement_key, repo_key=f"{engagement_key}-repo"
    )
    base = f"/engagements/{engagement_key}/assessment/code"
    binding = client.get(f"{base}/repos/{repo['id']}").json()
    assert client.post(
        f"{base}/files/bulk-structural-metadata",
        json=_complete_structural_payload(
            repo_id=int(repo["id"]),
            repo_generation=int(binding["active_generation"]),
            source_manifest_digest=str(binding["source_manifest_digest"]),
            updates=[
                {
                    "file_id": row["id"],
                    "source_sha256": row["file_hash"],
                    "total_functions": 1,
                    "total_entry_points": 0,
                    "total_sinks": 0,
                    "total_exports": 0,
                }
                for row in files
            ],
        ),
    ).status_code == 200
    assert client.post(
        f"{base}/threat-model",
        json={
            "repo_id": repo["id"],
            "repo_generation": binding["active_generation"],
            "source_manifest_digest": binding["source_manifest_digest"],
            "threat_model": {"trust_boundaries": []},
        },
    ).status_code == 200
    for row in files:
        _classify_file(client, engagement_key, int(row["id"]), "low", 10)
    return repo, files, base


def _record_code_finding(client, engagement_key: str, repo_id: int, slug: str, severity: str):
    author = f"AUTHOR-{slug}"
    _ensure_finding_author_dispatch(client, engagement_key, author)
    response = client.post(
        f"/engagements/{engagement_key}/assessment/findings",
        json={
            "slug": slug,
            "title": f"Acme parser defect {slug}",
            "severity": severity,
            "workflow_status": "active",
            "verification_status": "unreviewed",
            "defect_family": "injection",
            "root_cause_key": f"acme-{slug.lower()}",
            "auth_context": "anonymous",
            "canonical_location": "file:src/parser.py:1",
            "summary": "A parser defect in the Acme fixture.",
            "evidence_ref": "tools/analysis-state/acme.json",
            "notes": "",
            "source_name": "code-vuln-hunter",
            "details": {"evidence": "parser accepts attacker-controlled length"},
            "provenance": {
                "agent_id": author,
                "agent_name": "code-vuln-hunter",
                "code_snapshot": _finding_code_snapshot(client, engagement_key, repo_id),
            },
            "links": [],
        },
    )
    assert response.status_code == 201, response.text


def _record_blind_accept(client, engagement_key: str, slug: str) -> None:
    base = f"/engagements/{engagement_key}/assessment"
    for agent_id, role in (
        (f"WRITE-{slug}", "report-writer"),
        (f"REVIEW-{slug}", "blind-reviewer"),
    ):
        dispatch = client.post(
            f"{base}/dispatches",
            json={"agent_id": agent_id, "agent_role": role, "task": f"review {slug}"},
        )
        assert dispatch.status_code == 201, dispatch.text
    recorded = client.post(
        f"{base}/dispatch-decisions",
        json={
            "kind": "blind_triage_verdict",
            "payload": {
                "finding_slug": slug,
                "verdict": "Accept@P3",
                "packet_id": "a" * 64,
                "reviewer_dispatch_agent_id": f"REVIEW-{slug}",
                "writer_dispatch_agent_id": f"WRITE-{slug}",
            },
            "surfaced_to_user": False,
        },
    )
    assert recorded.status_code == 201, recorded.text


def test_blind_triage_blocker_reads_verdicts_and_skips_false_positives(
    client, isolate_settings
):
    engagement_key = "2026-12-24-acme-code-blind-triage"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    repo, _files, _base = _complete_ready_repo(client, isolate_settings, engagement_key)
    repo_id = int(repo["id"])
    _record_code_finding(client, engagement_key, repo_id, "CB-001", "medium")
    _record_code_finding(client, engagement_key, repo_id, "CB-002", "high")
    _record_code_finding(client, engagement_key, repo_id, "CB-003", "info")
    _verify_code_finding(client, engagement_key, repo_id, "CB-001")
    _verify_code_finding(client, engagement_key, repo_id, "CB-002", disposition="false_positive")

    blockers = _blockers_by_code(_readiness(client, engagement_key))
    # An unreviewed finding is one cause with one blocker.
    unverified = blockers["findings_unverified"]
    assert _list_fields(unverified, "sample_slugs")[:2] == (["CB-003"], 0)
    assert "finding verify" in unverified["message"]
    blind = blockers["findings_blind_triage_incomplete"]
    assert blind["sample_slugs"] == ["CB-001"]
    assert blind["message"].startswith("1 ")
    assert "--kind blind_triage_verdict" in blind["message"]
    # Deliverable QC, like the web gate: an audited --force may override it.
    assert blind["overrideable"] is True
    assert blind["gate"] == "deliverable_qc"

    _record_blind_accept(client, engagement_key, "CB-001")
    assert "findings_blind_triage_incomplete" not in _blockers_by_code(
        _readiness(client, engagement_key)
    )


def test_queue_blockers_name_their_items_and_recovery_verbs(client, isolate_settings):
    engagement_key = "2026-12-24-acme-queue-item-ids"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    repo = _create_repo(client, engagement_key, repo_key="acme-queue-ids-repo")
    base = f"/engagements/{engagement_key}/assessment/code"
    files = _create_files(client, engagement_key, int(repo["id"]))
    parser = next(row for row in files if row["file_path"] == "src/parser.py")
    helper = next(row for row in files if row["file_path"] == "src/helpers.py")
    _classify_file(client, engagement_key, int(parser["id"]), "high", 70)
    _classify_file(client, engagement_key, int(helper["id"]), "high", 60)
    active = _claim_file_for_analysis(
        client, engagement_key, int(helper["id"]), agent_name="hunter-active"
    )
    waiting = _claim_file_for_analysis(
        client, engagement_key, int(parser["id"]), agent_name="hunter-context"
    )
    marked = client.post(
        f"{base}/analysis-queue/needs-context",
        json={
            "item_ids": [waiting["id"]],
            "agent_name": waiting["agent_name"],
            "lease_token": waiting["lease_token"],
            "expansion_request": {"reason": "need the Acme caller"},
        },
    )
    assert marked.status_code == 200, marked.text

    blockers = _blockers_by_code(_readiness(client, engagement_key, "verify-variant"))
    queue = blockers["analysis_queue_active"]
    assert queue["message"].startswith("Repository has 1 active")
    assert _list_fields(queue, "sample_item_ids")[:2] == ([active["id"]], 0)
    assert "full_lists=true" in queue["full_list"]
    context = blockers["needs_context_unresolved"]
    assert context["sample_item_ids"] == [waiting["id"]]
    assert "code-dispatch retry-needs-context" in context["message"]
    critical_high = blockers["critical_high_incomplete"]
    assert sorted(critical_high["sample_paths"]) == ["src/helpers.py", "src/parser.py"]


def test_capped_blocker_lists_count_what_they_omit_and_full_lists_lifts_the_cap(
    client, isolate_settings, monkeypatch
):
    engagement_key = "2026-12-24-acme-capped-lists"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    repo = _create_repo(client, engagement_key, repo_key="acme-capped-repo")
    files = _create_files(client, engagement_key, int(repo["id"]))
    for row in files:
        _classify_file(client, engagement_key, int(row["id"]), "critical", 90)
    monkeypatch.setattr(code_analysis, "READINESS_BLOCKER_SAMPLE_PATHS", 1)

    capped = _blockers_by_code(_readiness(client, engagement_key, "verify-variant"))[
        "critical_high_incomplete"
    ]
    assert len(capped["sample_paths"]) == 1
    assert capped["omitted"] == len(files) - 1
    response = client.get(
        f"/engagements/{engagement_key}/assessment/code/readiness"
        "?target_phase=verify-variant&full_lists=true"
    )
    assert response.status_code == 200, response.text
    full = _blockers_by_code(response.json())["critical_high_incomplete"]
    assert sorted(full["sample_paths"]) == sorted(row["file_path"] for row in files)
    assert full["omitted"] == 0


def test_fuzz_decision_blocker_names_the_recording_verb(client, isolate_settings):
    engagement_key = "2026-12-24-acme-fuzz-decision-verb"
    write_engagement(isolate_settings["engagements_dir"], engagement_key)
    _complete_ready_repo(client, isolate_settings, engagement_key)
    blocker = _blockers_by_code(_readiness(client, engagement_key, "fuzz"))[
        "fuzz_decision_missing"
    ]
    assert "vigil assess code-record fuzz-decision" in blocker["message"]
