"""Backend halves of the write verbs that accept exactly what the harness can make exact.

- Fuzz prose fields keep line breaks and tabs, as the CLI now sends them.
- A `finding merge` that asserted no row version never reports a race inside
  its own request as "finding changed since it was loaded".
- Refusals of a tiered closeout name the route that corrects the tier.
"""
from __future__ import annotations

import sqlite3

import pytest
from app import db as db_module
from app.services import code_analysis
from app.services.state_manager import findings
from fastapi import HTTPException

from tests.test_code_analysis_api import (
    _claim_file_for_analysis,
    _close_queue_item,
    _create_repo,
    _fuzz_campaign_payload,
    _record_fuzz_decision,
    _register_fuzz_dispatch,
    _seed_queue_contract_file,
    write_engagement,
)
from tests.test_finding_merge_integrity import (
    ENGAGEMENT_KEY as MERGE_ENGAGEMENT_KEY,
    _create_finding,
    _merge,
    _seed_engagement,
)


# ── W4: prose fields carry line breaks and tabs ─────────────────────────────


def _fuzz_repo(client, isolate_settings, key: str):
    engagement_dir = write_engagement(isolate_settings["engagements_dir"], key)
    repo = _create_repo(client, key, repo_key=f"{key}-repo")
    state_dir = engagement_dir / "tools" / "fuzz-state"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "applicability.json").write_text("{}", encoding="utf-8")
    (state_dir / "campaign.json").write_text("{}", encoding="utf-8")
    return repo


def test_fuzz_prose_fields_keep_line_breaks_and_tabs(client, isolate_settings):
    key = "2026-12-23-fuzz-prose-lines"
    repo = _fuzz_repo(client, isolate_settings, key)
    rationale = "Inventory:\n\t- parser.c reads the wire format\n\t- reset() re-enters it"
    decision = client.post(
        f"/engagements/{key}/assessment/code/fuzz/decision",
        json={
            "repo_id": repo["id"],
            "repo_generation": repo["active_generation"],
            "source_manifest_digest": repo["source_manifest_digest"],
            "decision": "required",
            "target_ids": ["parser-a"],
            "evidence_ref": "tools/fuzz-state/applicability.json",
            "rationale": rationale,
        },
    )
    assert decision.status_code == 201, decision.text
    assert decision.json()["rationale"] == rationale

    dispatch = _register_fuzz_dispatch(client, key, agent_id="acme-fuzz-lines")
    payload = _fuzz_campaign_payload(
        dispatch, repo, evidence_ref="tools/fuzz-state/campaign.json",
        outcome="completed_no_crash", rationale="Harness:\n\tLLVMFuzzerTestOneInput",
    )
    payload["triage_summary"] = "No crash.\nCorpus: 412 seeds."
    receipt = client.post(f"/engagements/{key}/assessment/code/fuzz/campaign-receipts", json=payload)
    assert receipt.status_code == 201, receipt.text
    assert receipt.json()["triage_summary"] == payload["triage_summary"]
    assert receipt.json()["rationale"] == payload["rationale"]


@pytest.mark.parametrize("field", ["rationale", "triage_summary"])
def test_fuzz_prose_still_refuses_other_control_characters(client, isolate_settings, field):
    key = f"2026-12-23-fuzz-prose-controls-{field.replace('_', '-')}"
    repo = _fuzz_repo(client, isolate_settings, key)
    assert _record_fuzz_decision(
        client, key, repo, decision="required", target_ids=["parser-a"]
    ).status_code == 201
    dispatch = _register_fuzz_dispatch(client, key, agent_id="acme-fuzz-controls")
    payload = _fuzz_campaign_payload(
        dispatch, repo, evidence_ref="tools/fuzz-state/campaign.json",
        outcome="completed_no_crash", rationale="Bounded campaign.",
    )
    payload[field] = "bell\x07inside"
    receipt = client.post(f"/engagements/{key}/assessment/code/fuzz/campaign-receipts", json=payload)
    assert receipt.status_code == 400, receipt.text
    assert field in receipt.json()["detail"]


@pytest.mark.parametrize("field", ["engine", "target_id"])
def test_fuzz_identifiers_still_refuse_line_breaks(client, isolate_settings, field):
    key = f"2026-12-23-fuzz-identifier-{field.replace('_', '-')}"
    repo = _fuzz_repo(client, isolate_settings, key)
    dispatch = _register_fuzz_dispatch(client, key, agent_id="acme-fuzz-identifier")
    payload = _fuzz_campaign_payload(
        dispatch, repo, evidence_ref="tools/fuzz-state/campaign.json",
        outcome="completed_no_crash", rationale="Bounded campaign.",
    )
    payload[field] = "lib\nfuzzer"
    receipt = client.post(f"/engagements/{key}/assessment/code/fuzz/campaign-receipts", json=payload)
    assert receipt.status_code == 422, receipt.text


# ── B3: a merge's reads and writes share one write transaction ──────────────


def test_unversioned_merge_is_not_refused_by_a_write_racing_its_own_read(
    client, isolate_settings, monkeypatch
):
    """A concurrent write between the merge's reads and its UPDATE used to win
    and turn the merge into "finding changed since it was loaded". Holding the
    write lock from the first read makes that writer wait for the merge instead.
    """
    _seed_engagement(client, isolate_settings)
    _create_finding(client, "MI-101")
    _create_finding(client, "MI-102")
    original = findings._code_snapshot_binding
    racing_writes: list[str] = []

    def race_after_read(*args, **kwargs):
        if not racing_writes:
            racer = sqlite3.connect(str(db_module.database_path()), timeout=0)
            try:
                racer.execute(
                    "UPDATE assessment_findings SET row_version = row_version + 1 WHERE slug = ?",
                    ("MI-102",),
                )
                racer.commit()
                racing_writes.append("landed")
            except sqlite3.OperationalError as exc:
                racing_writes.append(f"waited: {exc}")
            finally:
                racer.close()
        return original(*args, **kwargs)

    monkeypatch.setattr(findings, "_code_snapshot_binding", race_after_read)
    response = _merge(client, "MI-101", "MI-102")

    assert racing_writes and racing_writes[0].startswith("waited"), racing_writes
    assert response.status_code == 200, response.text
    assert response.json()["source"]["workflow_status"] == "merged"


def test_merge_with_a_stale_asserted_version_still_conflicts(client, isolate_settings):
    _seed_engagement(client, isolate_settings)
    source = _create_finding(client, "MI-201")
    _create_finding(client, "MI-202")
    response = client.post(
        f"/engagements/{MERGE_ENGAGEMENT_KEY}/assessment/findings/merge",
        json={
            "source_slug": "MI-201",
            "target_slug": "MI-202",
            "reason": "same root cause",
            "source_name": "operator",
            "expected_source_row_version": int(source["row_version"]) + 5,
        },
    )
    assert response.status_code == 409, response.text
    assert "changed since it was loaded" in response.json()["detail"]


# ── W9 / G-08: tiered closeout refusals name the reclassify and release route ──


def test_skipped_closeout_on_a_tiered_file_names_release_and_reclassify(client, isolate_settings):
    key, _repo, file_row = _seed_queue_contract_file(client, isolate_settings, "skip-tiered")
    claim = _claim_file_for_analysis(client, key, int(file_row["id"]))
    closed = _close_queue_item(
        client, key, claim, disposition="skipped", skip_reason="generated-code",
    )
    assert closed.status_code == 400, closed.text
    detail = closed.json()["detail"]
    assert "is critical" in detail
    assert f"vigil assess code-dispatch release {claim['id']} {claim['agent_name']}" in detail
    assert "vigil assess code-record classify" in detail


@pytest.mark.parametrize("slot_types_json", ["[]", '["NOT-A-SLOT"]'])
def test_incomplete_classification_refusal_names_release_and_reclassify(slot_types_json):
    file_row = {
        "classification": "high",
        "slot_types_json": slot_types_json,
        "language": "text",
        "context_tags_json": "[]",
        "structural_unavailable_dimensions_json": "[]",
        "file_path": "src/acme/framing.txt",
    }
    with pytest.raises(HTTPException) as refused:
        code_analysis._validate_completion_coverage(
            file_row, [], queue_row={"id": 41, "status": "processing", "assigned_agent": "acme-hunter-1"},
        )
    detail = refused.value.detail
    assert "vigil assess code-dispatch release 41 acme-hunter-1" in detail
    assert "vigil assess code-record classify" in detail
