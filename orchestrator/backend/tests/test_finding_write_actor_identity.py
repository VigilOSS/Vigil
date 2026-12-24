"""Merge, relocation and relationship writes name the dispatch that made them.

A claim review is settled by a dispatch that did not edit the claim, and a
corroboration by one that neither authored nor edited it. Both exclusions read
the validated ``dispatch_agent_id`` on the finding's transitions, so a write verb
that can only say "operator" lets the editing lane rule on its own edit. Merge and
relocation take ``dispatch_agent_id``; link writes carry it as
``provenance.agent_id``. Either must name a dispatch in the engagement.
"""
from __future__ import annotations

import json

from tests.test_claim_equivalence_editor_independence import _decide
from tests.test_finding_change_policy import _confirmed, _latest_transition, _record
from tests.test_verification_status_contract import BASE


def _metadata(transition: dict) -> dict:
    return json.loads(transition["metadata_json"])


def test_a_merging_dispatch_cannot_rule_its_own_merged_claim_equivalent(
    client, isolate_settings
):
    _confirmed(client, isolate_settings, "VA-960")
    _record(client, "VA-961", workflow_status="exploited",
            summary="Object authorization is missing on every Acme tenant read.")

    merged = client.post(f"{BASE}/findings/merge", json={
        "source_slug": "VA-961", "target_slug": "VA-960", "reason": "same defect",
        "dispatch_agent_id": "VERIFY-B",
    })

    assert merged.status_code == 200, merged.text
    assert merged.json()["verification_effect"] == "claim_review"
    transition = _latest_transition(client, "VA-960")
    assert transition["actor"] == "VERIFY-B"
    assert _metadata(transition)["dispatch_agent_id"] == "VERIFY-B"
    refused = _decide(client, "VA-960", "VERIFY-B")
    assert refused.status_code == 400, refused.text
    assert "edited" in refused.json()["detail"]


def test_a_merge_naming_no_dispatch_in_the_engagement_is_refused(client, isolate_settings):
    _confirmed(client, isolate_settings, "VA-962")
    _record(client, "VA-963")

    merged = client.post(f"{BASE}/findings/merge", json={
        "source_slug": "VA-963", "target_slug": "VA-962", "reason": "same defect",
        "dispatch_agent_id": "NOT-A-DISPATCH",
    })

    assert merged.status_code == 400, merged.text
    assert "dispatch" in merged.json()["detail"]
    assert client.get(f"{BASE}/findings/VA-963").json()["workflow_status"] == "active"


def test_a_root_cause_link_attributes_its_claim_review_to_the_linking_dispatch(
    client, isolate_settings
):
    _confirmed(client, isolate_settings, "VA-964")
    _record(client, "VA-965")

    linked = client.put(f"{BASE}/findings/VA-964/root-cause", json={
        "root_cause_slug": "VA-965", "root_cause_effect": "eliminates_finding",
        "provenance": {"agent_id": "VERIFY-B"},
    })

    assert linked.status_code == 200, linked.text
    assert linked.json()["verification_effect"] == "claim_review"
    transition = _latest_transition(client, "VA-964")
    assert transition["actor"] == "VERIFY-B"
    assert _metadata(transition)["dispatch_agent_id"] == "VERIFY-B"
    assert _decide(client, "VA-964", "VERIFY-B").status_code == 400


def test_a_generic_link_names_its_dispatch_and_refuses_an_unknown_one(
    client, isolate_settings
):
    _confirmed(client, isolate_settings, "VA-966")
    _record(client, "VA-967")

    unknown = client.post(f"{BASE}/findings/VA-966/links", json={
        "link_kind": "related", "target_kind": "finding", "target_ref": "VA-967",
        "provenance": {"agent_id": "NOT-A-DISPATCH"},
    })
    assert unknown.status_code == 400, unknown.text

    linked = client.post(f"{BASE}/findings/VA-966/links", json={
        "link_kind": "related", "target_kind": "finding", "target_ref": "VA-967",
        "provenance": {"agent_id": "VERIFY-B"},
    })
    assert linked.status_code == 200, linked.text
    # A generic link changes no claim, so it writes no transition; the link row
    # itself carries the validated identity.
    assert json.loads(linked.json()["provenance_json"])["agent_id"] == "VERIFY-B"


def test_a_relocation_names_the_relocating_dispatch(client, isolate_settings):
    finding = _confirmed(client, isolate_settings, "VA-968")

    relocated = client.put(f"{BASE}/findings/VA-968/canonical-location", json={
        "canonical_location": "https://example.test/VA-968/v2",
        "reason_text": "The runtime proof moved the defect to the v2 route.",
        "expected_row_version": finding["row_version"],
        "dispatch_agent_id": "VERIFY-B",
    })

    assert relocated.status_code == 200, relocated.text
    transition = _latest_transition(client, "VA-968")
    assert transition["action"] == "location_relocated"
    assert transition["actor"] == "VERIFY-B"
    assert _metadata(transition)["dispatch_agent_id"] == "VERIFY-B"
    assert client.get(f"{BASE}/findings/VA-968").json()["provenance"]["agent_id"] == "HUNT-A"
