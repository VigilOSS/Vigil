"""A finding patch that changes no stored value writes nothing.

``row_version`` is the optimistic-concurrency token every reader compares
against. A patch whose every supplied value already matches the stored row used
to bump it anyway, so a concurrent writer holding the prior version was refused
for a write that changed nothing. Such a patch now leaves the row (and its
version and timestamps) untouched and says so with ``unchanged: true``.
"""
from __future__ import annotations

import json
from pathlib import Path

ENGAGEMENT_KEY = "2026-12-24-noop-patch"
AUTHOR_AGENT_ID = "NOOP-PATCH-AUTHOR"
BASE = f"/engagements/{ENGAGEMENT_KEY}/assessment"


def _seed(client, isolate_settings) -> None:
    engagement_dir: Path = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    (engagement_dir / "sessions").mkdir(parents=True, exist_ok=True)
    (engagement_dir / "scope.json").write_text(
        json.dumps({"engagement_name": "Noop", "targets": ["https://app.example"]}),
        encoding="utf-8",
    )
    (engagement_dir / "notes").mkdir()
    (engagement_dir / "notes" / "acme.md").write_text("proof\n", encoding="utf-8")
    assert client.get(f"/engagements/{ENGAGEMENT_KEY}").status_code == 200
    dispatch = client.post(
        f"{BASE}/dispatches",
        json={"agent_id": AUTHOR_AGENT_ID, "agent_role": "vulnerability-analyst", "task": "noop"},
    )
    assert dispatch.status_code == 201, dispatch.text
    recorded = client.post(
        f"{BASE}/findings",
        json={
            "slug": "VA-001",
            "title": "IDOR in /api/orders/{id}",
            "severity": "medium",
            "workflow_status": "active",
            "verification_status": "unreviewed",
            "defect_family": "access-control",
            "root_cause_key": "missing-object-authz",
            "canonical_location": "https://app.example/api/orders",
            "summary": "Any member reads another member's order.",
            "evidence_ref": "notes/acme.md",
            "source_name": "vulnerability-analyst",
            "details": {"evidence": "Replayable request.", "impact": "PII disclosure."},
            "provenance": {"agent_id": AUTHOR_AGENT_ID, "agent_name": "vulnerability-analyst"},
        },
    )
    assert recorded.status_code == 201, recorded.text


def _stored(client) -> dict:
    response = client.get(f"{BASE}/findings/VA-001")
    assert response.status_code == 200, response.text
    return response.json()


def _transitions(client) -> list:
    response = client.get(f"{BASE}/findings/VA-001/transitions")
    assert response.status_code == 200, response.text
    return response.json()


def test_patch_restating_stored_values_keeps_row_version(client, isolate_settings) -> None:
    _seed(client, isolate_settings)
    before = _stored(client)
    history = _transitions(client)

    response = client.patch(
        f"{BASE}/findings/VA-001",
        json={
            "title": before["title"],
            "severity": before["severity"],
            "summary": before["summary"],
            "evidence_ref": before["evidence_ref"],
            "details": {"impact": "PII disclosure."},
            "expected_row_version": before["row_version"],
        },
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["finding"]["row_version"] == before["row_version"]
    assert body["unchanged"] is True
    after = _stored(client)
    assert after["row_version"] == before["row_version"]
    assert after["updated_at"] == before["updated_at"]
    assert _transitions(client) == history


def test_patch_that_changes_a_value_still_bumps_row_version(client, isolate_settings) -> None:
    _seed(client, isolate_settings)
    before = _stored(client)

    response = client.patch(
        f"{BASE}/findings/VA-001",
        json={"title": "IDOR in /api/orders/{id} exposes order PII",
              "expected_row_version": before["row_version"]},
    )

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["unchanged"] is False
    assert body["finding"]["row_version"] == before["row_version"] + 1
    assert _stored(client)["row_version"] == before["row_version"] + 1
