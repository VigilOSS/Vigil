"""Report-field gaps are visible before the verdict that would make them a blocker.

Report readiness blocks a confirmed or downgraded finding that lacks the
structured fields the report renders, and adding some of them after the verdict
(a CVSS vector) invalidates that verdict. So the gap has to be legible while it
can still land with the verdict: on the finding point read and as a readiness
advisory on the unverdicted finding, each naming what adding the field later
would do to a verdict.
"""
from __future__ import annotations

from tests.test_report_export import (
    ENGAGEMENT_KEY,
    _add_finding,
    _finding,
    _record_finding,
    _seed,
)

_READINESS = f"/engagements/{ENGAGEMENT_KEY}/assessment/report-readiness"


def _without(payload: dict, *keys: str) -> dict:
    payload = dict(payload)
    payload["details"] = {
        key: value for key, value in payload["details"].items() if key not in keys
    }
    return payload


def test_an_unverdicted_finding_names_its_report_field_gaps(client, isolate_settings):
    _seed(client, isolate_settings)
    _record_finding(
        client,
        _without(
            _finding("VA-070", "Unverified finding without a vector"),
            "cvss_vector", "cvss_score", "impact", "remediation",
        ),
    )

    gaps = client.get(
        f"/engagements/{ENGAGEMENT_KEY}/assessment/findings/VA-070"
    ).json()["verification_audit"]["report_field_gaps"]
    assert gaps["missing"] == ["cvss_score", "cvss_vector", "remediation", "impact"]
    assert gaps["effect_if_added_after_verdict"] == {
        "cvss_score": "invalidate",
        "cvss_vector": "invalidate",
        "remediation": "keep",
        "impact": "claim_review",
    }
    assert "finding verify VA-070" in gaps["detail"]

    body = client.get(_READINESS).json()
    advisory = [
        item for item in body["advisories"]
        if item["kind"] == "finding_report_fields_pending"
    ]
    assert [item["slug"] for item in advisory] == ["VA-070"]
    assert advisory[0]["missing_fields"] == gaps["missing"]
    assert advisory[0]["detail"] == gaps["detail"]
    assert not [
        item for item in body["blockers"]
        if item["kind"] == "finding_field_quality"
    ]


def test_a_complete_finding_reports_no_gap(client, isolate_settings):
    _seed(client, isolate_settings)
    _record_finding(client, _finding("VA-071", "Complete unverified finding"))

    gaps = client.get(
        f"/engagements/{ENGAGEMENT_KEY}/assessment/findings/VA-071"
    ).json()["verification_audit"]["report_field_gaps"]
    assert gaps["missing"] == []
    body = client.get(_READINESS).json()
    assert not [
        item for item in body["advisories"]
        if item["kind"] == "finding_report_fields_pending"
    ]


def test_a_verdicted_gap_stays_a_blocker_that_names_the_effect(client, isolate_settings):
    _seed(client, isolate_settings)
    _add_finding(
        client, _without(_finding("VA-072", "Confirmed finding without impact"), "impact")
    )

    body = client.get(_READINESS).json()
    blocker = [
        item for item in body["blockers"]
        if item["kind"] == "finding_field_quality" and item.get("slug") == "VA-072"
    ]
    assert len(blocker) == 1
    assert blocker[0]["missing_fields"] == ["impact"]
    assert blocker[0]["detail"].startswith("missing structured fields: impact")
    assert "--kind claim_equivalence" in blocker[0]["detail"]
    assert not [
        item for item in body["advisories"]
        if item["kind"] == "finding_report_fields_pending"
    ]
