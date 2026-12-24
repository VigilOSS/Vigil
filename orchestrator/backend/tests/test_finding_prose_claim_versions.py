"""A finding records when its claim last changed and when its prose was last written.

Report text that says "originally rated high" or "merged from W" goes stale when
severity, location or a merge moves after the prose was written. The backend
stamps ``claim_row_version`` (with ``claim_changed_axes``) on a severity,
location or merge change and ``prose_row_version`` on a summary or claim-prose
detail write, so readiness can list ``prose_predates_claim_change`` from
structured versions instead of a phrase grep.
"""
from __future__ import annotations

from app.services.state_manager.finding_change_policy import prose_predates_claim_change
from tests.test_finding_change_policy import _confirmed, _record
from tests.test_verification_status_contract import BASE, _seed


def _finding(client, slug: str) -> dict:
    return client.get(f"{BASE}/findings/{slug}").json()


def test_a_severity_change_leaves_the_prose_behind_until_it_is_rewritten(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    _record(client, "VA-990")
    assert prose_predates_claim_change(_finding(client, "VA-990")) is None

    assert client.patch(f"{BASE}/findings/VA-990", json={"severity": "low"}).status_code == 200
    stale = prose_predates_claim_change(_finding(client, "VA-990"))
    assert stale is not None
    assert stale["changed_axes"] == ["severity"]
    assert stale["claim_row_version"] > stale["prose_row_version"]

    assert client.patch(f"{BASE}/findings/VA-990", json={
        "summary": "Object authorization is missing on one low-value Acme route."}).status_code == 200
    assert prose_predates_claim_change(_finding(client, "VA-990")) is None


def test_prose_written_in_the_same_write_as_the_claim_change_is_current(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    _record(client, "VA-991")

    assert client.patch(f"{BASE}/findings/VA-991", json={
        "severity": "low", "details": {"impact": "One Acme invoice number is disclosed."},
    }).status_code == 200

    assert prose_predates_claim_change(_finding(client, "VA-991")) is None


def test_a_relocation_and_a_merge_each_move_the_claim(client, isolate_settings):
    finding = _confirmed(client, isolate_settings, "VA-992")
    relocated = client.put(f"{BASE}/findings/VA-992/canonical-location", json={
        "canonical_location": "https://example.test/VA-992/v2",
        "reason_text": "The defect sits on the v2 route.",
        "expected_row_version": finding["row_version"]})
    assert relocated.status_code == 200, relocated.text
    assert prose_predates_claim_change(_finding(client, "VA-992"))["changed_axes"] == [
        "canonical_location"
    ]

    _record(client, "VA-993")
    merged = client.post(f"{BASE}/findings/merge", json={
        "source_slug": "VA-993", "target_slug": "VA-992", "reason": "same defect"})
    assert merged.status_code == 200, merged.text
    assert prose_predates_claim_change(_finding(client, "VA-992"))["changed_axes"] == [
        "canonical_location", "merge"
    ]


def test_wording_and_annotation_edits_move_no_claim(client, isolate_settings):
    _seed(client, isolate_settings)
    _record(client, "VA-994")

    for patch in ({"title": "Acme order IDOR"}, {"notes": "re-ran the probe"},
                  {"details": {"remediation": "Check the tenant on every read."}}):
        assert client.patch(f"{BASE}/findings/VA-994", json=patch).status_code == 200

    assert prose_predates_claim_change(_finding(client, "VA-994")) is None


def test_report_readiness_advises_on_prose_that_predates_a_claim_change(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    _record(client, "VA-995")
    assert client.patch(f"{BASE}/findings/VA-995", json={"severity": "low"}).status_code == 200

    readiness = client.get(f"{BASE}/report-readiness").json()

    [advisory] = [item for item in readiness["advisories"]
                  if item["kind"] == "prose_predates_claim_change"]
    assert advisory["slugs"] == ["VA-995"]
    assert advisory["findings"] == [{"slug": "VA-995", "changed_axes": ["severity"]}]
    assert "VA-995" in advisory["detail"] and "severity" in advisory["detail"]
    assert not [item for item in readiness["blockers"]
                if item["kind"] == "prose_predates_claim_change"]

    assert client.patch(f"{BASE}/findings/VA-995", json={
        "summary": "Object authorization is missing on one low-value Acme route."}).status_code == 200
    readiness = client.get(f"{BASE}/report-readiness").json()
    assert not [item for item in readiness["advisories"]
                if item["kind"] == "prose_predates_claim_change"]
