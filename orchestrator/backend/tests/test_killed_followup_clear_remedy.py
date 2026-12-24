"""The settling-test advisory on a killed finding names the remedy that clears it.

A kill that owes a settling test keeps naming it in report readiness. When
nothing is owed after all, the advisory must say how to clear it: a details
merge drops empty values and so cannot remove the key; replacing the whole
details object without it does.
"""
from __future__ import annotations

from tests.test_finding_details_server_validation import _base, _kill, seeded  # noqa: F401


def _settling_advisories(client) -> list[dict]:
    readiness = client.get(f"{_base()}/report-readiness").json()
    return [item for item in readiness["advisories"]
            if item["kind"] == "killed_finding_settling_test_outstanding"]


def test_the_advisory_names_the_replace_that_clears_a_followup_owed_nothing(seeded) -> None:  # noqa: F811
    killed = _kill(seeded, "The cross-org read is refused by the Acme tenant guard.",
                   required_followup=["Provision a second tenant and replay the cross-org read."])
    assert killed.status_code == 200, killed.text

    [advisory] = _settling_advisories(seeded)
    assert "vigil assess finding update VA-001 --details-replace" in advisory["detail"]
    assert "--expected-row-version" in advisory["detail"]

    finding = seeded.get(f"{_base()}/findings/VA-001").json()
    details = {key: value for key, value in finding["details"].items() if key != "required_followup"}
    replaced = seeded.patch(f"{_base()}/findings/VA-001", json={
        "details": details, "details_mode": "replace",
        "expected_row_version": finding["row_version"],
    })
    assert replaced.status_code == 200, replaced.text
    assert _settling_advisories(seeded) == []
