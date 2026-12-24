"""Every report-readiness blocker says how many, what it read, and what to run.

The blocker list is copied into handoffs and printed by `check-phase-readiness
--phase report` line by line, so each item has to stand alone: an aggregate
blocker carries its count, and every blocker names the `vigil assess` command
that inspects or resolves it.
"""
from __future__ import annotations

from tests.test_report_export import ENGAGEMENT_KEY, _finding, _record_finding, _seed

_BASE = f"/engagements/{ENGAGEMENT_KEY}/assessment"


def _surface(client, descriptor: str) -> int:
    response = client.post(
        f"{_BASE}/surfaces",
        json={
            "surface_type": "object_reference",
            "target_descriptor": descriptor,
            "source_name": "surface-collector",
            "rationale": "numeric id parameter",
            "evidence_ref": "scans/katana.txt:14",
        },
    )
    assert response.status_code == 201, response.text
    return int(response.json()["id"])


def test_each_blocker_names_its_count_and_command(client, isolate_settings):
    _seed(client, isolate_settings)
    # Each finding names its surface: only a structured link makes an open
    # surface a report blocker.
    first = _finding("VA-080", "Object reference on orders")
    first["root_cause_key"] = "acme-orders-authz"
    first["surface_id"] = _surface(client, "https://acme.example/api/orders/{id}")
    second = _finding("VA-081", "Object reference on invoices")
    second["root_cause_key"] = "acme-orders-authz"
    second["surface_id"] = _surface(client, "https://acme.example/api/invoices/{id}")
    _record_finding(client, first)
    _record_finding(client, second)

    body = client.get(f"{_BASE}/report-readiness").json()

    kinds = {item["kind"] for item in body["blockers"]}
    assert {"coverage", "duplicate_root_cause"} <= kinds, body["blockers"]
    for item in body["blockers"]:
        assert "`vigil assess " in item["detail"], item
    [coverage] = [item for item in body["blockers"] if item["kind"] == "coverage"]
    assert coverage["blocker_count"] == 2
    assert coverage["detail"].startswith("2 surface coverage blocker(s)")
    assert "vigil assess fetch coverage-readiness" in coverage["detail"]
