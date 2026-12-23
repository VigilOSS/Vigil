"""The report gate's coverage blocker prints the surfaces it counts.

The report-readiness payload carries the coverage readiness it judged, so the
`check-phase-readiness --phase report` blocker list renders those surfaces under
the coverage line instead of leaving the count with nowhere to look.
"""
from __future__ import annotations

from assess.lib import coverage_checks as cc


def test_the_coverage_blocker_lists_the_surfaces_it_counts() -> None:
    readiness = {
        "ready": False,
        "blockers": [
            {
                "kind": "coverage",
                "blocker_count": 1,
                "detail": "1 surface coverage blocker(s) remain",
            }
        ],
        "advisories": [],
        "coverage": {
            "ready": False,
            "blocker_count": 1,
            "unresolved_surfaces": [
                {
                    "id": 42,
                    "surface_type": "object_reference",
                    "target_descriptor": "https://acme.example/api/orders/{id}",
                }
            ],
            "partially_covered_surfaces": [],
            "high_risk_deferred_surfaces": [],
        },
    }

    ready, _ok, blockers, _advisories = cc.render_report_readiness(readiness)

    assert ready is False
    text = "\n".join(blockers)
    assert "coverage: 1 surface coverage blocker(s) remain" in text
    assert "surface 42 | object_reference | https://acme.example/api/orders/{id}" in text
