"""`finding record --surface-id` records the finding's structured surface link.

Coverage readiness blocks the report on an open surface only when a reportable
finding is linked to it, so the record verb carries the link the author knows.
"""
from __future__ import annotations

import json

import pytest

from assess import cli
from test_finding_provenance_autofill import _Backend, _engagement


def _url_finding() -> dict:
    return {
        "title": "Order IDOR",
        "severity": "high",
        "defect_family": "idor",
        "canonical_location": "https://acme.example/api/orders/7",
        "summary": "Any member reads another tenant's order.",
        "details": {"evidence": "Tenant B read tenant A's order.", "impact": "Order disclosure"},
    }


def _record(engagement, payload: dict, *flags: str) -> None:
    path = engagement / "finding.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    cli.main([
        "--engagement-dir", str(engagement), "finding", "record", "vulnerability-analyst",
        str(path), "--agent-id", "VA-RUN-1", "--allow-unindexed-evidence", *flags,
    ])


def test_each_surface_id_becomes_a_surface_link(tmp_path, monkeypatch, capsys) -> None:
    engagement = _engagement(tmp_path)
    backend = _Backend()
    backend.install(monkeypatch)

    _record(engagement, _url_finding(), "--surface-id", "12", "--surface-id", "14")

    links = backend.payload_for("findings")["links"]
    assert [(link["target_kind"], link["target_id"]) for link in links] == [
        ("surface", 12), ("surface", 14)
    ]
    assert all(link["link_kind"] == "related" for link in links)


def test_a_surface_id_already_in_the_payload_is_not_linked_twice(
    tmp_path, monkeypatch, capsys
) -> None:
    engagement = _engagement(tmp_path)
    backend = _Backend()
    backend.install(monkeypatch)

    _record(engagement, {**_url_finding(), "surface_id": 12}, "--surface-id", "12")

    payload = backend.payload_for("findings")
    assert payload["surface_id"] == 12
    assert payload["links"] == []


def test_a_non_positive_surface_id_is_refused(tmp_path, monkeypatch, capsys) -> None:
    engagement = _engagement(tmp_path)
    _Backend().install(monkeypatch)

    with pytest.raises(SystemExit):
        _record(engagement, _url_finding(), "--surface-id", "0")

    assert "--surface-id" in capsys.readouterr().err
