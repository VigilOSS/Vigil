"""Which surfaces a finding is structurally linked to.

Coverage readiness blocks the report on an open surface only when a reportable
finding is linked to it by a recorded relation, never because the two share a
host. ``links.finding_linked_surface_ids`` is that relation's one owner. A
finding reaches a surface through:

* a ``surface`` link (``finding record --surface-id`` / ``surface_id``, or
  ``finding link --target-kind surface --target-id``);
* a ``request_variant`` link (``request_variant_id`` on the record) to a variant
  the surface is linked to, including a surface linked after the record;
* a probe run recorded for the finding against such a variant.
"""
from __future__ import annotations

from app.services.state_manager import _common
from app.services.state_manager.links import finding_linked_surface_ids
from tests.test_verification_status_contract import BASE, _finding_payload, _seed

_REPORTABLE = ("active", "exploited", "blocked", "reported")


def _surface(client, descriptor: str) -> int:
    response = client.post(f"{BASE}/surfaces", json={
        "surface_type": "object_reference", "target_descriptor": descriptor,
        "rationale": "numeric object id"})
    assert response.status_code == 201, response.text
    return int(response.json()["id"])


def _variant(client, path: str) -> int:
    response = client.post(f"{BASE}/request-observations", json={
        "url": f"https://acme.example{path}", "method": "GET",
        "query_schema": {"q": "string"}, "discovery_source": "test"})
    assert response.status_code == 201, response.text
    return int(response.json()["request_variant"]["id"])


def _link_variant(client, surface_id: int, variant_id: int) -> None:
    response = client.post(f"{BASE}/surface-request-variant-links", json={
        "surface_id": surface_id, "request_variant_id": variant_id})
    assert response.status_code == 201, response.text


def _record(client, slug: str, **overrides) -> dict:
    response = client.post(f"{BASE}/findings", json=_finding_payload(
        slug, canonical_location=f"https://acme.example/{slug}", **overrides))
    assert response.status_code == 201, response.text
    return response.json()["finding"]


def _linked(statuses=_REPORTABLE) -> set[int]:
    with _common.get_connection() as connection:
        engagement_id = connection.execute("SELECT id FROM engagements").fetchone()[0]
        return finding_linked_surface_ids(connection, engagement_id, workflow_statuses=statuses)


def test_a_recorded_surface_id_links_the_surface(client, isolate_settings):
    _seed(client, isolate_settings)
    linked = _surface(client, "acme.example/api/orders/{id}")
    _surface(client, "acme.example/api/carts/{id}")  # same host, no relation

    _record(client, "VA-980", surface_id=linked)

    assert _linked() == {linked}


def test_a_request_variant_reaches_the_surfaces_linked_to_it(client, isolate_settings):
    _seed(client, isolate_settings)
    early = _surface(client, "acme.example/api/invoices/{id}")
    late = _surface(client, "acme.example/api/invoices/{id}/pdf")
    variant = _variant(client, "/api/invoices/7")
    _link_variant(client, early, variant)

    _record(client, "VA-981", request_variant_id=variant)
    assert _linked() == {early}

    _link_variant(client, late, variant)
    assert _linked() == {early, late}


def test_a_probe_run_recorded_for_the_finding_links_its_variant_surfaces(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    surface = _surface(client, "acme.example/api/users/{id}")
    variant = _variant(client, "/api/users/3")
    _link_variant(client, surface, variant)
    finding = _record(client, "VA-982")
    assert _linked() == set()

    probe = client.post(f"{BASE}/probe-runs", json={
        "attack_family": "idor", "tool_name": "manual", "target_host": "acme.example",
        "target_path": "/api/users/3", "auth_context": "member", "input_slot": "path:id",
        "result_status": "signal", "request_variant_id": variant,
        "finding_id": finding["id"]})
    assert probe.status_code == 201, probe.text

    assert _linked() == {surface}


def test_only_findings_in_the_named_statuses_link(client, isolate_settings):
    _seed(client, isolate_settings)
    surface = _surface(client, "acme.example/api/teams/{id}")

    _record(client, "VA-983", surface_id=surface, workflow_status="draft")

    assert _linked() == set()
    assert _linked(("draft",)) == {surface}


def test_a_retired_surface_link_no_longer_links(client, isolate_settings):
    _seed(client, isolate_settings)
    surface = _surface(client, "acme.example/api/projects/{id}")
    _record(client, "VA-984")
    link = client.post(f"{BASE}/findings/VA-984/links", json={
        "link_kind": "related", "target_kind": "surface", "target_id": surface})
    assert link.status_code == 200, link.text
    assert _linked() == {surface}

    retired = client.patch(f"{BASE}/findings/VA-984/links/{link.json()['id']}",
                           json={"retired": True})
    assert retired.status_code == 200, retired.text

    assert _linked() == set()


def test_a_surface_link_must_name_a_surface_in_the_engagement(client, isolate_settings):
    _seed(client, isolate_settings)
    _record(client, "VA-985")

    missing = client.post(f"{BASE}/findings/VA-985/links", json={
        "link_kind": "related", "target_kind": "surface", "target_id": 424242})
    by_ref = client.post(f"{BASE}/findings/VA-985/links", json={
        "link_kind": "related", "target_kind": "surface", "target_ref": "orders"})
    recorded = client.post(f"{BASE}/findings", json=_finding_payload(
        "VA-986", canonical_location="https://acme.example/VA-986", surface_id=424242))

    assert missing.status_code == 404, missing.text
    assert "fetch surfaces" in missing.json()["detail"]
    assert by_ref.status_code == 400, by_ref.text
    assert recorded.status_code == 404, recorded.text


def _readiness() -> dict:
    from app.services.state_manager.coverage_readiness import coverage_readiness

    with _common.get_connection() as connection:
        engagement_id = connection.execute("SELECT id FROM engagements").fetchone()[0]
    return coverage_readiness(engagement_id)


def test_coverage_readiness_blocks_on_a_surface_a_probe_run_links(client, isolate_settings):
    _seed(client, isolate_settings)
    surface = _surface(client, "acme.example/api/accounts/{id}")
    variant = _variant(client, "/api/accounts/5")
    _link_variant(client, surface, variant)
    finding = _record(client, "VA-987")
    probe = client.post(f"{BASE}/probe-runs", json={
        "attack_family": "idor", "tool_name": "manual", "target_host": "acme.example",
        "target_path": "/api/accounts/5", "auth_context": "member", "input_slot": "path:id",
        "result_status": "signal", "request_variant_id": variant,
        "finding_id": finding["id"]})
    assert probe.status_code == 201, probe.text

    readiness = _readiness()

    assert [row["id"] for row in readiness["unresolved_surfaces"]] == [surface]
    assert readiness["blocker_count"] == 1


def test_a_legacy_surface_link_by_numeric_ref_still_links(client, isolate_settings):
    _seed(client, isolate_settings)
    surface = _surface(client, "acme.example/api/wallets/{id}")
    finding = _record(client, "VA-988")
    with _common.get_connection() as connection:
        connection.execute(
            "INSERT INTO assessment_finding_links (engagement_id, finding_id, link_kind, "
            "target_kind, target_id, target_ref, notes, created_at) "
            "SELECT engagement_id, id, 'related', 'surface', NULL, ?, '', created_at "
            "FROM assessment_findings WHERE id = ?",
            (str(surface), finding["id"]),
        )
        connection.commit()

    assert _linked() == {surface}
    assert [row["id"] for row in _readiness()["unresolved_surfaces"]] == [surface]
