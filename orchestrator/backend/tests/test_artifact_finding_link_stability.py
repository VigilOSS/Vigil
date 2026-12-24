"""An artifact's finding link survives side-effect registrations.

One ``assessment_artifacts`` row carries one ``related_finding_slug`` and one
``kind``. An explicit registration (``artifact register --finding``, the
verification narrative) sets them. A registration that is only a side effect of
another write (a handoff's ``working_artifacts``, a finding's ``evidence_ref``)
fills a link that is still unset and never re-points one already stored, so a
later write cannot silently attribute one finding's evidence to another.
"""
from __future__ import annotations

import pytest

from tests.test_dispatch_handoffs_api import BASE, _full_payload, _register_dispatch, _seed


def _write_note(isolate_settings, relative_path: str, text: str) -> None:
    from tests.test_dispatch_handoffs_api import ENGAGEMENT_KEY

    path = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _register(client, relative_path: str, **fields) -> dict:
    response = client.post(f"{BASE}/artifacts", json={"path": relative_path, **fields})
    assert response.status_code in {200, 201}, response.text
    return response.json()


def _artifact(client, artifact_id: int) -> dict:
    response = client.get(f"{BASE}/artifacts/{artifact_id}")
    assert response.status_code == 200, response.text
    return response.json()


def test_handoff_does_not_rebind_an_explicitly_linked_artifact(client, isolate_settings) -> None:
    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/VA-002-debate.md", "Debate for the second finding.\n")
    narrative = _register(
        client, "notes/VA-002-debate.md", kind="verification-narrative",
        related_finding_slug="VA-002",
    )
    _register_dispatch(client, agent_id="HF-LINK-1", agent_role="vulnerability-analyst")

    response = client.post(
        f"{BASE}/dispatch-handoffs",
        json=_full_payload(
            "HF-LINK-1",
            finding_slugs=["VA-001", "VA-002"],
            working_artifacts=[{"path": "notes/VA-002-debate.md", "kind": "note"}],
        ),
    )
    assert response.status_code == 201, response.text

    stored = _artifact(client, narrative["id"])
    assert stored["related_finding_slug"] == "VA-002"
    assert stored["kind"] == "verification-narrative"


def test_handoff_links_an_unlinked_artifact_only_to_its_one_finding(client, isolate_settings) -> None:
    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/single.md", "Single-finding work.\n")
    _write_note(isolate_settings, "notes/several.md", "Work across findings.\n")
    for agent_id in ("HF-LINK-2", "HF-LINK-3"):
        _register_dispatch(client, agent_id=agent_id, agent_role="vulnerability-analyst")

    single = client.post(
        f"{BASE}/dispatch-handoffs",
        json=_full_payload(
            "HF-LINK-2",
            finding_slugs=["VA-002"],
            working_artifacts=[{"path": "notes/single.md", "kind": "data"}],
        ),
    )
    assert single.status_code == 201, single.text
    several = client.post(
        f"{BASE}/dispatch-handoffs",
        json=_full_payload(
            "HF-LINK-3",
            finding_slugs=["VA-001", "VA-002"],
            working_artifacts=[{"path": "notes/several.md", "kind": "data"}],
        ),
    )
    assert several.status_code == 201, several.text

    rows = {
        row["relative_path"]: row
        for row in client.get(f"{BASE}/artifacts/search", params={"q": "work"}).json()
    }
    assert rows["notes/single.md"]["related_finding_slug"] == "VA-002"
    assert rows["notes/single.md"]["kind"] == "data"
    # Naming two findings does not say which one the file belongs to.
    assert rows["notes/several.md"]["related_finding_slug"] is None
    assert rows["notes/several.md"]["kind"] == "data"


def test_finding_evidence_ref_does_not_rebind_another_findings_artifact(
    client, isolate_settings,
) -> None:
    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/shared-capture.md", "Capture cited by two findings.\n")
    linked = _register(
        client, "notes/shared-capture.md", kind="capture", related_finding_slug="VA-001",
    )
    finding = client.post(
        f"{BASE}/findings",
        json={
            "slug": "VA-003",
            "title": "Seed finding VA-003",
            "severity": "medium",
            "workflow_status": "active",
            "verification_status": "unreviewed",
            "canonical_location": "https://example.com/seed/VA-003",
            "summary": "A second finding citing the same capture",
            "evidence_ref": "notes/shared-capture.md",
            "source_name": "vulnerability-analyst",
            "provenance": {"agent_id": "HANDOFF-FINDING-AUTHOR"},
        },
    )
    assert finding.status_code == 201, finding.text
    body = finding.json()
    record = body.get("finding", body)
    # The finding still points at its evidence row ...
    assert record["evidence_artifact_id"] == linked["id"]
    # ... and the row keeps the link and kind it was registered with.
    stored = _artifact(client, linked["id"])
    assert stored["related_finding_slug"] == "VA-001"
    assert stored["kind"] == "capture"


def test_finding_evidence_ref_links_an_unlinked_artifact(client, isolate_settings) -> None:
    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/fresh-capture.md", "Capture cited by one finding.\n")
    unlinked = _register(client, "notes/fresh-capture.md")
    assert unlinked["related_finding_slug"] is None
    response = client.patch(
        f"{BASE}/findings/VA-002",
        json={"evidence_ref": "notes/fresh-capture.md", "provenance": {"agent_id": "HANDOFF-FINDING-AUTHOR"}},
    )
    assert response.status_code == 200, response.text
    assert _artifact(client, unlinked["id"])["related_finding_slug"] == "VA-002"


def test_explicit_registration_still_relinks(client, isolate_settings) -> None:
    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/moved.md", "Evidence first filed under the wrong finding.\n")
    first = _register(client, "notes/moved.md", kind="note", related_finding_slug="VA-001")
    moved = _register(client, "notes/moved.md", kind="note", related_finding_slug="VA-002")
    assert moved["id"] == first["id"]
    assert moved["related_finding_slug"] == "VA-002"


def test_contention_indexing_evidence_after_the_finding_committed_is_not_a_503(
    client, isolate_settings, monkeypatch,
) -> None:
    """The evidence registration is a separate writer after the finding commits, so
    contention there must say the finding landed, not answer 503 "retry shortly"."""
    import sqlite3

    from app.services.state_manager import _common

    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/contended.md", "Capture indexed under contention.\n")

    def locked(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(_common, "_register_artifact_reference", locked)
    response = client.post(
        f"{BASE}/findings",
        json={
            "slug": "VA-004",
            "title": "Seed finding VA-004",
            "severity": "medium",
            "workflow_status": "active",
            "verification_status": "unreviewed",
            "canonical_location": "https://example.com/seed/VA-004",
            "summary": "A finding whose evidence indexing meets contention",
            "evidence_ref": "notes/contended.md",
            "source_name": "vulnerability-analyst",
            "provenance": {"agent_id": "HANDOFF-FINDING-AUTHOR"},
        },
    )
    assert response.status_code == 201, response.text
    [advisory] = [
        row for row in response.json()["advisories"] if row["kind"] == "artifact_index_contention"
    ]
    assert "committed" in advisory["detail"]
    assert "artifact register notes/contended.md" in advisory["detail"]
    assert client.get(f"{BASE}/findings/VA-004").status_code == 200


def test_contention_indexing_handoff_artifacts_after_the_handoff_committed_is_not_a_503(
    client, isolate_settings, monkeypatch,
) -> None:
    import sqlite3

    from app.services.state_manager import _common

    _seed(client, isolate_settings)
    _register_dispatch(client, agent_id="HF-LINK-4", agent_role="vulnerability-analyst")

    def locked(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(_common, "_register_artifact_reference", locked)
    response = client.post(f"{BASE}/dispatch-handoffs", json=_full_payload("HF-LINK-4"))
    assert response.status_code == 201, response.text
    [advisory] = response.json()["advisories"]
    assert advisory["kind"] == "artifact_index_contention"
    assert "tools/exploit-state/EX-001-payload.sql --agent-id HF-LINK-4" in advisory["detail"]
    assert client.get(f"{BASE}/dispatch-handoffs/HF-LINK-4").status_code == 200


def _receipt_backed_artifact(client) -> dict:
    """An artifact that backs a proof receipt under the seed author's dispatch."""
    from tests.proof_fixtures import post_artifact_backed_source_observation
    from tests.test_dispatch_handoffs_api import SEED_AUTHOR_AGENT_ID

    run = client.post(f"{BASE}/assessment-runs", json={
        "run_uuid": "link-stability-receipt", "run_kind": "shared",
        "producer_dispatch_agent_id": SEED_AUTHOR_AGENT_ID,
    })
    assert run.status_code == 201, run.text
    receipt = post_artifact_backed_source_observation(client, f"{BASE}/proof-receipts", json={
        "run_id": run.json()["id"], "evidence_kind": "source_observation",
        "expected_result": "the guard holds", "observed_result": "the guard holds",
    })
    assert receipt.status_code == 201, receipt.text
    return _artifact(client, receipt.json()["artifact_id"])


def test_handoff_naming_another_producers_receipt_artifact_lands_without_409(
    client, isolate_settings,
) -> None:
    """A handoff that lists a file another dispatch produced (and a receipt cites)
    records the handoff and leaves the producer alone, on create and on update."""
    _seed(client, isolate_settings)
    artifact = _receipt_backed_artifact(client)
    _register_dispatch(client, agent_id="HF-LINK-5", agent_role="vulnerability-analyst")
    listed = [{"path": artifact["relative_path"], "kind": "data"}]

    created = client.post(
        f"{BASE}/dispatch-handoffs",
        json=_full_payload("HF-LINK-5", working_artifacts=listed),
    )
    assert created.status_code == 201, created.text
    patched = client.patch(
        f"{BASE}/dispatch-handoffs/HF-LINK-5", json={"summary": "Updated after review."},
    )
    assert patched.status_code == 200, patched.text

    stored = _artifact(client, artifact["id"])
    assert stored["producer_agent_id"] == artifact["producer_agent_id"]
    assert stored["kind"] == artifact["kind"]


@pytest.mark.parametrize(
    ("path", "problem"),
    [
        ("scans/*.json", "glob"),
        ("notes/{a,b}.md", "brace"),
        ("notes/a.md, notes/b.md", "comma"),
        ("notes/a.md - verified the guard", "prose"),
        ("notes/<slug>-debate.md", "placeholder"),
    ],
)
def test_a_malformed_path_is_refused_naming_the_problem(
    client, isolate_settings, path, problem,
) -> None:
    _seed(client, isolate_settings)
    response = client.post(f"{BASE}/artifacts", json={"path": path, "kind": "note"})
    assert response.status_code == 400, response.text
    assert problem in response.json()["detail"]
    assert client.get(f"{BASE}/artifacts/search", params={"path": path}).json() == []


def test_an_existing_file_with_unusual_characters_registers(client, isolate_settings) -> None:
    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/Acme report - draft, v2.md", "Draft.\n")
    response = client.post(
        f"{BASE}/artifacts", json={"path": "notes/Acme report - draft, v2.md", "kind": "note"},
    )
    assert response.status_code in {200, 201}, response.text


def test_a_malformed_evidence_ref_records_the_finding_but_mints_no_artifact(
    client, isolate_settings,
) -> None:
    _seed(client, isolate_settings)
    response = client.post(
        f"{BASE}/findings",
        json={
            "slug": "VA-005",
            "title": "Seed finding VA-005",
            "severity": "medium",
            "workflow_status": "active",
            "verification_status": "unreviewed",
            "canonical_location": "https://example.com/seed/VA-005",
            "summary": "A finding whose evidence_ref is a glob",
            "evidence_ref": "scans/acme-*.json",
            "source_name": "vulnerability-analyst",
            "provenance": {"agent_id": "HANDOFF-FINDING-AUTHOR"},
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["finding"]["evidence_artifact_id"] is None
    assert client.get(
        f"{BASE}/artifacts/search", params={"path": "scans/acme-*.json"},
    ).json() == []


def test_search_and_get_report_a_deleted_file_as_missing(client, isolate_settings) -> None:
    from tests.test_dispatch_handoffs_api import ENGAGEMENT_KEY

    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/deleted.md", "Soon gone.\n")
    registered = _register(client, "notes/deleted.md", kind="note")
    assert registered["present"] is True
    (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY / "notes/deleted.md").unlink()

    [row] = client.get(f"{BASE}/artifacts/search", params={"path": "notes/deleted.md"}).json()
    assert row["present"] is False
    assert row["index_status"] == "missing"
    assert f"artifact refresh {registered['id']}" in row["absent_since_last_index"]
    fetched = _artifact(client, registered["id"])
    assert fetched["present"] is False
    assert fetched["index_status"] == "missing"


def _post_chain(client, chain_key: str, evidence_ref: str):
    return client.post(
        f"{BASE}/attack-chains",
        json={
            "chain_key": chain_key,
            "title": f"Acme chain {chain_key}",
            "severity": "high",
            "evidence_ref": evidence_ref,
            "links": [{"relation": "step", "entity_kind": "finding", "entity_ref": "VA-001"}],
        },
    )


def test_contention_indexing_chain_evidence_after_the_chain_committed_is_not_a_503(
    client, isolate_settings, monkeypatch,
) -> None:
    """A chain's evidence registration is a separate writer after the chain commits;
    contention there says the chain landed and names the idempotent re-record."""
    import sqlite3

    from app.services.state_manager import _common

    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/chain-proof.md", "Chain capture.\n")

    def locked(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(_common, "_register_artifact_reference", locked)
    response = _post_chain(client, "chain-contended", "notes/chain-proof.md")
    assert response.status_code == 201, response.text
    body = response.json()
    [advisory] = [row for row in body["advisories"] if row["kind"] == "artifact_index_contention"]
    assert "chain-contended" in advisory["detail"]
    assert "committed" in advisory["detail"]
    assert "record-chain" in advisory["detail"]
    assert body["chain"]["evidence_artifact_id"] is None
    assert [row["chain_key"] for row in client.get(f"{BASE}/attack-chains").json()] == [
        "chain-contended"
    ]


def test_an_index_refusal_of_chain_evidence_after_the_chain_committed_is_not_a_409(
    client, isolate_settings, monkeypatch,
) -> None:
    from fastapi import HTTPException

    from app.services.state_manager import _common

    _seed(client, isolate_settings)

    def refused(*_args, **_kwargs):
        raise HTTPException(status_code=409, detail="path resolves through a symlink")

    monkeypatch.setattr(_common, "_register_artifact_reference", refused)
    response = _post_chain(client, "chain-refused", "notes/linked.md")
    assert response.status_code == 201, response.text
    [advisory] = [
        row for row in response.json()["advisories"] if row["kind"] == "artifact_index_refused"
    ]
    assert "chain-refused" in advisory["detail"]
    assert "symlink" in advisory["detail"]


def test_a_clean_chain_write_indexes_its_evidence_with_no_advisories(
    client, isolate_settings,
) -> None:
    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/chain-clean.md", "Chain capture.\n")
    response = _post_chain(client, "chain-clean", "notes/chain-clean.md")
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["advisories"] == []
    artifact = _artifact(client, body["chain"]["evidence_artifact_id"])
    assert artifact["related_chain_key"] == "chain-clean"
    assert artifact["kind"] == "chain-evidence"


def test_contention_back_filling_evidence_on_a_verify_replay_is_not_a_503(monkeypatch) -> None:
    """The verify replay finishes the original write's post-commit indexing; its
    evidence_artifact_id back-fill is lock-wrapped like create_finding's."""
    import sqlite3

    from app.services.state_manager import _common
    from app.services.state_manager import findings as findings_module

    monkeypatch.setattr(findings_module, "_index_after_commit", lambda *a, **k: (True, 7))

    def locked_connection():
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(_common, "get_connection", locked_connection)
    result = findings_module._resume_verification_artifacts(
        1, "VA-001",
        {"finding": {"id": 1, "row_version": 2, "evidence_artifact_id": None}},
        "notes/proof.md", "", "vulnerability-analyst",
    )
    assert result["finding"]["evidence_artifact_id"] is None


def test_an_implicit_registration_keeps_the_stored_producer_role(client, isolate_settings) -> None:
    """A side-effect registration over a row that already has a producer leaves the
    producer AND its role alone, so the row never reads producer A with B's role."""
    from tests.test_dispatch_handoffs_api import SEED_AUTHOR_AGENT_ID

    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/produced.md", "Capture produced by the seed author.\n")
    produced = _register(
        client, "notes/produced.md", kind="capture",
        producer_agent_id=SEED_AUTHOR_AGENT_ID, producer_agent_role="exploit-specialist",
    )
    response = client.post(
        f"{BASE}/findings",
        json={
            "slug": "VA-006",
            "title": "Seed finding VA-006",
            "severity": "medium",
            "workflow_status": "active",
            "verification_status": "unreviewed",
            "canonical_location": "https://example.com/seed/VA-006",
            "summary": "A finding by another role citing the produced capture",
            "evidence_ref": "notes/produced.md",
            "source_name": "vulnerability-analyst",
            "provenance": {"agent_id": SEED_AUTHOR_AGENT_ID},
        },
    )
    assert response.status_code == 201, response.text
    stored = _artifact(client, produced["id"])
    assert stored["producer_agent_id"] == SEED_AUTHOR_AGENT_ID
    assert stored["producer_agent_role"] == "exploit-specialist"


def test_search_by_linked_finding_returns_only_the_stored_link(client, isolate_settings) -> None:
    """`finding=` is a ranked match that also returns rows whose text names the slug;
    `linked_finding=` is the exact stored link and nothing else."""
    _seed(client, isolate_settings)
    _write_note(isolate_settings, "notes/linked-capture.md", "Capture for the second finding.\n")
    _write_note(isolate_settings, "notes/mentions.md", "This note mentions VA-002 in passing.\n")
    linked = _register(
        client, "notes/linked-capture.md", kind="capture", related_finding_slug="VA-002",
    )
    mention = _register(client, "notes/mentions.md", kind="note")

    ranked = client.get(f"{BASE}/artifacts/search", params={"finding": "VA-002"}).json()
    assert {row["id"] for row in ranked} >= {linked["id"], mention["id"]}

    exact = client.get(f"{BASE}/artifacts/search", params={"linked_finding": "VA-002"}).json()
    assert [row["id"] for row in exact] == [linked["id"]]
