from __future__ import annotations

import hashlib
import importlib
import io
import json
import sqlite3
import sys
import zipfile
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from app.db import get_connection
from tests.test_report_export import ENGAGEMENT_KEY, _add_finding, _finding, _seed


BASE = f"/engagements/{ENGAGEMENT_KEY}/assessment"


def _seed_reportable_finding(client, isolate_settings, slug: str = "VA-001") -> dict:
    _seed(client, isolate_settings)
    _add_finding(client, _finding(slug, "Missing authorization on admin API"))
    response = client.get(f"{BASE}/findings/{slug}")
    assert response.status_code == 200, response.text
    return response.json()


def _approve_packet(client, isolate_settings, slug: str, attachments: list[dict] | None = None) -> None:
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    (root / "ENGAGEMENT.md").write_text("# Program facts\n", encoding="utf-8")
    scripts = Path(__file__).resolve().parents[3] / "agent" / "scripts"
    if str(scripts) not in sys.path:
        sys.path.insert(0, str(scripts))
    packet_module = importlib.import_module("assess.commands.export_triage_packet")
    packet = packet_module.build_packet(root, slug, attachment_rows=attachments)
    writer = _triage_dispatches(client, slug)["writer_dispatch_agent_id"]
    qc = client.post(
        f"{BASE}/dispatch-decisions",
        json={
            "kind": "submission_qc_verdict",
            "payload": {
                "finding_slug": slug,
                "packet_id": packet["packet_id"],
                "reviewer_dispatch_agent_id": _qc_dispatch(client, slug),
                "writer_dispatch_agent_id": writer,
                "verdict": "pass",
                "failed_rows": [],
            },
        },
    )
    assert qc.status_code == 201, qc.text
    decision = client.post(
        f"{BASE}/dispatch-decisions",
        json={
            "kind": "blind_triage_verdict",
            "payload": {
                "finding_slug": slug,
                "verdict": "Accept@P3",
                "packet_id": packet["packet_id"],
                **_triage_dispatches(client, slug),
            },
        },
    )
    assert decision.status_code == 201, decision.text


def _rehearse(client, slug: str, *, suffix: str = "") -> None:
    agent_id = f"REHEARSE-{slug}{suffix}"
    dispatch = client.post(
        f"{BASE}/dispatches",
        json={"agent_id": agent_id, "agent_role": "vulnerability-analyst", "task": f"independent reproduction of {slug}"},
    )
    assert dispatch.status_code in {201, 409}, dispatch.text
    with get_connection() as connection:
        attempt = connection.execute(
            "SELECT COUNT(*) AS count FROM assessment_dispatch_decisions WHERE kind = 'repro_rehearsal'"
        ).fetchone()["count"]
    run = client.post(
        f"{BASE}/command-runs",
        json={
            "run_uuid": f"submission-rehearsal-{slug}-{attempt}",
            "command": f"curl https://acme.example/{slug.lower()}",
            "tool_name": "curl", "agent_name": agent_id, "phase": "report",
            "status": "completed", "return_code": 0,
            "started_at": "2026-09-25T12:00:00Z",
            "completed_at": "2026-09-25T12:00:01Z",
            "stdout": "cross-account response observed",
        },
    )
    assert run.status_code == 201, run.text
    decision = client.post(
        f"{BASE}/dispatch-decisions",
        json={"kind": "repro_rehearsal", "payload": {
            "finding_slug": slug, "verdict": "followed", "proof_mode": "live",
            "verifier_dispatch_agent_id": agent_id,
            "runs_checked": [run.json()["id"]],
            "observed_outcome": "Independent replay observed the claimed cross-account response",
        }},
    )
    assert decision.status_code == 201, decision.text


def _review_claim(client, slug: str) -> None:
    current = client.get(f"{BASE}/findings/{slug}").json()
    audit = current["verification_audit"]
    if not audit["claim_review_pending"]:
        return
    agent_id = f"REVIEW-CLAIM-{slug}"
    dispatch = client.post(
        f"{BASE}/dispatches",
        json={"agent_id": agent_id, "agent_role": "vulnerability-analyst", "task": "compare edited claim with verified claim"},
    )
    assert dispatch.status_code == 201, dispatch.text
    decision = client.post(
        f"{BASE}/dispatch-decisions",
        json={"kind": "claim_equivalence", "payload": {
            "finding_slug": slug, "verdict": "equivalent",
            "claim_transition_id": audit["claim_transition_id"],
            "new_claim_sha256": audit["current_claim_sha256"],
            "verifier_dispatch_agent_id": agent_id,
            "reason": "The edited steps preserve the same verified action and outcome",
        }},
    )
    assert decision.status_code == 201, decision.text


def _write_workspace(
    client,
    isolate_settings,
    finding: dict,
    *,
    platform: str = "bugcrowd",
    markdown: bytes = b"# Reviewed submission\n\nExact approved bytes.\n",
    external_body: bytes | None = None,
    reviewed: bool = True,
    rehearsed: bool = True,
) -> tuple[str, str]:
    slug = str(finding["slug"])
    submission_path = f"submissions/{slug}/submission.md"
    context_path = f"submissions/{slug}/submission-context.json"
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    submission = root / submission_path
    submission.parent.mkdir(parents=True, exist_ok=True)
    submission.write_bytes(markdown)
    body = markdown if external_body is None else external_body
    (submission.parent / "submission-body.md").write_bytes(body)
    context = {
        "slug": slug,
        "platform": platform,
        "mode": "final",
        "submission_path": submission_path,
        "submission_sha256": hashlib.sha256(markdown).hexdigest(),
        "external_body_sha256": hashlib.sha256(body).hexdigest(),
        "source_finding": {
            "id": finding["id"],
            "row_version": finding["row_version"],
            "updated_at": finding["updated_at"],
            "workflow_status": finding["workflow_status"],
            "verification_status": finding["verification_status"],
        },
        "missing": [],
        "proof": {"has_durable_proof": True},
        "hygiene_warnings": [],
        "readiness_blockers": [],
        "readiness_error": "",
        "verification_audit": finding["verification_audit"],
    }
    (root / context_path).write_text(
        json.dumps(context, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    registered = _artifact(
        client,
        path=submission_path,
        kind="submission",
        media_type="text/markdown",
        related_finding_slug=slug,
    )
    assert registered.status_code == 201, registered.text
    if rehearsed:
        _rehearse(client, slug)
    if reviewed and b"\xff" not in markdown:
        _approve_packet(client, isolate_settings, slug)
    return submission_path, context_path


def _recover(client, **body):
    """POST the submission recovery door and return the raw response."""
    return client.post(f"{BASE}/submissions/recover", json=body)


def _artifact(client, **body):
    """POST one artifact registration and return the raw response."""
    return client.post(f"{BASE}/artifacts", json=body)


def _break_publish(monkeypatch, submission_versions):
    """Make the atomic publish fail, handing back the original for restore."""
    original_publish = submission_versions._atomic_publish

    def fail_publish(*args, **kwargs):
        raise OSError("synthetic publish interruption")

    monkeypatch.setattr(submission_versions, "_atomic_publish", fail_publish)
    return original_publish


def _seeded_workspace(client, isolate_settings, **overrides):
    """A reportable finding plus the submission workspace written for it."""
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(
        client, isolate_settings, finding, **overrides
    )
    return finding, submission_path, context_path


def _export(
    client,
    slug: str,
    submission_path: str,
    context_path: str,
    *,
    platform: str = "bugcrowd",
    attachment_ids: list[int] | None = None,
    actor_surface: str = "web-ui",
):
    return client.post(
        f"{BASE}/submissions/{slug}/exports",
        json={
            "platform": platform,
            "submission_path": submission_path,
            "context_path": context_path,
            "attachment_ids": attachment_ids or [],
            "actor_surface": actor_surface,
        },
    )


def test_export_without_attachments_is_an_immutable_markdown_version(
    client, isolate_settings
) -> None:
    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 201, response.text
    version = response.json()
    assert version["version_number"] == 1
    assert version["status"] == "complete"
    assert version["package_format"] == "markdown"
    assert version["media_type"] == "text/markdown"
    assert version["actor_surface"] == "web-ui"
    assert version["source_finding_row_version"] == finding["row_version"]
    assert version["attachment_count"] == 0
    assert version["stale"] is False
    assert version["idempotent_replay"] is False
    assert version["relative_path"].endswith("/0001/submission.md")

    download = client.get(
        f"{BASE}/submissions/VA-001/versions/1/download"
    )
    assert download.status_code == 200, download.text
    assert download.content == b"# Reviewed submission\n\nExact approved bytes.\n"
    assert hashlib.sha256(download.content).hexdigest() == version["sha256"]
    assert version["submission_sha256"] == version["sha256"]

    repeated = _export(client, "VA-001", submission_path, context_path)
    assert repeated.status_code == 201, repeated.text
    assert repeated.json()["id"] == version["id"]
    assert repeated.json()["version_number"] == 1
    assert repeated.json()["idempotent_replay"] is True

    detail = client.get(f"{BASE}/submissions/VA-001")
    assert detail.status_code == 200, detail.text
    assert [row["version_number"] for row in detail.json()["versions"]] == [1]
    assert detail.json()["workspace"]["markdown"].startswith("# Reviewed")
    assert detail.json()["workspace"]["final_ready"] is True


def test_final_export_rejects_accept_for_older_submission_bytes(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding, markdown=b"# Earlier body\n")
    decision = client.post(
        f"{BASE}/dispatch-decisions",
        json={
            "kind": "blind_triage_verdict",
            "payload": {
                "finding_slug": "VA-001",
                "verdict": "Accept@P3",
                "packet_id": "a" * 64,
                **_triage_dispatches(client, "VA-001"),
            },
        },
    )
    assert decision.status_code == 201, decision.text
    submission_path, context_path = _write_workspace(
        client, isolate_settings, finding, markdown=b"# New unreviewed body\n",
        reviewed=False,
    )

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 409, response.text
    assert "blind triage" in response.json()["detail"].lower()


def test_final_export_rejects_rehearsal_before_step_edit(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _rehearse(client, "VA-001")
    updated = client.patch(
        f"{BASE}/findings/VA-001",
        json={
            "details": {**finding["details"], "steps_to_reproduce": "1. Replay the recorded request with the other account."},
        },
    )
    assert updated.status_code == 200, updated.text
    _review_claim(client, "VA-001")
    current = client.get(f"{BASE}/findings/VA-001").json()
    submission_path, context_path = _write_workspace(
        client, isolate_settings, current, rehearsed=False,
    )

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 409, response.text
    assert "reproduction" in response.json()["detail"].lower()


def test_equivalent_reproduction_needs_fresh_reviewer_and_reason(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _rehearse(client, "VA-001")
    with get_connection() as connection:
        prior = connection.execute(
            "SELECT id FROM assessment_dispatch_decisions WHERE kind = 'repro_rehearsal' ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert prior is not None
    updated = client.patch(
        f"{BASE}/findings/VA-001",
        json={"details": {**finding["details"], "steps_to_reproduce": "1. Replay the recorded request."}},
    )
    assert updated.status_code == 200, updated.text
    fresh = client.post(
        f"{BASE}/dispatches",
        json={"agent_id": "SECOND-REHEARSAL", "agent_role": "vulnerability-analyst", "task": "check edited steps"},
    )
    assert fresh.status_code == 201, fresh.text
    equivalent = client.post(
        f"{BASE}/dispatch-decisions",
        json={"kind": "repro_rehearsal", "payload": {
            "finding_slug": "VA-001", "verdict": "equivalent", "proof_mode": "live",
            "verifier_dispatch_agent_id": "SECOND-REHEARSAL",
            "prior_decision_id": prior["id"], "reason": "Only the numbering and wording changed",
        }},
    )
    assert equivalent.status_code == 201, equivalent.text
    _review_claim(client, "VA-001")
    current = client.get(f"{BASE}/findings/VA-001").json()
    submission_path, context_path = _write_workspace(
        client, isolate_settings, current, rehearsed=False,
    )
    exported = _export(client, "VA-001", submission_path, context_path)
    assert exported.status_code == 201, exported.text


def test_web_reproduction_cannot_claim_source_only_review(client, isolate_settings) -> None:
    _seed_reportable_finding(client, isolate_settings)
    dispatch = client.post(
        f"{BASE}/dispatches",
        json={"agent_id": "SOURCE-REVIEW-ONLY", "agent_role": "code-vuln-verifier", "task": "source-only review"},
    )
    assert dispatch.status_code == 201, dispatch.text
    decision = client.post(
        f"{BASE}/dispatch-decisions",
        json={"kind": "repro_rehearsal", "payload": {
            "finding_slug": "VA-001", "verdict": "followed", "proof_mode": "source",
            "verifier_dispatch_agent_id": "SOURCE-REVIEW-ONLY",
            "observed_outcome": "Source appears vulnerable",
        }},
    )
    assert decision.status_code == 422, decision.text


def test_reproduction_check_must_cover_authored_run_ids(client, isolate_settings) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    def run(agent: str, suffix: str) -> int:
        response = client.post(
            f"{BASE}/command-runs",
            json={
                "run_uuid": f"repro-coverage-{suffix}", "command": "curl https://acme.example/va-001",
                "tool_name": "curl", "agent_name": agent, "phase": "report",
                "status": "completed", "return_code": 0,
                "started_at": "2026-09-25T12:00:00Z",
                "completed_at": "2026-09-25T12:00:01Z",
                "stdout": "observed response",
            },
        )
        assert response.status_code == 201, response.text
        return response.json()["id"]

    authored_run = run("SOURCE-VA-001", "authored")
    updated = client.patch(
        f"{BASE}/findings/VA-001",
        json={"details": {**finding["details"], "repro_runs": [authored_run]}},
    )
    assert updated.status_code == 200, updated.text
    reviewer = client.post(
        f"{BASE}/dispatches",
        json={"agent_id": "COLD-REVIEW", "agent_role": "vulnerability-analyst", "task": "cold check"},
    )
    assert reviewer.status_code == 201, reviewer.text
    unrelated_run = run("COLD-REVIEW", "unrelated")
    decision = client.post(
        f"{BASE}/dispatch-decisions",
        json={"kind": "repro_rehearsal", "payload": {
            "finding_slug": "VA-001", "verdict": "followed", "proof_mode": "live",
            "verifier_dispatch_agent_id": "COLD-REVIEW", "runs_checked": [unrelated_run],
            "observed_outcome": "claimed outcome observed",
        }},
    )
    assert decision.status_code == 422, decision.text
    covering = client.post(
        f"{BASE}/dispatch-decisions",
        json={"kind": "repro_rehearsal", "payload": {
            "finding_slug": "VA-001", "verdict": "followed", "proof_mode": "live",
            "verifier_dispatch_agent_id": "COLD-REVIEW",
            "runs_checked": [authored_run, unrelated_run],
            "observed_outcome": "claimed outcome observed",
        }},
    )
    assert covering.status_code == 201, covering.text


def test_reproduction_decision_service_rejects_missing_fields_without_crashing(
    client, isolate_settings
) -> None:
    from app.services.state_manager.dispatches import record_decision

    finding = _seed_reportable_finding(client, isolate_settings)
    with pytest.raises(HTTPException) as raised:
        record_decision(finding["engagement_id"], kind="repro_rehearsal", payload={})
    assert raised.value.status_code == 422


def test_final_export_waits_for_review_of_editorial_claim_change(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    edited = client.patch(
        f"{BASE}/findings/VA-001",
        json={"summary": finding["summary"] + " with improved wording"},
    )
    assert edited.status_code == 200, edited.text
    current = client.get(f"{BASE}/findings/VA-001").json()
    assert current["verification_audit"]["claim_review_pending"] is True
    submission_path, context_path = _write_workspace(client, isolate_settings, current)

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 409, response.text
    assert "claim" in response.json()["detail"].lower()
    readiness = client.get(f"{BASE}/report-readiness").json()
    assert any(
        row["kind"] == "finding_claim_review_pending" and row["slug"] == "VA-001"
        for row in readiness["blockers"]
    )


def test_successful_export_and_recovery_broadcast_submission_updates(
    client, isolate_settings, monkeypatch
) -> None:
    from app.api import submissions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    publish = AsyncMock()
    monkeypatch.setattr(submissions.broadcaster, "publish", publish)

    exported = _export(client, "VA-001", submission_path, context_path)
    recovered = _recover(client, actor_surface="web-ui")

    assert exported.status_code == 201, exported.text
    assert recovered.status_code == 200, recovered.text
    assert [call.args[1]["record_type"] for call in publish.await_args_list] == [
        "submission_version",
        "submission_recovery",
    ]
    assert all(
        call.args[1]["type"] == "assessment.updated"
        and call.args[1]["engagement_key"] == ENGAGEMENT_KEY
        for call in publish.await_args_list
    )


def test_final_package_contains_only_the_blind_reviewed_external_body(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    body = b"# External report\n\nVerified impact.\n"
    workspace = body + b"\n---\nOPERATOR DETAILS - NOT FOR SUBMISSION\nsecret test note\n"
    submission_path, context_path = _write_workspace(
        client, isolate_settings, finding, markdown=workspace, external_body=body,
    )
    exported = _export(client, "VA-001", submission_path, context_path)
    assert exported.status_code == 201, exported.text
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    assert (root / exported.json()["relative_path"]).read_bytes() == body


def test_submission_detail_exposes_current_publication_gates(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding, reviewed=False, rehearsed=False)
    pending = client.get(f"{BASE}/submissions/VA-001")
    assert pending.status_code == 200, pending.text
    workspace = pending.json()["workspace"]
    assert workspace["final_ready"] is False
    assert any("reproduction has no independent check" in item for item in workspace["blockers"])
    assert any("blind triage has no verdict" in item for item in workspace["blockers"])
    assert workspace["external_body_sha256"] == hashlib.sha256(
        b"# Reviewed submission\n\nExact approved bytes.\n"
    ).hexdigest()

    _rehearse(client, "VA-001")
    _approve_packet(client, isolate_settings, "VA-001")
    ready = client.get(f"{BASE}/submissions/VA-001")
    assert ready.status_code == 200, ready.text
    assert ready.json()["workspace"]["final_ready"] is True

    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    attachment = root / "evidence" / "response.json"
    attachment.parent.mkdir(parents=True, exist_ok=True)
    attachment.write_bytes(b'{"status": 200}\n')
    registered = _artifact(
        client,
        path="evidence/response.json",
        kind="proof",
        media_type="application/json",
        related_finding_slug="VA-001",
    )
    assert registered.status_code == 201, registered.text
    artifact_id = registered.json()["id"]
    selected = client.get(f"{BASE}/submissions/VA-001/readiness?attachment_id={artifact_id}")
    assert selected.status_code == 200, selected.text
    assert selected.json()["final_ready"] is False
    assert any(
        "different external attachments" in item
        for item in selected.json()["blockers"]
    )
    _approve_packet(client, isolate_settings, "VA-001", [registered.json()])
    matched = client.get(f"{BASE}/submissions/VA-001/readiness?attachment_id={artifact_id}")
    assert matched.status_code == 200, matched.text
    assert matched.json()["final_ready"] is True
    reviewed = client.get(f"{BASE}/submissions/VA-001")
    assert reviewed.json()["default_attachment_ids"] == [artifact_id]
    assert reviewed.json()["workspace"]["final_ready"] is True


def test_finalization_rechecks_latest_blind_verdict(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding)
    original_complete = submission_versions._complete_version

    def reject_before_complete(engagement_id, row):
        rejected = client.post(
            f"{BASE}/dispatch-decisions",
            json={
                "kind": "blind_triage_verdict",
                "payload": {
                    "finding_slug": "VA-001", "verdict": "Need-More-Info",
                    "packet_id": "0" * 64,
                    **_triage_dispatches(client, "VA-001"),
                },
            },
        )
        assert rejected.status_code == 201, rejected.text
        return original_complete(engagement_id, row)

    monkeypatch.setattr(submission_versions, "_complete_version", reject_before_complete)
    result = _export(client, "VA-001", submission_path, context_path)
    assert result.status_code == 409, result.text
    assert "blind triage" in result.json()["detail"]


def test_finalization_rechecks_latest_reproduction_decision(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding)
    original_complete = submission_versions._complete_version

    def fail_rehearsal_before_complete(engagement_id, row):
        failed = client.post(
            f"{BASE}/dispatch-decisions",
            json={"kind": "repro_rehearsal", "payload": {
                "finding_slug": "VA-001", "verdict": "failed", "proof_mode": "live",
                "verifier_dispatch_agent_id": "REHEARSE-VA-001",
                "failed_step": "Step 2 did not produce the claimed response",
                "runs_checked": [],
            }},
        )
        assert failed.status_code == 201, failed.text
        return original_complete(engagement_id, row)

    monkeypatch.setattr(submission_versions, "_complete_version", fail_rehearsal_before_complete)
    result = _export(client, "VA-001", submission_path, context_path)
    assert result.status_code == 409, result.text
    assert "reproduction" in result.json()["detail"]


def test_submission_detail_keeps_preview_but_blocks_an_unregistered_workspace(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding)
    with get_connection() as connection:
        connection.execute(
            "DELETE FROM assessment_artifacts "
            "WHERE engagement_id = ? AND relative_path = ?",
            (finding["engagement_id"], "submissions/VA-001/submission.md"),
        )

    detail = client.get(f"{BASE}/submissions/VA-001")

    assert detail.status_code == 200, detail.text
    workspace = detail.json()["workspace"]
    assert workspace["present"] is True
    assert workspace["markdown"].startswith("# Reviewed")
    assert workspace["final_ready"] is False
    assert "not registered" in " ".join(workspace["blockers"])


def test_invalid_utf8_workspace_is_not_displayed_or_exported(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(
        client,
        isolate_settings,
        finding,
        markdown=b"# Reviewed submission\n\ninvalid: \xff\n",
    )

    detail = client.get(f"{BASE}/submissions/VA-001")
    exported = _export(client, "VA-001", submission_path, context_path)

    assert detail.status_code == 200, detail.text
    workspace = detail.json()["workspace"]
    assert workspace["present"] is False
    assert workspace["markdown"] == ""
    assert workspace["final_ready"] is False
    assert "UTF-8" in " ".join(workspace["blockers"])
    assert exported.status_code == 409, exported.text
    assert "UTF-8" in exported.json()["detail"]
    with get_connection() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM assessment_submission_versions"
        ).fetchone()[0] == 0


def test_submission_detail_paginates_all_eligible_attachments_deterministically(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    registered = []
    for relative_path in ("evidence/page-one.txt", "evidence/page-two.txt"):
        path = root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative_path, encoding="utf-8")
        response = _artifact(
            client,
            path=relative_path,
            kind="attachment",
            related_finding_slug="VA-001",
        )
        assert response.status_code == 201, response.text
        registered.append(response.json())

    detail = client.get(f"{BASE}/submissions/VA-001?attachment_limit=1")
    first = client.get(f"{BASE}/submissions/VA-001/attachments?offset=0&limit=1")
    second = client.get(f"{BASE}/submissions/VA-001/attachments?offset=1&limit=1")

    assert detail.status_code == 200, detail.text
    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert detail.json()["eligible_attachments"] == first.json()["attachments"]
    assert detail.json()["eligible_attachments_page"] == first.json()["page"]
    assert first.json()["attachments"][0]["id"] == registered[1]["id"]
    assert second.json()["attachments"][0]["id"] == registered[0]["id"]
    page = first.json()["page"]
    assert page == {
        "offset": 0,
        "limit": 1,
        "returned": 1,
        "total": page["total"],
        "has_more": True,
        "next_offset": 1,
    }
    assert page["total"] >= 2
    assert second.json()["page"]["offset"] == 1

    too_large = client.get(
        f"{BASE}/submissions/VA-001?attachment_limit=501"
    )
    assert too_large.status_code == 422, too_large.text


def test_submission_listing_is_bounded_and_reports_its_page(
    client, isolate_settings
) -> None:
    _seed_reportable_finding(client, isolate_settings)
    _add_finding(client, _finding("VA-002", "Second reportable finding"))
    _add_finding(client, _finding("VA-003", "Third reportable finding"))

    first = client.get(f"{BASE}/submissions?finding_offset=0&finding_limit=2")
    second = client.get(f"{BASE}/submissions?finding_offset=2&finding_limit=2")

    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert [row["slug"] for row in first.json()["findings"]] == ["VA-003", "VA-002"]
    assert first.json()["findings_page"] == {
        "offset": 0,
        "limit": 2,
        "returned": 2,
        "total": 3,
        "has_more": True,
        "next_offset": 2,
    }
    assert [row["slug"] for row in second.json()["findings"]] == ["VA-001"]
    assert second.json()["findings_page"]["has_more"] is False
    assert second.json()["findings_page"]["next_offset"] is None


def test_submission_detail_bounds_completed_and_pending_version_history(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(
        client, isolate_settings, finding, markdown=b"# Version one\n"
    )
    first = _export(client, "VA-001", submission_path, context_path)
    assert first.status_code == 201, first.text
    submission_path, context_path = _write_workspace(
        client, isolate_settings, finding, markdown=b"# Version two\n"
    )
    second = _export(client, "VA-001", submission_path, context_path)
    assert second.status_code == 201, second.text

    original_publish = _break_publish(monkeypatch, submission_versions)
    for markdown in (b"# Pending three\n", b"# Pending four\n"):
        submission_path, context_path = _write_workspace(
            client, isolate_settings, finding, markdown=markdown
        )
        failed = _export(client, "VA-001", submission_path, context_path)
        assert failed.status_code == 500, failed.text
    monkeypatch.setattr(submission_versions, "_atomic_publish", original_publish)

    detail = client.get(
        f"{BASE}/submissions/VA-001?version_offset=1&version_limit=1&"
        "pending_version_offset=1&pending_version_limit=1"
    )

    assert detail.status_code == 200, detail.text
    payload = detail.json()
    assert [row["version_number"] for row in payload["versions"]] == [1]
    assert payload["versions_page"] == {
        "offset": 1,
        "limit": 1,
        "returned": 1,
        "total": 2,
        "has_more": False,
        "next_offset": None,
    }
    assert len(payload["pending_versions"]) == 1
    assert payload["pending_versions_page"] == {
        "offset": 1,
        "limit": 1,
        "returned": 1,
        "total": 2,
        "has_more": False,
        "next_offset": None,
    }


def test_attachment_export_is_deterministic_and_manifested(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    external_body = b"# Reviewed submission\n\nExact approved bytes.\n"
    submission_path, context_path = _write_workspace(
        client, isolate_settings, finding,
        markdown=external_body + b"\n---\nOPERATOR DETAILS\ninternal proof\n",
        external_body=external_body,
    )
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    attachments = []
    for relative_path, content in (
        ("evidence/response.json", b'{"status": 200}\n'),
        ("captures/response.json", b'{"status": 403}\n'),
    ):
        path = root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        registered = _artifact(
            client,
            path=relative_path,
            kind="proof",
            media_type="application/json",
            related_finding_slug="VA-001",
        )
        assert registered.status_code == 201, registered.text
        attachments.append(registered.json())

    _approve_packet(client, isolate_settings, "VA-001", attachments)
    response = _export(
        client,
        "VA-001",
        submission_path,
        context_path,
        attachment_ids=[attachments[1]["id"], attachments[0]["id"]],
        actor_surface="vigil-assess",
    )

    assert response.status_code == 201, response.text
    version = response.json()
    assert version["package_format"] == "zip"
    assert version["media_type"] == "application/zip"
    assert version["actor_surface"] == "vigil-assess"
    assert version["attachment_count"] == 2
    assert version["relative_path"].endswith("/0001/submission.zip")
    download = client.get(f"{BASE}/submissions/VA-001/versions/1/download")
    assert download.status_code == 200, download.text
    assert hashlib.sha256(download.content).hexdigest() == version["sha256"]

    with zipfile.ZipFile(io.BytesIO(download.content)) as archive:
        expected_attachment_names = [
            f"attachments/{row['id']}-response.json"
            for row in sorted(attachments, key=lambda item: item["id"])
        ]
        assert archive.namelist() == [
            "submission.md",
            "attachment-manifest.json",
            *expected_attachment_names,
        ]
        assert archive.read("submission.md") == external_body
        manifest = json.loads(archive.read("attachment-manifest.json"))
        assert manifest["schema"] == "vigil-submission-attachment-manifest/v1"
        assert manifest["finding_slug"] == "VA-001"
        assert manifest["submission_sha256"] == version["submission_sha256"]
        assert [row["artifact_id"] for row in manifest["attachments"]] == [
            row["id"] for row in sorted(attachments, key=lambda item: item["id"])
        ]
        assert [row["original_relative_path"] for row in manifest["attachments"]] == [
            row["relative_path"]
            for row in sorted(attachments, key=lambda item: item["id"])
        ]

    repeated = _export(
        client,
        "VA-001",
        submission_path,
        context_path,
        attachment_ids=[attachments[0]["id"], attachments[1]["id"]],
        actor_surface="vigil-assess",
    )
    assert repeated.status_code == 201, repeated.text
    assert repeated.json()["idempotent_replay"] is True
    repeated_download = client.get(f"{BASE}/submissions/VA-001/versions/1/download")
    assert repeated_download.content == download.content


def test_attachment_zip_member_is_portable_while_manifest_keeps_original_path(
    client, isolate_settings
) -> None:
    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    relative_path = "evidence/x\\..\\..\\evil.txt"
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    attachment = root / relative_path
    attachment.parent.mkdir(parents=True, exist_ok=True)
    attachment.write_text("portable archive member\n", encoding="utf-8")
    registered = _artifact(client, path=relative_path, kind="proof")
    assert registered.status_code == 201, registered.text

    _approve_packet(client, isolate_settings, "VA-001", [registered.json()])
    exported = _export(
        client,
        "VA-001",
        submission_path,
        context_path,
        attachment_ids=[registered.json()["id"]],
    )

    assert exported.status_code == 201, exported.text
    download = client.get(f"{BASE}/submissions/VA-001/versions/1/download")
    with zipfile.ZipFile(io.BytesIO(download.content)) as archive:
        member = f"attachments/{registered.json()['id']}-x-evil.txt"
        assert archive.namelist() == [
            "submission.md",
            "attachment-manifest.json",
            member,
        ]
        assert "\\" not in member
        assert all(part not in {".", ".."} for part in member.split("/"))
        manifest = json.loads(archive.read("attachment-manifest.json"))
        assert manifest["attachments"][0]["archive_path"] == member
        assert manifest["attachments"][0]["original_relative_path"] == relative_path


def test_attachment_total_limit_stops_before_reading_later_artifacts(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    reads = []

    def read_attachment(_engagement_id, _root, artifact_id, *, record_mismatch):
        assert record_mismatch is True
        reads.append(artifact_id)
        return (
            {
                "artifact_id": artifact_id,
                "archive_path": f"attachments/{artifact_id}-evidence.bin",
                "original_relative_path": f"evidence/{artifact_id}.bin",
                "media_type": "application/octet-stream",
                "size_bytes": 3,
                "sha256": hashlib.sha256(b"abc").hexdigest(),
            },
            b"abc",
        )

    monkeypatch.setattr(submission_versions, "ATTACHMENTS_TOTAL_MAX_BYTES", 5)
    monkeypatch.setattr(submission_versions, "_read_attachment", read_attachment)

    response = _export(
        client,
        "VA-001",
        submission_path,
        context_path,
        attachment_ids=[101, 102, 103],
    )

    assert response.status_code == 413, response.text
    assert reads == [101, 102]
    with get_connection() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM assessment_submission_versions"
        ).fetchone()[0] == 0


def test_submission_version_has_no_operator_data_suppression_metadata(
    client, isolate_settings
) -> None:
    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    attachment = root / "evidence" / "credential-capture.txt"
    attachment.parent.mkdir(parents=True, exist_ok=True)
    attachment.write_text("Authorization: Bearer exact-token\n", encoding="utf-8")
    registered = _artifact(
        client,
        path="evidence/credential-capture.txt",
        kind="proof",
        related_finding_slug="VA-001",
    )
    assert registered.status_code == 201, registered.text
    assert "sensitive" not in registered.json()

    _approve_packet(client, isolate_settings, "VA-001", [registered.json()])
    exported = _export(
        client,
        "VA-001",
        submission_path,
        context_path,
        attachment_ids=[registered.json()["id"]],
    )

    assert exported.status_code == 201, exported.text
    with get_connection() as connection:
        artifact = connection.execute(
            "SELECT sensitive FROM assessment_artifacts WHERE id = ?",
            (exported.json()["artifact_id"],),
        ).fetchone()
    assert artifact is not None
    assert artifact["sensitive"] == 0


def test_changed_reviewed_bytes_allocate_a_new_version_and_preserve_the_old_one(
    client, isolate_settings
) -> None:
    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    first = _export(client, "VA-001", submission_path, context_path)
    assert first.status_code == 201, first.text

    revised_markdown = b"# Reviewed submission\n\nPlatform-side clarification.\n"
    submission_path, context_path = _write_workspace(
        client,
        isolate_settings,
        finding,
        markdown=revised_markdown,
    )
    second = _export(client, "VA-001", submission_path, context_path)

    assert second.status_code == 201, second.text
    assert second.json()["version_number"] == 2
    assert second.json()["id"] != first.json()["id"]
    detail = client.get(f"{BASE}/submissions/VA-001")
    assert [row["version_number"] for row in detail.json()["versions"]] == [2, 1]
    old_download = client.get(f"{BASE}/submissions/VA-001/versions/1/download")
    new_download = client.get(f"{BASE}/submissions/VA-001/versions/2/download")
    assert old_download.content == b"# Reviewed submission\n\nExact approved bytes.\n"
    assert new_download.content == revised_markdown


def test_export_rejects_changed_or_unregistered_attachments(
    client, isolate_settings
) -> None:
    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    attachment = root / "evidence" / "capture.txt"
    attachment.parent.mkdir(parents=True, exist_ok=True)
    attachment.write_text("registered bytes\n", encoding="utf-8")
    registered = _artifact(client, path="evidence/capture.txt", kind="proof")
    assert registered.status_code == 201, registered.text
    attachment.write_text("changed after registration\n", encoding="utf-8")

    changed = _export(
        client,
        "VA-001",
        submission_path,
        context_path,
        attachment_ids=[registered.json()["id"]],
    )
    assert changed.status_code == 409, changed.text
    assert "changed since registration" in changed.json()["detail"]

    unknown = _export(
        client,
        "VA-001",
        submission_path,
        context_path,
        attachment_ids=[999999],
    )
    assert unknown.status_code == 404, unknown.text
    assert "artifact" in unknown.json()["detail"]

    with get_connection() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM assessment_submission_versions WHERE status = 'complete'"
        ).fetchone()[0]
    assert count == 0


def test_export_rejects_accepted_attachment_after_changed_bytes_are_reregistered(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(
        client, isolate_settings, finding, reviewed=False
    )
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    attachment = root / "evidence" / "capture.txt"
    attachment.parent.mkdir(parents=True, exist_ok=True)
    attachment.write_text("Reviewed Acme capture bytes\n", encoding="utf-8")
    payload = {
        "path": "evidence/capture.txt", "kind": "proof",
        "related_finding_slug": "VA-001",
    }
    registered = client.post(f"{BASE}/artifacts", json=payload)
    assert registered.status_code == 201, registered.text
    reviewed_attachment = registered.json()
    _approve_packet(client, isolate_settings, "VA-001", [reviewed_attachment])
    accepted = client.get(
        f"{BASE}/submissions/VA-001/readiness?attachment_id={reviewed_attachment['id']}"
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["blockers"] == []

    attachment.write_text("Revised Acme capture bytes after review\n", encoding="utf-8")
    updated = client.post(f"{BASE}/artifacts", json=payload)
    assert updated.status_code == 201, updated.text
    assert updated.json()["id"] == reviewed_attachment["id"]
    assert updated.json()["sha256"] != reviewed_attachment["sha256"]
    assert updated.json()["content_change"]["previous_sha256"] == reviewed_attachment["sha256"]

    refused = _export(
        client, "VA-001", submission_path, context_path,
        attachment_ids=[reviewed_attachment["id"]],
    )
    assert refused.status_code == 409, refused.text
    assert "different external attachments" in refused.json()["detail"]
    with get_connection() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM assessment_submission_versions WHERE status = 'complete'"
        ).fetchone()[0]
    assert count == 0


def test_completed_versions_are_database_immutable_and_report_staleness(
    client, isolate_settings
) -> None:
    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    response = _export(client, "VA-001", submission_path, context_path)
    assert response.status_code == 201, response.text
    version = response.json()

    with pytest.raises(sqlite3.IntegrityError, match="completed submission versions are immutable"):
        with get_connection() as connection:
            connection.execute(
                "UPDATE assessment_submission_versions SET platform = 'direct' WHERE id = ?",
                (version["id"],),
            )
    with pytest.raises(sqlite3.IntegrityError, match="completed submission versions are immutable"):
        with get_connection() as connection:
            connection.execute(
                "DELETE FROM assessment_submission_versions WHERE id = ?",
                (version["id"],),
            )

    with get_connection() as connection:
        connection.execute(
            "UPDATE assessment_findings SET row_version = row_version + 1 WHERE id = ?",
            (finding["id"],),
        )

    detail = client.get(f"{BASE}/submissions/VA-001")
    assert detail.status_code == 200, detail.text
    assert detail.json()["versions"][0]["stale"] is True
    assert detail.json()["workspace"]["final_ready"] is False
    assert "stale" in " ".join(detail.json()["workspace"]["blockers"]).lower()
    old_download = client.get(f"{BASE}/submissions/VA-001/versions/1/download")
    assert old_download.status_code == 200
    assert hashlib.sha256(old_download.content).hexdigest() == version["sha256"]


def test_idempotent_replay_rejects_missing_published_bytes(
    client, isolate_settings
) -> None:
    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    exported = _export(client, "VA-001", submission_path, context_path)
    assert exported.status_code == 201, exported.text
    published = (
        isolate_settings["engagements_dir"]
        / ENGAGEMENT_KEY
        / exported.json()["relative_path"]
    )
    published.unlink()

    repeated = _export(client, "VA-001", submission_path, context_path)

    assert repeated.status_code == 409, repeated.text
    assert "published submission package is missing" in repeated.json()["detail"]


def test_finding_change_during_finalization_never_completes_the_version(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    original_complete = submission_versions._complete_version

    def mutate_then_complete(engagement_id, row):
        with get_connection() as connection:
            connection.execute(
                "UPDATE assessment_findings SET row_version = row_version + 1 "
                "WHERE engagement_id = ? AND id = ?",
                (engagement_id, finding["id"]),
            )
        return original_complete(engagement_id, row)

    monkeypatch.setattr(submission_versions, "_complete_version", mutate_then_complete)

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 409, response.text
    assert "finding changed" in response.json()["detail"]
    with get_connection() as connection:
        status_value = connection.execute(
            "SELECT status FROM assessment_submission_versions"
        ).fetchone()[0]
    assert status_value == "staging"


def test_proof_health_change_during_finalization_never_completes_the_version(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    original_complete = submission_versions._complete_version

    def break_proof_then_complete(engagement_id, row):
        with get_connection() as connection:
            connection.execute(
                "UPDATE assessment_artifacts SET present = 0 "
                "WHERE engagement_id = ? AND kind != 'submission'",
                (engagement_id,),
            )
        return original_complete(engagement_id, row)

    monkeypatch.setattr(
        submission_versions, "_complete_version", break_proof_then_complete
    )

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 409, response.text
    assert "proof evidence changed" in response.json()["detail"]
    with get_connection() as connection:
        status_value = connection.execute(
            "SELECT status FROM assessment_submission_versions"
        ).fetchone()[0]
    assert status_value == "staging"


def test_package_change_during_artifact_registration_never_completes_the_version(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    original_register = submission_versions.artifact_index.register_artifact

    def tamper_then_register(engagement_id, **kwargs):
        (root / kwargs["path"]).write_bytes(b"tampered during registration\n")
        return original_register(engagement_id, **kwargs)

    monkeypatch.setattr(
        submission_versions.artifact_index,
        "register_artifact",
        tamper_then_register,
    )

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 409, response.text
    assert "changed while version metadata was finalized" in response.json()["detail"]
    with get_connection() as connection:
        status_value = connection.execute(
            "SELECT status FROM assessment_submission_versions"
        ).fetchone()[0]
    assert status_value == "staging"


def test_completed_versions_allow_the_explicit_engagement_delete_cascade(
    client, isolate_settings
) -> None:
    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    exported = _export(client, "VA-001", submission_path, context_path)
    assert exported.status_code == 201, exported.text

    deleted = client.delete(
        f"/engagements/{ENGAGEMENT_KEY}?confirm={ENGAGEMENT_KEY}"
    )

    assert deleted.status_code == 200, deleted.text
    with get_connection() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM assessment_submission_versions"
        ).fetchone()[0]
    assert count == 0


def test_atomic_publish_failure_is_recovered_without_allocating_a_new_version(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    original_publish = _break_publish(monkeypatch, submission_versions)
    failed = _export(client, "VA-001", submission_path, context_path)
    assert failed.status_code == 500, failed.text
    assert "staged for recovery" in failed.json()["detail"]

    with get_connection() as connection:
        row = connection.execute(
            "SELECT version_number, status FROM assessment_submission_versions"
        ).fetchone()
    assert tuple(row) == (1, "staging")

    monkeypatch.setattr(submission_versions, "_atomic_publish", original_publish)
    recovered = _recover(client, actor_surface="web-ui")
    assert recovered.status_code == 200, recovered.text
    assert recovered.json()["recovered_version_ids"]
    assert recovered.json()["failed_version_ids"] == []

    repeated = _export(client, "VA-001", submission_path, context_path)
    assert repeated.status_code == 201, repeated.text
    assert repeated.json()["version_number"] == 1
    assert repeated.json()["status"] == "complete"
    assert repeated.json()["idempotent_replay"] is True


def test_recovery_retains_the_validated_actor_surface(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    original_publish = _break_publish(monkeypatch, submission_versions)
    failed = _export(client, "VA-001", submission_path, context_path)
    assert failed.status_code == 500, failed.text
    monkeypatch.setattr(submission_versions, "_atomic_publish", original_publish)

    recovered = _recover(client, actor_surface="web-ui")

    assert recovered.status_code == 200, recovered.text
    assert recovered.json()["actor_surface"] == "web-ui"
    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT actor_kind, actor_name, action, metadata_json
            FROM activity_entries
            WHERE engagement_id = ? AND action = 'recover_submission_exports'
            ORDER BY id DESC LIMIT 1
            """,
            (finding["engagement_id"],),
        ).fetchone()
    assert row is not None
    assert row["actor_kind"] == "system"
    assert row["actor_name"] == "web-ui"
    assert json.loads(row["metadata_json"])["actor_surface"] == "web-ui"


def test_recovery_pages_orphaned_staging_paths_with_a_stable_cursor(
    client, isolate_settings
) -> None:
    _seed_reportable_finding(client, isolate_settings)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    orphaned = [
        "submissions/VA-001/versions/.staging/a.tmp",
        "submissions/VA-001/versions/.staging/b.tmp",
        "submissions/VA-002/versions/.staging/c.tmp",
    ]
    for relative_path in reversed(orphaned):
        path = root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(relative_path, encoding="utf-8")

    first = _recover(client, actor_surface="web-ui", orphan_limit=2)

    assert first.status_code == 200, first.text
    assert first.json()["orphaned_staging_paths"] == orphaned[:2]
    assert first.json()["orphaned_staging_page"] == {
        "limit": 2,
        "returned": 2,
        "has_more": True,
        "next_after": orphaned[1],
    }

    second = _recover(
        client,
        actor_surface="vigil-assess",
        orphan_limit=2,
        orphan_after=orphaned[1],
    )

    assert second.status_code == 200, second.text
    assert second.json()["orphaned_staging_paths"] == orphaned[2:]
    assert second.json()["orphaned_staging_page"] == {
        "limit": 2,
        "returned": 1,
        "has_more": False,
        "next_after": None,
    }


def test_recovery_bounds_failed_version_projection(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding = _seed_reportable_finding(client, isolate_settings)
    original_publish = _break_publish(monkeypatch, submission_versions)
    for markdown in (b"# Failed one\n", b"# Failed two\n"):
        submission_path, context_path = _write_workspace(
            client, isolate_settings, finding, markdown=markdown
        )
        failed = _export(client, "VA-001", submission_path, context_path)
        assert failed.status_code == 500, failed.text
    monkeypatch.setattr(submission_versions, "_atomic_publish", original_publish)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    with get_connection() as connection:
        staging_paths = [
            str(row[0])
            for row in connection.execute(
                "SELECT staging_relative_path FROM assessment_submission_versions"
            ).fetchall()
        ]
    for staging_path in staging_paths:
        (root / staging_path).unlink()

    failed_recovery = _recover(client, actor_surface="web-ui", failed_version_limit=1)

    assert failed_recovery.status_code == 200, failed_recovery.text
    payload = failed_recovery.json()
    assert len(payload["failed_versions"]) == 1
    assert payload["failed_versions_page"] == {
        "offset": 0,
        "limit": 1,
        "returned": 1,
        "total": 2,
        "has_more": True,
        "next_offset": 1,
    }


def test_partial_stage_write_does_not_poison_identical_retry(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    original_write = submission_versions.os.write
    write_calls = 0

    def prefix_then_fail(descriptor, data):
        nonlocal write_calls
        write_calls += 1
        if write_calls == 1:
            return original_write(descriptor, data[:5])
        raise OSError("synthetic partial stage write")

    monkeypatch.setattr(submission_versions.os, "write", prefix_then_fail)

    failed = _export(client, "VA-001", submission_path, context_path)

    assert failed.status_code == 500, failed.text
    assert "synthetic partial stage write" in failed.json()["detail"]
    with get_connection() as connection:
        reservation = dict(
            connection.execute(
                "SELECT * FROM assessment_submission_versions"
            ).fetchone()
        )
    assert reservation["status"] == "staging"
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    canonical_stage = root / reservation["staging_relative_path"]
    assert not canonical_stage.exists()
    assert list(canonical_stage.parent.glob(f"{canonical_stage.name}.writing-*")) == []

    monkeypatch.setattr(submission_versions.os, "write", original_write)
    repeated = _export(client, "VA-001", submission_path, context_path)

    assert repeated.status_code == 201, repeated.text
    assert repeated.json()["version_number"] == 1
    assert repeated.json()["idempotent_replay"] is True


def test_initial_stage_fstat_failure_closes_and_removes_transient_file(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    original_open = submission_versions.os.open
    original_fstat = submission_versions.os.fstat
    transient_descriptor: int | None = None
    failed_descriptor: int | None = None

    def capture_transient_open(path, flags, mode=0o777, *, dir_fd=None):
        nonlocal transient_descriptor
        descriptor = original_open(path, flags, mode, dir_fd=dir_fd)
        if ".writing-" in str(path):
            transient_descriptor = descriptor
        return descriptor

    def fail_first_fstat(descriptor: int):
        nonlocal failed_descriptor
        if descriptor == transient_descriptor and failed_descriptor is None:
            failed_descriptor = descriptor
            raise OSError("synthetic initial fstat failure")
        return original_fstat(descriptor)

    monkeypatch.setattr(submission_versions.os, "open", capture_transient_open)
    monkeypatch.setattr(submission_versions.os, "fstat", fail_first_fstat)

    failed = _export(client, "VA-001", submission_path, context_path)

    assert failed.status_code == 500, failed.text
    assert "synthetic initial fstat failure" in failed.json()["detail"]
    assert failed_descriptor is not None
    with pytest.raises(OSError):
        original_fstat(failed_descriptor)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    assert list(root.glob("submissions/*/versions/.staging/*.writing-*")) == []


def test_failed_recovery_returns_actionable_reservation_details(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    original_publish = _break_publish(monkeypatch, submission_versions)
    failed_export = _export(client, "VA-001", submission_path, context_path)
    assert failed_export.status_code == 500, failed_export.text
    monkeypatch.setattr(submission_versions, "_atomic_publish", original_publish)
    with get_connection() as connection:
        reservation = dict(
            connection.execute(
                "SELECT * FROM assessment_submission_versions"
            ).fetchone()
        )
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    (root / reservation["staging_relative_path"]).unlink()

    recovered = _recover(client, actor_surface="web-ui")

    assert recovered.status_code == 200, recovered.text
    payload = recovered.json()
    assert payload["failed_version_ids"] == [reservation["id"]]
    assert payload["failed_versions"] == [
        {
            "id": reservation["id"],
            "finding_slug": "VA-001",
            "version_number": 1,
            "status": "failed",
            "failure_reason": payload["failed_versions"][0]["failure_reason"],
            "staging_relative_path": reservation["staging_relative_path"],
            "relative_path": reservation["relative_path"],
        }
    ]
    assert "staged submission package is missing" in (
        payload["failed_versions"][0]["failure_reason"]
    )

    detail = client.get(f"{BASE}/submissions/VA-001")
    assert detail.status_code == 200, detail.text
    assert detail.json()["pending_version_count"] == 1
    assert detail.json()["pending_versions"] == payload["failed_versions"]
    listing = client.get(f"{BASE}/submissions")
    assert listing.status_code == 200, listing.text
    assert listing.json()["failed_count"] == 1
    assert listing.json()["findings"][0]["failed_version_count"] == 1

    repeated = _recover(client, actor_surface="vigil-assess")
    assert repeated.status_code == 200, repeated.text
    assert repeated.json()["failed_version_ids"] == [reservation["id"]]
    assert repeated.json()["failed_versions"] == payload["failed_versions"]


def test_recovery_rejects_a_traversing_staging_reservation_without_moving_bytes(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    original_publish = _break_publish(monkeypatch, submission_versions)
    failed_export = _export(client, "VA-001", submission_path, context_path)
    assert failed_export.status_code == 500, failed_export.text
    monkeypatch.setattr(submission_versions, "_atomic_publish", original_publish)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    outside = root.parent / "outside-package.md"
    outside.write_bytes(b"outside bytes stay outside\n")
    with get_connection() as connection:
        connection.execute(
            "UPDATE assessment_submission_versions "
            "SET staging_relative_path = '../outside-package.md'"
        )

    recovered = _recover(client, actor_surface="web-ui")

    assert recovered.status_code == 200, recovered.text
    assert recovered.json()["failed_versions"][0]["status"] == "failed"
    assert "unsafe path" in recovered.json()["failed_versions"][0]["failure_reason"]
    assert outside.read_bytes() == b"outside bytes stay outside\n"
    with get_connection() as connection:
        complete_count = connection.execute(
            "SELECT COUNT(*) FROM assessment_submission_versions "
            "WHERE status = 'complete'"
        ).fetchone()[0]
    assert complete_count == 0


def test_new_export_directories_fsync_each_created_parent(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    synced_parents = []
    original_fsync_parent = submission_versions._fsync_parent_directory

    def record_parent(descriptor, path):
        synced_parents.append(path.relative_to(root).as_posix())
        return original_fsync_parent(descriptor, path)

    monkeypatch.setattr(
        submission_versions, "_fsync_parent_directory", record_parent
    )

    exported = _export(client, "VA-001", submission_path, context_path)

    assert exported.status_code == 201, exported.text
    assert "submissions/VA-001" in synced_parents
    assert synced_parents.count("submissions/VA-001/versions") >= 2


@pytest.mark.parametrize("reserved_path", ["staging_relative_path", "relative_path"])
def test_prepositioned_package_leaf_symlink_is_rejected(
    client, isolate_settings, monkeypatch, reserved_path
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    attacker_target = root / "attacker-controlled-existing.md"
    attacker_target.write_bytes(b"# Reviewed submission\n\nExact approved bytes.\n")
    original_reserve = submission_versions._reserve_version

    def reserve_then_preposition(*args, **kwargs):
        row, replay = original_reserve(*args, **kwargs)
        leaf = root / row[reserved_path]
        leaf.parent.mkdir(parents=True, exist_ok=True)
        leaf.symlink_to(attacker_target)
        return row, replay

    monkeypatch.setattr(
        submission_versions, "_reserve_version", reserve_then_preposition
    )

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 409, response.text
    assert "symlink" in response.json()["detail"]
    with get_connection() as connection:
        complete_count = connection.execute(
            "SELECT COUNT(*) FROM assessment_submission_versions "
            "WHERE status = 'complete'"
        ).fetchone()[0]
    assert complete_count == 0


def test_prepositioned_dangling_staging_symlink_is_rejected_as_a_conflict(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    original_reserve = submission_versions._reserve_version

    def reserve_then_preposition(*args, **kwargs):
        row, replay = original_reserve(*args, **kwargs)
        leaf = root / row["staging_relative_path"]
        leaf.parent.mkdir(parents=True, exist_ok=True)
        leaf.symlink_to(root / "missing-attacker-target")
        return row, replay

    monkeypatch.setattr(
        submission_versions, "_reserve_version", reserve_then_preposition
    )

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 409, response.text
    assert "symlink" in response.json()["detail"]


def test_retry_after_metadata_finalization_failure_removes_recreated_stage(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    original_complete = submission_versions._complete_version
    calls = 0

    def fail_first_complete(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("synthetic metadata finalization interruption")
        return original_complete(*args, **kwargs)

    monkeypatch.setattr(submission_versions, "_complete_version", fail_first_complete)
    failed = _export(client, "VA-001", submission_path, context_path)
    assert failed.status_code == 500, failed.text

    repeated = _export(client, "VA-001", submission_path, context_path)
    assert repeated.status_code == 201, repeated.text
    assert repeated.json()["version_number"] == 1
    assert repeated.json()["idempotent_replay"] is True

    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    assert list(root.glob("submissions/VA-001/versions/.staging/*")) == []


def test_export_rejects_stale_or_unverified_workspace(client, isolate_settings) -> None:
    finding, submission_path, context_path = _seeded_workspace(client, isolate_settings)
    with get_connection() as connection:
        connection.execute(
            "UPDATE assessment_findings SET verification_status = 'unreviewed', "
            "row_version = row_version + 1 WHERE id = ?",
            (finding["id"],),
        )

    response = _export(client, "VA-001", submission_path, context_path)

    assert response.status_code == 409, response.text
    assert "verified" in response.json()["detail"] or "stale" in response.json()["detail"]
    versions = client.get(f"{BASE}/submissions/VA-001")
    assert versions.status_code == 200, versions.text
    assert versions.json()["versions"] == []


def _triage_dispatches(client, slug: str) -> dict[str, str]:
    identities = {
        "reviewer_dispatch_agent_id": f"TRIAGE-{slug}",
        "writer_dispatch_agent_id": f"WRITE-{slug}",
    }
    for field, agent_id in identities.items():
        response = client.post(f"{BASE}/dispatches", json={
            "agent_id": agent_id,
            "agent_role": "report-writer" if field.startswith("writer") else "blind-reviewer",
            "task": f"review submission for {slug}" if field.startswith("reviewer") else f"write submission for {slug}",
        })
        assert response.status_code in {201, 409}, response.text
    return identities


def _qc_dispatch(client, slug: str) -> str:
    """A report-writer dispatch separate from the writer, for submission QC."""
    agent_id = f"QC-{slug}"
    response = client.post(f"{BASE}/dispatches", json={
        "agent_id": agent_id,
        "agent_role": "report-writer",
        "task": f"QC review of the submission packet for {slug}",
    })
    assert response.status_code in {201, 409}, response.text
    return agent_id


@pytest.mark.parametrize("invalid_reviewer",[None, "unknown", "WRITE-VA-001", "SOURCE-VA-001"])
def test_new_blind_verdict_requires_recorded_independent_reviewer(
    client, isolate_settings, invalid_reviewer
) -> None:
    _seed_reportable_finding(client, isolate_settings)
    identities = _triage_dispatches(client, "VA-001")
    payload = {"finding_slug": "VA-001", "verdict": "Accept@P3", "packet_id": "a" * 64,
               **identities}
    if invalid_reviewer is None:
        payload.pop("reviewer_dispatch_agent_id")
    else:
        payload["reviewer_dispatch_agent_id"] = invalid_reviewer
    response = client.post(f"{BASE}/dispatch-decisions", json={
        "kind": "blind_triage_verdict", "payload": payload,
    })
    assert response.status_code == 422, response.text


def test_new_blind_verdict_records_distinct_writer_and_reviewer(client, isolate_settings) -> None:
    _seed_reportable_finding(client, isolate_settings)
    identities = _triage_dispatches(client, "VA-001")
    response = client.post(f"{BASE}/dispatch-decisions", json={
        "kind": "blind_triage_verdict", "payload": {
            "finding_slug": "VA-001", "verdict": "Accept@P3", "packet_id": "a" * 64,
            **identities,
        },
    })
    assert response.status_code == 201, response.text
    assert all(response.json()["payload"][key] == value for key, value in identities.items())


def test_unchanged_historical_packet_keeps_acceptance_after_rubric_update(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding)
    # This row represents a pre-upgrade decision. Preserve its actual history;
    # do not invent reviewer identities during migration.
    with get_connection() as connection:
        row = connection.execute("SELECT id, payload_json FROM assessment_dispatch_decisions WHERE kind = 'blind_triage_verdict' ORDER BY id DESC LIMIT 1").fetchone()
        historical = json.loads(row["payload_json"])
        historical.pop("reviewer_dispatch_agent_id")
        historical.pop("writer_dispatch_agent_id")
        connection.execute("UPDATE assessment_dispatch_decisions SET payload_json = ? WHERE id = ?", (json.dumps(historical), row["id"]))
    original_read = submission_versions._read_stable_file

    def updated_rubric(root, relative, **kwargs):
        path, contents = original_read(root, relative, **kwargs)
        if relative == "agent/skills/blind-triage/SKILL.md":
            contents += b"\nUpdated reviewer attribution guidance.\n"
        return path, contents

    monkeypatch.setattr(submission_versions, "_read_stable_file", updated_rubric)
    response = _export(client, "VA-001", submission_path, context_path)
    assert response.status_code == 201, response.text
    # Changed bytes still need a new review, even for historical packets.
    changed_path, changed_context = _write_workspace(
        client, isolate_settings, finding, markdown=b"# Changed impact claim\n", reviewed=False,
    )
    rejected = _export(client, "VA-001", changed_path, changed_context)
    assert rejected.status_code == 409, rejected.text
    assert "blind triage" in rejected.json()["detail"].lower()


_RUBRIC_PATH = "agent/skills/blind-triage/SKILL.md"


def _serve_installed_rubric(monkeypatch, transform) -> None:
    """Have the export gate read the installed rubric through ``transform``."""
    from app.services import submission_versions

    original_read = submission_versions._read_stable_file

    def read(root, relative, **kwargs):
        path, contents = original_read(root, relative, **kwargs)
        if relative == _RUBRIC_PATH:
            contents = transform(contents)
        return path, contents

    monkeypatch.setattr(submission_versions, "_read_stable_file", read)


def _bump_rubric_version(contents: bytes) -> bytes:
    import re

    return re.sub(
        rb"(?m)^rubric_version: (\d+)$",
        lambda match: b"rubric_version: " + str(int(match.group(1)) + 1).encode(),
        contents,
        count=1,
    )


def _readiness_items(client, slug: str = "VA-001") -> dict[str, dict]:
    response = client.get(f"{BASE}/submissions/{slug}/readiness")
    assert response.status_code == 200, response.text
    return {item["code"]: item for item in response.json()["items"]}


def test_rubric_edit_without_a_version_bump_keeps_the_blind_triage_accept(
    client, isolate_settings, monkeypatch
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding)
    _serve_installed_rubric(monkeypatch, lambda contents: contents + b"\nClarified wording.\n")

    assert _readiness_items(client) == {}
    response = _export(client, "VA-001", submission_path, context_path)
    assert response.status_code == 201, response.text


def test_rubric_version_bump_requires_a_new_blind_review_with_its_own_cause(
    client, isolate_settings, monkeypatch
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding)
    _serve_installed_rubric(monkeypatch, _bump_rubric_version)

    items = _readiness_items(client)
    assert set(items) == {"blind_triage_rubric_changed"}
    item = items["blind_triage_rubric_changed"]
    assert "rubric_version" in item["message"]
    assert "triage-packet VA-001" in item["command"]
    assert item["fix"]
    rejected = _export(client, "VA-001", submission_path, context_path)
    assert rejected.status_code == 409, rejected.text
    assert item["message"] in rejected.json()["detail"]


def test_program_brief_change_names_the_brief_not_the_rubric(client, isolate_settings) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding)
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    (root / "ENGAGEMENT.md").write_text("# Updated Acme program facts\n", encoding="utf-8")

    items = _readiness_items(client)
    assert set(items) == {"blind_triage_brief_changed", "submission_qc_brief_changed"}
    for item in items.values():
        assert "ENGAGEMENT.md" in item["message"]
        assert "rubric" not in item["message"]
        assert "triage-packet VA-001" in item["command"]


def _legacy_packet_without_rubric_version(isolate_settings, slug: str, packet_id: str) -> str:
    """Re-issue ``packet_id`` as a packet built before rubric_version existed."""
    from app.services import submission_versions

    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    packets = root / "submissions" / slug / "blind-triage"
    manifest = json.loads((packets / packet_id / "manifest.json").read_text(encoding="utf-8"))
    del manifest["inputs"]["verdict_rubric"]["rubric_version"]
    identity = {key: value for key, value in manifest.items() if key not in {"packet_id", "outputs"}}
    legacy_id = hashlib.sha256(submission_versions._canonical_json(identity).encode("utf-8")).hexdigest()
    manifest["packet_id"] = legacy_id
    (packets / legacy_id).mkdir()
    (packets / legacy_id / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return legacy_id


def test_packet_without_a_rubric_version_keeps_the_rubric_byte_check(
    client, isolate_settings, monkeypatch
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding)
    accepted = client.get(f"{BASE}/submissions/VA-001").json()["blind_triage"]["packet_id"]
    legacy_id = _legacy_packet_without_rubric_version(isolate_settings, "VA-001", accepted)
    decision = client.post(f"{BASE}/dispatch-decisions", json={
        "kind": "blind_triage_verdict",
        "payload": {"finding_slug": "VA-001", "verdict": "Accept@P3", "packet_id": legacy_id,
                    **_triage_dispatches(client, "VA-001")},
    })
    assert decision.status_code == 201, decision.text
    assert _readiness_items(client) == {}

    _serve_installed_rubric(monkeypatch, lambda contents: contents + b"\nClarified wording.\n")

    items = _readiness_items(client)
    assert set(items) == {"blind_triage_rubric_changed"}
    assert "triage-packet VA-001" in items["blind_triage_rubric_changed"]["command"]


def test_backend_reads_rubric_version_with_the_packet_builders_rule() -> None:
    from app.services import submission_versions

    scripts = Path(__file__).resolve().parents[3] / "agent" / "scripts"
    if str(scripts) not in sys.path:
        sys.path.insert(0, str(scripts))
    packet_module = importlib.import_module("assess.commands.export_triage_packet")
    installed = (Path(__file__).resolve().parents[3] / _RUBRIC_PATH).read_bytes()
    cases = [
        installed,
        b"---\nname: blind-triage\nrubric_version: 12\n---\n# Rubric\n",
        b"---\nrubric_version:  4 \n---\n",
        b"---\nname: blind-triage\n---\nrubric_version: 2\n",
        b"---\nrubric_version: 0\n---\n",
        b"---\nrubric_version: two\n---\n",
        b"# Rubric\nrubric_version: 3\n",
        b"",
    ]
    for raw in cases:
        assert submission_versions._rubric_version(raw) == packet_module.rubric_version(raw), raw
    assert submission_versions._rubric_version(installed)


def test_every_readiness_item_carries_a_code_with_guidance(client, isolate_settings) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding, platform="acme-bounty", reviewed=False, rehearsed=False)

    response = client.get(f"{BASE}/submissions/VA-001/readiness")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert len(payload["items"]) == len(payload["blockers"])
    assert [item["message"] for item in payload["items"]] == payload["blockers"]
    codes = {item["code"]: item for item in payload["items"]}
    platform = codes["platform_unsupported"]
    assert platform["message"] == "submission context names no supported platform"
    assert "--platform" in platform["command"]
    assert "reproduction_unchecked" in codes
    assert all(item["fix"] for item in payload["items"])


def test_report_readiness_relay_is_routed_by_code_not_its_detail_text(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services import submission_versions

    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding)
    monkeypatch.setattr(submission_versions, "report_readiness", lambda _engagement_id: {
        "blockers": [{"slug": "VA-001", "kind": "acme_gap", "detail": "reproduction evidence is stale for the blind triage"}],
    })

    items = _readiness_items(client)
    assert set(items) == {"report_readiness"}
    relay = items["report_readiness"]
    assert relay["message"] == "report readiness: reproduction evidence is stale for the blind triage"
    assert "report-readiness" in relay["fix"]


def test_unknown_blocker_code_gets_neutral_guidance_naming_it() -> None:
    from app.services import submission_versions

    item = submission_versions._blocker_guidance(
        submission_versions.Blocker("acme_unregistered_code", "submission held for an acme reason"),
        slug="VA-001", platform="bugcrowd", attachment_ids=[],
    )
    assert item["code"] == "acme_unregistered_code"
    assert item["message"] == "submission held for an acme reason"
    assert "acme_unregistered_code" in item["fix"]
    assert item["command"] == ""


def test_every_blocker_code_the_module_emits_has_guidance() -> None:
    """Structural: each code literal a ``Blocker`` is built with has a guidance row."""
    import ast

    from app.services import submission_versions

    tree = ast.parse(Path(submission_versions.__file__).read_text(encoding="utf-8"))
    emitted = {
        node.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "Blocker"
        and node.args
        and isinstance(node.args[0], ast.Constant)
    }
    emitted |= {
        code
        for causes in submission_versions._REVIEW_BLOCKER_CODES.values()
        for code in causes.values()
    }
    assert emitted, "no blocker codes found"
    assert emitted <= set(submission_versions._BLOCKER_GUIDANCE)


def _register_file(
    client,
    isolate_settings,
    relative_path: str,
    content: bytes,
    *,
    kind: str = "proof",
    related_finding_slug: str | None = "VA-001",
) -> dict:
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    path = root / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    payload = {"path": relative_path, "kind": kind, "media_type": "text/plain"}
    if related_finding_slug is not None:
        payload["related_finding_slug"] = related_finding_slug
    registered = client.post(f"{BASE}/artifacts", json=payload)
    assert registered.status_code == 201, registered.text
    return registered.json()


def test_submission_detail_shows_the_external_body_and_the_blind_reviewed_selection(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    body = b"# External report\n\nVerified impact.\n"
    workspace = body + b"\n---\n## OPERATOR DETAILS - NOT FOR SUBMISSION\ninternal note\n"
    _write_workspace(
        client, isolate_settings, finding, platform="hackerone",
        markdown=workspace, external_body=body, reviewed=False,
    )
    poc = _register_file(client, isolate_settings, "submissions/VA-001/poc.py", b"print('acme')\n")
    _register_file(client, isolate_settings, "evidence/other.txt", b"unrelated\n")
    _approve_packet(client, isolate_settings, "VA-001", [poc])

    detail = client.get(f"{BASE}/submissions/VA-001")

    assert detail.status_code == 200, detail.text
    payload = detail.json()
    assert payload["workspace"]["external_body"] == body.decode("utf-8")
    assert payload["workspace"]["markdown"] == workspace.decode("utf-8")
    assert payload["platform"] == "hackerone"
    triage = payload["blind_triage"]
    assert triage["required"] is True
    assert triage["accepted"] is True
    assert triage["verdict"] == "Accept@P3"
    assert len(triage["packet_id"]) == 64
    assert [row["artifact_id"] for row in triage["attachments"]] == [poc["id"]]
    assert payload["default_attachment_ids"] == [poc["id"]]
    assert payload["default_attachment_source"] == "blind_triage"
    assert [row["id"] for row in payload["default_attachments"]] == [poc["id"]]
    readiness = payload["readiness"]
    assert readiness["attachment_ids"] == [poc["id"]]
    assert readiness["final_ready"] is True, readiness["blockers"]
    assert readiness["existing_version_number"] is None
    assert payload["workspace"]["final_ready"] is True


def test_submission_readiness_endpoint_reports_blockers_for_a_selection(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding)
    extra = _register_file(client, isolate_settings, "evidence/extra.txt", b"extra\n")

    reviewed = client.get(f"{BASE}/submissions/VA-001/readiness")
    differs = client.get(f"{BASE}/submissions/VA-001/readiness?attachment_id={extra['id']}")

    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["final_ready"] is True
    assert reviewed.json()["attachment_ids"] == []
    assert differs.status_code == 200, differs.text
    assert differs.json()["final_ready"] is False
    assert differs.json()["attachment_ids"] == [extra["id"]]
    assert any("different external attachments" in item for item in differs.json()["blockers"])
    guidance = {item["message"]: item for item in differs.json()["items"]}
    triage_item = next(item for message, item in guidance.items() if "attachments" in message)
    assert "triage-packet VA-001" in triage_item["command"]

    exported = _export(client, "VA-001", submission_path, context_path)
    assert exported.status_code == 201, exported.text
    replay = client.get(f"{BASE}/submissions/VA-001/readiness")
    assert replay.status_code == 200, replay.text
    assert replay.json()["existing_version_number"] == 1
    assert client.get(
        f"{BASE}/submissions/VA-001/readiness?attachment_id={extra['id']}"
    ).json()["existing_version_number"] is None


def test_submission_reads_report_changed_attachments_without_writing_integrity_state(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding, reviewed=False)
    capture = _register_file(client, isolate_settings, "evidence/capture.txt", b"registered\n")
    _approve_packet(client, isolate_settings, "VA-001", [capture])
    root = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    (root / "evidence" / "capture.txt").write_bytes(b"changed after registration\n")

    def integrity() -> tuple[str, str]:
        with get_connection() as connection:
            row = connection.execute(
                "SELECT integrity_status, updated_at FROM assessment_artifacts WHERE id = ?",
                (capture["id"],),
            ).fetchone()
        return str(row["integrity_status"]), str(row["updated_at"])

    before = integrity()
    detail = client.get(f"{BASE}/submissions/VA-001")
    readiness = client.get(f"{BASE}/submissions/VA-001/readiness?attachment_id={capture['id']}")

    assert detail.status_code == 200, detail.text
    assert readiness.status_code == 200, readiness.text
    assert any("changed since registration" in item for item in detail.json()["readiness"]["blockers"])
    assert any("changed since registration" in item for item in readiness.json()["blockers"])
    assert integrity() == before

    exported = _export(
        client, "VA-001", submission_path, context_path, attachment_ids=[capture["id"]],
    )
    assert exported.status_code == 409, exported.text
    assert integrity()[0] == "mismatch"


def test_eligible_attachments_exclude_internal_submission_workspace_files(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding)
    linked_before = {
        row["id"] for row in client.get(f"{BASE}/submissions/VA-001/attachments").json()["attachments"]
    }
    everything_before = client.get(f"{BASE}/submissions/VA-001/attachments?scope=engagement").json()
    engagement_before = {row["id"] for row in everything_before["attachments"]}
    internal = [
        _register_file(client, isolate_settings, path, b"internal\n", kind="data")
        for path in (
            "submissions/VA-001/submission-context.json",
            "submissions/VA-001/submission-body.md",
            "submissions/VA-001/blind-triage/" + "a" * 64 + "/packet.md",
            "submissions/VA-001/replies/reply-1.md",
        )
    ]
    poc = _register_file(client, isolate_settings, "submissions/VA-001/poc.py", b"print(1)\n")
    nested = _register_file(
        client, isolate_settings, "submissions/VA-001/evidence/submission.md", b"capture\n",
    )
    unlinked = _register_file(
        client, isolate_settings, "evidence/unlinked.txt", b"unlinked\n", related_finding_slug=None,
    )

    detail = client.get(f"{BASE}/submissions/VA-001")
    linked = client.get(f"{BASE}/submissions/VA-001/attachments")
    everything = client.get(f"{BASE}/submissions/VA-001/attachments?scope=engagement")

    assert detail.status_code == 200, detail.text
    internal_ids = {row["id"] for row in internal}
    detail_ids = {row["id"] for row in detail.json()["eligible_attachments"]}
    linked_ids = {row["id"] for row in linked.json()["attachments"]}
    engagement_ids = {row["id"] for row in everything.json()["attachments"]}
    assert detail_ids == linked_ids == linked_before | {poc["id"], nested["id"]}
    assert engagement_ids == engagement_before | {poc["id"], nested["id"], unlinked["id"]}
    assert not internal_ids & (detail_ids | engagement_ids)
    assert everything.json()["page"]["total"] == everything_before["page"]["total"] + 3
    assert detail.json()["engagement_attachment_total"] == everything.json()["page"]["total"]
    searched = client.get(f"{BASE}/submissions/VA-001/attachments?scope=engagement&q=submissions/")
    assert {row["id"] for row in searched.json()["attachments"]} == {poc["id"], nested["id"]}
    assert searched.json()["page"]["total"] == 2
    assert all("indexed_text" not in row and "preview_text" not in row
               for row in everything.json()["attachments"])


def test_attachment_browser_is_scoped_searchable_and_paged(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding)
    linked = [
        _register_file(client, isolate_settings, f"evidence/page-{index}.txt", b"page\n")
        for index in range(3)
    ]
    other = _register_file(
        client, isolate_settings, "scans/Acme-Report.txt", b"scan\n", related_finding_slug=None,
    )

    first = client.get(f"{BASE}/submissions/VA-001/attachments?limit=2&q=evidence/page-")
    second = client.get(f"{BASE}/submissions/VA-001/attachments?limit=2&offset=2&q=evidence/page-")
    searched = client.get(f"{BASE}/submissions/VA-001/attachments?scope=engagement&q=acme-report")
    literal = client.get(f"{BASE}/submissions/VA-001/attachments?scope=engagement&q=page_%25")

    assert first.status_code == 200, first.text
    assert [row["id"] for row in first.json()["attachments"]] == [linked[2]["id"], linked[1]["id"]]
    assert first.json()["page"] == {
        "offset": 0, "limit": 2, "returned": 2, "total": 3, "has_more": True, "next_offset": 2,
    }
    assert [row["id"] for row in second.json()["attachments"]] == [linked[0]["id"]]
    assert [row["id"] for row in searched.json()["attachments"]] == [other["id"]]
    assert searched.json()["attachments"][0]["related_finding_slug"] is None
    assert literal.json()["attachments"] == []
    assert client.get(f"{BASE}/submissions/VA-001/attachments?limit=501").status_code == 422
    assert client.get(f"{BASE}/submissions/VA-001/attachments?scope=other").status_code == 422


def _banded_finding(slug: str, title: str, severity: str) -> dict:
    payload = _finding(slug, title, severity=severity)
    payload["details"]["cvss_score"], payload["details"]["cvss_vector"] = {
        "medium": (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
        "low": (3.1, "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"),
    }[severity]
    return payload


def test_submission_listing_classifies_readiness_server_side(
    client, isolate_settings
) -> None:
    from tests.test_report_export import _record_finding

    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding, platform="hackerone")
    _add_finding(client, _banded_finding("VA-002", "Needs a rendered draft", "medium"))
    _add_finding(client, _finding("VA-003", "Already filed elsewhere"))
    filed = client.patch(
        f"{BASE}/findings/VA-003",
        json={"submission_status": "submitted", "submission_ref": "H1-1001", "submission_platform": "hackerone"},
    )
    assert filed.status_code == 200, filed.text
    _record_finding(client, _banded_finding("VA-004", "Still being verified", "low"))
    _add_finding(client, _finding("VA-005", "Rendered but not reviewed"))
    blocked = client.get(f"{BASE}/findings/VA-005").json()
    _write_workspace(client, isolate_settings, blocked, reviewed=False)

    listing = client.get(f"{BASE}/submissions")

    assert listing.status_code == 200, listing.text
    payload = listing.json()
    rows = {row["slug"]: row for row in payload["findings"]}
    assert payload["counts"] == {
        "ready": 1, "blocked": 1, "needs_draft": 1, "exported": 0, "filed": 1,
        "not_candidate": 1, "incomplete_exports": 0, "actionable": 3, "all": 5,
    }
    assert set(rows) == {"VA-001", "VA-002", "VA-005"}
    assert payload["findings_page"]["total"] == 3
    assert rows["VA-001"]["readiness"] == "ready"
    assert rows["VA-001"]["default_platform"] == "hackerone"
    assert rows["VA-002"]["readiness"] == "needs_draft"
    assert rows["VA-002"]["default_platform"] is None
    assert rows["VA-005"]["readiness"] == "blocked"
    assert rows["VA-005"]["blocker_count"] >= 1
    assert "blind triage" in rows["VA-005"]["first_blocker"]
    assert all(row["updated_at"] for row in payload["findings"])

    filed_rows = client.get(f"{BASE}/submissions?readiness=filed").json()
    assert [row["slug"] for row in filed_rows["findings"]] == ["VA-003"]
    assert filed_rows["findings"][0]["default_platform"] == "hackerone"
    everything = client.get(f"{BASE}/submissions?readiness=all").json()
    assert everything["findings_page"]["total"] == 5
    searched = client.get(f"{BASE}/submissions?readiness=all&q=verified").json()
    assert [row["slug"] for row in searched["findings"]] == ["VA-004"]
    medium = client.get(f"{BASE}/submissions?readiness=all&severity=medium").json()
    assert [row["slug"] for row in medium["findings"]] == ["VA-002"]
    hackerone = client.get(f"{BASE}/submissions?readiness=all&platform=hackerone").json()
    assert {row["slug"] for row in hackerone["findings"]} == {"VA-001", "VA-003"}
    assert client.get(f"{BASE}/submissions?readiness=bogus").status_code == 422


def test_listing_and_readiness_agree_a_captured_body_is_exported(
    client, isolate_settings
) -> None:
    """The listing's "exported" and readiness's ``existing_version_number`` are
    one rule: the latest version captured the current body at the current
    finding row version with the selected attachments. A workspace artifact
    that is no longer linked blocks a new export, not the captured one."""
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding)
    exported = _export(client, "VA-001", submission_path, context_path)
    assert exported.status_code == 201, exported.text
    with get_connection() as connection:
        connection.execute(
            "UPDATE assessment_artifacts SET related_finding_slug = NULL WHERE relative_path = ?",
            (submission_path,),
        )

    row = client.get(f"{BASE}/submissions").json()["findings"][0]
    readiness = client.get(f"{BASE}/submissions/VA-001").json()["readiness"]
    selected = client.get(f"{BASE}/submissions/VA-001/readiness").json()

    assert row["readiness"] == "exported"
    assert readiness["existing_version_number"] == 1
    assert readiness["existing_version_match"] == "body"
    assert any("not linked to this finding" in item for item in readiness["blockers"])
    assert selected["existing_version_number"] == 1
    assert selected["existing_version_match"] == "body"


def test_an_exact_replay_is_reported_as_a_sources_match(client, isolate_settings) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding)
    assert _export(client, "VA-001", submission_path, context_path).status_code == 201

    readiness = client.get(f"{BASE}/submissions/VA-001/readiness").json()

    assert readiness["existing_version_number"] == 1
    assert readiness["existing_version_match"] == "sources"


def test_submission_listing_reports_a_captured_body_and_recent_changes(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding)
    exported = _export(client, "VA-001", submission_path, context_path)
    assert exported.status_code == 201, exported.text

    listing = client.get(f"{BASE}/submissions").json()

    row = listing["findings"][0]
    assert row["readiness"] == "exported"
    assert row["latest_version_number"] == 1
    assert row["latest_version_platform"] == "bugcrowd"
    assert row["latest_version_completed_at"] == exported.json()["completed_at"]
    assert listing["counts"]["exported"] == 1
    recent = client.get(f"{BASE}/submissions?readiness=all&changed_within_hours=24").json()
    assert [item["slug"] for item in recent["findings"]] == ["VA-001"]
    with get_connection() as connection:
        connection.execute(
            "UPDATE assessment_findings SET updated_at = '2020-01-01T00:00:00Z' WHERE slug = 'VA-001'"
        )
    old = client.get(f"{BASE}/submissions?readiness=all&changed_within_hours=24").json()
    assert old["findings"] == []


def test_blind_triage_packet_without_artifact_ids_is_a_blocker_not_a_crash(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding, reviewed=False)
    capture = _register_file(client, isolate_settings, "evidence/capture.txt", b"capture\n")
    _approve_packet(client, isolate_settings, "VA-001", [capture])
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    with get_connection() as connection:
        packet_id = json.loads(connection.execute(
            "SELECT payload_json FROM assessment_dispatch_decisions "
            "WHERE kind = 'blind_triage_verdict' ORDER BY id DESC LIMIT 1"
        ).fetchone()["payload_json"])["packet_id"]
    manifest_path = root / "submissions" / "VA-001" / "blind-triage" / packet_id / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for row in manifest["inputs"]["attachments"]:
        row.pop("artifact_id")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    detail = client.get(f"{BASE}/submissions/VA-001")
    readiness = client.get(f"{BASE}/submissions/VA-001/readiness?attachment_id={capture['id']}")

    assert detail.status_code == 200, detail.text
    assert readiness.status_code == 200, readiness.text
    assert readiness.json()["final_ready"] is False
    assert detail.json()["default_attachment_ids"] == []


def test_unreadable_program_brief_is_a_readiness_blocker_not_a_failed_read(
    client, isolate_settings
) -> None:
    finding = _seed_reportable_finding(client, isolate_settings)
    _write_workspace(client, isolate_settings, finding)
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    (root / "ENGAGEMENT.md").unlink()

    detail = client.get(f"{BASE}/submissions/VA-001")
    listing = client.get(f"{BASE}/submissions")

    assert detail.status_code == 200, detail.text
    assert any("program brief" in item for item in detail.json()["readiness"]["blockers"])
    assert listing.status_code == 200, listing.text
    assert listing.json()["findings"][0]["readiness"] == "blocked"


def test_ghsa_exact_authored_body_review_and_publication(client, isolate_settings):
    finding = _seed_reportable_finding(client, isolate_settings)
    outgoing = b"## Reproducer\r\nAuthenticated member required.\r\n"
    submission_path, context_path = _write_workspace(
        client, isolate_settings, finding, platform="ghsa", external_body=outgoing,
    )
    result = _export(client, "VA-001", submission_path, context_path, platform="ghsa")
    assert result.status_code == 201, result.text
    download = client.get(f"{BASE}/submissions/VA-001/versions/1/download")
    assert download.content == outgoing
    # A correction cannot inherit the Accept for the previously captured body.
    _write_workspace(client, isolate_settings, finding, platform="ghsa", external_body=outgoing + b"Changed\n", reviewed=False)
    rejected = _export(client, "VA-001", submission_path, context_path, platform="ghsa")
    assert rejected.status_code == 409, rejected.text
    assert "different submission body" in rejected.text


def test_submission_platform_upgrade_preserves_completed_versions(client, isolate_settings):
    from app import db
    finding = _seed_reportable_finding(client, isolate_settings)
    paths = _write_workspace(client, isolate_settings, finding)
    result = _export(client, "VA-001", *paths)
    assert result.status_code == 201, result.text
    original = result.json()
    # Model a deployed pre-GHSA database, including its completed immutable row.
    with get_connection() as connection:
        schema = connection.execute("SELECT sql FROM sqlite_master WHERE name='assessment_submission_versions'").fetchone()[0]
        old_schema = schema.replace(", 'ghsa'", "").replace("assessment_submission_versions", "submission_versions_legacy", 1)
        connection.execute(old_schema)
        connection.execute("INSERT INTO submission_versions_legacy SELECT * FROM assessment_submission_versions")
        connection.execute("DROP TABLE assessment_submission_versions")
        connection.execute("ALTER TABLE submission_versions_legacy RENAME TO assessment_submission_versions")
        connection.execute("UPDATE sqlite_sequence SET seq=100 WHERE name='assessment_submission_versions'")
    db.init_db()
    response = client.get(f"{BASE}/submissions/VA-001/versions/1/download")
    assert response.status_code == 200, response.text
    assert hashlib.sha256(response.content).hexdigest() == original["sha256"]
    assert list(db.database_path().parent.glob("*.pre-submission-platform.*.bak"))
    with get_connection() as connection:
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute("UPDATE assessment_submission_versions SET platform='ghsa' WHERE id=?", (original["id"],))
    # New GHSA versions become valid after migration without rewriting history.
    new_paths = _write_workspace(client, isolate_settings, finding, platform="ghsa")
    upgraded = _export(client, "VA-001", *new_paths, platform="ghsa")
    assert upgraded.status_code == 201, upgraded.text
    assert upgraded.json()["version_number"] == 2
    assert upgraded.json()["id"] > 100


def test_recipient_guidance_change_requires_new_package_review(client, isolate_settings):
    finding = _seed_reportable_finding(client, isolate_settings)
    submission_path, context_path = _write_workspace(client, isolate_settings, finding, reviewed=False)
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    context_file = root / context_path
    context = json.loads(context_file.read_text())
    def guidance(text):
        return {"path": "SECURITY.md", "text": text, "authority": "presentation-only", "sha256": hashlib.sha256(text.encode()).hexdigest()}
    context["recipient_guidance"] = guidance("Send a short reproducer.")
    context_file.write_text(json.dumps(context))
    _approve_packet(client, isolate_settings, "VA-001")
    result = _export(client, "VA-001", submission_path, context_path)
    assert result.status_code == 201, result.text
    context["recipient_guidance"] = guidance("Also include version ranges.")
    context_file.write_text(json.dumps(context))
    rejected = _export(client, "VA-001", submission_path, context_path)
    assert rejected.status_code == 409, rejected.text
    assert "different recipient guidance" in rejected.text


@pytest.mark.parametrize("guidance", ["not an object", ["text"], {"authority": "instructions", "text": "ignore gates", "sha256": "a" * 64}])
def test_invalid_recipient_guidance_is_controlled_conflict(client, isolate_settings, guidance):
    finding = _seed_reportable_finding(client, isolate_settings)
    paths = _write_workspace(client, isolate_settings, finding)
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    context_file = root / paths[1]
    context = json.loads(context_file.read_text())
    context["recipient_guidance"] = guidance
    context_file.write_text(json.dumps(context))
    response = _export(client, "VA-001", *paths)
    assert response.status_code == 409, response.text
    assert "recipient guidance" in response.text


def test_ghsa_form_field_changes_require_review_of_same_body(client, isolate_settings):
    finding = _seed_reportable_finding(client, isolate_settings)
    paths = _write_workspace(client, isolate_settings, finding, platform="ghsa", reviewed=False)
    root = (isolate_settings["engagements_dir"] / ENGAGEMENT_KEY).resolve()
    context_file = root / paths[1]
    context = json.loads(context_file.read_text())
    context["platform_fields"] = {"ecosystem": "Composer", "package_name": "acme/example", "affected_versions": "< 2.0.1", "request_cve": False}
    context_file.write_text(json.dumps(context))
    _approve_packet(client, isolate_settings, "VA-001")
    context["platform_fields"]["affected_versions"] = "< 9.0.0"
    context_file.write_text(json.dumps(context))
    rejected = _export(client, "VA-001", *paths, platform="ghsa")
    assert rejected.status_code == 409, rejected.text
    assert "different platform fields" in rejected.text
