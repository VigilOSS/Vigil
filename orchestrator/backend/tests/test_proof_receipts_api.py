from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest

from app import db as db_module
from tests.proof_fixtures import completed_confirm_check
from tests.test_engagements_api import write_engagement


ENGAGEMENT_KEY = "2026-09-08-proof-receipts"
BASE = f"/engagements/{ENGAGEMENT_KEY}/assessment"


def _seed(client, isolate_settings) -> Path:
    engagement_dir = write_engagement(
        isolate_settings["engagements_dir"], key=ENGAGEMENT_KEY
    )
    assert client.get(f"/engagements/{ENGAGEMENT_KEY}").status_code == 200
    for agent_id, role in (
        ("HUNT-1", "vulnerability-analyst"),
        ("VERIFY-1", "code-vuln-verifier"),
    ):
        response = client.post(
            f"{BASE}/dispatches",
            json={"agent_id": agent_id, "agent_role": role, "task": role},
        )
        assert response.status_code == 201, response.text
    return engagement_dir


_COMMAND_RUN_META = {
    "return_code": 0,
    "timed_out": False,
    "success": True,
    "started_at": "2026-09-09T12:00:00Z",
    "completed_at": "2026-09-09T12:00:01Z",
    "duration_ms": 1000,
    "stderr": "",
}


def _finding(client, slug: str, *, title: str, **overrides) -> dict:
    """Create one analyst-authored finding and return the created row."""

    body: dict = {
        "slug": slug,
        "title": title,
        "severity": "medium",
        "workflow_status": "active",
        "verification_status": "unreviewed",
        "source_name": "vulnerability-analyst",
        "provenance": {"agent_id": "HUNT-1"},
    }
    body.update(overrides)
    response = client.post(f"{BASE}/findings", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def _verify(
    client,
    slug: str,
    *,
    reason_text: str,
    receipt_id: int,
    confirm: bool = True,
    **overrides,
):
    """POST a confirmed verification for ``slug`` and return the raw response."""

    body: dict = {
        "verification_status": "confirmed",
        "reason_text": reason_text,
        "proof_receipt_ids": [receipt_id],
    }
    if confirm:
        body["confirm_check"] = completed_confirm_check(receipt_id)
    body.update(overrides)
    return client.post(f"{BASE}/findings/{slug}/verify", json=body)


def _run(client, agent_id: str = "VERIFY-1") -> dict:
    response = client.post(
        f"{BASE}/assessment-runs",
        json={
            "run_uuid": f"run-{agent_id.lower()}",
            "run_kind": "code",
            "producer_dispatch_agent_id": agent_id,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _complete_run(client, run: dict, status: str = "completed") -> dict:
    response = client.patch(
        f"{BASE}/assessment-runs/{run['id']}",
        json={"status": status},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _link_run(client, run: dict, slug: str) -> None:
    response = client.post(
        f"{BASE}/findings/{slug}/links",
        json={
            "link_kind": "proof_run", "target_kind": "assessment_run",
            "target_id": run["id"],
        },
    )
    assert response.status_code == 200, response.text


def _artifact(
    client,
    engagement_dir: Path,
    path: str,
    content: str,
    *,
    producer_agent_id: str | None = "VERIFY-1",
) -> dict:
    target = engagement_dir / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    response = client.post(
        f"{BASE}/artifacts",
        json={
            "path": path,
            "kind": "proof",
            "producer_agent_id": producer_agent_id,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _source_observation(
    client,
    run: dict,
    observed_result: str,
    *,
    dispatch_agent_id: str = "VERIFY-1",
) -> dict:
    content = f"proof source for run {run['id']}\n".encode()
    source = client.post(
        f"{BASE}/assessment-runs/{run['id']}/sources",
        json={
            "sources": [
                {
                    "target_key": "proof-source",
                    "declared_root": ".",
                    "path": f"proof/run-{run['id']}.txt",
                    "content_sha256": hashlib.sha256(content).hexdigest(),
                    "byte_size": len(content),
                    "line_count": 2,
                    "encoding": "utf-8",
                    "inventory_status": "included",
                    "exclusion_reason": "",
                    "parser_status": "parsed",
                    "parser_error": "",
                }
            ]
        },
    )
    assert source.status_code == 201, source.text
    source_read = client.post(
        f"{BASE}/assessment-runs/{run['id']}/source-reads",
        json={
            "source_id": source.json()[0]["id"],
            "dispatch_agent_id": dispatch_agent_id,
            "attempt": 1,
            "byte_start": 0,
            "byte_end": len(content),
            "line_start": 1,
            "line_end": 2,
        },
    )
    assert source_read.status_code == 201, source_read.text
    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "source_observation",
            "source_read_id": source_read.json()["id"],
            "observed_result": observed_result,
        },
    )
    assert receipt.status_code == 201, receipt.text
    return receipt.json()


def test_proof_receipt_contract_has_no_operator_data_withholding_controls(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    artifact = _artifact(
        client,
        engagement_dir,
        "evidence/verbatim.txt",
        "Authorization: Bearer literal-operator-token",
    )
    created = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "artifact",
            "artifact_id": artifact["id"],
            "observed_result": "Authorization: Bearer literal-operator-token",
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["observed_result"] == "Authorization: Bearer literal-operator-token"
    assert "redaction_status" not in created.json()
    assert "derivative_of_receipt_id" not in created.json()


def test_legacy_derivative_receipt_keeps_migration_provenance_without_controls(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    raw_artifact = _artifact(
        client,
        engagement_dir,
        "evidence/legacy-raw.txt",
        "Authorization: Bearer exact-legacy-token",
    )
    historical_artifact = _artifact(
        client,
        engagement_dir,
        "evidence/legacy-derivative.txt",
        "historical transformed bytes",
    )
    raw = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "artifact",
            "artifact_id": raw_artifact["id"],
        },
    )
    derivative = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "artifact",
            "artifact_id": historical_artifact["id"],
        },
    )
    assert raw.status_code == 201, raw.text
    assert derivative.status_code == 201, derivative.text

    with db_module.get_connection() as connection:
        connection.execute(
            """
            UPDATE assessment_proof_receipts
            SET redaction_status = 'redacted', derivative_of_receipt_id = ?
            WHERE id = ?
            """,
            (raw.json()["id"], derivative.json()["id"]),
        )

    fetched = client.get(f"{BASE}/proof-receipts/{derivative.json()['id']}")
    assert fetched.status_code == 200, fetched.text
    body = fetched.json()
    assert "redaction_status" not in body
    assert "derivative_of_receipt_id" not in body
    assert body["legacy_derivative_provenance"] == {
        "source_receipt_id": raw.json()["id"],
        "exact_bytes_are_historical_derivative": True,
    }


def _verified_command_finding(
    client, *, slug: str, stdout: str, stderr: str = "",
) -> tuple[dict, dict]:
    _finding(
        client,
        slug,
        title=f"{slug} command-backed finding",
        canonical_location=f"https://example.test/{slug}",
        summary="The command output independently reproduced the defect.",
    )
    run = _run(client)
    _link_run(client, run, slug)
    command = client.post(
        f"{BASE}/command-runs",
        json={
            "command": "python reproduce.py",
            "argv": ["python", "reproduce.py"],
            "tool_name": "python",
            "agent_name": "VERIFY-1",
            "phase": "verify",
            **_COMMAND_RUN_META,
            "stdout": stdout,
            "stderr": stderr,
            "run_uuid": f"command-{slug.lower()}",
        },
    )
    assert command.status_code == 201, command.text
    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "command",
            "command_run_id": command.json()["id"],
            "observed_result": "the reproducer confirmed the defect",
        },
    )
    assert receipt.status_code == 201, receipt.text
    _complete_run(client, run)
    verified = _verify(
        client,
        slug,
        reason_text="Independent command proof reproduced the defect.",
        receipt_id=receipt.json()["id"],
    )
    assert verified.status_code == 200, verified.text
    return command.json(), receipt.json()


def test_exact_receipts_retain_attribution_hash_and_health(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    raw_artifact = _artifact(
        client, engagement_dir, "evidence/raw.txt", "raw response: secret=alpha"
    )

    raw_response = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "http_exchange",
            "expected_result": "cross-tenant request is denied",
            "observed_result": "cross-tenant response returned 200 with tenant data",
            "artifact_id": raw_artifact["id"],
        },
    )
    assert raw_response.status_code == 201, raw_response.text
    raw = raw_response.json()
    assert raw["producer_dispatch_id"] == run["producer_dispatch_id"]
    assert raw["evidence_sha256"] == raw_artifact["sha256"]
    assert raw["evidence_health"] == "healthy"
    assert raw["artifact_relative_path"] == "evidence/raw.txt"

    run_evidence = client.get(
        f"{BASE}/assessment-runs/{run['id']}/proof-receipts",
        params={"limit": 1, "offset": 0},
    )
    assert run_evidence.status_code == 200, run_evidence.text
    assert run_evidence.json()["total"] == 1
    assert run_evidence.json()["has_more"] is False
    assert run_evidence.json()["items"][0]["producer_dispatch_agent_id"] == "VERIFY-1"
    assert run_evidence.json()["items"][0]["origin_run_id"] == run["id"]
    for evidence_kind in ("browser_action", "oob_event"):
        event = client.post(
            f"{BASE}/proof-receipts",
            json={
                "run_id": run["id"],
                "evidence_kind": evidence_kind,
                "observed_result": f"recorded {evidence_kind}",
                "artifact_id": raw_artifact["id"],
            },
        )
        assert event.status_code == 201, event.text
    observed_events = client.get(
        f"{BASE}/assessment-runs/{run['id']}/observed-events"
    )
    assert observed_events.status_code == 200, observed_events.text
    assert observed_events.json()["total"] == 3
    assert {
        row["evidence_kind"] for row in observed_events.json()["items"]
    } == {"http_exchange", "browser_action", "oob_event"}
    assert all(
        row["audit_run_id"] == run["id"]
        for row in observed_events.json()["items"]
    )

    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE assessment_artifacts SET present = 0 WHERE id = ?",
            (raw_artifact["id"],),
        )
    tombstoned = client.get(f"{BASE}/proof-receipts/{raw['id']}")
    assert tombstoned.status_code == 200, tombstoned.text
    assert tombstoned.json()["evidence_health"] == "tombstoned"
    assert tombstoned.json()["evidence_sha256"] == raw_artifact["sha256"]
    assert tombstoned.json()["artifact_relative_path"] == "evidence/raw.txt"


@pytest.mark.parametrize(
    "evidence_kind",
    [
        "artifact",
        "source_observation",
        "http_exchange",
        "browser_action",
        "oob_event",
    ],
)
def test_artifact_backed_receipts_check_live_snapshot_without_refresh(
    client, isolate_settings, evidence_kind: str
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    artifact = _artifact(
        client,
        engagement_dir,
        f"evidence/{evidence_kind}.txt",
        "version one",
    )
    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": evidence_kind,
            "artifact_id": artifact["id"],
        },
    )
    assert receipt.status_code == 201, receipt.text
    receipt_id = receipt.json()["id"]
    artifact_path = engagement_dir / artifact["relative_path"]

    artifact_path.write_text("version two", encoding="utf-8")

    detail = client.get(f"{BASE}/proof-receipts/{receipt_id}")
    assert detail.status_code == 200, detail.text
    assert detail.json()["evidence_health"] == "stale"
    run_receipts = client.get(
        f"{BASE}/assessment-runs/{run['id']}/proof-receipts"
    )
    assert run_receipts.status_code == 200, run_receipts.text
    run_receipt = next(
        row for row in run_receipts.json()["items"] if row["id"] == receipt_id
    )
    assert run_receipt["evidence_health"] == "stale"

    artifact_path.unlink()

    listing = client.get(f"{BASE}/proof-receipts")
    assert listing.status_code == 200, listing.text
    listed = next(row for row in listing.json() if row["id"] == receipt_id)
    assert listed["evidence_health"] == "missing"


def test_receipts_reject_an_unknown_run(client, isolate_settings) -> None:
    engagement_dir = _seed(client, isolate_settings)
    artifact = _artifact(client, engagement_dir, "evidence/one.txt", "proof")

    missing_run = client.post(
        f"{BASE}/proof-receipts",
        json={"run_id": 999999, "evidence_kind": "artifact", "artifact_id": artifact["id"]},
    )
    assert missing_run.status_code == 404, missing_run.text


def test_proof_receipts_require_a_durable_evidence_record(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    run = _run(client)

    for evidence_kind in ("source_observation", "artifact", "http_exchange"):
        unbound = client.post(
            f"{BASE}/proof-receipts",
            json={
                "run_id": run["id"],
                "evidence_kind": evidence_kind,
                "observed_result": "caller-authored prose is not proof",
            },
        )
        assert unbound.status_code == 400, unbound.text

    content = b"guard = True\n"
    source = client.post(
        f"{BASE}/assessment-runs/{run['id']}/sources",
        json={
            "sources": [
                {
                    "target_key": "repository",
                    "declared_root": ".",
                    "path": "src/guard.py",
                    "content_sha256": hashlib.sha256(content).hexdigest(),
                    "byte_size": len(content),
                    "line_count": 2,
                    "encoding": "utf-8",
                    "inventory_status": "included",
                    "exclusion_reason": "",
                    "parser_status": "parsed",
                    "parser_error": "",
                }
            ]
        },
    )
    assert source.status_code == 201, source.text
    source_read = client.post(
        f"{BASE}/assessment-runs/{run['id']}/source-reads",
        json={
            "source_id": source.json()[0]["id"],
            "dispatch_agent_id": "VERIFY-1",
            "attempt": 1,
            "byte_start": 0,
            "byte_end": len(content),
            "line_start": 1,
            "line_end": 2,
        },
    )
    assert source_read.status_code == 201, source_read.text
    bound = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "source_observation",
            "source_read_id": source_read.json()["id"],
            "observed_result": "the exact recorded source range contains the guard",
        },
    )
    assert bound.status_code == 201, bound.text
    assert bound.json()["source_read_id"] == source_read.json()["id"]


def test_command_receipt_requires_and_exposes_an_actual_recorded_execution(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    run = _run(client)
    command = client.post(
        f"{BASE}/command-runs",
        json={
            "command": "python -m compileall src",
            "argv": ["python", "-m", "compileall", "src"],
            "tool_name": "python",
            "agent_name": "VERIFY-1",
            "phase": "verify",
            **_COMMAND_RUN_META,
            "stdout": "compiled",
            "stderr": "",
            "run_uuid": "proof-command-1",
        },
    )
    assert command.status_code == 201, command.text

    missing_link = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "command",
            "observed_result": "command completed",
        },
    )
    assert missing_link.status_code == 400, missing_link.text

    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "command",
            "command_run_id": command.json()["id"],
            "observed_result": "command completed",
        },
    )
    assert receipt.status_code == 201, receipt.text
    assert receipt.json()["command_run_id"] == command.json()["id"]

    run_evidence = client.get(
        f"{BASE}/assessment-runs/{run['id']}/proof-receipts"
    )
    assert run_evidence.status_code == 200, run_evidence.text
    run_receipt = run_evidence.json()["items"][0]
    assert run_receipt["command_run_id"] == command.json()["id"]
    assert run_receipt["command"] == {
        "id": command.json()["id"],
        "run_uuid": "proof-command-1",
        "command": "python -m compileall src",
        "argv": ["python", "-m", "compileall", "src"],
        "tool_name": "python",
        "agent_name": "VERIFY-1",
        "phase": "verify",
        "status": "completed",
        "return_code": 0,
        "timed_out": False,
        "success": True,
        "started_at": "2026-09-09T12:00:00Z",
        "completed_at": "2026-09-09T12:00:01Z",
        "duration_ms": 1000,
        "command_hash": command.json()["command_hash"],
        "stdout_sha256": command.json()["stdout_sha256"],
        "stderr_sha256": command.json()["stderr_sha256"],
        "output_retention_status": command.json()["output_retention_status"],
        "stdout_artifact_ref": command.json()["stdout_artifact_ref"],
        "stderr_artifact_ref": command.json()["stderr_artifact_ref"],
    }
    command_drilldown = client.get(
        f"{BASE}/assessment-runs/{run['id']}/commands"
    )
    assert command_drilldown.status_code == 200, command_drilldown.text
    assert command_drilldown.json()["total"] == 1
    assert command_drilldown.json()["items"][0]["audit_run_id"] == run["id"]
    assert command_drilldown.json()["items"][0]["command"] == run_receipt["command"]


def test_command_verification_rejects_execution_owned_by_a_different_dispatch(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    _finding(
        client, "VA-913", title="Verifier must independently reproduce this finding"
    )
    run = _run(client)
    author_command = client.post(
        f"{BASE}/command-runs",
        json={
            "command": "python reproduce.py",
            "argv": ["python", "reproduce.py"],
            "tool_name": "python",
            "agent_name": "HUNT-1",
            "phase": "exploit",
            **_COMMAND_RUN_META,
            "stdout": "author observed the defect",
            "stderr": "",
            "run_uuid": "proof-command-author-1",
        },
    )
    assert author_command.status_code == 201, author_command.text

    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "command",
            "command_run_id": author_command.json()["id"],
            "observed_result": "verifier reused the author's execution",
        },
    )
    assert receipt.status_code == 201, receipt.text
    _complete_run(client, run)

    verified = _verify(
        client,
        "VA-913",
        reason_text="The verifier claims the author's command as independent proof.",
        receipt_id=receipt.json()["id"],
        confirm=False,
    )

    assert verified.status_code == 409, verified.text
    assert "was not executed by the verifier dispatch" in verified.json()["detail"]


def test_source_verification_rejects_read_owned_by_a_different_dispatch(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    _finding(
        client, "VA-914", title="Verifier must independently read the decisive source"
    )
    run = _run(client)
    receipt = _source_observation(
        client,
        run,
        "verifier reused the author's source read",
        dispatch_agent_id="HUNT-1",
    )
    _complete_run(client, run)

    verified = _verify(
        client,
        "VA-914",
        reason_text="The verifier claims the author's read as independent proof.",
        receipt_id=receipt["id"],
        confirm=False,
    )

    assert verified.status_code == 409, verified.text
    assert "was not produced by the verifier dispatch" in verified.json()["detail"]

def test_artifact_verification_rejects_artifact_owned_by_a_different_dispatch(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    _finding(
        client, "VA-915", title="Verifier must independently capture the decisive artifact"
    )
    run = _run(client)
    author_artifact = _artifact(
        client,
        engagement_dir,
        "evidence/author-proof.txt",
        "author observed the defect",
        producer_agent_id="HUNT-1",
    )
    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "artifact",
            "artifact_id": author_artifact["id"],
            "observed_result": "verifier reused the author's artifact",
        },
    )
    assert receipt.status_code == 201, receipt.text
    _complete_run(client, run)

    verified = _verify(
        client,
        "VA-915",
        reason_text="The verifier claims the author's artifact as independent proof.",
        receipt_id=receipt.json()["id"],
        confirm=False,
    )

    assert verified.status_code == 409, verified.text
    assert "was not produced by the verifier dispatch" in verified.json()["detail"]

    relabeled = client.post(
        f"{BASE}/artifacts",
        json={
            "path": author_artifact["relative_path"],
            "kind": "proof",
            "producer_agent_id": "VERIFY-1",
        },
    )
    assert relabeled.status_code == 409, relabeled.text
    assert "producer agent/command attribution is immutable" in relabeled.json()["detail"]

    still_rejected = _verify(
        client,
        "VA-915",
        reason_text="Relabeling existing author evidence cannot make it independent.",
        receipt_id=receipt.json()["id"],
        confirm=False,
    )
    assert still_rejected.status_code == 409, still_rejected.text
    assert "was not produced by the verifier dispatch" in still_rejected.json()["detail"]


def test_artifact_receipt_requires_producer_before_irreversible_binding(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    (engagement_dir / "proof").mkdir(parents=True, exist_ok=True)
    (engagement_dir / "proof/unattributed.txt").write_text("observed")
    artifact_response = client.post(
        f"{BASE}/artifacts", json={"path": "proof/unattributed.txt", "kind": "proof"}
    )
    assert artifact_response.status_code == 201, artifact_response.text
    artifact = artifact_response.json()
    payload = {
        "run_id": run["id"], "evidence_kind": "artifact",
        "artifact_id": artifact["id"], "observed_result": "observed",
    }
    refused = client.post(f"{BASE}/proof-receipts", json=payload)
    assert refused.status_code == 409, refused.text
    assert "producer attribution" in refused.json()["detail"]

    attributed = client.post(
        f"{BASE}/artifacts",
        json={"path": "proof/unattributed.txt", "kind": "proof", "producer_agent_id": "VERIFY-1"},
    )
    assert attributed.status_code == 201, attributed.text
    assert attributed.json()["id"] == artifact["id"]
    receipt = client.post(f"{BASE}/proof-receipts", json=payload)
    assert receipt.status_code == 201, receipt.text


def test_artifact_receipt_with_verifier_command_producer_passes_ownership_check(
    client, isolate_settings
) -> None:
    from app.services.state_manager.proofs import _require_verifier_owned_evidence

    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    command = client.post(
        f"{BASE}/command-runs",
        json={
            "command": "cat proof/command-owned.txt", "argv": ["cat", "proof/command-owned.txt"],
            "tool_name": "cat", "agent_name": "VERIFY-1", "phase": "verify",
            **_COMMAND_RUN_META,
            "stdout": "observed", "stderr": "",
            "run_uuid": "proof-artifact-command-1",
        },
    )
    assert command.status_code == 201, command.text
    (engagement_dir / "proof").mkdir(parents=True, exist_ok=True)
    (engagement_dir / "proof/command-owned.txt").write_text("observed")
    artifact = client.post(
        f"{BASE}/artifacts",
        json={
            "path": "proof/command-owned.txt", "kind": "proof",
            "producer_agent_id": "VERIFY-1",
            "producer_command_run_id": command.json()["id"],
        },
    )
    assert artifact.status_code == 201, artifact.text
    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"], "evidence_kind": "artifact",
            "artifact_id": artifact.json()["id"], "observed_result": "observed",
        },
    )
    assert receipt.status_code == 201, receipt.text
    with db_module.get_connection() as connection:
        _require_verifier_owned_evidence(connection, receipt.json()["engagement_id"], receipt.json()["id"])


def test_command_receipt_and_readiness_degrade_when_output_becomes_unmeasured(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    command, receipt = _verified_command_finding(
        client,
        slug="VA-910",
        stdout="decisive reproduced output\n",
    )
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE assessment_command_runs SET output_retention_status = 'unmeasured' "
            "WHERE id = ?",
            (command["id"],),
        )

    proof = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert proof.status_code == 200, proof.text
    assert proof.json()["evidence_health"] == "stale"
    finding = client.get(f"{BASE}/findings/VA-910")
    assert finding.status_code == 200, finding.text
    assert finding.json()["proof_receipts"][0]["evidence_health"] == "stale"
    readiness = client.get(f"{BASE}/report-readiness")
    assert readiness.status_code == 200, readiness.text
    assert any(
        blocker["kind"] == "finding_proof_evidence_stale"
        and blocker.get("slug") == "VA-910"
        and blocker.get("proof_receipt_id") == receipt["id"]
        for blocker in readiness.json()["blockers"]
    )


def test_command_receipt_and_readiness_degrade_when_output_artifact_is_missing(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    command, receipt = _verified_command_finding(
        client,
        slug="VA-911",
        stdout="A" * 70_000,
    )
    assert command["output_retention_status"] == "artifact"
    stdout_artifact = Path(command["stdout_artifact_ref"])
    assert stdout_artifact.is_file()
    stdout_artifact.unlink()
    refreshed = client.post(f"{BASE}/artifacts/refresh")
    assert refreshed.status_code == 200, refreshed.text

    proof = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert proof.status_code == 200, proof.text
    assert proof.json()["evidence_health"] == "missing"
    finding = client.get(f"{BASE}/findings/VA-911")
    assert finding.status_code == 200, finding.text
    assert finding.json()["proof_receipts"][0]["evidence_health"] == "missing"
    readiness = client.get(f"{BASE}/report-readiness")
    assert readiness.status_code == 200, readiness.text
    assert any(
        blocker["kind"] == "finding_proof_evidence_missing"
        and blocker.get("slug") == "VA-911"
        and blocker.get("proof_receipt_id") == receipt["id"]
        for blocker in readiness.json()["blockers"]
    )


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_relabelled_command_stream_retains_measured_proof(client, isolate_settings, stream):
    _seed(client, isolate_settings)
    command, receipt = _verified_command_finding(
        client, slug="VA-913", stdout="A" * 70_000, stderr="B" * 70_000,
    )
    path = Path(command[f"{stream}_artifact_ref"])
    endpoint = f"{BASE}/proof-receipts/{receipt['id']}"

    def register_output():
        response = client.post(
            f"{BASE}/artifacts", json={"path": str(path), "kind": "evidence"}
        )
        assert response.status_code == 201, response.text
        return response.json()

    artifact = register_output()
    assert artifact["kind"] == "evidence"
    assert client.get(endpoint).json()["evidence_health"] == "healthy"
    finding = client.get(f"{BASE}/findings/VA-913").json()
    assert finding["proof_receipts"][0]["evidence_health"] == "healthy"
    run = client.get(f"{BASE}/assessment-runs/{receipt['run_id']}").json()
    assert run["proof_health"]["healthy"] == 1
    assert run["seal"]["proof_health"] == run["proof_health"]

    # Legacy labels can be trusted only on the exact stream of the same run.
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE assessment_artifacts SET producer_command_run_id = NULL WHERE id = ?",
            (artifact["id"],),
        )
    assert client.get(endpoint).json()["evidence_health"] == "missing"
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE assessment_artifacts SET producer_command_run_id = ? WHERE id = ?",
            (command["id"], artifact["id"]),
        )

    path.write_bytes(b"X" * 70_000)
    assert register_output()["sha256"] != command[f"{stream}_sha256"]
    assert client.get(endpoint).json()["evidence_health"] == "stale"
    path.unlink()
    assert register_output()["present"] is False
    assert client.get(endpoint).json()["evidence_health"] == "missing"


@pytest.mark.parametrize("stored_path", ["~acme-vigil-missing/output.txt", "invalid\x00stream"])
def test_unusable_historical_command_stream_is_stale(client, isolate_settings, stored_path):
    _seed(client, isolate_settings)
    command, receipt = _verified_command_finding(client, slug="VA-916", stdout="A" * 70_000)
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE assessment_command_runs SET stdout_artifact_ref = ? WHERE id = ?",
            (stored_path, command["id"]),
        )
    proof = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert proof.status_code == 200, proof.text
    assert proof.json()["evidence_health"] == "stale"


def test_command_stream_owner_survives_generic_registration(client, isolate_settings):
    _seed(client, isolate_settings)
    command, receipt = _verified_command_finding(client, slug="VA-915", stdout="A" * 70_000)
    path = command["stdout_artifact_ref"]
    response = client.post(
        f"{BASE}/command-runs",
        json={
            **_COMMAND_RUN_META, "command": "echo OK", "tool_name": "echo",
            "agent_name": "VERIFY-1", "phase": "verify",
            "stdout": "OK", "run_uuid": "separate-output",
        },
    )
    assert response.status_code == 201, response.text
    other = response.json()
    conflict = client.post(
        f"{BASE}/artifacts",
        json={"path": path, "kind": "proof", "producer_command_run_id": other["id"]},
    )
    assert conflict.status_code == 409, conflict.text
    proof = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert proof.json()["evidence_health"] == "healthy"

    # Actual capture can reuse a pathname. Once a later run owns those bytes,
    # the older receipt must accurately report that its artifact is missing.
    reused = client.post(
        f"{BASE}/command-runs",
        json={
            **_COMMAND_RUN_META, "command": "echo OK", "tool_name": "echo",
            "agent_name": "VERIFY-1", "phase": "verify",
            "stdout": "OK", "stdout_path": path, "run_uuid": "shared-output",
        },
    )
    assert reused.status_code == 201, reused.text
    assert client.get(f"{BASE}/proof-receipts/{receipt['id']}").json()["evidence_health"] == "missing"


def test_command_stream_cannot_borrow_a_relabelled_sibling(client, isolate_settings):
    _seed(client, isolate_settings)
    command, receipt = _verified_command_finding(client, slug="VA-914", stdout="A" * 70_000)
    recorded = Path(command["stdout_artifact_ref"])
    sibling = recorded.with_name("other-evidence.txt")
    recorded.rename(sibling)
    other = client.post(
        f"{BASE}/artifacts",
        json={"path": str(sibling), "kind": "evidence", "producer_command_run_id": command["id"]},
    )
    assert other.status_code == 201, other.text
    recorded.symlink_to(sibling)

    proof = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert proof.status_code == 200, proof.text
    assert proof.json()["evidence_health"] == "stale"


def test_command_receipt_health_checks_output_artifact_without_manual_refresh(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    command, receipt = _verified_command_finding(
        client,
        slug="VA-912",
        stdout="A" * 70_000,
    )
    assert command["output_retention_status"] == "artifact"
    stdout_artifact = Path(command["stdout_artifact_ref"])
    stdout_artifact.write_text("B" * 70_000, encoding="utf-8")

    modified = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert modified.status_code == 200, modified.text
    assert modified.json()["evidence_health"] == "stale"
    modified_readiness = client.get(f"{BASE}/report-readiness")
    assert modified_readiness.status_code == 200, modified_readiness.text
    assert any(
        blocker["kind"] == "finding_proof_evidence_stale"
        and blocker.get("slug") == "VA-912"
        and blocker.get("proof_receipt_id") == receipt["id"]
        for blocker in modified_readiness.json()["blockers"]
    )

    stdout_artifact.unlink()
    missing = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert missing.status_code == 200, missing.text
    assert missing.json()["evidence_health"] == "missing"
    missing_readiness = client.get(f"{BASE}/report-readiness")
    assert missing_readiness.status_code == 200, missing_readiness.text
    assert any(
        blocker["kind"] == "finding_proof_evidence_missing"
        and blocker.get("slug") == "VA-912"
        and blocker.get("proof_receipt_id") == receipt["id"]
        for blocker in missing_readiness.json()["blockers"]
    )


def test_resumed_run_summary_preserves_parent_linked_findings(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    _finding(client, "VA-902", title="Finding survives run recovery")
    parent = _run(client)
    _link_run(client, parent, "VA-902")
    receipt = _source_observation(
        client, parent, "independent review reproduced the finding"
    )
    _complete_run(client, parent)
    verified = _verify(
        client,
        "VA-902",
        reason_text="independent review",
        receipt_id=receipt["id"],
    )
    assert verified.status_code == 200, verified.text

    resumed = client.post(
        f"{BASE}/assessment-runs",
        json={
            "run_uuid": "run-verify-1-resumed",
            "run_kind": "code",
            "producer_dispatch_agent_id": "VERIFY-1",
            "resumed_from_run_id": parent["id"],
        },
    )
    assert resumed.status_code == 201, resumed.text
    assert resumed.json()["counts"]["proof_receipts"] == 1
    assert resumed.json()["counts"]["findings"] == 1
    assert resumed.json()["finding_slugs"] == ["VA-902"]


def test_terminal_runs_are_sealed_against_post_hoc_receipts(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    post_hoc_artifact = _artifact(
        client, engagement_dir, "evidence/post-hoc.txt", "late evidence"
    )

    for terminal_status in ("completed", "failed", "interrupted", "canceled"):
        run = client.post(
            f"{BASE}/assessment-runs",
            json={
                "run_uuid": f"sealed-{terminal_status}",
                "run_kind": "shared",
                "producer_dispatch_agent_id": "VERIFY-1",
            },
        )
        assert run.status_code == 201, run.text
        if terminal_status == "completed":
            _source_observation(
                client,
                run.json(),
                "completed proof run has durable evidence",
            )
        _complete_run(client, run.json(), terminal_status)

        receipt = client.post(
            f"{BASE}/proof-receipts",
            json={
                    "run_id": run.json()["id"],
                    "evidence_kind": "source_observation",
                    "artifact_id": post_hoc_artifact["id"],
                    "observed_result": "post-hoc evidence must not join a sealed run",
            },
        )
        assert receipt.status_code == 409, receipt.text
        assert "sealed" in receipt.json()["detail"]


def test_artifact_receipt_rejects_present_artifact_without_content_digest(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    (engagement_dir / "evidence" / "directory-proof").mkdir(parents=True)
    artifact = client.post(
        f"{BASE}/artifacts",
        json={"path": "evidence/directory-proof", "kind": "proof"},
    )
    assert artifact.status_code == 201, artifact.text
    assert artifact.json()["sha256"] == ""

    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "artifact",
            "artifact_id": artifact.json()["id"],
        },
    )

    assert receipt.status_code == 409, receipt.text
    assert "SHA-256" in receipt.json()["detail"]


def test_legacy_proof_links_gain_nullable_transition_without_losing_evidence(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    _finding(client, "VA-777", title="Legacy proof link")
    run = _run(client)
    _link_run(client, run, "VA-777")
    receipt = _source_observation(
        client, run, "independent review reproduced the finding"
    )
    _complete_run(client, run)
    verified = _verify(
        client,
        "VA-777",
        reason_text="independent review",
        receipt_id=receipt["id"],
    )
    assert verified.status_code == 200, verified.text

    db_path = isolate_settings["data_dir"] / "orchestrator.sqlite3"
    with sqlite3.connect(str(db_path)) as connection:
        connection.execute(
            "DROP INDEX idx_assessment_finding_proof_receipts_transition"
        )
        connection.execute(
            "DROP INDEX idx_assessment_finding_proof_receipts_finding"
        )
        connection.execute(
            "ALTER TABLE assessment_finding_proof_receipts "
            "RENAME TO assessment_finding_proof_receipts_legacy"
        )
        connection.execute(
            """
            CREATE TABLE assessment_finding_proof_receipts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                engagement_id INTEGER NOT NULL,
                finding_id INTEGER NOT NULL,
                proof_receipt_id INTEGER NOT NULL,
                relation TEXT NOT NULL DEFAULT 'verification',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(finding_id, proof_receipt_id, relation)
            )
            """
        )
        connection.execute(
            """
            INSERT INTO assessment_finding_proof_receipts (
                id, engagement_id, finding_id, proof_receipt_id,
                relation, created_at
            )
            SELECT id, engagement_id, finding_id, proof_receipt_id,
                   relation, created_at
            FROM assessment_finding_proof_receipts_legacy
            """
        )
        connection.execute("DROP TABLE assessment_finding_proof_receipts_legacy")

    db_module.init_db()

    with sqlite3.connect(str(db_path)) as connection:
        connection.row_factory = sqlite3.Row
        columns = {
            str(row["name"])
            for row in connection.execute(
                "PRAGMA table_info(assessment_finding_proof_receipts)"
            ).fetchall()
        }
        link = connection.execute(
            "SELECT transition_id, proof_receipt_id "
            "FROM assessment_finding_proof_receipts"
        ).fetchone()
    assert "transition_id" in columns
    assert link is not None
    assert link["transition_id"] is None
    assert link["proof_receipt_id"] == receipt["id"]

    detail = client.get(f"{BASE}/findings/VA-777")
    assert detail.status_code == 200, detail.text
    assert [row["id"] for row in detail.json()["proof_receipts"]] == [receipt["id"]]


def test_legacy_findings_remain_readable_without_invented_runs_or_receipts(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    created = client.post(
        f"{BASE}/findings",
        json={
            "slug": "VA-001",
            "title": "Legacy finding",
            "workflow_status": "active",
            "verification_status": "unreviewed",
            "canonical_location": "https://example.test/legacy",
            "source_name": "legacy-import",
            "provenance": {"agent_id": "HUNT-1"},
        },
    )
    assert created.status_code == 201, created.text

    detail = client.get(f"{BASE}/findings/VA-001")
    assert detail.status_code == 200, detail.text
    assert detail.json()["verification_status"] == "unreviewed"
    assert detail.json()["proof_receipts"] == []

    listing = client.get(f"{BASE}/proof-receipts", params={"finding_slug": "VA-001"})
    assert listing.status_code == 200, listing.text
    assert listing.json() == []


def test_receipt_health_tracks_artifact_refresh_without_rewriting_recorded_hash(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    artifact = _artifact(client, engagement_dir, "evidence/mutable.txt", "version one")
    receipt_response = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "artifact",
            "artifact_id": artifact["id"],
        },
    )
    assert receipt_response.status_code == 201, receipt_response.text
    receipt = receipt_response.json()
    recorded_sha256 = receipt["evidence_sha256"]

    (engagement_dir / "evidence/mutable.txt").write_text(
        "version two", encoding="utf-8"
    )
    refreshed = client.post(f"{BASE}/artifacts/refresh")
    assert refreshed.status_code == 200, refreshed.text

    detail = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert detail.status_code == 200, detail.text
    assert detail.json()["evidence_health"] == "stale"
    assert detail.json()["evidence_sha256"] == recorded_sha256

    listing = client.get(f"{BASE}/proof-receipts")
    assert listing.status_code == 200, listing.text
    listed = next(row for row in listing.json() if row["id"] == receipt["id"])
    assert listed["evidence_health"] == "stale"
    assert listed["evidence_sha256"] == recorded_sha256

    (engagement_dir / "evidence/mutable.txt").unlink()
    refreshed = client.post(f"{BASE}/artifacts/refresh")
    assert refreshed.status_code == 200, refreshed.text
    missing = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert missing.status_code == 200, missing.text
    assert missing.json()["evidence_health"] == "missing"
    assert missing.json()["evidence_sha256"] == recorded_sha256


def test_degraded_decision_receipt_blocks_readiness_without_artifact_refresh(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    _finding(
        client,
        "VA-901",
        title="Proof health follows immutable receipt",
        severity="high",
        canonical_location="https://example.test/proof",
        details={
            "cvss_score": 8.1,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            "steps_to_reproduce": ["Run the independent check"],
            "remediation": "Enforce authorization",
            "impact": "Unauthorized data modification",
            "evidence": "See the linked proof receipt",
        },
    )
    run = _run(client)
    _link_run(client, run, "VA-901")
    artifact = _artifact(
        client,
        engagement_dir,
        "evidence/decision.txt",
        "decisive",
        producer_agent_id="VERIFY-1",
    )
    receipt_response = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "artifact",
            "artifact_id": artifact["id"],
        },
    )
    assert receipt_response.status_code == 201, receipt_response.text
    receipt_id = receipt_response.json()["id"]
    _complete_run(client, run)
    verified = _verify(
        client,
        "VA-901",
        reason_text="Independent proof reproduced the claim.",
        receipt_id=receipt_id,
        artifact_ref="evidence/decision.txt",
        source_name="code-vuln-verifier",
    )
    assert verified.status_code == 200, verified.text

    (engagement_dir / "evidence/decision.txt").write_text(
        "materially changed", encoding="utf-8"
    )

    finding_detail = client.get(f"{BASE}/findings/VA-901")
    assert finding_detail.status_code == 200, finding_detail.text
    assert finding_detail.json()["verification_status"] == "confirmed"
    assert finding_detail.json()["proof_receipts"][0]["evidence_health"] == "stale"

    readiness = client.get(f"{BASE}/report-readiness")
    assert readiness.status_code == 200, readiness.text
    blocker = next(
        item
        for item in readiness.json()["blockers"]
        if item["kind"] == "finding_proof_evidence_stale"
    )
    assert blocker["slug"] == "VA-901"
    assert blocker["proof_receipt_id"] == receipt_id

    (engagement_dir / "evidence/decision.txt").unlink()
    missing_readiness = client.get(f"{BASE}/report-readiness")
    assert missing_readiness.status_code == 200, missing_readiness.text
    missing_blocker = next(
        item
        for item in missing_readiness.json()["blockers"]
        if item["kind"] == "finding_proof_evidence_missing"
    )
    assert missing_blocker["slug"] == "VA-901"
    assert client.get(f"{BASE}/findings/VA-901").json()["verification_status"] == "confirmed"


def test_assessment_runs_have_explicit_terminal_transitions_and_point_reads(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    terminal_create = client.post(
        f"{BASE}/assessment-runs",
        json={
            "run_uuid": "run-bypassed-transition",
            "run_kind": "shared",
            "producer_dispatch_agent_id": "VERIFY-1",
            "status": "completed",
        },
    )
    assert terminal_create.status_code == 422, terminal_create.text

    started = client.post(
        f"{BASE}/assessment-runs",
        json={
            "run_uuid": "run-explicit-completion",
            "run_kind": "shared",
            "producer_dispatch_agent_id": "VERIFY-1",
        },
    )
    assert started.status_code == 201, started.text
    run = started.json()
    assert run["status"] == "running"
    assert run["producer_dispatch_agent_id"] == "VERIFY-1"

    detail = client.get(f"{BASE}/assessment-runs/{run['id']}")
    assert detail.status_code == 200, detail.text
    assert detail.json() == run

    _source_observation(
        client, run, "proof run completed with recorded evidence"
    )

    completed = client.patch(
        f"{BASE}/assessment-runs/{run['id']}", json={"status": "completed"}
    )
    assert completed.status_code == 200, completed.text
    assert completed.json()["id"] == run["id"]
    assert completed.json()["run_uuid"] == "run-explicit-completion"
    assert completed.json()["status"] == "completed"
    assert completed.json()["producer_dispatch_agent_id"] == "VERIFY-1"

    repeated = client.patch(
        f"{BASE}/assessment-runs/{run['id']}", json={"status": "completed"}
    )
    assert repeated.status_code == 200, repeated.text
    assert repeated.json() == completed.json()

    conflict = client.patch(
        f"{BASE}/assessment-runs/{run['id']}", json={"status": "failed"}
    )
    assert conflict.status_code == 409, conflict.text
    assert client.get(f"{BASE}/assessment-runs/{run['id']}").json()["status"] == "completed"

    failed_started = client.post(
        f"{BASE}/assessment-runs",
        json={
            "run_uuid": "run-explicit-failure",
            "run_kind": "web",
            "producer_dispatch_agent_id": "VERIFY-1",
        },
    )
    assert failed_started.status_code == 201, failed_started.text
    failed = client.patch(
        f"{BASE}/assessment-runs/{failed_started.json()['id']}",
        json={"status": "failed"},
    )
    assert failed.status_code == 200, failed.text
    assert failed.json()["status"] == "failed"

    listing = client.get(f"{BASE}/assessment-runs", params={"limit": 10, "offset": 0})
    assert listing.status_code == 200, listing.text
    assert [row["id"] for row in listing.json()[:2]] == [
        failed_started.json()["id"],
        run["id"],
    ]
    assert all(
        row["producer_dispatch_agent_id"] == "VERIFY-1"
        for row in listing.json()[:2]
    )


def test_measured_empty_command_checks_each_retained_file(client, isolate_settings):
    root = _seed(client, isolate_settings)
    stdout, stderr = root / "sample.out", root / "sample.err"
    stdout.touch()
    stderr.touch()
    run = _run(client)
    command = client.post(f"{BASE}/command-runs", json={
        **_COMMAND_RUN_META, "command": "true", "tool_name": "true",
        "agent_name": "VERIFY-1", "phase": "verify", "run_uuid": "empty-files",
        "stdout_path": str(stdout), "stderr_path": str(stderr),
    })
    assert command.status_code == 201, command.text
    assert command.json()["output_retention_status"] == "empty"
    receipt = client.post(f"{BASE}/proof-receipts", json={
        "run_id": run["id"], "evidence_kind": "command",
        "command_run_id": command.json()["id"], "observed_result": "No output.",
    })
    assert receipt.status_code == 201, receipt.text
    assert receipt.json()["evidence_health"] == "healthy"
    endpoint = f"{BASE}/proof-receipts/{receipt.json()['id']}"

    stdout.write_bytes(b"new output")
    assert client.get(endpoint).json()["evidence_health"] == "stale"
    stdout.write_bytes(b"")
    stderr.unlink()
    assert client.get(endpoint).json()["evidence_health"] == "missing"


@pytest.mark.parametrize("retention", ["empty", "suppressed"])
def test_receipt_without_retained_files_accepts_recorded_disposition(client, isolate_settings, retention):
    _seed(client, isolate_settings)
    command, receipt = _verified_command_finding(client, slug="VA-917", stdout="")
    assert command["output_retention_status"] == "empty"
    if retention == "suppressed":
        with db_module.get_connection() as connection:
            connection.execute(
                "UPDATE assessment_command_runs SET output_retention_status = 'suppressed' "
                "WHERE id = ?", (command["id"],),
            )
    response = client.get(f"{BASE}/proof-receipts/{receipt['id']}")
    assert response.status_code == 200, response.text
    assert response.json()["evidence_health"] == "healthy"


def test_a_measured_empty_stderr_file_still_proves_the_command_output(
    client, isolate_settings
) -> None:
    """An empty stderr is a MEASUREMENT, not an absence of one.

    Every audited `vigil assess kali` run writes both streams to files under the
    engagement root, and almost every successful one writes zero bytes to
    stderr. The command row records ``stderr_bytes = 0`` and, because there are
    no bytes, an empty ``stderr_sha256``. Reading that empty digest as "not
    measured" made the receipt permanently ``stale``, so no real runtime command
    could ever back a terminal verification.
    """

    engagement_dir = _seed(client, isolate_settings)
    output_dir = engagement_dir / "scans" / "kali"
    output_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = output_dir / "empty-stderr.out"
    stderr_path = output_dir / "empty-stderr.err"
    stdout_path.write_text("uid=33(www-data)\n", encoding="utf-8")
    stderr_path.write_bytes(b"")

    run = _run(client)
    command = client.post(
        f"{BASE}/command-runs",
        json={
            "command": "curl -s http://target/vulnerabilities/exec/",
            "argv": ["curl", "-s", "http://target/vulnerabilities/exec/"],
            "tool_name": "curl",
            "agent_name": "VERIFY-1",
            "phase": "verify",
            "return_code": 0,
            "timed_out": False,
            "success": True,
            "started_at": "2026-09-18T12:00:00Z",
            "completed_at": "2026-09-18T12:00:01Z",
            "duration_ms": 1000,
            "stdout": stdout_path.read_text(encoding="utf-8"),
            "stderr": "",
            "stdout_path": str(stdout_path),
            "stderr_path": str(stderr_path),
            "run_uuid": "command-empty-stderr",
        },
    )
    assert command.status_code == 201, command.text
    assert command.json()["stderr_bytes"] == 0
    assert command.json()["stderr_sha256"] == ""

    refreshed = client.post(f"{BASE}/artifacts/refresh")
    assert refreshed.status_code == 200, refreshed.text

    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"],
            "evidence_kind": "command",
            "command_run_id": command.json()["id"],
            "expected_result": "the injected command runs",
            "observed_result": "the response body carries uid=33(www-data)",
        },
    )
    assert receipt.status_code == 201, receipt.text
    assert receipt.json()["evidence_health"] == "healthy"

    fetched = client.get(f"{BASE}/proof-receipts/{receipt.json()['id']}")
    assert fetched.status_code == 200, fetched.text
    assert fetched.json()["evidence_health"] == "healthy"

    # A stderr file that GREW past the measured zero bytes is a different fact,
    # and stays degraded.
    stderr_path.write_text("boom\n", encoding="utf-8")
    before_refresh = client.get(f"{BASE}/proof-receipts/{receipt.json()['id']}")
    assert before_refresh.json()["evidence_health"] == "stale"
    grown_refresh = client.post(f"{BASE}/artifacts/refresh")
    assert grown_refresh.status_code == 200, grown_refresh.text
    grown = client.get(f"{BASE}/proof-receipts/{receipt.json()['id']}")
    assert grown.status_code == 200, grown.text
    assert grown.json()["evidence_health"] == "stale"


def test_a_for_finding_association_shows_on_runs_and_receipts_apart_from_verification_citations(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    _finding(client, "VA-903", title="Associated before any verification")
    run = _run(client)
    _link_run(client, run, "VA-903")
    receipt = _source_observation(client, run, "independent review reproduced the finding")

    read = client.get(f"{BASE}/assessment-runs/{run['id']}").json()
    assert (read["finding_slugs"], read["associated_finding_slugs"]) == ([], ["VA-903"])
    listing = client.get(f"{BASE}/proof-receipts", params={"finding_slug": "VA-903"}).json()
    assert [(row["id"], row["finding_association"]) for row in listing] == [
        (receipt["id"], "proof_run")
    ]

    _complete_run(client, run)
    verified = _verify(
        client,
        "VA-903",
        reason_text="independent review",
        receipt_id=receipt["id"],
    )
    assert verified.status_code == 200, verified.text
    read = client.get(f"{BASE}/assessment-runs/{run['id']}").json()
    assert (read["finding_slugs"], read["associated_finding_slugs"]) == (["VA-903"], ["VA-903"])
    listing = client.get(f"{BASE}/proof-receipts", params={"finding_slug": "VA-903"}).json()
    assert [(row["id"], row["finding_association"]) for row in listing] == [
        (receipt["id"], "verification")
    ]

    # Association is per run, as the verification gate reads it: a resumed run
    # verifies the finding only once it is associated itself.
    resumed = client.post(
        f"{BASE}/assessment-runs",
        json={
            "run_uuid": "run-verify-1-resumed-association",
            "run_kind": "code",
            "producer_dispatch_agent_id": "VERIFY-1",
            "resumed_from_run_id": run["id"],
        },
    )
    assert resumed.status_code == 201, resumed.text
    assert resumed.json()["associated_finding_slugs"] == []
    _link_run(client, resumed.json(), "VA-903")
    read = client.get(f"{BASE}/assessment-runs/{resumed.json()['id']}").json()
    assert read["associated_finding_slugs"] == ["VA-903"]


def _role_command_artifact_receipt(
    client,
    engagement_dir: Path,
    *,
    command_agent_name: str,
    run_uuid: str,
    path: str,
    producer_agent_id: str | None = "VERIFY-1",
    finding_slug: str | None = None,
) -> tuple[dict, dict, dict]:
    run = _run(client)
    if finding_slug is not None:
        _link_run(client, run, finding_slug)
    command = client.post(
        f"{BASE}/command-runs",
        json={
            "command": f"cat {path}", "argv": ["cat", path],
            "tool_name": "cat", "agent_name": command_agent_name, "phase": "verify",
            **_COMMAND_RUN_META,
            "stdout": "observed", "stderr": "",
            "run_uuid": run_uuid,
        },
    )
    assert command.status_code == 201, command.text
    target = engagement_dir / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(f"verifier evidence derived from {run_uuid}")
    artifact = client.post(
        f"{BASE}/artifacts",
        json={
            "path": path, "kind": "proof",
            "producer_agent_id": producer_agent_id,
            "producer_command_run_id": command.json()["id"],
        },
    )
    assert artifact.status_code == 201, artifact.text
    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"], "evidence_kind": "artifact",
            "artifact_id": artifact.json()["id"], "observed_result": "observed",
        },
    )
    assert receipt.status_code == 201, receipt.text
    _complete_run(client, run)
    return command.json(), artifact.json(), receipt.json()


def _authored_finding(client, slug: str) -> None:
    _finding(client, slug, title="Verifier evidence attribution")


def test_role_attributed_command_output_is_flagged_at_receipt_create(
    client, isolate_settings
) -> None:
    """The lane learns the receipt is uncitable while its run is still open.

    A command run under a role label (here before the verifier's own
    ``--agent-id`` was in play) carries no dispatch identity, and the producing
    command decides an artifact's attribution, so the artifact's explicit
    ``producer_agent_id`` cannot rescue it. The create response says so with
    the recovery, and verification rejects it with the same reason.
    """
    engagement_dir = _seed(client, isolate_settings)
    _authored_finding(client, "VA-916")
    command, artifact, receipt = _role_command_artifact_receipt(
        client,
        engagement_dir,
        command_agent_name="vulnerability-analyst",
        run_uuid="proof-role-command-1",
        path="proof/role-command-derived.txt",
        finding_slug="VA-916",
    )

    issue = receipt["verifier_attribution_issue"]
    assert f"artifact {artifact['id']}" in issue
    assert f"command run {command['id']}" in issue
    assert "'vulnerability-analyst'" in issue
    assert "`--agent-id VERIFY-1` (a role or operator label" in issue

    verified = _verify(
        client,
        "VA-916",
        reason_text="Role-labelled command output is not verifier evidence.",
        receipt_id=receipt["id"],
    )
    assert verified.status_code == 409, verified.text
    assert issue in verified.json()["detail"]


def test_verifier_command_output_receipt_has_no_attribution_issue(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    _command, _artifact, receipt = _role_command_artifact_receipt(
        client,
        engagement_dir,
        command_agent_name="VERIFY-1",
        run_uuid="proof-verifier-command-1",
        path="proof/verifier-command-output.txt",
    )

    assert receipt["verifier_attribution_issue"] is None
    read = client.get(f"{BASE}/proof-receipts/{receipt['id']}").json()
    assert read["verifier_attribution_issue"] is None


def test_receipt_reads_report_the_attribution_issue_create_returned(
    client, isolate_settings
) -> None:
    """A stored receipt read says what create said, so a later 409 is no surprise."""
    engagement_dir = _seed(client, isolate_settings)
    _role, _artifact, role_receipt = _role_command_artifact_receipt(
        client,
        engagement_dir,
        command_agent_name="vulnerability-analyst",
        run_uuid="proof-read-role-command-1",
        path="proof/read-role-command.txt",
    )
    issue = role_receipt["verifier_attribution_issue"]
    assert issue

    read = client.get(f"{BASE}/proof-receipts/{role_receipt['id']}")
    assert read.status_code == 200, read.text
    assert read.json()["verifier_attribution_issue"] == issue
    listed = {
        row["id"]: row["verifier_attribution_issue"]
        for row in client.get(f"{BASE}/proof-receipts").json()
    }
    assert listed == {role_receipt["id"]: issue}


def test_a_directory_artifact_receipt_refusal_names_the_single_file_remedy(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    capture = engagement_dir / "proof" / "capture-set"
    capture.mkdir(parents=True)
    (capture / "response.txt").write_text("observed")
    artifact = client.post(
        f"{BASE}/artifacts",
        json={"path": "proof/capture-set", "kind": "proof", "producer_agent_id": "VERIFY-1"},
    )
    assert artifact.status_code == 201, artifact.text

    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"], "evidence_kind": "artifact",
            "artifact_id": artifact.json()["id"], "observed_result": "observed",
        },
    )
    assert receipt.status_code == 409, receipt.text
    detail = receipt.json()["detail"]
    assert "directory" in detail
    assert "vigil assess artifact register proof/capture-set/<file> --agent-id VERIFY-1" in detail


def test_a_command_produced_directory_remedy_keeps_the_producing_command(
    client, isolate_settings
) -> None:
    """The single-file remedy carries the directory's producing command, not the caller's id.

    Re-registering an author command's capture under the verifier's --agent-id
    would make it read as verifier evidence; following the remedy must leave the
    author's command deciding attribution.
    """
    engagement_dir = _seed(client, isolate_settings)
    run = _run(client)
    command = client.post(
        f"{BASE}/command-runs",
        json={
            "command": "capture proof/author-set", "argv": ["capture", "proof/author-set"],
            "tool_name": "capture", "agent_name": "HUNT-1", "phase": "hunt",
            **_COMMAND_RUN_META, "stdout": "observed", "run_uuid": "author-directory-capture",
        },
    )
    assert command.status_code == 201, command.text
    capture = engagement_dir / "proof" / "author-set"
    capture.mkdir(parents=True)
    (capture / "response.txt").write_text("observed by the author")
    directory = client.post(
        f"{BASE}/artifacts",
        json={
            "path": "proof/author-set", "kind": "proof",
            "producer_command_run_id": command.json()["id"],
        },
    )
    assert directory.status_code == 201, directory.text

    refused = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"], "evidence_kind": "artifact",
            "artifact_id": directory.json()["id"], "observed_result": "observed",
        },
    )
    assert refused.status_code == 409, refused.text
    detail = refused.json()["detail"]
    remedy = (
        "vigil assess artifact register proof/author-set/<file> "
        f"--command-run-id {command.json()['id']}"
    )
    assert remedy in detail
    assert "<file> --agent-id" not in detail

    followed = client.post(
        f"{BASE}/artifacts",
        json={
            "path": "proof/author-set/response.txt", "kind": "proof",
            "producer_command_run_id": command.json()["id"],
        },
    )
    assert followed.status_code == 201, followed.text
    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"], "evidence_kind": "artifact",
            "artifact_id": followed.json()["id"], "observed_result": "observed",
        },
    )
    assert receipt.status_code == 201, receipt.text
    assert "'HUNT-1'" in receipt.json()["verifier_attribution_issue"]


def test_verifier_reregistration_cannot_relabel_role_labelled_author_output(
    client, isolate_settings
) -> None:
    engagement_dir = _seed(client, isolate_settings)
    _authored_finding(client, "VA-918")
    run = _run(client)
    _link_run(client, run, "VA-918")
    path = "proof/author-role-output.txt"
    command = client.post(
        f"{BASE}/command-runs",
        json={
            "command": f"cat {path}", "argv": ["cat", path],
            "tool_name": "cat", "agent_name": "vulnerability-analyst", "phase": "verify",
            **_COMMAND_RUN_META,
            "stdout": "observed", "stderr": "",
            "run_uuid": "proof-author-role-command-1",
        },
    )
    assert command.status_code == 201, command.text
    (engagement_dir / path).parent.mkdir(parents=True, exist_ok=True)
    (engagement_dir / path).write_text("author output")
    for agent_id in ("HUNT-1", "VERIFY-1"):
        registered = client.post(
            f"{BASE}/artifacts",
            json={
                "path": path, "kind": "proof", "producer_agent_id": agent_id,
                "producer_command_run_id": command.json()["id"],
            },
        )
        assert registered.status_code == 201, registered.text
    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"], "evidence_kind": "artifact",
            "artifact_id": registered.json()["id"], "observed_result": "observed",
        },
    )
    assert receipt.status_code == 201, receipt.text
    assert receipt.json()["verifier_attribution_issue"]
    _complete_run(client, run)

    verified = _verify(
        client,
        "VA-918",
        reason_text="Relabelled author output must not confirm.",
        receipt_id=receipt.json()["id"],
    )

    assert verified.status_code == 409, verified.text
    assert "was not produced by the verifier dispatch" in verified.json()["detail"]


def test_explicit_verifier_artifact_producer_cannot_launder_author_command_output(
    client, isolate_settings
) -> None:
    from fastapi import HTTPException

    from app.services.state_manager.proofs import _require_verifier_owned_evidence

    engagement_dir = _seed(client, isolate_settings)
    command, artifact, receipt = _role_command_artifact_receipt(
        client,
        engagement_dir,
        command_agent_name="HUNT-1",
        run_uuid="proof-author-command-1",
        path="proof/author-command-output.txt",
    )

    with db_module.get_connection() as connection:
        with pytest.raises(HTTPException) as rejected:
            _require_verifier_owned_evidence(
                connection, receipt["engagement_id"], receipt["id"]
            )

    assert rejected.value.status_code == 409
    detail = str(rejected.value.detail)
    assert "was not produced by the verifier dispatch" in detail
    assert f"artifact {artifact['id']}" in detail
    assert f"command run {command['id']}" in detail
    assert "'HUNT-1'" in detail and "'VERIFY-1'" in detail


def test_role_attributed_command_receipt_names_attribution_and_recovery(
    client, isolate_settings
) -> None:
    _seed(client, isolate_settings)
    _authored_finding(client, "VA-917")
    run = _run(client)
    _link_run(client, run, "VA-917")
    command = client.post(
        f"{BASE}/command-runs",
        json={
            "command": "python reproduce.py", "argv": ["python", "reproduce.py"],
            "tool_name": "python", "agent_name": "code-vuln-verifier", "phase": "exploit",
            **_COMMAND_RUN_META,
            "stdout": "reproduced", "stderr": "",
            "run_uuid": "proof-role-command-receipt-1",
        },
    )
    assert command.status_code == 201, command.text
    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run["id"], "evidence_kind": "command",
            "command_run_id": command.json()["id"], "observed_result": "reproduced",
        },
    )
    assert receipt.status_code == 201, receipt.text
    _complete_run(client, run)

    verified = _verify(
        client,
        "VA-917",
        reason_text="A role-attributed command cannot identify the verifier lane.",
        receipt_id=receipt.json()["id"],
    )

    assert verified.status_code == 409, verified.text
    detail = verified.json()["detail"]
    assert "was not executed by the verifier dispatch" in detail
    assert f"command run {command.json()['id']}" in detail
    assert "'code-vuln-verifier'" in detail
    assert "`--agent-id VERIFY-1` (a role or operator label" in detail


def test_a_queued_scan_run_is_told_to_begin_not_mistaken_for_sealed(
    client, isolate_settings
) -> None:
    """A scan-purpose run starts QUEUED, which is not sealed.

    Calling it sealed routes the agent at the documented escape for a terminal
    run — starting a replacement, which is also queued — so the same call fails
    the same way forever. The remedy is the verb that begins the run.
    """
    engagement_dir = _seed(client, isolate_settings)
    artifact = _artifact(client, engagement_dir, "evidence/queued.txt", "scan evidence")
    run = client.post(
        f"{BASE}/assessment-runs",
        json={
            "run_uuid": "queued-scan",
            "run_kind": "code",
            "run_purpose": "scan",
            "producer_dispatch_agent_id": "VERIFY-1",
        },
    )
    assert run.status_code == 201, run.text
    assert run.json()["status"] == "queued"

    receipt = client.post(
        f"{BASE}/proof-receipts",
        json={
            "run_id": run.json()["id"],
            "evidence_kind": "source_observation",
            "artifact_id": artifact["id"],
            "observed_result": "a queued run records nothing yet",
        },
    )

    assert receipt.status_code == 409, receipt.text
    detail = receipt.json()["detail"]
    assert "queued" in detail
    assert "sealed" not in detail
    assert f"vigil assess proof-run begin {run.json()['id']}" in detail
