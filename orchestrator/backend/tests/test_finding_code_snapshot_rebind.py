"""Why a code finding reads stale, and the light rebind of an unchanged citation.

A refresh that promotes a new source generation makes every finding bound to
the old one read ``stale``. ``code_snapshot_stale_reason`` says, from the sealed
generation rosters alone, whether the cited file and every anchor of the
finding's analysis receipts kept their bytes. Only an unchanged citation may be
rebound without a new verdict, by an independent verifier dispatch holding a
source-observation receipt over the active generation's bytes, and the rebind
never makes an earlier proof receipt or proof run read current.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from app import db as db_module
from tests.proof_fixtures import (
    completed_confirm_check,
    post_artifact_backed_source_observation,
)

_ENGAGEMENT_KEY = "2026-12-20-acme-rebind"
_BASE = f"/engagements/{_ENGAGEMENT_KEY}/assessment"
_REPO_KEY = "acme-parser"
_AUTHOR = "hunt-acme-1"
_VERIFIER = "verify-acme-1"
_LOC = 120
_FILE_BYTES = 4096


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


_GEN1_FILES = {
    "src/parser.c": _digest("parser-v1"),
    "src/helper.c": _digest("helper-v1"),
    "src/other.c": _digest("other-v1"),
}


def _write_engagement(engagements_dir: Path) -> None:
    engagement_dir = engagements_dir / _ENGAGEMENT_KEY
    (engagement_dir / "sessions").mkdir(parents=True)
    (engagement_dir / "engagement.json").write_text(
        json.dumps({
            "key": _ENGAGEMENT_KEY,
            "target": "https://acme.example",
            "created_at": "2026-12-20T12:00:00Z",
        }),
        encoding="utf-8",
    )
    (engagement_dir / "scope.json").write_text(
        json.dumps({
            "hostname": "acme.example",
            "engagement_type": "code",
            "status": "in_progress",
            "current_phase": "code-verify",
        }),
        encoding="utf-8",
    )
    (engagement_dir / "sessions" / "index.json").write_text("[]", encoding="utf-8")
    (engagement_dir / "log.md").write_text("# Engagement Log\n", encoding="utf-8")
    (engagement_dir / "findings.md").write_text("# Findings\n", encoding="utf-8")


def _dispatch(client, agent_id: str, role: str) -> None:
    created = client.post(
        f"{_BASE}/dispatches",
        json={
            "agent_id": agent_id,
            "agent_role": role,
            "task": "Review the Acme parser.",
            "status": "in-progress",
            "skills": "code-review",
        },
    )
    assert created.status_code in (200, 201), created.text


def _engagement_id() -> int:
    with db_module.get_connection() as connection:
        return int(
            connection.execute(
                "SELECT id FROM engagements WHERE key = ?", (_ENGAGEMENT_KEY,)
            ).fetchone()["id"]
        )


def _seal(
    connection, *, repo_id: int, generation: int, digest: str, files: dict[str, str],
    file_ids: dict[str, int] | None = None,
) -> dict[str, int]:
    """Seal one generation; ``file_ids`` keeps a renamed file's id."""
    engagement_id = _engagement_id()
    connection.execute(
        """
        INSERT INTO code_source_generations (
            engagement_id, repo_id, repo_generation, source_manifest_version,
            source_manifest_digest, source_review_identity_digest,
            source_snapshot_quality, repo_path, promoted_at
        ) VALUES (?, ?, ?, 'v1', ?, ?, 'verified', '', CURRENT_TIMESTAMP)
        """,
        (engagement_id, repo_id, generation, digest, digest),
    )
    ids: dict[str, int] = {}
    for path, file_hash in files.items():
        file_id = (file_ids or {}).get(path)
        if file_id is None:
            connection.execute(
                """
                INSERT OR IGNORE INTO code_files (engagement_id, repo_id, file_path, loc)
                VALUES (?, ?, ?, ?)
                """,
                (engagement_id, repo_id, path, _LOC),
            )
            file_id = int(connection.execute(
                "SELECT id FROM code_files WHERE repo_id = ? AND file_path = ?",
                (repo_id, path),
            ).fetchone()["id"])
        ids[path] = file_id
        connection.execute(
            """
            INSERT INTO code_source_generation_files (
                engagement_id, repo_id, repo_generation, file_id, file_path,
                file_hash, loc
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (engagement_id, repo_id, generation, file_id, path, file_hash, _LOC),
        )
    return ids


def _seed(client, isolate_settings) -> dict[str, object]:
    _write_engagement(isolate_settings["engagements_dir"])
    assert client.get("/engagements").status_code == 200
    _dispatch(client, _AUTHOR, "code-vuln-hunter")
    _dispatch(client, _VERIFIER, "code-vuln-verifier")
    digest = _digest("manifest-1")
    with db_module.get_connection() as connection:
        repo_id = int(connection.execute(
            """
            INSERT INTO code_repos (
                engagement_id, repo_key, name, repo_path, active_generation,
                source_manifest_digest, source_snapshot_quality
            ) VALUES (?, ?, 'Acme parser', '/srv/acme-parser', 1, ?, 'verified')
            """,
            (_engagement_id(), _REPO_KEY, digest),
        ).lastrowid)
        ids = _seal(connection, repo_id=repo_id, generation=1, digest=digest, files=_GEN1_FILES)
    return {
        "binding": {"repo_id": repo_id, "repo_generation": 1, "source_manifest_digest": digest},
        "ids": ids,
    }


def _advance(
    seeded: dict[str, object],
    *,
    changed: tuple[str, ...] = (),
    removed: tuple[str, ...] = (),
    renamed: dict[str, str] | None = None,
) -> dict[str, object]:
    """Promote generation 2 from generation 1's roster with the named edits."""
    binding = dict(seeded["binding"])
    ids = dict(seeded["ids"])
    digest = _digest("manifest-2")
    files: dict[str, str] = {}
    file_ids: dict[str, int] = {}
    for path, file_hash in _GEN1_FILES.items():
        if path in removed:
            continue
        new_path = (renamed or {}).get(path, path)
        files[new_path] = _digest(f"{path}-v2") if path in changed else file_hash
        file_ids[new_path] = ids[path]
    with db_module.get_connection() as connection:
        _seal(
            connection, repo_id=int(binding["repo_id"]), generation=2, digest=digest,
            files=files, file_ids=file_ids,
        )
        connection.execute(
            "UPDATE code_repos SET active_generation = 2, source_manifest_digest = ? WHERE id = ?",
            (digest, binding["repo_id"]),
        )
    return {
        "binding": {"repo_id": binding["repo_id"], "repo_generation": 2, "source_manifest_digest": digest},
        "files": files,
    }


def _record_finding(binding: dict[str, object], client, slug: str = "VA-001", *, severity: str = "info") -> None:
    response = client.post(
        f"{_BASE}/findings",
        json={
            "slug": slug,
            "title": f"Unchecked Acme parser length {slug}",
            "severity": severity,
            "workflow_status": "active",
            "verification_status": "unreviewed",
            "defect_family": "buffer-overflow",
            "canonical_location": "file:src/parser.c:41",
            "summary": "An attacker-controlled length reaches a fixed-size copy.",
            "source_name": "code-vuln-hunter",
            "details": {
                "evidence": "The copy length is attacker controlled.",
                "impact": "Memory corruption",
                "cvss_score": 8.1,
                "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "steps_to_reproduce": ["Reach parse_packet with an oversized length."],
                "remediation": "Reject lengths larger than the destination buffer.",
            },
            "provenance": {
                "agent_name": "code-vuln-hunter",
                "agent_id": _AUTHOR,
                "code_snapshot": binding,
            },
            "evidence_type": "code-inferred",
        },
    )
    assert response.status_code == 201, response.text


def _analysis_receipt(seeded: dict[str, object], slug: str, *anchor_paths: str) -> None:
    """A generation-1 call-chain receipt on the cited file naming ``anchor_paths``."""
    ids = seeded["ids"]
    with db_module.get_connection() as connection:
        connection.execute(
            """
            INSERT INTO code_analysis_results (
                engagement_id, file_id, receipt_kind, reviewed_spans_json,
                finding_slug, repo_generation, disposition
            ) VALUES (?, ?, 'call_chain', ?, ?, 1, 'finding')
            """,
            (
                _engagement_id(),
                ids["src/parser.c"],
                json.dumps([
                    {"file_id": ids[path], "start_line": 1, "end_line": 9}
                    for path in ("src/parser.c", *anchor_paths)
                ]),
                slug,
            ),
        )


def _finding(client, slug: str = "VA-001") -> dict:
    response = client.get(f"{_BASE}/findings/{slug}")
    assert response.status_code == 200, response.text
    return response.json()


def _proof_run(client, run_uuid: str, *, agent_id: str, slug: str, link: bool = True,
               source_generations: list[dict] | None = None) -> int:
    run = client.post(
        f"{_BASE}/assessment-runs",
        json={
            "run_uuid": run_uuid,
            "run_kind": "code",
            "producer_dispatch_agent_id": agent_id,
            "source_generations": source_generations or [],
        },
    )
    assert run.status_code == 201, run.text
    run_id = int(run.json()["id"])
    if link:
        linked = client.post(
            f"{_BASE}/findings/{slug}/links",
            json={"link_kind": "proof_run", "target_kind": "assessment_run", "target_id": run_id},
        )
        assert linked.status_code == 200, linked.text
    return run_id


def _complete(client, run_id: int) -> None:
    completed = client.patch(f"{_BASE}/assessment-runs/{run_id}", json={"status": "completed"})
    assert completed.status_code == 200, completed.text


def _source_receipt(
    client,
    run_uuid: str,
    *,
    agent_id: str = _VERIFIER,
    slug: str = "VA-001",
    generation: int,
    manifest_digest: str,
    path: str = "src/parser.c",
    content_sha256: str,
    target_key: str = _REPO_KEY,
    link: bool = True,
) -> int:
    """A completed run's source observation over one delivered file read."""
    run_id = _proof_run(
        client, run_uuid, agent_id=agent_id, slug=slug, link=link,
        source_generations=[{
            "target_key": target_key, "generation": generation,
            "manifest_digest": manifest_digest,
        }],
    )
    sources = client.post(
        f"{_BASE}/assessment-runs/{run_id}/sources",
        json={"sources": [{
            "target_key": target_key,
            "declared_root": f"code-snapshots/{target_key}/source",
            "path": path,
            "content_sha256": content_sha256,
            "byte_size": _FILE_BYTES,
            "line_count": _LOC,
            "encoding": "utf-8",
            "inventory_status": "included",
            "parser_status": "not_applicable",
        }]},
    )
    assert sources.status_code == 201, sources.text
    read = client.post(
        f"{_BASE}/assessment-runs/{run_id}/source-reads",
        json={
            "source_id": sources.json()[0]["id"],
            "dispatch_agent_id": agent_id,
            "attempt": 1,
            "byte_start": 0,
            "byte_end": _FILE_BYTES,
            "line_start": 1,
            "line_end": _LOC,
        },
    )
    assert read.status_code == 201, read.text
    receipt = client.post(
        f"{_BASE}/proof-receipts",
        json={
            "run_id": run_id,
            "evidence_kind": "source_observation",
            "source_read_id": read.json()["id"],
            "expected_result": "The cited parser bytes differ from the reviewed ones.",
            "observed_result": "The cited parser bytes are the reviewed ones.",
        },
    )
    assert receipt.status_code == 201, receipt.text
    _complete(client, run_id)
    return int(receipt.json()["id"])


def _active_receipt(client, current: dict[str, object], run_uuid: str, **overrides) -> int:
    binding = current["binding"]
    return _source_receipt(
        client, run_uuid,
        generation=int(binding["repo_generation"]),
        manifest_digest=str(binding["source_manifest_digest"]),
        content_sha256=current["files"].get("src/parser.c", _digest("absent")),
        **overrides,
    )


def _rebind(client, receipt_id: int, *, agent_id: str = _VERIFIER, slug: str = "VA-001", **extra):
    return client.post(
        f"{_BASE}/findings/{slug}/rebind",
        json={"agent_id": agent_id, "proof_receipt_id": receipt_id, **extra},
    )


def _confirm_at_generation_one(client, slug: str = "VA-001") -> int:
    """A confirmed verdict decided by the verifier on generation 1."""
    run_id = _proof_run(client, f"confirm-{slug.lower()}", agent_id=_VERIFIER, slug=slug)
    receipt = post_artifact_backed_source_observation(
        client,
        f"{_BASE}/proof-receipts",
        json={
            "run_id": run_id,
            "evidence_kind": "source_observation",
            "expected_result": "The guard bounds the copy length.",
            "observed_result": "No guard bounds the copy length.",
        },
    )
    assert receipt.status_code == 201, receipt.text
    _complete(client, run_id)
    receipt_id = int(receipt.json()["id"])
    verified = client.post(
        f"{_BASE}/findings/{slug}/verify",
        json={
            "verification_status": "confirmed",
            "reason_text": "Independent source review confirmed the copy.",
            "proof_receipt_ids": [receipt_id],
            "confirm_check": completed_confirm_check(receipt_id),
            "severity_variance": {
                "reason": "This fixture isolates snapshot provenance at informational severity.",
            },
            "provenance": {"agent_id": _VERIFIER},
        },
    )
    assert verified.status_code == 200, verified.text
    return receipt_id


# --------------------------------------------------------------------------
# code_snapshot_stale_reason
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("edits", "expected"),
    [
        ({"changed": ("src/other.c",)}, "cited_source_unchanged"),
        ({"changed": ("src/parser.c",)}, "cited_source_changed"),
        ({"changed": ("src/helper.c",)}, "cited_source_changed"),
        ({"removed": ("src/helper.c",)}, "cited_source_changed"),
        ({"removed": ("src/parser.c",)}, "cited_file_removed"),
        ({"renamed": {"src/parser.c": "src/parse.c"}}, "cited_file_removed"),
    ],
)
def test_a_stale_finding_names_what_happened_to_its_cited_source(
    client, isolate_settings, edits, expected
) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    _analysis_receipt(seeded, "VA-001", "src/helper.c")
    assert _finding(client)["code_snapshot_stale_reason"] is None

    _advance(seeded, **edits)

    point = _finding(client)
    assert point["code_snapshot_status"] == "stale"
    assert point["code_snapshot_stale_reason"] == expected
    listed = client.get(f"{_BASE}/findings").json()
    assert [row["code_snapshot_stale_reason"] for row in listed] == [expected]
    compact = client.get(f"{_BASE}/findings", params={"view": "list"}).json()
    assert [row["code_snapshot_stale_reason"] for row in compact] == [expected]


def test_a_receipt_anchor_from_another_generation_does_not_decide_the_reason(
    client, isolate_settings
) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    _analysis_receipt(seeded, "VA-001")
    with db_module.get_connection() as connection:
        # A receipt the same slug carries in another generation anchors helper.c,
        # which changes below; only the bound generation's receipts are cited.
        connection.execute(
            """
            INSERT INTO code_analysis_results (
                engagement_id, file_id, receipt_kind, reviewed_spans_json,
                finding_slug, repo_generation
            ) VALUES (?, ?, 'call_chain', ?, 'VA-001', 7)
            """,
            (
                _engagement_id(), seeded["ids"]["src/parser.c"],
                json.dumps([{"file_id": seeded["ids"]["src/helper.c"], "start_line": 1, "end_line": 2}]),
            ),
        )

    _advance(seeded, changed=("src/helper.c",))

    assert _finding(client)["code_snapshot_stale_reason"] == "cited_source_unchanged"


@pytest.mark.parametrize("defect", ["digest_mismatch", "unverified_repo"])
def test_a_binding_that_cannot_be_compared_reads_binding_invalid(
    client, isolate_settings, defect
) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    _advance(seeded, changed=("src/other.c",))
    with db_module.get_connection() as connection:
        if defect == "digest_mismatch":
            forged = {**seeded["binding"], "source_manifest_digest": _digest("forged")}
            connection.execute(
                "UPDATE assessment_findings SET provenance_json = json_set(provenance_json, "
                "'$.code_snapshot', json(?)) WHERE slug = 'VA-001'",
                (json.dumps(forged),),
            )
        else:
            connection.execute(
                "UPDATE code_repos SET source_snapshot_quality = 'unverified' WHERE id = ?",
                (seeded["binding"]["repo_id"],),
            )

    point = _finding(client)
    assert point["code_snapshot_status"] == "stale"
    assert point["code_snapshot_stale_reason"] == "binding_invalid"


def test_stale_findings_are_counted_by_reason_with_a_bounded_sample(
    client, isolate_settings
) -> None:
    seeded = _seed(client, isolate_settings)
    binding = seeded["binding"]
    for slug in ("VA-001", "VA-002", "VA-003"):
        _record_finding(binding, client, slug)
    _analysis_receipt(seeded, "VA-003", "src/helper.c")
    response = client.post(
        f"{_BASE}/findings",
        json={
            **{
                "slug": "VA-004", "title": "Acme other copy", "severity": "high",
                "workflow_status": "active", "verification_status": "unreviewed",
                "defect_family": "buffer-overflow",
                "canonical_location": "file:src/other.c:7",
                "summary": "Another copy.", "source_name": "code-vuln-hunter",
                "details": {"evidence": "x", "impact": "y", "cvss_score": 8.1,
                            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                "evidence_type": "code-inferred",
            },
            "provenance": {"agent_id": _AUTHOR, "code_snapshot": binding},
        },
    )
    assert response.status_code == 201, response.text

    _advance(seeded, changed=("src/helper.c", "src/other.c"))

    from app.services.state_manager.finding_snapshots import stale_findings_by_reason

    with db_module.get_connection() as connection:
        summary = stale_findings_by_reason(connection, repo_id=int(binding["repo_id"]), limit=2)
        changed_only = stale_findings_by_reason(
            connection, repo_id=int(binding["repo_id"]), reason="cited_source_changed"
        )
    assert summary["stale_total"] == 4
    assert summary["by_reason"] == {
        "cited_source_unchanged": 2,
        "cited_source_changed": 2,
        "cited_file_removed": 0,
        "binding_invalid": 0,
    }
    # Cheap rebinds first, then severity.
    assert [(row["slug"], row["reason"], row["cited_path"]) for row in summary["rows"]] == [
        ("VA-001", "cited_source_unchanged", "src/parser.c"),
        ("VA-002", "cited_source_unchanged", "src/parser.c"),
    ]
    assert summary["rows_omitted"] == 2
    assert summary["full_list"] == f"vigil assess code-carry --repo-id {binding['repo_id']} --list findings"
    assert [row["slug"] for row in changed_only["rows"]] == ["VA-004", "VA-003"]
    assert changed_only["rows_omitted"] == 0
    assert changed_only["full_list"].endswith("--list findings --reason cited_source_changed")


# --------------------------------------------------------------------------
# finding rebind
# --------------------------------------------------------------------------


def test_rebind_moves_an_unchanged_citation_to_the_active_generation_without_a_verdict(
    client, isolate_settings
) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    _analysis_receipt(seeded, "VA-001", "src/helper.c")
    before = _finding(client)
    current = _advance(seeded, changed=("src/other.c",))
    receipt_id = _active_receipt(client, current, "rebind-va-001")

    response = _rebind(client, receipt_id, reason="Parser bytes unchanged after the Acme refresh.")

    assert response.status_code == 200, response.text
    finding = response.json()["finding"]
    assert finding["provenance"]["code_snapshot"] == current["binding"]
    assert finding["code_snapshot_status"] == "current"
    assert finding["code_snapshot_stale_reason"] is None
    assert finding["code_snapshot_attestation_status"] == "attested"
    attestation = finding["provenance"]["code_snapshot_attestation"]
    assert attestation["write_mode"] == "rebind"
    from app.services.state_manager import finding_snapshots

    assert attestation["write_mode"] in finding_snapshots.CODE_SNAPSHOT_WRITE_MODES
    assert attestation["agent_id"] == _VERIFIER
    assert attestation["rebound_from"] == seeded["binding"]
    assert attestation["proof_receipt_id"] == receipt_id
    for field in ("severity", "workflow_status", "verification_status", "title", "canonical_location"):
        assert finding[field] == before[field]
    assert finding["provenance"]["agent_id"] == _AUTHOR

    transition = response.json()["transition"]
    assert transition["action"] == "code_snapshot_rebound"
    assert transition["actor"] == _VERIFIER
    assert transition["reason_text"] == "Parser bytes unchanged after the Acme refresh."
    metadata = json.loads(transition["metadata_json"])
    assert metadata["from_code_snapshot"] == seeded["binding"]
    assert metadata["to_code_snapshot"] == current["binding"]
    assert metadata["stale_reason"] == "cited_source_unchanged"
    assert metadata["proof_receipt_id"] == receipt_id
    assert metadata["cited_path"] == "src/parser.c"
    history = client.get(f"{_BASE}/findings/VA-001/transitions").json()
    assert history[0]["action"] == "code_snapshot_rebound"


def test_rebind_without_a_reason_records_a_derived_one(client, isolate_settings) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    current = _advance(seeded, changed=("src/other.c",))
    receipt_id = _active_receipt(client, current, "rebind-derived")

    response = _rebind(client, receipt_id)

    assert response.status_code == 200, response.text
    reason = response.json()["transition"]["reason_text"]
    assert "generation 1" in reason and "generation 2" in reason and str(receipt_id) in reason


@pytest.mark.parametrize("edits", [
    {"changed": ("src/parser.c",)},
    {"changed": ("src/helper.c",)},
    {"removed": ("src/parser.c",)},
])
def test_rebind_refuses_a_citation_whose_source_moved(client, isolate_settings, edits) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    _analysis_receipt(seeded, "VA-001", "src/helper.c")
    current = _advance(seeded, **edits)
    receipt_id = _active_receipt(client, current, "rebind-moved")

    response = _rebind(client, receipt_id)

    assert response.status_code == 409, response.text
    assert "finding verify" in response.json()["detail"]
    assert _finding(client)["provenance"]["code_snapshot"] == seeded["binding"]


def test_rebind_refuses_a_current_finding(client, isolate_settings) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    receipt_id = _source_receipt(
        client, "rebind-current", generation=1,
        manifest_digest=str(seeded["binding"]["source_manifest_digest"]),
        content_sha256=_GEN1_FILES["src/parser.c"],
    )

    response = _rebind(client, receipt_id)

    assert response.status_code == 409, response.text
    assert "current" in response.json()["detail"]


def test_rebind_refuses_the_finding_author(client, isolate_settings) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    current = _advance(seeded, changed=("src/other.c",))
    receipt_id = _active_receipt(client, current, "rebind-author", agent_id=_AUTHOR)

    response = _rebind(client, receipt_id, agent_id=_AUTHOR)

    assert response.status_code == 400, response.text
    assert "independent" in response.json()["detail"]


def test_rebind_refuses_a_receipt_another_dispatch_produced(client, isolate_settings) -> None:
    seeded = _seed(client, isolate_settings)
    _dispatch(client, "verify-acme-2", "code-vuln-verifier")
    _record_finding(seeded["binding"], client)
    current = _advance(seeded, changed=("src/other.c",))
    receipt_id = _active_receipt(client, current, "rebind-other", agent_id="verify-acme-2")

    response = _rebind(client, receipt_id)

    assert response.status_code == 409, response.text
    assert "verify-acme-2" in response.json()["detail"]


@pytest.mark.parametrize(
    ("overrides", "needle"),
    [
        ({"generation": 1}, "generation 2"),
        ({"path": "src/other.c"}, "src/parser.c"),
        ({"content_sha256": _digest("not-the-sealed-bytes")}, "sealed"),
        ({"target_key": "acme-other-repo"}, _REPO_KEY),
        ({"link": False}, "proof_run"),
    ],
)
def test_rebind_refuses_a_source_read_that_is_not_the_active_cited_bytes(
    client, isolate_settings, overrides, needle
) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    current = _advance(seeded, changed=("src/other.c",))
    kwargs = {
        "generation": 2,
        "manifest_digest": str(current["binding"]["source_manifest_digest"]),
        "content_sha256": current["files"]["src/parser.c"],
        **overrides,
    }
    if kwargs["generation"] == 1:
        kwargs["manifest_digest"] = str(seeded["binding"]["source_manifest_digest"])
    receipt_id = _source_receipt(client, "rebind-wrong-read", **kwargs)

    response = _rebind(client, receipt_id)

    assert response.status_code in (400, 409), response.text
    assert needle in response.json()["detail"]
    assert _finding(client)["code_snapshot_status"] == "stale"


def test_rebind_refuses_an_artifact_backed_source_observation(client, isolate_settings) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    _advance(seeded, changed=("src/other.c",))
    run_id = _proof_run(client, "rebind-artifact", agent_id=_VERIFIER, slug="VA-001")
    receipt = post_artifact_backed_source_observation(
        client,
        f"{_BASE}/proof-receipts",
        json={
            "run_id": run_id,
            "evidence_kind": "source_observation",
            "expected_result": "x",
            "observed_result": "y",
        },
    )
    assert receipt.status_code == 201, receipt.text
    _complete(client, run_id)

    response = _rebind(client, int(receipt.json()["id"]))

    assert response.status_code == 409, response.text
    assert "source-read" in response.json()["detail"]


# --------------------------------------------------------------------------
# Proofs never carry
# --------------------------------------------------------------------------


def test_rebind_never_makes_an_earlier_proof_receipt_or_proof_run_read_current(
    client, isolate_settings
) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    _record_finding(seeded["binding"], client, "VA-002")
    # VA-002: proof work prepared on generation 1, while it was still unreviewed.
    prepared = client.post(
        f"{_BASE}/proof-work",
        json={"finding_slug": "VA-002", "route": "code", "objective": "Replay the oversized length."},
    )
    assert prepared.status_code == 201, prepared.text
    work_id = prepared.json()["id"]
    assert client.get(f"{_BASE}/proof-work/{work_id}").json()["current"] is True
    # VA-001: a confirmed verdict decided on generation 1.
    decision_receipt = _confirm_at_generation_one(client)
    confirmed = _finding(client)
    assert [receipt["id"] for receipt in confirmed["proof_receipts"]] == [decision_receipt]

    current = _advance(seeded, changed=("src/other.c",))
    assert client.get(f"{_BASE}/proof-work/{work_id}").json()["current"] is False

    # An earlier decision receipt reads generation 1's bytes: it cannot rebind.
    recycled = _rebind(client, decision_receipt)
    assert recycled.status_code == 409, recycled.text

    rebind_receipt = _active_receipt(client, current, "rebind-va-001")
    first = _rebind(client, rebind_receipt)
    assert first.status_code == 200, first.text
    other_receipt = _active_receipt(client, current, "rebind-va-002", slug="VA-002")
    assert _rebind(client, other_receipt, slug="VA-002").status_code == 200

    # The verdict still rests on its generation-1 decision receipt, and the
    # rebind's observation is not a decision receipt of any verification.
    rebound = _finding(client)
    assert rebound["verification_status"] == "confirmed"
    assert [receipt["id"] for receipt in rebound["proof_receipts"]] == [decision_receipt]
    assert rebound["reproduction_basis"] == confirmed["reproduction_basis"]
    def _audit_without_runs(record: dict) -> dict:
        # The rebind's own run is linked to the finding, which the linked-run
        # counts show; every verification record is unchanged.
        return {
            key: value for key, value in record["verification_audit"].items()
            if not key.startswith("linked_proof_run")
        }

    assert _audit_without_runs(rebound) == _audit_without_runs(confirmed)
    with db_module.get_connection() as connection:
        linked = connection.execute(
            "SELECT proof_receipt_id FROM assessment_finding_proof_receipts "
            "WHERE proof_receipt_id IN (?, ?)",
            (rebind_receipt, other_receipt),
        ).fetchall()
    assert linked == []

    # Proof work prepared on generation 1 stays stale: its binding names the
    # old generation, so it is never the current item and cannot be claimed.
    work = client.get(f"{_BASE}/proof-work/{work_id}").json()
    assert _finding(client, "VA-002")["code_snapshot_status"] == "current"
    assert work["current"] is False
    assert work["binding"]["source_binding"] == seeded["binding"]
    queue = client.get(f"{_BASE}/proof-work").json()
    assert next(item for item in queue["items"] if item["id"] == work_id)["queue_state"] == "stale"

    # A receipt rebinds once: after the next refresh the same observation is
    # refused before its (now superseded) generation is even compared.
    digest = _digest("manifest-3")
    with db_module.get_connection() as connection:
        _seal(
            connection, repo_id=int(current["binding"]["repo_id"]), generation=3,
            digest=digest, files={**current["files"], "src/other.c": _digest("other-v3")},
            file_ids=seeded["ids"],
        )
        connection.execute(
            "UPDATE code_repos SET active_generation = 3, source_manifest_digest = ? WHERE id = ?",
            (digest, current["binding"]["repo_id"]),
        )
    assert _finding(client)["code_snapshot_stale_reason"] == "cited_source_unchanged"
    again = _rebind(client, rebind_receipt)
    assert again.status_code == 409, again.text
    assert "already supports an earlier verification or rebind" in again.json()["detail"]


def test_report_readiness_names_the_stale_reason_and_clears_after_a_rebind(
    client, isolate_settings
) -> None:
    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client)
    _record_finding(seeded["binding"], client, "VA-002")
    _analysis_receipt(seeded, "VA-002", "src/helper.c")
    current = _advance(seeded, changed=("src/helper.c",))

    def snapshot_blockers() -> dict[str, dict]:
        response = client.get(f"{_BASE}/report-readiness")
        assert response.status_code == 200, response.text
        return {
            blocker["slug"]: blocker
            for blocker in response.json()["blockers"]
            if blocker["kind"] == "finding_code_snapshot"
        }

    blockers = snapshot_blockers()
    assert blockers["VA-001"]["stale_reason"] == "cited_source_unchanged"
    assert "vigil assess finding rebind VA-001" in blockers["VA-001"]["detail"]
    assert blockers["VA-002"]["stale_reason"] == "cited_source_changed"
    assert "finding rebind" not in blockers["VA-002"]["detail"]

    receipt_id = _active_receipt(client, current, "rebind-readiness")
    assert _rebind(client, receipt_id).status_code == 200

    assert set(snapshot_blockers()) == {"VA-002"}


def test_report_readiness_explains_its_stale_findings_in_one_batched_read(
    client, isolate_settings, monkeypatch
) -> None:
    from app.services.state_manager import finding_snapshots

    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client, "VA-001")
    _advance(seeded, changed=("src/other.c",))
    loads: list[int] = []
    original = finding_snapshots.StaleReasonReads.load.__func__

    def counting(cls, connection, engagement_id, records, repo_states):
        loads.append(len(records))
        return original(cls, connection, engagement_id, records, repo_states)

    monkeypatch.setattr(finding_snapshots.StaleReasonReads, "load", classmethod(counting))

    def readiness_loads() -> int:
        loads.clear()
        response = client.get(f"{_BASE}/report-readiness")
        assert response.status_code == 200, response.text
        stale = [
            blocker for blocker in response.json()["blockers"]
            if blocker["kind"] == "finding_code_snapshot"
        ]
        assert {blocker["stale_reason"] for blocker in stale} == {"cited_source_unchanged"}
        return len(loads)

    one = readiness_loads()
    for index in range(2, 6):
        with db_module.get_connection() as connection:
            connection.execute(
                """
                INSERT INTO assessment_findings (
                    engagement_id, slug, title, severity, status, verification_status,
                    canonical_location, provenance_json
                ) SELECT engagement_id, ?, title, severity, status, verification_status,
                         canonical_location, provenance_json
                  FROM assessment_findings WHERE slug = 'VA-001'
                """,
                (f"VA-{index:03d}",),
            )

    assert readiness_loads() == one


def test_the_stale_reason_labels_the_ui_renders_mirror_the_vocabulary() -> None:
    """`statusTones.ts` labels every stale reason the backend can return, and no other."""
    import re

    from app.services.state_manager import finding_snapshots

    tones = (
        Path(__file__).resolve().parents[2] / "frontend" / "src" / "components" / "ui"
        / "statusTones.ts"
    ).read_text(encoding="utf-8")
    block = re.search(r'"finding-source-stale-reason":\s*\{(.*?)\n\s*\},', tones, re.S)
    assert block is not None
    labelled = re.findall(r"^\s*([a-z_]+):\s*entry\(", block.group(1), re.M)
    assert sorted(labelled) == sorted(finding_snapshots.CODE_SNAPSHOT_STALE_REASONS)


def test_a_page_of_stale_findings_is_explained_in_a_fixed_number_of_reads(
    client, isolate_settings
) -> None:
    from app.services.state_manager import findings as findings_module

    seeded = _seed(client, isolate_settings)
    _record_finding(seeded["binding"], client, "VA-001")
    _analysis_receipt(seeded, "VA-001", "src/helper.c")
    _advance(seeded, changed=("src/other.c",))

    def list_reads() -> int:
        queries: list[str] = []
        with db_module.get_connection() as connection:
            connection.set_trace_callback(queries.append)
            try:
                rows = findings_module.list_finding_list_rows(_engagement_id())
            finally:
                connection.set_trace_callback(None)
        assert {row["code_snapshot_stale_reason"] for row in rows} == {"cited_source_unchanged"}
        return len(queries)

    one = list_reads()
    for index in range(2, 9):
        slug = f"VA-{index:03d}"
        with db_module.get_connection() as connection:
            connection.execute(
                """
                INSERT INTO assessment_findings (
                    engagement_id, slug, title, severity, status, verification_status,
                    canonical_location, provenance_json
                ) SELECT engagement_id, ?, title, severity, status, verification_status,
                         canonical_location, provenance_json
                  FROM assessment_findings WHERE slug = 'VA-001'
                """,
                (slug,),
            )
        _analysis_receipt(seeded, slug, "src/helper.c")

    assert list_reads() == one


def test_the_cli_contract_mirrors_the_stale_reason_vocabulary() -> None:
    from app.services.state_manager import finding_snapshots
    from assess.lib import contract_registry

    assert contract_registry.CODE_SNAPSHOT_STALE_REASONS == finding_snapshots.CODE_SNAPSHOT_STALE_REASONS
    assert set(finding_snapshots.CODE_SNAPSHOT_STALE_REASON_DETAILS) == set(
        finding_snapshots.CODE_SNAPSHOT_STALE_REASONS
    )
