"""Carrying byte-identical review across a source generation (`code-carry`).

A refresh that moves one file used to send every queue row, receipt and trigger
of the repository to history, so coverage on untouched files fell to zero.
Carry keeps the generation boundary: it writes NEW current-generation rows that
point back to the attempt they copy, and only when every structured identity
the review rests on (file bytes and path, every receipt anchor, every cited
callable, the indexer, the obligation set, structural edges for cross-file
families) is unchanged. Each refusal is one closed reason per file.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from app import db as db_module
from app.services import code_analysis
from tests.test_code_analysis_api import (
    _MANIFEST_FIELDS,
    _claim_file_for_analysis,
    _classify_file,
    _close_queue_item,
    _network_input_coverage,
    _owned,
    _record_fixture_source_receipt,
    _refresh_repo_files,
    _seed_repo,
    _source_hash,
    _verified_repo_payload,
)

INDEXER = "1" * 64
OTHER_INDEXER = "2" * 64
SUMMARY_KEYS = {
    "repo_id", "repo_name", "from_generation", "to_generation", "applied", "run_id",
    "boundary_changed", "indexer_changed", "index_unrecorded", "files", "review", "dependents", "leads",
    "threat_model", "findings", "stale_planning_artifacts", "variants_stale",
    "fuzz_stale", "sets",
}
SET_NAMES = {
    "unchanged", "changed", "metadata_only", "renamed", "new", "retired", "kept",
    "refused", "owed", "dependents", "findings",
}


def _base(key: str) -> str:
    return f"/engagements/{key}/assessment/code"


def _record(path: str, label: str, *, loc: int = 12) -> dict[str, object]:
    return {
        "file_path": path,
        "language": "python",
        "loc": loc,
        "file_hash": _source_hash(label),
        "header_snippet": "",
        "git_churn_score": 0,
        "has_past_cve_fix": False,
    }


def _manifest(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    return [{key: row[key] for key in _MANIFEST_FIELDS} for row in rows]


def _entry(manifest: list[dict[str, object]], path: str) -> dict[str, object]:
    return next(row for row in manifest if row["file_path"] == path)


def _engagement_root(key: str) -> Path:
    with db_module.get_connection() as connection:
        row = connection.execute(
            "SELECT engagement_root FROM engagements WHERE key = ?", (key,)
        ).fetchone()
    return Path(str(row["engagement_root"])).resolve()


def _publish_index(
    client,
    key: str,
    repo_id: int,
    *,
    callables: dict[str, list[tuple[str, int, int]]] | None = None,
    imports: dict[str, list[str]] | None = None,
    calls: dict[str, list[str]] | None = None,
    indexer: str = INDEXER,
    responses: list[dict] | None = None,
) -> Path:
    """Write a real structural index under the engagement and publish it.

    Every file gets one callable ``fn_<stem>`` over lines 1-2 unless
    ``callables`` names its own; ``imports``/``calls`` become the per-file
    artifact's `import_targets` and `call_sites`. ``responses`` collects the
    sync response.
    """
    base = _base(key)
    repo = client.get(f"{base}/repos/{repo_id}").json()
    generation = int(repo["active_generation"])
    digest = str(repo["source_manifest_digest"])
    with db_module.get_connection() as connection:
        current = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM code_files WHERE repo_id = ? AND retired_at IS NULL "
                "ORDER BY file_path",
                (repo_id,),
            ).fetchall()
        ]
    input_digest = code_analysis.structural_input_identity_digest(
        repo_id=repo_id,
        repo_generation=generation,
        source_manifest_digest_value=digest,
        files=current,
    )
    structural_root = _engagement_root(key) / "tools" / "analysis-state" / "structural-index"
    final = structural_root / str(repo_id) / str(generation) / "v7" / digest / indexer / input_digest
    (final / "files").mkdir(parents=True, exist_ok=True)
    bindings: dict[str, dict[str, str]] = {}
    updates: list[dict[str, object]] = []
    for position, row in enumerate(current):
        path = str(row["file_path"])
        artifact = {
            "file_path": path,
            "import_targets": [
                {"raw": target, "resolved": target} for target in (imports or {}).get(path, [])
            ],
            "call_sites": [
                {"caller": "<top-level>", "callee": callee, "line": 1}
                for callee in (calls or {}).get(path, [])
            ],
        }
        data = json.dumps(artifact, sort_keys=True).encode("utf-8")
        artifact_path = final / "files" / f"{position}.json"
        artifact_path.write_bytes(data)
        bindings[path] = {
            "index_path": str(artifact_path.relative_to(structural_root)),
            "index_sha256": hashlib.sha256(data).hexdigest(),
        }
        stem = Path(path).stem
        file_callables = (callables or {}).get(path, [(f"fn_{stem}", 1, 2)])
        updates.append({
            "file_id": row["id"],
            "source_sha256": row["file_hash"],
            "indexed_language": "python",
            "total_functions": len(file_callables),
            "total_entry_points": 0,
            "total_sinks": 0,
            "total_exports": 0,
            "structural_analysis_status": "complete",
            "structural_analysis_mode": "tree_sitter",
            "structural_degradation_reason": None,
            "structural_source_size": 1,
            "structural_bytes_scanned": 1,
            "structural_unavailable_dimensions": [],
            "structural_artifact_truncated": False,
            "structural_truncated_dimensions": [],
            "structural_signal_counts": {
                "entry_points": 0, "imports": 0, "security_sinks": 0, "security_sources": 0,
            },
            "callables": [
                {"name": name, "qualified_name": name, "start_line": start, "end_line": end}
                for name, start, end in file_callables
            ],
        })
    manifest_path = final / "manifest.json"
    manifest_path.write_text(json.dumps({
        "repo_id": repo_id,
        "repo_generation": generation,
        "source_manifest_digest": digest,
        "structural_input_digest": input_digest,
        "indexer_digest": indexer,
        "files": bindings,
    }), encoding="utf-8")
    response = client.post(
        f"{base}/files/bulk-structural-metadata",
        json={
            "repo_id": repo_id,
            "repo_generation": generation,
            "source_manifest_digest": digest,
            "structural_index_schema": code_analysis.STRUCTURAL_INDEX_SCHEMA,
            "structural_input_digest": input_digest,
            "structural_index_manifest_path": str(manifest_path),
            "degraded_files": 0,
            "degraded_file_paths": [],
            "artifact_truncated_files": 0,
            "artifact_truncated_file_paths": [],
            "analysis_status_counts": {
                "complete": len(updates), "degraded": 0, "unsupported": 0,
            },
            "updates": updates,
        },
    )
    assert response.status_code == 200, response.text
    if responses is not None:
        responses.append(response.json())
    return manifest_path


def _seed(client, isolate_settings, key: str, records: list[dict[str, object]]):
    """A verified repository with ``records`` admitted and indexed at generation G."""
    repo = _seed_repo(client, isolate_settings, key, repo_key=f"{key}-repo")
    repo_id = int(repo["id"])
    rows = _refresh_repo_files(client, key, repo_id, records)
    return repo_id, {str(row["file_path"]): row for row in rows}


def _review(
    client,
    key: str,
    file_row: dict[str, object],
    *,
    classification: str = "high",
    coverage: list[dict[str, object]] | None = None,
    chain_refs: list[dict[str, object]] | None = None,
    cross_file_triggers: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Classify, claim, record one receipt and close one file clean."""
    file_id = int(file_row["id"])
    _classify_file(
        client, key, file_id, classification, {"critical": 90, "high": 79}.get(classification, 40)
    )
    claim = _claim_file_for_analysis(
        client, key, file_id, agent_name=f"hunter-{file_id}", publish_callable_registry=False
    )
    if chain_refs is None and cross_file_triggers is None:
        _record_fixture_source_receipt(client, key, claim)
    else:
        payload = _owned(
            claim,
            queue_item_id=claim["id"],
            disposition="clean",
            evidence="Fixture reviewed the exact current source.",
        )
        if chain_refs is not None:
            payload["receipt_kind"] = "call_chain"
            payload["callable_refs"] = [*payload.get("callable_refs", []), *chain_refs]
        if cross_file_triggers is not None:
            payload["cross_file_triggers"] = cross_file_triggers
        recorded = client.post(f"{_base(key)}/analysis-results", json=payload)
        assert recorded.status_code == 201, recorded.text
    closed = _close_queue_item(
        client, key, claim,
        disposition="clean",
        notes="Reviewed at the original generation.",
        cwe_coverage=coverage if coverage is not None else _network_input_coverage(default_effort=80),
    )
    assert closed.status_code == 200, closed.text
    return claim


def _classify_low_with_slot_types(client, key: str, file_id: int) -> None:
    """A low file with the slot types `_classify_file` gives every higher tier."""
    response = client.post(
        f"{_base(key)}/files/bulk-classify",
        json={"classifications": [{
            "file_id": file_id, "classification": "low", "role": "helper",
            "slot_types": ["NETWORK-INPUT"], "analysis_priority": 10,
        }]},
    )
    assert response.status_code == 200, response.text


def _carry(client, key: str, repo_id: int, *, dry_run: bool, **body):
    return client.post(
        f"{_base(key)}/repos/{repo_id}/carry", json={"dry_run": dry_run, **body}
    )


def _page(client, key: str, repo_id: int, set_name: str, **params):
    query = "&".join(f"{name}={value}" for name, value in {"set": set_name, **params}.items())
    response = client.get(f"{_base(key)}/repos/{repo_id}/carry?{query}")
    assert response.status_code == 200, response.text
    return response.json()


def _refusals(summary: dict) -> dict[str, dict]:
    return {row["file_path"]: row for row in summary["sets"]["refused"]["rows"]}


def _coverage(client, key: str, repo_id: int) -> dict:
    response = client.get(f"{_base(key)}/coverage?repo_id={repo_id}")
    assert response.status_code == 200, response.text
    return response.json()


def test_an_unrelated_file_refresh_keeps_parser_coverage_through_an_explicit_carry(
    client, isolate_settings
):
    key = "2026-12-24-carry-unrelated"
    records = [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")]
    repo_id, files = _seed(client, isolate_settings, key, records)
    _publish_index(client, key, repo_id)
    claim = _review(client, key, files["src/parser.py"])
    previous_generation = int(claim["repo_generation"])

    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = (
        _source_hash("helpers-moved")
    )
    _refresh_repo_files(client, key, repo_id, moved)
    # Refresh alone carries nothing: the boundary holds until the verb runs.
    assert _coverage(client, key, repo_id)["by_classification"]["high"]["analyzed"] == 0

    unsynced = _carry(client, key, repo_id, dry_run=True)
    assert unsynced.status_code == 409, unsynced.text
    assert "code-index sync" in unsynced.json()["detail"]

    _publish_index(client, key, repo_id)
    preview = _carry(client, key, repo_id, dry_run=True)
    assert preview.status_code == 200, preview.text
    summary = preview.json()
    assert set(summary) == SUMMARY_KEYS
    assert set(summary["sets"]) == SET_NAMES
    assert summary["applied"] is False and summary["run_id"] is None
    assert summary["from_generation"] == previous_generation
    assert summary["to_generation"] == previous_generation + 1
    assert summary["files"] == {
        "admitted": 2, "previous_admitted": 2, "unchanged": 1, "changed": 1,
        "metadata_only": 0, "renamed": 0, "new": 0, "retired": 0,
    }
    assert summary["review"]["prior_terminal_attempts"] == 1
    assert summary["review"]["kept"] == 1
    assert summary["indexer_changed"] is False
    assert summary["boundary_changed"] is False
    for name, block in summary["sets"].items():
        assert set(block) == {"total", "rows", "rows_omitted", "full_list"}, name
        assert f"--list {name}" in block["full_list"]
    # A dry run makes nothing current.
    assert _coverage(client, key, repo_id)["by_classification"]["high"]["analyzed"] == 0

    applied = _carry(client, key, repo_id, dry_run=False, agent_id="operator")
    assert applied.status_code == 200, applied.text
    result = applied.json()
    assert result["applied"] is True and isinstance(result["run_id"], int)
    (kept,) = result["sets"]["kept"]["rows"]
    assert kept["file_path"] == "src/parser.py"
    assert kept["origin_queue_item_id"] == claim["id"]

    coverage = _coverage(client, key, repo_id)
    assert coverage["by_classification"]["high"]["analyzed"] == 1
    assert coverage["by_classification"]["high"]["analyzed_carried"] == 1
    assert coverage["analyzed_carried"] == 1
    assert coverage["gate"]["passed"] is True, coverage["gate"]["reasons"]
    detail = client.get(f"{_base(key)}/coverage?repo_id={repo_id}&detail=cwe").json()
    parser_detail = next(row for row in detail["files"] if row["file_path"] == "src/parser.py")
    assert parser_detail["carried_from_generation"] == previous_generation
    assert parser_detail["analysis_effort"]["current_receipt_rows"] == 1
    listed = client.get(f"{_base(key)}/files?repo_id={repo_id}").json()["items"]
    assert {row["file_path"]: row["carried_from_generation"] for row in listed} == {
        "src/parser.py": previous_generation, "src/helpers.py": None,
    }
    with db_module.get_connection() as connection:
        carried = connection.execute(
            "SELECT * FROM code_analysis_queue WHERE id = ?",
            (kept["carried_queue_item_id"],),
        ).fetchone()
        carried_receipt = connection.execute(
            "SELECT * FROM code_analysis_results WHERE queue_item_id = ?",
            (kept["carried_queue_item_id"],),
        ).fetchone()
        original = connection.execute(
            "SELECT source_supersession_reason, repo_generation FROM code_analysis_queue "
            "WHERE id = ?",
            (claim["id"],),
        ).fetchone()
    assert carried["inserted_by"] == "generation-carry"
    assert carried["carried_from_queue_item_id"] == claim["id"]
    assert carried["carried_from_generation"] == previous_generation
    assert carried["repo_generation"] == previous_generation + 1
    assert carried_receipt["carried_from_result_id"] is not None
    assert json.loads(carried_receipt["callable_refs_json"])[0]["callable_key"]
    # Nothing old is rewritten.
    assert tuple(original) == ("source_generation_replaced", previous_generation)
    parser_id = files["src/parser.py"]["id"]
    current = client.get(f"{_base(key)}/analysis-results?file_id={parser_id}").json()
    assert [row["carried_from_result_id"] for row in current] == [
        carried_receipt["carried_from_result_id"]
    ]
    history = client.get(
        f"{_base(key)}/analysis-results?file_id={parser_id}&include_superseded=true"
    ).json()
    assert carried_receipt["carried_from_result_id"] in {row["id"] for row in history}


def test_a_dry_run_names_the_carry_candidates_without_claiming_currency(
    client, isolate_settings
):
    """The preview is a read: kept rows carry their origin and nothing is current."""
    key = "2026-12-24-carry-dry-run"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    parser_claim = _review(client, key, files["src/parser.py"])
    _review(client, key, files["src/helpers.py"])
    previous_generation = int(parser_claim["repo_generation"])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-dry-run")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)

    kept = _page(client, key, repo_id, "kept")
    assert kept["applied"] is False and kept["run_id"] is None
    assert (kept["from_generation"], kept["to_generation"]) == (
        previous_generation, previous_generation + 1,
    )
    (row,) = kept["rows"]
    assert row["file_path"] == "src/parser.py"
    assert row["origin_queue_item_id"] == parser_claim["id"]
    assert row["carried_queue_item_id"] is None
    assert row["disposition"] == "clean"
    refused = _page(client, key, repo_id, "refused")["rows"]
    assert [(item["file_path"], item["reason"]) for item in refused] == [
        ("src/helpers.py", "content_changed")
    ]
    assert _coverage(client, key, repo_id)["by_classification"]["high"]["analyzed"] == 0

    unknown = client.get(f"{_base(key)}/repos/{repo_id}/carry?set=kept&from_generation=99")
    assert unknown.status_code == 400, unknown.text
    assert str(previous_generation) in unknown.json()["detail"]
    active = client.get(
        f"{_base(key)}/repos/{repo_id}/carry?set=kept&from_generation={previous_generation + 1}"
    )
    assert active.status_code == 400

    # A file reviewed against the current bytes is no longer a candidate.
    current = _claim_file_for_analysis(
        client, key, int(files["src/parser.py"]["id"]), agent_name="hunter-current",
        publish_callable_registry=False,
    )
    _record_fixture_source_receipt(client, key, current)
    assert _close_queue_item(
        client, key, current, disposition="clean", notes="Reviewed the current bytes.",
        cwe_coverage=_network_input_coverage(default_effort=80),
    ).status_code == 200
    assert _page(client, key, repo_id, "kept")["rows"] == []
    reopened = _page(client, key, repo_id, "refused", reason="reopened")["rows"]
    assert [item["detail"]["current_queue_item_id"] for item in reopened] == [current["id"]]


def test_carry_apply_is_idempotent_and_the_run_is_recorded(client, isolate_settings):
    key = "2026-12-24-carry-idempotent"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/parser.py"])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-idempotent")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)

    first = _carry(client, key, repo_id, dry_run=False)
    second = _carry(client, key, repo_id, dry_run=False)
    assert first.status_code == 200 and second.status_code == 200, second.text
    assert second.json()["run_id"] == first.json()["run_id"]
    assert second.json()["review"] == first.json()["review"]
    with db_module.get_connection() as connection:
        runs = connection.execute(
            "SELECT * FROM code_generation_carry_runs WHERE repo_id = ?", (repo_id,)
        ).fetchall()
        items = connection.execute(
            "SELECT outcome, reason FROM code_generation_carry_items WHERE carry_run_id = ?",
            (first.json()["run_id"],),
        ).fetchall()
        carried_rows = connection.execute(
            "SELECT COUNT(*) FROM code_analysis_queue WHERE inserted_by = 'generation-carry'"
        ).fetchone()[0]
    assert len(runs) == 1
    assert runs[0]["recorded_by"]
    assert [tuple(row) for row in items] == [("carried", "")]
    assert carried_rows == 1
    # The recorded run is still readable as pages.
    assert _page(client, key, repo_id, "kept")["total"] == 1


def test_a_call_chain_receipt_with_one_changed_anchor_does_not_carry(client, isolate_settings):
    key = "2026-12-24-carry-chain-anchor"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    helper = files["src/helpers.py"]
    _review(
        client, key, files["src/parser.py"],
        chain_refs=[{
            "file_id": helper["id"], "name": "fn_helpers", "qualified_name": "fn_helpers",
            "start_line": 1, "end_line": 2,
        }],
    )
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-chain-moved")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)

    summary = _carry(client, key, repo_id, dry_run=False).json()
    refused = _refusals(summary)["src/parser.py"]
    assert refused["reason"] == "anchor_changed"
    assert refused["detail"]["anchor_file_id"] == helper["id"]
    assert refused["detail"]["anchor_change"] == "changed"
    assert summary["review"]["kept"] == 0
    assert summary["review"]["refused"]["by_reason"] == {"anchor_changed": 1}
    assert _coverage(client, key, repo_id)["by_classification"]["high"]["analyzed"] == 0


def test_every_refusal_reason_is_one_closed_value_per_file(client, isolate_settings):
    key = "2026-12-24-carry-refusals"
    names = ["changed", "renamed", "retired", "reopened", "pending", "callables", "kept"]
    repo_id, files = _seed(
        client, isolate_settings, key, [_record(f"src/{name}.py", name) for name in names]
    )
    _publish_index(client, key, repo_id)
    claims = {name: _review(client, key, files[f"src/{name}.py"]) for name in names if name != "pending"}
    _classify_file(client, key, int(files["src/pending.py"]["id"]), "high", 79)
    queued = client.post(
        f"{_base(key)}/analysis-queue",
        json={"items": [{"file_id": files["src/pending.py"]["id"], "priority": 79}]},
    )
    assert queued.status_code == 201, queued.text

    manifest = []
    for row in _manifest(list(files.values())):
        if row["file_path"] == "src/changed.py":
            row["file_hash"] = _source_hash("changed-moved")
        if row["file_path"] == "src/renamed.py":
            row["file_path"] = "src/renamed_now.py"
        if row["file_path"] == "src/retired.py":
            continue
        manifest.append(row)
    _refresh_repo_files(client, key, repo_id, manifest)
    _publish_index(
        client, key, repo_id, callables={"src/callables.py": [("fn_callables_moved", 3, 4)]}
    )
    reopened = client.post(
        f"{_base(key)}/analysis-queue",
        json={"items": [{"file_id": files["src/reopened.py"]["id"], "priority": 79}]},
    )
    assert reopened.status_code == 201, reopened.text

    summary = _carry(client, key, repo_id, dry_run=True).json()
    refused = {path: row["reason"] for path, row in _refusals(summary).items()}
    assert refused == {
        "src/changed.py": "content_changed",
        "src/renamed_now.py": "renamed",
        "src/retired.py": "retired",
        "src/reopened.py": "reopened",
        "src/pending.py": "not_terminal",
        "src/callables.py": "callable_changed",
    }
    callable_detail = _refusals(summary)["src/callables.py"]["detail"]
    assert callable_detail["qualified_name"] == "fn_callables"
    assert [row["file_path"] for row in summary["sets"]["kept"]["rows"]] == ["src/kept.py"]
    assert summary["files"]["renamed"] == 1
    renamed_row = summary["sets"]["renamed"]["rows"][0]
    assert (renamed_row["from_path"], renamed_row["to_path"]) == (
        "src/renamed.py", "src/renamed_now.py",
    )
    by_reason = _page(client, key, repo_id, "refused", reason="renamed")
    assert [row["file_path"] for row in by_reason["rows"]] == ["src/renamed_now.py"]
    assert by_reason["total"] == 1
    owed = {row["file_path"] for row in _page(client, key, repo_id, "owed")["rows"]}
    assert owed == {
        "src/changed.py", "src/renamed_now.py", "src/reopened.py", "src/pending.py",
        "src/callables.py",
    }
    assert claims["kept"]["id"] == summary["sets"]["kept"]["rows"][0]["origin_queue_item_id"]


def test_a_carry_across_a_skipped_generation_refuses_files_reopened_in_between(
    client, isolate_settings
):
    """Carrying from an older generation judges what happened to a file since it.

    An attempt opened for the file in an intermediate generation means the
    review was reopened after the one being carried; a file untouched since
    carries across both refreshes.
    """
    key = "2026-12-24-carry-skipped-generation"
    names = ["parser", "reopened", "store"]
    repo_id, files = _seed(
        client, isolate_settings, key, [_record(f"src/{name}.py", name) for name in names]
    )
    _publish_index(client, key, repo_id)
    claims = {name: _review(client, key, files[f"src/{name}.py"]) for name in names}
    origin_generation = int(claims["parser"]["repo_generation"])

    first = _manifest(list(files.values()))
    _entry(first, "src/store.py")["file_hash"] = _source_hash("store-first")
    _refresh_repo_files(client, key, repo_id, first)
    _publish_index(client, key, repo_id)
    queued = client.post(
        f"{_base(key)}/analysis-queue",
        json={"items": [{"file_id": files["src/reopened.py"]["id"], "priority": 79}]},
    )
    assert queued.status_code == 201, queued.text

    second = _manifest(list(files.values()))
    _entry(second, "src/store.py")["file_hash"] = _source_hash("store-second")
    _refresh_repo_files(client, key, repo_id, second)
    _publish_index(client, key, repo_id)

    summary = _carry(
        client, key, repo_id, dry_run=True, from_generation=origin_generation
    ).json()
    assert (summary["from_generation"], summary["to_generation"]) == (
        origin_generation, origin_generation + 2,
    )
    assert [row["file_path"] for row in summary["sets"]["kept"]["rows"]] == ["src/parser.py"]
    refusals = _refusals(summary)
    assert refusals["src/store.py"]["reason"] == "content_changed"
    assert refusals["src/reopened.py"]["reason"] == "reopened"
    assert refusals["src/reopened.py"]["detail"]["cause"] == "intermediate_generation_attempt"
    assert refusals["src/reopened.py"]["detail"]["repo_generation"] == origin_generation + 1


def test_an_indexer_change_carries_nothing(client, isolate_settings):
    key = "2026-12-24-carry-indexer"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/parser.py"])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-indexer")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id, indexer=OTHER_INDEXER)

    summary = _carry(client, key, repo_id, dry_run=True).json()
    assert summary["indexer_changed"] is True
    assert {row["reason"] for row in summary["sets"]["refused"]["rows"]} == {"indexer_changed"}
    assert summary["review"]["kept"] == 0


def test_an_admission_change_refuses_only_the_files_whose_admission_moved(
    client, isolate_settings
):
    key = "2026-12-24-carry-admission"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("vendor/lib.py", "vendor")],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/parser.py"])
    _review(client, key, files["vendor/lib.py"])
    base = _base(key)
    repo = client.get(f"{base}/repos/{repo_id}").json()
    kept = _manifest([files["src/parser.py"]])
    started = client.post(
        f"{base}/repos/refresh/start",
        json=_verified_repo_payload(
            client, key, str(repo["repo_key"]), kept,
            source_origin_path=str(repo["source_origin_path"]),
            repo_name=str(repo["name"]),
            excluded_entries=[{"path": "vendor", "kind": "directory", "reason": "vendored"}],
        ),
    )
    assert started.status_code == 201, started.text
    token = started.json()["refresh_token"]
    assert client.post(
        f"{base}/repos/{repo_id}/refresh/files", json={"refresh_token": token, "files": kept}
    ).status_code == 200
    assert client.post(
        f"{base}/repos/{repo_id}/refresh/commit",
        json={"refresh_token": token, "manifest_complete": True},
    ).status_code == 200
    _publish_index(client, key, repo_id)

    summary = _carry(client, key, repo_id, dry_run=True).json()
    assert summary["boundary_changed"] is True
    assert _refusals(summary)["vendor/lib.py"]["reason"] == "admission_changed"
    assert [row["file_path"] for row in summary["sets"]["kept"]["rows"]] == ["src/parser.py"]


def test_obligations_that_grew_since_the_review_refuse_carry(client, isolate_settings):
    key = "2026-12-24-carry-obligations"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    parser = files["src/parser.py"]
    _review(client, key, parser)
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-obligations")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    tagged = client.post(
        f"{_base(key)}/files/bulk-classify",
        json={"classifications": [{
            "file_id": parser["id"], "classification": "high", "role": "parser",
            "slot_types": ["NETWORK-INPUT"], "context_tags": ["authentication"],
            "analysis_priority": 79,
        }]},
    )
    assert tagged.status_code == 200, tagged.text

    refused = _refusals(_carry(client, key, repo_id, dry_run=True).json())["src/parser.py"]
    assert refused["reason"] == "obligations_grew"
    assert refused["detail"]["families"]


def test_a_cross_file_family_with_an_edge_into_a_changed_file_is_a_dependency_refusal(
    client, isolate_settings
):
    key = "2026-12-24-carry-dependency"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [
            _record("src/views.py", "views"),
            _record("src/config.py", "config"),
            _record("src/models.py", "models"),
        ],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/views.py"])
    _review(
        client, key, files["src/config.py"], classification="medium",
        coverage=[{"family": "error-handling", "effort": 60}],
    )
    moved = _manifest(list(files.values()))
    _entry(moved, "src/models.py")["file_hash"] = (
        _source_hash("models-moved")
    )
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(
        client, key, repo_id,
        imports={"src/views.py": ["src/models.py"]},
        calls={"src/config.py": ["fn_models"]},
    )

    summary = _carry(client, key, repo_id, dry_run=True).json()
    refused = _refusals(summary)["src/views.py"]
    assert refused["reason"] == "dependency_changed"
    assert refused["detail"]["target_file_path"] == "src/models.py"
    assert refused["detail"]["edge"] == "import"
    # A file-local family with the same kind of edge carries and is a pointer.
    assert [row["file_path"] for row in summary["sets"]["kept"]["rows"]] == ["src/config.py"]
    assert summary["dependents"] == {"total": 1}
    (dependent,) = summary["sets"]["dependents"]["rows"]
    assert dependent["file_path"] == "src/config.py"
    assert dependent["targets"][0]["file_path"] == "src/models.py"


def test_carry_and_refresh_are_refused_while_a_lease_is_processing(client, isolate_settings):
    key = "2026-12-24-carry-leases"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/parser.py"])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-leases")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    helper = files["src/helpers.py"]
    _classify_file(client, key, int(helper["id"]), "high", 79)
    held = _claim_file_for_analysis(
        client, key, int(helper["id"]), agent_name="busy-hunter", publish_callable_registry=False
    )

    refused = _carry(client, key, repo_id, dry_run=False)
    assert refused.status_code == 409, refused.text
    detail = refused.json()["detail"]
    assert "busy-hunter" in detail and "code-dispatch list" in detail
    assert _carry(client, key, repo_id, dry_run=True).status_code == 200

    base = _base(key)
    repo = client.get(f"{base}/repos/{repo_id}").json()
    next_manifest = _manifest(
        client.get(f"{base}/files?repo_id={repo_id}&include_header_snippet=true").json()["items"]
    )
    _entry(next_manifest, "src/parser.py")["file_hash"] = _source_hash("parser-during-lease")
    preview = client.post(
        f"{base}/repos/refresh/preview",
        json={"repo_key": repo["repo_key"], "files": next_manifest},
    )
    assert preview.status_code == 200, preview.text
    assert preview.json()["open_leases"]["total"] == 1
    assert preview.json()["open_leases"]["rows"][0]["agent_name"] == "busy-hunter"
    started = client.post(
        f"{base}/repos/refresh/start",
        json=_verified_repo_payload(
            client, key, str(repo["repo_key"]), next_manifest,
            source_origin_path=str(repo["source_origin_path"]), repo_name=str(repo["name"]),
        ),
    )
    token = started.json()["refresh_token"]
    assert client.post(
        f"{base}/repos/{repo_id}/refresh/files",
        json={"refresh_token": token, "files": next_manifest},
    ).status_code == 200
    commit = client.post(
        f"{base}/repos/{repo_id}/refresh/commit",
        json={"refresh_token": token, "manifest_complete": True},
    )
    assert commit.status_code == 409, commit.text
    assert "busy-hunter" in commit.json()["detail"]
    assert held["status"] == "processing"


def test_a_churn_only_change_updates_metadata_without_reopening_review(client, isolate_settings):
    key = "2026-12-24-carry-churn"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    claim = _review(client, key, files["src/parser.py"])
    base = _base(key)
    repo = client.get(f"{base}/repos/{repo_id}").json()
    churned = _manifest(list(files.values()))
    _entry(churned, "src/parser.py")["git_churn_score"] = 42
    _entry(churned, "src/parser.py")["has_past_cve_fix"] = True
    preview = client.post(
        f"{base}/repos/refresh/preview", json={"repo_key": repo["repo_key"], "files": churned}
    ).json()
    assert preview["changed"] == []
    assert preview["metadata_only"] == ["src/parser.py"]
    assert preview["unchanged"] == ["src/helpers.py"]

    started = client.post(
        f"{base}/repos/refresh/start",
        json=_verified_repo_payload(
            client, key, str(repo["repo_key"]), churned,
            source_origin_path=str(repo["source_origin_path"]), repo_name=str(repo["name"]),
        ),
    )
    token = started.json()["refresh_token"]
    client.post(f"{base}/repos/{repo_id}/refresh/files", json={"refresh_token": token, "files": churned})
    receipt = client.post(
        f"{base}/repos/{repo_id}/refresh/commit",
        json={"refresh_token": token, "manifest_complete": True},
    ).json()
    assert receipt["changed"] == 0
    assert receipt["metadata_only"] == 1
    assert receipt["generation_changed"] is False
    parser = client.get(f"{base}/files/{files['src/parser.py']['id']}").json()
    assert parser["classification"] == "high"
    assert parser["git_churn_score"] == 42
    assert bool(parser["has_past_cve_fix"]) is True
    coverage = _coverage(client, key, repo_id)
    assert coverage["by_classification"]["high"]["analyzed"] == 1
    with db_module.get_connection() as connection:
        attempts = connection.execute(
            "SELECT id, disposition FROM code_analysis_queue WHERE file_id = ? ORDER BY id",
            (parser["id"],),
        ).fetchall()
    assert [tuple(row) for row in attempts] == [(claim["id"], "clean")]


def test_a_renamed_file_never_carries_and_its_lead_binding_follows_the_new_path(
    client, isolate_settings
):
    key = "2026-12-24-carry-rename"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/helpers.py"])
    note = client.post(
        f"/engagements/{key}/intel/notes", json={"title": "Acme helper prior art", "lead_status": "open"}
    ).json()
    bound = client.post(
        f"{_base(key)}/lead-bindings",
        json={
            "note_id": note["id"], "repo_id": repo_id, "file_path": "src/helpers.py",
            "line_start": 1, "line_end": 2, "rationale": "prior advisory",
        },
    )
    assert bound.status_code == 201, bound.text
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_path"] = "src/util.py"
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)

    bindings = client.get(f"{_base(key)}/lead-bindings?repo_id={repo_id}").json()["items"]
    assert [row["file_path"] for row in bindings] == ["src/util.py"]
    summary = _carry(client, key, repo_id, dry_run=True).json()
    assert _refusals(summary)["src/util.py"]["reason"] == "renamed"
    assert summary["leads"] == {"carried": 1, "stale": 0}


def test_depth_floor_triggers_carry_and_cross_file_triggers_follow_their_endpoints(
    client, isolate_settings
):
    key = "2026-12-24-carry-triggers"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [
            _record("src/parser.py", "parser"),
            _record("src/helpers.py", "helpers"),
            _record("src/store.py", "store"),
        ],
    )
    _publish_index(client, key, repo_id)
    # A high closeout below its floor raises a depth_floor trigger on itself.
    _review(client, key, files["src/parser.py"], coverage=_network_input_coverage(default_effort=10))
    # A hypothesis about a file that will change is re-raised against its new bytes.
    _review(
        client, key, files["src/helpers.py"],
        cross_file_triggers=[{
            "file_path": "src/store.py", "reason": "helper writes raw SQL through store",
            "vuln_class": "web-app-injection",
        }],
    )
    moved = _manifest(list(files.values()))
    _entry(moved, "src/store.py")["file_hash"] = (
        _source_hash("store-moved")
    )
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    summary = _carry(client, key, repo_id, dry_run=False).json()
    assert [row["file_path"] for row in summary["sets"]["kept"]["rows"]] == ["src/parser.py"]
    # A trigger endpoint is an anchor of the review that raised it.
    helper_refusal = _refusals(summary)["src/helpers.py"]
    assert helper_refusal["reason"] == "anchor_changed"
    assert helper_refusal["detail"]["anchor_file_id"] == files["src/store.py"]["id"]

    triggers = client.get(f"{_base(key)}/triggers?status=all").json()["items"]
    depth_floor = [row for row in triggers if row["origin"] == "depth_floor"]
    assert depth_floor and all(row["status"] == "pending" for row in depth_floor)
    assert all(row["carried_from_trigger_id"] for row in depth_floor)
    (cross_file,) = [row for row in triggers if row["origin"] == "cross_file"]
    assert cross_file["status"] == "pending"
    assert cross_file["target_file_path"] == "src/store.py"
    assert cross_file["carried_from_trigger_id"] is not None


def test_the_threat_model_carries_only_when_no_critical_file_moved(client, isolate_settings):
    key = "2026-12-24-carry-threat-model"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/auth.py", "auth")],
    )
    base = _base(key)
    _classify_file(client, key, int(files["src/auth.py"]["id"]), "critical", 100)
    repo = client.get(f"{base}/repos/{repo_id}").json()
    previous_generation = int(repo["active_generation"])
    model = {"assets": ["Acme ledger"], "trust_boundaries": ["anonymous HTTP"]}
    assert client.post(f"{base}/threat-model", json={
        "repo_id": repo_id, "repo_generation": previous_generation,
        "source_manifest_digest": repo["source_manifest_digest"], "threat_model": model,
    }).status_code == 200

    moved = _manifest(list(files.values()))
    _entry(moved, "src/parser.py")["file_hash"] = (
        _source_hash("parser-tm")
    )
    _refresh_repo_files(client, key, repo_id, moved)
    # The changed file is classified again before the model can carry.
    _classify_file(client, key, int(files["src/parser.py"]["id"]), "low", 10)
    current = client.get(f"{base}/repos/{repo_id}").json()
    carried = client.post(f"{base}/threat-model", json={
        "repo_id": repo_id, "repo_generation": current["active_generation"],
        "source_manifest_digest": current["source_manifest_digest"],
        "carried_from_generation": previous_generation,
    })
    assert carried.status_code == 200, carried.text
    state = client.get(f"{base}/threat-model/{repo_id}").json()
    assert state["current"] is True
    assert state["carried_from_generation"] == previous_generation
    assert state["threat_model"] == model

    # A change to a critical file refuses the carry and names it.
    repo = client.get(f"{base}/repos/{repo_id}").json()
    moved = _manifest(client.get(f"{base}/files?repo_id={repo_id}&include_header_snippet=true").json()["items"])
    _entry(moved, "src/auth.py")["file_hash"] = (
        _source_hash("auth-tm")
    )
    _refresh_repo_files(client, key, repo_id, moved)
    current = client.get(f"{base}/repos/{repo_id}").json()
    refused = client.post(f"{base}/threat-model", json={
        "repo_id": repo_id, "repo_generation": current["active_generation"],
        "source_manifest_digest": current["source_manifest_digest"],
        "carried_from_generation": int(repo["active_generation"]),
    })
    assert refused.status_code == 409, refused.text
    assert "src/auth.py" in refused.json()["detail"]
    assert "code-architect" in refused.json()["detail"]


def test_an_accounted_skip_carries_like_a_done_review_and_still_owes_its_obligations(
    client, isolate_settings
):
    """An accounted skip is terminal and its bytes are identical, so it carries.

    D3e still applies: a skip closes out no family, so a skipped file the
    refresh's classification raised to a closeout tier is refused
    `obligations_grew` and owes a normal attempt.
    """
    key = "2026-12-24-carry-skip"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [
            _record("src/generated.py", "generated"),
            _record("src/handler.py", "handler"),
            _record("src/helpers.py", "helpers"),
        ],
    )
    _publish_index(client, key, repo_id)
    claims = {}
    for path in ("src/generated.py", "src/handler.py"):
        file_id = int(files[path]["id"])
        # The slot types the later tier keeps, so only the tier moves.
        _classify_low_with_slot_types(client, key, file_id)
        claims[path] = _claim_file_for_analysis(
            client, key, file_id, agent_name=f"skipper-{file_id}",
            publish_callable_registry=False,
        )
        skipped = _close_queue_item(
            client, key, claims[path], disposition="skipped", skip_reason="generated-code",
        )
        assert skipped.status_code == 200, skipped.text
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-skip")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    _classify_file(client, key, int(files["src/handler.py"]["id"]), "high", 79)

    summary = _carry(client, key, repo_id, dry_run=False).json()
    (kept,) = summary["sets"]["kept"]["rows"]
    assert kept["file_path"] == "src/generated.py"
    assert kept["disposition"] == "skipped"
    assert kept["origin_queue_item_id"] == claims["src/generated.py"]["id"]
    handler = _refusals(summary)["src/handler.py"]
    assert handler["reason"] == "obligations_grew"
    assert handler["detail"]["families"]
    with db_module.get_connection() as connection:
        carried = connection.execute(
            "SELECT status, disposition, skip_reason, carried_from_generation "
            "FROM code_analysis_queue WHERE id = ?",
            (kept["carried_queue_item_id"],),
        ).fetchone()
    assert tuple(carried) == (
        "done", "skipped", "generated-code", int(claims["src/generated.py"]["repo_generation"]),
    )
    owed = {row["file_path"] for row in _page(client, key, repo_id, "owed")["rows"]}
    assert "src/generated.py" not in owed
    assert "src/handler.py" in owed


def test_the_findings_set_explains_each_stale_finding_and_filters_by_stale_reason(
    client, isolate_settings, monkeypatch
):
    """The summary's findings block and set come from the stale-reason owner."""
    from app.services import code_generation_carry
    from tests import test_finding_code_snapshot_rebind as rebind

    seeded = rebind._seed(client, isolate_settings)
    binding = seeded["binding"]
    rebind._record_finding(binding, client, "VA-001")
    rebind._record_finding(binding, client, "VA-002", severity="high")
    rebind._analysis_receipt(seeded, "VA-002", "src/helper.c")
    rebind._advance(seeded, changed=("src/helper.c",))
    repo_id = int(binding["repo_id"])
    base = f"/engagements/{rebind._ENGAGEMENT_KEY}/assessment/code/repos/{repo_id}/carry"

    listed = client.get(f"{base}?set=findings")
    assert listed.status_code == 200, listed.text
    assert listed.json()["total"] == 2
    assert {row["slug"]: row["reason"] for row in listed.json()["rows"]} == {
        "VA-001": "cited_source_unchanged", "VA-002": "cited_source_changed",
    }
    changed = client.get(f"{base}?set=findings&reason=cited_source_changed").json()
    assert changed["total"] == 1 and changed["reason"] == "cited_source_changed"
    assert [row["slug"] for row in changed["rows"]] == ["VA-002"]
    paged = client.get(f"{base}?set=findings&limit=1&offset=1").json()
    assert paged["total"] == 2 and paged["has_more"] is False
    assert [row["slug"] for row in paged["rows"]] == ["VA-002"]

    stale_on_refused = client.get(f"{base}?set=refused&reason=cited_source_changed")
    assert stale_on_refused.status_code == 400, stale_on_refused.text
    assert "content_changed" in stale_on_refused.json()["detail"]
    refusal_on_findings = client.get(f"{base}?set=findings&reason=renamed")
    assert refusal_on_findings.status_code == 400, refusal_on_findings.text
    assert "cited_source_unchanged" in refusal_on_findings.json()["detail"]
    on_other_set = client.get(f"{base}?set=kept&reason=renamed")
    assert on_other_set.status_code == 400, on_other_set.text

    # The summary needs a synced index; this fixture seals generations directly.
    monkeypatch.setattr(code_generation_carry, "_require_synced_index", lambda *_args: None)
    summary = client.post(base, json={"dry_run": True})
    assert summary.status_code == 200, summary.text
    findings = summary.json()["findings"]
    assert findings["stale_total"] == 2
    assert findings["by_reason"] == {
        "cited_source_unchanged": 1, "cited_source_changed": 1,
        "cited_file_removed": 0, "binding_invalid": 0,
    }
    block = summary.json()["sets"]["findings"]
    assert block["total"] == 2 and block["rows_omitted"] == 0
    assert {row["reason"] for row in block["rows"]} == {
        "cited_source_unchanged", "cited_source_changed",
    }
    assert "--list findings" in block["full_list"]


def test_a_structural_sync_names_the_carry_prospect_of_the_replaced_generation(
    client, isolate_settings
):
    """`code-index sync` reads from its own response whether code-carry has work."""
    key = "2026-12-24-carry-prospect"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    first: list[dict] = []
    _publish_index(client, key, repo_id, responses=first)
    # Nothing was reviewed before this generation, so carry has nothing to judge.
    assert (first[0]["carry_prospect"] or {}).get("prior_terminal_attempts", 0) == 0
    claim = _review(client, key, files["src/parser.py"])
    origin = int(claim["repo_generation"])
    _classify_file(client, key, int(files["src/helpers.py"]["id"]), "high", 79)
    pending = client.post(
        f"{_base(key)}/analysis-queue",
        json={"items": [{"file_id": files["src/helpers.py"]["id"], "priority": 79}]},
    )
    assert pending.status_code == 201, pending.text
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-prospect")
    _refresh_repo_files(client, key, repo_id, moved)

    synced: list[dict] = []
    _publish_index(client, key, repo_id, responses=synced)
    assert synced[0]["carry_prospect"] == {
        "from_generation": origin,
        "to_generation": origin + 1,
        "prior_terminal_attempts": 1,
        "applied": False,
        "run_id": None,
    }
    run_id = _carry(client, key, repo_id, dry_run=False).json()["run_id"]
    again: list[dict] = []
    _publish_index(client, key, repo_id, responses=again)
    assert again[0]["carry_prospect"]["applied"] is True
    assert again[0]["carry_prospect"]["run_id"] == run_id


def test_the_cli_mirrors_the_carry_vocabularies() -> None:
    from app.services import code_generation_carry
    from assess.lib import contract_registry

    assert contract_registry.CARRY_SETS == code_generation_carry.CARRY_SETS
    assert contract_registry.CARRY_REFUSAL_REASONS == code_generation_carry.CARRY_REFUSAL_REASONS
    assert contract_registry.MAX_CARRY_PAGE == code_generation_carry.MAX_CARRY_PAGE
    assert contract_registry.OWED_REASONS == code_generation_carry.OWED_REASONS
    assert (
        contract_registry.THREAT_MODEL_CARRY_REFUSAL_REASONS
        == code_generation_carry.THREAT_MODEL_CARRY_REFUSAL_REASONS
    )
    assert (
        contract_registry.INDEX_UNRECORDED_CAUSES == code_generation_carry.INDEX_UNRECORDED_CAUSES
    )


def test_the_cli_explains_every_carry_verdict_the_backend_can_send() -> None:
    from app.services import code_generation_carry
    from assess.commands import code_carry

    assert set(code_carry._THREAT_REFUSAL_MEANINGS) == set(
        code_generation_carry.THREAT_MODEL_CARRY_REFUSAL_REASONS
    )
    assert set(code_carry._INDEX_UNRECORDED_TEXT) == set(
        code_generation_carry.INDEX_UNRECORDED_CAUSES
    )
    assert (
        code_carry.OWED_NO_ACCOUNTED_ATTEMPT,
        code_carry.OWED_FINDING_NOT_CURRENT,
        code_carry.OWED_REANALYSIS_REQUIRED,
    ) == code_generation_carry.OWED_REASONS
    assert code_carry.CARRY_REASONS_BY_SET == code_generation_carry.CARRY_REASONS_BY_SET


class _AppClient:
    """`AssessmentClient` served by the app, for the CLI verbs run below."""

    def __init__(self, client, key: str) -> None:
        self._client = client
        self._base = f"/engagements/{key}/assessment/"

    def __call__(self, *_args, **_kwargs) -> "_AppClient":
        return self

    def __enter__(self) -> "_AppClient":
        return self

    def __exit__(self, *_exc) -> bool:
        return False

    def get(self, endpoint: str):
        response = self._client.get(self._base + endpoint)
        assert response.status_code == 200, response.text
        return response.json()

    def post(self, endpoint: str, payload: dict, **_options):
        response = self._client.post(self._base + endpoint, json=payload)
        assert response.status_code in (200, 201), response.text
        return response.json()


def test_the_owed_queue_survives_a_classification_after_the_apply(
    client, isolate_settings, tmp_path, monkeypatch
):
    """The delta architect classifies owed files after the apply, which moves their
    priority; the owed queue names none, so `code-dispatch queue` takes it whole."""
    from types import SimpleNamespace

    from assess.commands import code_carry, code_dispatch

    key = "2026-12-24-carry-owed-queue"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/parser.py"])
    helpers_id = int(files["src/helpers.py"]["id"])
    _classify_file(client, key, helpers_id, "low", 10)
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-owed-queue")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)

    app_client = _AppClient(client, key)
    cfg = SimpleNamespace(
        base_url="http://backend.example", engagement_key=key, engagement_dir=str(tmp_path),
    )
    for module in (code_carry, code_dispatch):
        monkeypatch.setattr(module, "AssessmentClient", app_client)
    monkeypatch.setattr(code_carry, "load_config", lambda *_args: cfg)
    code_carry.run(SimpleNamespace(
        engagement_dir=str(tmp_path), repo_id=repo_id, from_generation=None, dry_run=False,
        list_set=None, reason=None, limit=None, offset=None, as_json=False,
    ))
    to_generation = int(client.get(f"{_base(key)}/repos/{repo_id}").json()["active_generation"])
    owed_path = code_carry.refresh_state_dir(tmp_path, repo_id, to_generation) / "owed-queue.json"
    owed = json.loads(owed_path.read_text(encoding="utf-8"))
    assert [item["file_id"] for item in owed] == [helpers_id]
    assert all("priority" not in item for item in owed)

    # The architect raises the owed file's tier, and with it its priority.
    _classify_file(client, key, helpers_id, "high", 79)
    code_dispatch._queue(cfg, str(owed_path))

    queued = client.get(
        f"{_base(key)}/analysis-queue?repo_id={repo_id}&status=pending&path_prefix=src/helpers.py"
    )
    assert queued.status_code == 200, queued.text
    assert [(row["file_id"], row["priority"]) for row in queued.json()["items"]] == [
        (helpers_id, 79)
    ]


def _floor_triggers(file_id: int, generation: int, *, live_only: bool = True) -> list[dict]:
    with db_module.get_connection() as connection:
        return [
            dict(row)
            for row in connection.execute(
                "SELECT id, status, vuln_class, source_queue_item_id, source_superseded_at, "
                "source_supersession_reason FROM code_analysis_triggers "
                "WHERE target_file_id = ? AND origin = 'depth_floor' AND repo_generation = ?"
                + (" AND source_superseded_at IS NULL" if live_only else "")
                + " ORDER BY id",
                (file_id, generation),
            ).fetchall()
        ]


def test_a_tier_raised_before_carry_owes_the_new_depth_floor(client, isolate_settings):
    """The carried review is measured against the active tier, as a tier change is."""
    key = "2026-12-24-carry-tier-raised"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    # Effort 60 meets the high floor (50) and falls short of the critical one (70).
    claim = _review(
        client, key, files["src/parser.py"], coverage=_network_input_coverage(default_effort=60)
    )
    parser_id = int(files["src/parser.py"]["id"])
    origin = int(claim["repo_generation"])
    assert _floor_triggers(parser_id, origin) == []
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-tier-raised")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    _classify_file(client, key, parser_id, "critical", 90)

    summary = _carry(client, key, repo_id, dry_run=False).json()
    (kept,) = summary["sets"]["kept"]["rows"]
    assert kept["file_path"] == "src/parser.py"
    owed = _floor_triggers(parser_id, origin + 1)
    assert owed and {row["status"] for row in owed} == {"pending"}
    assert {row["source_queue_item_id"] for row in owed} == {kept["carried_queue_item_id"]}
    assert _coverage(client, key, repo_id)["gate"]["passed"] is False


def test_a_tier_lowered_before_carry_retires_the_floor_it_no_longer_owes(
    client, isolate_settings
):
    key = "2026-12-24-carry-tier-lowered"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    claim = _review(
        client, key, files["src/parser.py"], classification="critical",
        coverage=_network_input_coverage(default_effort=60),
    )
    parser_id = int(files["src/parser.py"]["id"])
    origin = int(claim["repo_generation"])
    assert _floor_triggers(parser_id, origin)
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-tier-lowered")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    _classify_file(client, key, parser_id, "high", 79)

    assert _carry(client, key, repo_id, dry_run=False).status_code == 200
    assert _floor_triggers(parser_id, origin + 1) == []
    retired = _floor_triggers(parser_id, origin + 1, live_only=False)
    assert retired and {row["source_supersession_reason"] for row in retired} == {
        "tier_floor_lowered"
    }


def test_a_skip_does_not_carry_onto_a_tier_that_refuses_a_skip(client, isolate_settings):
    key = "2026-12-24-carry-skip-tier"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/generated.py", "generated"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    generated_id = int(files["src/generated.py"]["id"])
    _classify_low_with_slot_types(client, key, generated_id)
    claim = _claim_file_for_analysis(
        client, key, generated_id, agent_name="skipper", publish_callable_registry=False
    )
    assert _close_queue_item(
        client, key, claim, disposition="skipped", skip_reason="generated-code",
    ).status_code == 200
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-skip-tier")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    _classify_file(client, key, generated_id, "medium", 40)

    summary = _carry(client, key, repo_id, dry_run=True).json()
    refused = _refusals(summary)["src/generated.py"]
    assert refused["reason"] == "obligations_grew"
    assert refused["detail"] == {"cause": "tier_refuses_skip", "classification": "medium"}


def _finding_review(
    client, key: str, repo_id: int, file_row: dict, slug: str, *,
    classification: str = "high", effort: int = 80,
) -> dict:
    """Close one file `finding` on a code finding bound to the active generation."""
    from tests.test_code_analysis_api import _create_code_parent_finding

    _create_code_parent_finding(
        client, key, repo_id, slug=slug, file_path=str(file_row["file_path"]), line=1,
    )
    file_id = int(file_row["id"])
    _classify_file(client, key, file_id, classification, 90 if classification == "critical" else 79)
    claim = _claim_file_for_analysis(
        client, key, file_id, agent_name=f"hunter-{file_id}", publish_callable_registry=False
    )
    recorded = client.post(
        f"{_base(key)}/analysis-results",
        json=_owned(
            claim, queue_item_id=claim["id"], disposition="finding", finding_slug=slug,
            evidence="The parser indexes with the attacker-supplied length.",
        ),
    )
    assert recorded.status_code == 201, recorded.text
    closed = _close_queue_item(
        client, key, claim, disposition="finding", notes=f"{slug} recorded.",
        cwe_coverage=_network_input_coverage(default_effort=effort),
    )
    assert closed.status_code == 200, closed.text
    return claim


def test_a_kept_finding_review_still_bound_to_the_old_generation_is_owed_a_rebind(
    client, isolate_settings
):
    """Kept, and listed owed until its finding is rebound or re-verified."""
    key = "2026-12-24-carry-finding-owed"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _finding_review(client, key, repo_id, files["src/parser.py"], "VA-101")
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-finding-owed")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)

    for dry_run in (True, False):
        summary = _carry(client, key, repo_id, dry_run=dry_run).json()
        assert [row["file_path"] for row in summary["sets"]["kept"]["rows"]] == [
            "src/parser.py"
        ]
        assert summary["review"]["kept"] == 1
        assert summary["review"]["kept_pending_rebind"] == 1
        assert summary["review"]["owed"]["total"] == 2
        assert summary["review"]["owed"]["finding_not_current"] == 1
        owed = {row["file_path"]: row for row in summary["sets"]["owed"]["rows"]}
        assert owed["src/helpers.py"]["owed_reason"] == "no_accounted_attempt"
        parser = owed["src/parser.py"]
        assert parser["owed_reason"] == "finding_not_current"
        assert parser["findings"] == [
            {"slug": "VA-101", "stale_reason": "cited_source_unchanged"}
        ]
        assert "vigil assess finding rebind VA-101" in parser["next"]
    paged = {row["file_path"]: row for row in _page(client, key, repo_id, "owed")["rows"]}
    assert paged["src/parser.py"]["owed_reason"] == "finding_not_current"


def test_the_threat_model_does_not_carry_while_a_moved_file_is_unclassified(
    client, isolate_settings
):
    key = "2026-12-24-carry-threat-model-unclassified"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    base = _base(key)
    helpers_id = int(files["src/helpers.py"]["id"])
    _classify_file(client, key, helpers_id, "low", 10)
    repo = client.get(f"{base}/repos/{repo_id}").json()
    origin = int(repo["active_generation"])
    assert client.post(f"{base}/threat-model", json={
        "repo_id": repo_id, "repo_generation": origin,
        "source_manifest_digest": repo["source_manifest_digest"],
        "threat_model": {"assets": ["Acme ledger"]},
    }).status_code == 200
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-tm-unclassified")
    moved.append(_record("src/routes.py", "routes"))
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    current = client.get(f"{base}/repos/{repo_id}").json()
    carry = {
        "repo_id": repo_id, "repo_generation": current["active_generation"],
        "source_manifest_digest": current["source_manifest_digest"],
        "carried_from_generation": origin,
    }

    refusal = _carry(client, key, repo_id, dry_run=True).json()["threat_model"]["carry_refusal"]
    assert refusal["reason"] == "unclassified_files"
    assert [row["file_path"] for row in refusal["unclassified_files"]["rows"]] == [
        "src/helpers.py", "src/routes.py",
    ]
    assert refusal["unclassified_files"]["rows_omitted"] == 0
    assert "--list owed" in refusal["unclassified_files"]["full_list"]
    for name in ("changed", "new", "renamed", "retired"):
        assert f"--list {name}" in refusal["next"]
    refused = client.post(f"{base}/threat-model", json=carry)
    assert refused.status_code == 409, refused.text
    assert "src/routes.py" in refused.json()["detail"]
    assert "unclassified" in refused.json()["detail"]

    # A new file classified critical refuses as a critical move.
    routes_id = next(
        row["id"] for row in client.get(f"{base}/files?repo_id={repo_id}").json()["items"]
        if row["file_path"] == "src/routes.py"
    )
    _classify_file(client, key, helpers_id, "low", 10)
    _classify_file(client, key, int(routes_id), "critical", 95)
    refusal = _carry(client, key, repo_id, dry_run=True).json()["threat_model"]["carry_refusal"]
    assert refusal["reason"] == "critical_files_moved"
    assert [row["file_path"] for row in refusal["critical_files"]["rows"]] == ["src/routes.py"]

    _classify_file(client, key, int(routes_id), "medium", 40)
    carried = client.post(f"{base}/threat-model", json=carry)
    assert carried.status_code == 200, carried.text


def test_a_generation_replaced_before_index_and_tier_stamps_carries_nothing(
    client, isolate_settings
):
    """An upgraded database knows neither the earlier index nor its tiers."""
    key = "2026-12-24-carry-unrecorded"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    claim = _review(client, key, files["src/parser.py"])
    origin = int(claim["repo_generation"])
    base = _base(key)
    repo = client.get(f"{base}/repos/{repo_id}").json()
    assert client.post(f"{base}/threat-model", json={
        "repo_id": repo_id, "repo_generation": origin,
        "source_manifest_digest": repo["source_manifest_digest"],
        "threat_model": {"assets": ["Acme ledger"]},
    }).status_code == 200
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-unrecorded")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE code_source_generation_files SET review_identity_at_supersession = NULL "
            "WHERE repo_id = ? AND repo_generation = ?",
            (repo_id, origin),
        )
        connection.commit()
    identity_only = _refusals(_carry(client, key, repo_id, dry_run=True).json())["src/parser.py"]
    assert identity_only["reason"] == "index_unrecorded"
    assert identity_only["detail"]["missing"] == ["review_identity_stamp"]
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE code_source_generations SET structural_index_manifest_path = '' "
            "WHERE repo_id = ? AND repo_generation = ?",
            (repo_id, origin),
        )
        connection.execute(
            "UPDATE code_source_generation_files SET classification_at_supersession = NULL "
            "WHERE repo_id = ? AND repo_generation = ?",
            (repo_id, origin),
        )
        connection.commit()

    summary = _carry(client, key, repo_id, dry_run=True).json()
    assert summary["indexer_changed"] is None
    refused = _refusals(summary)["src/parser.py"]
    assert refused["reason"] == "index_unrecorded"
    assert refused["detail"]["from_generation"] == origin
    assert summary["review"]["refused"]["by_reason"] == {"index_unrecorded": 1}
    refusal = summary["threat_model"]["carry_refusal"]
    assert refusal["reason"] == "tier_unrecorded"
    current = client.get(f"{base}/repos/{repo_id}").json()
    refused_model = client.post(f"{base}/threat-model", json={
        "repo_id": repo_id, "repo_generation": current["active_generation"],
        "source_manifest_digest": current["source_manifest_digest"],
        "carried_from_generation": origin,
    })
    assert refused_model.status_code == 409, refused_model.text
    assert "predates" in refused_model.json()["detail"]


def test_the_refresh_receipt_counts_the_carry_candidates(client, isolate_settings):
    key = "2026-12-24-carry-candidates"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    base = _base(key)
    repo = client.get(f"{base}/repos/{repo_id}").json()

    def commit(manifest: list[dict[str, object]]) -> dict:
        started = client.post(
            f"{base}/repos/refresh/start",
            json=_verified_repo_payload(
                client, key, str(repo["repo_key"]), manifest,
                source_origin_path=str(repo["source_origin_path"]), repo_name=str(repo["name"]),
            ),
        )
        assert started.status_code == 201, started.text
        token = started.json()["refresh_token"]
        assert client.post(
            f"{base}/repos/{repo_id}/refresh/files",
            json={"refresh_token": token, "files": manifest},
        ).status_code == 200
        committed = client.post(
            f"{base}/repos/{repo_id}/refresh/commit",
            json={"refresh_token": token, "manifest_complete": True},
        )
        assert committed.status_code == 200, committed.text
        return committed.json()

    manifest = _manifest(list(files.values()))
    _entry(manifest, "src/helpers.py")["file_hash"] = _source_hash("helpers-none-reviewed")
    nothing_reviewed = commit(manifest)
    assert nothing_reviewed["generation_changed"] is True
    assert nothing_reviewed["carry_candidates"] == 0

    _publish_index(client, key, repo_id)
    _review(client, key, files["src/parser.py"])
    _entry(manifest, "src/helpers.py")["file_hash"] = _source_hash("helpers-reviewed")
    reviewed = commit(manifest)
    assert reviewed["carry_candidates"] == 1

    _entry(manifest, "src/parser.py")["git_churn_score"] = 9
    unchanged = commit(manifest)
    assert unchanged["generation_changed"] is False
    assert unchanged["carry_candidates"] == 0


def test_a_recorded_run_reports_the_owed_set_as_it_stands_now(client, isolate_settings):
    """Kept and refused are the recorded run; owed is read live on every call."""
    key = "2026-12-24-carry-owed-live"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/parser.py"])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-owed-live")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    first = _carry(client, key, repo_id, dry_run=False).json()
    assert [row["file_path"] for row in first["sets"]["owed"]["rows"]] == ["src/helpers.py"]

    _review(client, key, files["src/helpers.py"])
    again = _carry(client, key, repo_id, dry_run=False).json()
    assert again["run_id"] == first["run_id"]
    assert again["review"]["kept"] == first["review"]["kept"]
    assert again["review"]["owed"]["total"] == 0
    assert again["sets"]["owed"]["total"] == 0 and again["sets"]["owed"]["rows"] == []
    assert _page(client, key, repo_id, "owed")["total"] == 0


def test_a_carried_hypothesis_whose_source_attempt_did_not_carry_is_raised_once(
    client, isolate_settings
):
    """Re-reviewing the source adopts the carried trigger instead of raising a twin."""
    key = "2026-12-24-carry-trigger-dedupe"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [
            _record("src/parser.py", "parser"),
            _record("src/helpers.py", "helpers"),
            _record("src/store.py", "store"),
        ],
    )
    _publish_index(client, key, repo_id)
    hypothesis = {
        "file_path": "src/store.py", "reason": "helper writes raw SQL through store",
        "vuln_class": "web-app-injection",
    }
    _review(client, key, files["src/helpers.py"], cross_file_triggers=[hypothesis])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/parser.py")["file_hash"] = _source_hash("parser-trigger-dedupe")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    helpers = files["src/helpers.py"]
    # A tag that grows the helper's obligations refuses its review, not its hypothesis.
    tagged = client.post(
        f"{_base(key)}/files/bulk-classify",
        json={"classifications": [{
            "file_id": helpers["id"], "classification": "high", "role": "parser",
            "slot_types": ["NETWORK-INPUT"], "context_tags": ["authentication"],
            "analysis_priority": 79,
        }]},
    )
    assert tagged.status_code == 200, tagged.text
    summary = _carry(client, key, repo_id, dry_run=False).json()
    assert _refusals(summary)["src/helpers.py"]["reason"] == "obligations_grew"

    def live_hypotheses() -> list[dict]:
        triggers = client.get(f"{_base(key)}/triggers?status=all").json()["items"]
        return [row for row in triggers if row["origin"] == "cross_file"]

    (carried,) = live_hypotheses()
    assert carried["carried_from_trigger_id"] is not None
    claim = _claim_file_for_analysis(
        client, key, int(helpers["id"]), agent_name="hunter-again",
        publish_callable_registry=False,
    )
    payload = _owned(
        claim, queue_item_id=claim["id"], disposition="clean",
        evidence="Fixture reviewed the exact current source.",
    )
    payload["cross_file_triggers"] = [hypothesis]
    recorded = client.post(f"{_base(key)}/analysis-results", json=payload)
    assert recorded.status_code == 201, recorded.text
    (adopted,) = live_hypotheses()
    assert adopted["id"] == carried["id"]
    assert adopted["source_queue_item_id"] == claim["id"]


def test_a_review_identity_changed_before_carry_reopens_the_file(client, isolate_settings):
    """New slot types reopen a review within a generation; across one they refuse carry."""
    key = "2026-12-24-carry-review-identity"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/parser.py"])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-review-identity")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    reclassified = client.post(
        f"{_base(key)}/files/bulk-classify",
        json={"classifications": [{
            "file_id": files["src/parser.py"]["id"], "classification": "high",
            "role": "parser", "slot_types": ["FILE-CONTENT"], "analysis_priority": 79,
        }]},
    )
    assert reclassified.status_code == 200, reclassified.text

    refused = _refusals(_carry(client, key, repo_id, dry_run=True).json())["src/parser.py"]
    assert refused["reason"] == "reopened"
    assert refused["detail"]["cause"] == "review_identity_changed"
    assert refused["detail"]["previous_slot_types"] == ["NETWORK-INPUT"]
    assert refused["detail"]["slot_types"] == ["FILE-CONTENT"]


def test_an_upgraded_database_gains_the_per_generation_carry_stamps() -> None:
    """Upgrading adds every stamp column; an older generation's stamps stay unknown."""
    import sqlite3

    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE code_source_generations (engagement_id INTEGER, repo_id INTEGER, "
        "repo_generation INTEGER)"
    )
    connection.execute(
        "CREATE TABLE code_source_generation_files (engagement_id INTEGER, repo_id INTEGER, "
        "repo_generation INTEGER, file_id INTEGER)"
    )
    connection.execute("CREATE TABLE code_repos (engagement_id INTEGER, id INTEGER, "
                       "structural_index_manifest_path TEXT, structural_index_generation INTEGER)")
    connection.execute("INSERT INTO code_source_generation_files VALUES (1, 1, 1, 7)")
    db_module._migrate_code_source_generation_columns(connection)
    db_module._migrate_code_source_generation_columns(connection)
    row = connection.execute("SELECT * FROM code_source_generation_files").fetchone()
    assert row["classification_at_supersession"] is None
    assert row["review_identity_at_supersession"] is None


_HYPOTHESIS = {
    "file_path": "src/store.py", "reason": "helper writes raw SQL through store",
    "vuln_class": "web-app-injection",
}


def _classify_tagged(client, key: str, file_id: int, tags: list[str]) -> None:
    response = client.post(
        f"{_base(key)}/files/bulk-classify",
        json={"classifications": [{
            "file_id": file_id, "classification": "high", "role": "parser",
            "slot_types": ["NETWORK-INPUT"], "context_tags": tags, "analysis_priority": 79,
        }]},
    )
    assert response.status_code == 200, response.text


def test_a_tag_removed_before_carry_retires_the_floor_its_family_no_longer_owes(
    client, isolate_settings
):
    """The same tag removal within a generation supersedes the trigger; so does carry."""
    key = "2026-12-24-carry-tag-removed"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    parser_id = int(files["src/parser.py"]["id"])
    _classify_tagged(client, key, parser_id, ["authentication"])
    claim = _claim_file_for_analysis(
        client, key, parser_id, agent_name="hunter-tagged", publish_callable_registry=False
    )
    _record_fixture_source_receipt(client, key, claim)
    assert _close_queue_item(
        client, key, claim, disposition="clean", notes="Reviewed with the auth tag.",
        cwe_coverage=_network_input_coverage(default_effort=80) + [
            {"family": "auth-bypass", "effort": 40}, {"family": "rate-limit", "effort": 80},
        ],
    ).status_code == 200
    origin = int(claim["repo_generation"])
    assert {row["vuln_class"] for row in _floor_triggers(parser_id, origin)} == {"auth-bypass"}
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-tag-removed")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    _classify_tagged(client, key, parser_id, [])

    assert _carry(client, key, repo_id, dry_run=False).status_code == 200
    assert _floor_triggers(parser_id, origin + 1) == []
    retired = _floor_triggers(parser_id, origin + 1, live_only=False)
    assert [(row["vuln_class"], row["source_supersession_reason"]) for row in retired] == [
        ("auth-bypass", "family_no_longer_required")
    ]
    assert _coverage(client, key, repo_id)["gate"]["passed"] is True


def test_a_tier_lowered_on_a_finding_awaiting_rebind_retires_its_floor(
    client, isolate_settings
):
    key = "2026-12-24-carry-rebind-tier-lowered"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    claim = _finding_review(
        client, key, repo_id, files["src/parser.py"], "VA-201",
        classification="critical", effort=60,
    )
    parser_id = int(files["src/parser.py"]["id"])
    origin = int(claim["repo_generation"])
    assert _floor_triggers(parser_id, origin)
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-rebind-lowered")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    _classify_file(client, key, parser_id, "high", 79)

    summary = _carry(client, key, repo_id, dry_run=False).json()
    assert summary["review"]["kept_pending_rebind"] == 1
    assert _floor_triggers(parser_id, origin + 1) == []
    retired = _floor_triggers(parser_id, origin + 1, live_only=False)
    assert retired and {row["status"] for row in retired} == {"pending"}
    assert {row["source_supersession_reason"] for row in retired} == {"tier_floor_lowered"}


def test_a_settled_carried_hypothesis_does_not_absorb_a_new_one(client, isolate_settings):
    """A new review raising a hypothesis an operator settled owes it again, as in one generation."""
    key = "2026-12-24-carry-trigger-settled"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [
            _record("src/parser.py", "parser"),
            _record("src/helpers.py", "helpers"),
            _record("src/store.py", "store"),
        ],
    )
    _publish_index(client, key, repo_id)
    _review(client, key, files["src/helpers.py"], cross_file_triggers=[_HYPOTHESIS])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/parser.py")["file_hash"] = _source_hash("parser-trigger-settled")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    helpers_id = int(files["src/helpers.py"]["id"])
    _classify_tagged(client, key, helpers_id, ["authentication"])
    summary = _carry(client, key, repo_id, dry_run=False).json()
    assert _refusals(summary)["src/helpers.py"]["reason"] == "obligations_grew"

    def hypotheses() -> list[dict]:
        triggers = client.get(f"{_base(key)}/triggers?status=all").json()["items"]
        return [row for row in triggers if row["origin"] == "cross_file"]

    (carried,) = hypotheses()
    settled = client.post(f"{_base(key)}/triggers/resolve", json={
        "items": [{"trigger_id": carried["id"]}], "resolution_status": "not_applicable",
        "resolution_note": "Acme store parameterises every query.",
    })
    assert settled.status_code == 200, settled.text
    claim = _claim_file_for_analysis(
        client, key, helpers_id, agent_name="hunter-again", publish_callable_registry=False
    )
    payload = _owned(
        claim, queue_item_id=claim["id"], disposition="clean",
        evidence="Fixture reviewed the exact current source.",
    )
    payload["cross_file_triggers"] = [_HYPOTHESIS]
    assert client.post(f"{_base(key)}/analysis-results", json=payload).status_code == 201
    rows = {row["id"]: row for row in hypotheses()}
    assert rows[carried["id"]]["status"] == "not_applicable"
    assert rows[carried["id"]]["source_queue_item_id"] is None
    (fresh,) = [row for row in rows.values() if row["id"] != carried["id"]]
    assert fresh["status"] == "pending" and fresh["source_queue_item_id"] == claim["id"]


def test_a_kept_finding_review_whose_finding_was_killed_owes_a_fresh_review(
    client, isolate_settings
):
    """Only a live finding a rebind or verify can bind again is `finding_not_current`;
    a dead one owes a reanalysis of the done carried attempt."""
    key = "2026-12-24-carry-finding-killed"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _finding_review(client, key, repo_id, files["src/parser.py"], "VA-301")
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-finding-killed")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    applied = _carry(client, key, repo_id, dry_run=False).json()
    assert applied["review"]["owed"]["finding_not_current"] == 1
    # Killed after the apply: the kept review stands but no rebind can make it count.
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE assessment_findings SET status = 'false_positive' WHERE slug = 'VA-301'"
        )
        connection.commit()

    for summary in (
        _carry(client, key, repo_id, dry_run=False).json(),
        _carry(client, key, repo_id, dry_run=True).json(),
    ):
        assert summary["review"]["kept"] == 1
        assert summary["review"]["kept_pending_rebind"] == 0
        assert summary["review"]["owed"]["finding_not_current"] == 0
        parser = next(
            row for row in summary["sets"]["owed"]["rows"] if row["file_path"] == "src/parser.py"
        )
        assert parser["owed_reason"] == "reanalysis_required"
        assert "code-dispatch reanalyze" in parser["next"]
        assert summary["review"]["owed"]["reanalysis_required"] == 1
    paged = _page(client, key, repo_id, "owed", reason="reanalysis_required")
    assert [row["file_path"] for row in paged["rows"]] == ["src/parser.py"]
    assert paged["rows"][0]["current_queue_item_id"] == applied["sets"]["kept"]["rows"][0][
        "carried_queue_item_id"
    ]


def test_a_threat_model_carry_with_no_model_on_record_says_so(client, isolate_settings):
    key = "2026-12-24-carry-threat-model-none"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    base = _base(key)
    origin = int(client.get(f"{base}/repos/{repo_id}").json()["active_generation"])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-tm-none")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)

    refusal = _carry(client, key, repo_id, dry_run=True).json()["threat_model"]["carry_refusal"]
    assert refusal == {"reason": "model_not_from_generation", "recorded_generation": None}
    current = client.get(f"{base}/repos/{repo_id}").json()
    refused = client.post(f"{base}/threat-model", json={
        "repo_id": repo_id, "repo_generation": current["active_generation"],
        "source_manifest_digest": current["source_manifest_digest"],
        "carried_from_generation": origin,
    })
    assert refused.status_code == 409, refused.text
    assert "None" not in refused.json()["detail"]
    assert "no threat model is on record" in refused.json()["detail"]


def test_a_replaced_generation_that_never_synced_its_index_says_so(client, isolate_settings):
    """Stamped but never indexed is not the same as predating the stamps."""
    key = "2026-12-24-carry-never-synced"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    claim = _review(client, key, files["src/parser.py"])
    origin = int(claim["repo_generation"])
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-never-synced")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE code_source_generations SET structural_index_manifest_path = '' "
            "WHERE repo_id = ? AND repo_generation = ?",
            (repo_id, origin),
        )
        connection.commit()

    summary = _carry(client, key, repo_id, dry_run=True).json()
    assert summary["indexer_changed"] is None
    assert summary["index_unrecorded"] == {
        "cause": "index_never_synced", "missing": ["structural_index"],
    }
    refused = _refusals(summary)["src/parser.py"]
    assert refused["reason"] == "index_unrecorded"
    assert refused["detail"]["cause"] == "index_never_synced"


def test_the_owed_queue_holds_only_files_an_initial_queue_accepts(
    client, isolate_settings, tmp_path, monkeypatch
):
    """A done carried review whose finding died owes a reanalysis, never an initial item."""
    from types import SimpleNamespace

    from assess.commands import code_carry, code_dispatch

    key = "2026-12-24-carry-owed-queue-reanalysis"
    repo_id, files = _seed(
        client, isolate_settings, key,
        [_record("src/parser.py", "parser"), _record("src/helpers.py", "helpers")],
    )
    _publish_index(client, key, repo_id)
    _finding_review(client, key, repo_id, files["src/parser.py"], "VA-401")
    helpers_id = int(files["src/helpers.py"]["id"])
    _classify_file(client, key, helpers_id, "low", 10)
    moved = _manifest(list(files.values()))
    _entry(moved, "src/helpers.py")["file_hash"] = _source_hash("helpers-owed-reanalysis")
    _refresh_repo_files(client, key, repo_id, moved)
    _publish_index(client, key, repo_id)
    assert _carry(client, key, repo_id, dry_run=False).status_code == 200
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE assessment_findings SET status = 'false_positive' WHERE slug = 'VA-401'"
        )
        connection.commit()

    app_client = _AppClient(client, key)
    cfg = SimpleNamespace(
        base_url="http://backend.example", engagement_key=key, engagement_dir=str(tmp_path),
    )
    for module in (code_carry, code_dispatch):
        monkeypatch.setattr(module, "AssessmentClient", app_client)
    monkeypatch.setattr(code_carry, "load_config", lambda *_args: cfg)
    code_carry.run(SimpleNamespace(
        engagement_dir=str(tmp_path), repo_id=repo_id, from_generation=None, dry_run=False,
        list_set=None, reason=None, limit=None, offset=None, as_json=False,
    ))
    to_generation = int(client.get(f"{_base(key)}/repos/{repo_id}").json()["active_generation"])
    owed_path = code_carry.refresh_state_dir(tmp_path, repo_id, to_generation) / "owed-queue.json"
    owed = json.loads(owed_path.read_text(encoding="utf-8"))
    assert [item["file_id"] for item in owed] == [helpers_id]

    code_dispatch._queue(cfg, str(owed_path))  # exits non-zero on any conflict
    queued = client.get(
        f"{_base(key)}/analysis-queue?repo_id={repo_id}&status=pending"
    ).json()["items"]
    assert [row["file_id"] for row in queued] == [helpers_id]
