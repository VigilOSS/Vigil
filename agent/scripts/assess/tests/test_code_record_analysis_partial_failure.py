"""A `code-record analysis` run that fails partway names what landed and what never left.

Receipts post one at a time, so a refusal on item 2 of 3 leaves item 1 durable
and item 3 unsent. Re-running the whole file would re-post item 1 against a
lease it already spent; the run therefore names each group, keeps the response
audit snapshot for what landed, writes the never-sent items as a file the verb
accepts as-is, and still exits through the original error.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_client import StubClient

from assess.commands import code_record_analysis
from assess.lib.client import AssessError


def _item(queue_item_id: int) -> dict[str, object]:
    return {
        "queue_item_id": queue_item_id,
        "agent_name": "HUNT-1",
        "lease_token": f"lease-{queue_item_id}",
        "file_id": queue_item_id + 1000,
        "disposition": "clean",
        "reviewed_spans": [
            {"file_id": queue_item_id + 1000, "start_line": 1, "end_line": 20}
        ],
    }


def _echo(payload: dict, row_id: int) -> dict:
    return {
        "id": row_id,
        "queue_item_id": payload["queue_item_id"],
        "agent_name": payload["agent_name"],
        "lease_token": payload["lease_token"],
        "disposition": payload["disposition"],
        "receipt_kind": payload.get("receipt_kind", "file"),
        "file_id": payload["file_id"],
        "callable_refs": [],
        "reviewed_spans": [
            {**span, "file_path": "src/acme/orders.py", "label": ""}
            for span in payload["reviewed_spans"]
        ],
        "receipt_binding_status": "source_span",
    }


def _install(monkeypatch, tmp_path: Path, *, refuse_queue_item: int):
    posted: list[int] = []
    snapshots: list[dict] = []

    class _Client(StubClient):
        def post(self, _endpoint: str, payload: dict):
            if payload["queue_item_id"] == refuse_queue_item:
                raise AssessError("HTTP 409: lease for queue item expired")
            posted.append(payload["queue_item_id"])
            return _echo(payload, len(posted))

    def _snapshot(_engagement_dir, *, category, label, payload, source_path=None, metadata=None):
        path = tmp_path / f"{category}-{label}-{len(snapshots)}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        snapshots.append({"category": category, "payload": payload, "path": path,
                          "metadata": metadata or {}})
        return path

    monkeypatch.setattr(code_record_analysis, "AssessmentClient", _Client)
    monkeypatch.setattr(code_record_analysis, "write_json_snapshot", _snapshot)
    monkeypatch.setattr(
        code_record_analysis,
        "load_config",
        lambda _dir: SimpleNamespace(
            base_url="http://backend.example", engagement_key="acme", engagement_dir=str(tmp_path)
        ),
    )
    return posted, snapshots


def _run(tmp_path: Path, items: list[dict], **extra) -> None:
    path = tmp_path / "analysis.json"
    path.write_text(json.dumps(items), encoding="utf-8")
    code_record_analysis.run(
        SimpleNamespace(analysis_json=str(path), engagement_dir=str(tmp_path), **extra)
    )


def test_a_mid_run_failure_names_landed_failed_and_unsent_items(monkeypatch, tmp_path, capsys):
    posted, snapshots = _install(monkeypatch, tmp_path, refuse_queue_item=102)

    with pytest.raises(AssessError, match="lease for queue item expired"):
        _run(tmp_path, [_item(101), _item(102), _item(103), _item(104)])

    assert posted == [101]
    err = capsys.readouterr().err
    lines = [line.strip() for line in err.splitlines()]
    landed_line = next(line for line in lines if line.startswith("Landed"))
    failed_line = next(line for line in lines if line.startswith("Failed"))
    unsent_line = next(line for line in lines if line.startswith("Never sent"))
    assert "queue item 101" in landed_line
    assert "queue item 102" in failed_line
    assert "queue item 103" in unsent_line and "queue item 104" in unsent_line

    by_category = {snapshot["category"]: snapshot for snapshot in snapshots}
    response = by_category["code-analysis-response"]
    assert [row["queue_item_id"] for row in response["payload"]] == [101]
    unsent = by_category["code-analysis-unsent"]
    assert unsent["payload"] == [_item(103), _item(104)]
    assert f"vigil assess code-record analysis {unsent['path']}" in err


def test_the_written_unsent_file_is_a_valid_rerun_input(monkeypatch, tmp_path, capsys):
    _posted, snapshots = _install(monkeypatch, tmp_path, refuse_queue_item=102)
    with pytest.raises(AssessError):
        _run(tmp_path, [_item(101), _item(102), _item(103)])
    unsent_path = next(s["path"] for s in snapshots if s["category"] == "code-analysis-unsent")
    capsys.readouterr()

    posted, _snapshots = _install(monkeypatch, tmp_path, refuse_queue_item=-1)
    code_record_analysis.run(
        SimpleNamespace(analysis_json=str(unsent_path), engagement_dir=str(tmp_path))
    )

    assert posted == [103]


def test_a_failure_on_the_last_item_writes_no_unsent_file(monkeypatch, tmp_path, capsys):
    posted, snapshots = _install(monkeypatch, tmp_path, refuse_queue_item=102)

    with pytest.raises(AssessError):
        _run(tmp_path, [_item(101), _item(102)])

    assert posted == [101]
    assert "code-analysis-unsent" not in {snapshot["category"] for snapshot in snapshots}
    err = capsys.readouterr().err
    assert "never sent" not in err.lower()
    assert "queue item 102" in err


def test_a_failure_on_the_first_item_says_nothing_landed(monkeypatch, tmp_path, capsys):
    posted, snapshots = _install(monkeypatch, tmp_path, refuse_queue_item=101)

    with pytest.raises(AssessError):
        _run(tmp_path, [_item(101), _item(102)])

    assert posted == []
    out, err = capsys.readouterr()
    assert "Results recorded" not in out
    response = next(s for s in snapshots if s["category"] == "code-analysis-response")
    assert response["payload"] == []
    assert response["metadata"].get("incomplete") is True
    unsent = next(s for s in snapshots if s["category"] == "code-analysis-unsent")
    assert unsent["payload"] == [_item(102)]
