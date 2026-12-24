"""`code-record classify` leaves `analysis_priority` to the backend.

The CLI forwards the facts the backend scores (`entry_point_hops`,
`security_history`), band-checks a priority only when one is supplied, and
reports how many priorities the backend computed.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from assess.commands import code_classify
from _fake_client import StubClient


class _Client(StubClient):
    def __init__(self) -> None:
        self.posts: list[dict] = []

    def post(self, _endpoint: str, payload: dict, **_options) -> dict:
        self.posts.append(payload)
        count = len(payload["classifications"])
        return {
            "updated": count,
            "total": count,
            "priorities": [
                {
                    "file_id": item["file_id"],
                    "file_path": f"src/acme_{item['file_id']}.py",
                    "analysis_priority": 30,
                    "source": "explicit" if "analysis_priority" in item else "computed",
                    "computed_analysis_priority": 30,
                    "components": {},
                }
                for item in payload["classifications"]
            ],
        }


def _run(monkeypatch, tmp_path: Path, items: list[dict]) -> _Client:
    client = _Client()
    monkeypatch.setattr(code_classify, "AssessmentClient", lambda *_args: client)
    monkeypatch.setattr(
        code_classify,
        "load_config",
        lambda engagement_dir: SimpleNamespace(
            base_url="http://example.test", engagement_key="eng", engagement_dir=str(engagement_dir)
        ),
    )
    path = tmp_path / "classifications.json"
    path.write_text(json.dumps(items), encoding="utf-8")
    code_classify.run(SimpleNamespace(classifications_json=str(path), engagement_dir=str(tmp_path)))
    return client


def test_priority_may_be_omitted_and_scoring_facts_are_forwarded(monkeypatch, tmp_path, capsys):
    client = _run(monkeypatch, tmp_path, [
        {"file_id": 1, "classification": "medium", "entry_point_hops": 1, "security_history": "cve_id"},
        {"file_id": 2, "classification": "medium", "analysis_priority": 30},
    ])
    sent = client.posts[0]["classifications"]
    assert sent[0]["entry_point_hops"] == 1
    assert sent[0]["security_history"] == "cve_id"
    assert "analysis_priority" not in sent[0]
    out = capsys.readouterr().out
    assert "analysis_priority computed by the backend for 1 file(s); 1 supplied" in out


@pytest.mark.parametrize(
    ("item", "message"),
    [
        ({"file_id": 1, "classification": "medium", "entry_point_hops": 3}, "entry_point_hops must be 0, 1, 2"),
        ({"file_id": 1, "classification": "medium", "security_history": "maybe"}, "security_history must be one of"),
        ({"file_id": 1, "classification": "medium", "analysis_priority": 70}, "between 20 and 49"),
    ],
)
def test_invalid_scoring_facts_are_refused_before_any_write(monkeypatch, tmp_path, capsys, item, message):
    with pytest.raises(SystemExit):
        _run(monkeypatch, tmp_path, [item])
    assert message in capsys.readouterr().err
