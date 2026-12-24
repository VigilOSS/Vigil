"""Tests for `vigil assess record-chain`.

These pin I-18: the activity-feed event emitted after a chain is recorded must
not 422 (and silently vanish) when the chain title is long. The backend derives
``chain_key = _slugify(title)`` with no length cap and accepts titles up to 512
chars, so the returned ``chain_key`` can be ~500 chars — far over the event
field caps (``task_name`` max_length=128, ``summary`` max_length=512 at
``orchestrator/backend/app/api/events.py:20``). The chain row itself persists,
but the activity-feed event is dropped. The fix truncates the chain_key used in
the event so the emit succeeds while the full chain_key is still printed.

No FastAPI backend / runtime container: ``load_config`` and the
``AssessmentClient`` are stubbed so the test exercises only the host-side
record-chain path.
"""
from __future__ import annotations

import argparse
import json
import re

import pytest
from _fake_client import StubClient

from assess.commands import record_chain


class _Cfg:
    """Minimal stand-in for `assess.lib.config.Config`."""

    def __init__(self) -> None:
        self.base_url = "http://backend.invalid"
        self.engagement_key = "test-eng"


def _slug(value: str) -> str:
    """Mirror the backend `_slugify` (state_manager/_common.py) closely enough
    that a long title yields a long chain_key, exactly as the real backend does."""
    return re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-") or "finding"


# Backend event-field caps (orchestrator/backend/app/api/events.py CreateEventRequest).
_EVENT_FIELD_CAPS = {
    "event_type": 64,
    "phase": 64,
    "task_name": 128,
    "agent_name": 128,
    "summary": 512,
}


class _FakeClient(StubClient):
    """Stand-in for `AssessmentClient` used as a context manager.

    Records the attack-chain POST and the emitted event, and mimics the backend
    Pydantic validation for the event so a field exceeding its cap is "rejected"
    (the real `post_event` swallows the 422 and returns None, dropping the
    event) — letting the test assert the emit actually succeeds.
    """

    def __init__(self) -> None:
        self.posts: list[tuple[str, dict]] = []
        self.events: list[dict] = []
        self.rejected_events: list[tuple[str, dict]] = []

    def post(self, endpoint: str, payload: dict) -> dict:
        self.posts.append((endpoint, payload))
        if endpoint == "attack-chains":
            chain_key = payload.get("chain_key") or _slug(payload["title"])
            return {"chain": {"chain_key": chain_key}}
        return {}

    def post_event(self, payload: dict) -> dict | None:
        self.events.append(payload)
        for field, cap in _EVENT_FIELD_CAPS.items():
            value = payload.get(field, "")
            if not (1 <= len(value) <= cap):
                self.rejected_events.append((field, payload))
                return None
        return {"id": len(self.events)}

def _record_chain_ns(json_file: str, engagement_dir: str) -> argparse.Namespace:
    return argparse.Namespace(
        agent_name="exploit-specialist",
        json_file=json_file,
        engagement_dir=engagement_dir,
    )


def _write_chain(tmp_path, title: str) -> str:
    chain_file = tmp_path / "chain.json"
    chain_file.write_text(
        json.dumps({"title": title, "severity": "high"}), encoding="utf-8"
    )
    return str(chain_file)


def test_record_chain_long_title_event_emit_does_not_422(
    tmp_path, monkeypatch, capsys
):
    # A title at the backend's 512-char cap yields a ~512-char slugified
    # chain_key — far over the event task_name (128) and summary (512) caps.
    title = "Critical multi step exploit " + "a" * 480
    assert len(title) <= 512
    json_file = _write_chain(tmp_path, title)

    fake_client = _FakeClient()
    monkeypatch.setattr(record_chain, "load_config", lambda *a, **k: _Cfg())
    monkeypatch.setattr(record_chain, "AssessmentClient", lambda *a, **k: fake_client)

    record_chain.run(_record_chain_ns(json_file, str(tmp_path)))
    captured = capsys.readouterr()

    # The chain itself was recorded (POSTed), and the FULL chain_key is printed
    # for downstream consumers — truncation is confined to the activity event.
    chain_posts = [p for endpoint, p in fake_client.posts if endpoint == "attack-chains"]
    assert len(chain_posts) == 1
    full_chain_key = _slug(title)
    assert len(full_chain_key) > 128
    assert captured.out.strip() == full_chain_key

    # The activity-feed event was emitted AND accepted (no field over its cap) —
    # i.e. no silent 422 drop. Both task_name and summary are bounded.
    assert fake_client.rejected_events == []
    assert len(fake_client.events) == 1
    event = fake_client.events[0]
    assert len(event["task_name"]) <= 128
    assert event["task_name"] == full_chain_key[:128]
    assert len(event["summary"]) <= 512


def test_record_chain_short_title_event_unchanged(tmp_path, monkeypatch, capsys):
    # Regression guard: a normal short title is emitted verbatim (no truncation
    # side effects on the common path).
    title = "SQLi to RCE via order export"
    json_file = _write_chain(tmp_path, title)

    fake_client = _FakeClient()
    monkeypatch.setattr(record_chain, "load_config", lambda *a, **k: _Cfg())
    monkeypatch.setattr(record_chain, "AssessmentClient", lambda *a, **k: fake_client)

    record_chain.run(_record_chain_ns(json_file, str(tmp_path)))
    captured = capsys.readouterr()

    full_chain_key = _slug(title)
    assert captured.out.strip() == full_chain_key
    assert fake_client.rejected_events == []
    assert len(fake_client.events) == 1
    event = fake_client.events[0]
    assert event["task_name"] == full_chain_key
    assert event["summary"] == f"Attack chain recorded: {full_chain_key}"


def test_record_chain_rejects_noncanonical_chain_key_receipt(
    tmp_path, monkeypatch, capsys
):
    title = "Chain with an unusable receipt"
    json_file = _write_chain(tmp_path, title)

    class _WhitespaceKeyClient(_FakeClient):
        def post(self, endpoint: str, payload: dict) -> dict:
            self.posts.append((endpoint, payload))
            return {"chain": {"chain_key": "   "}}

    fake_client = _WhitespaceKeyClient()
    monkeypatch.setattr(record_chain, "load_config", lambda *a, **k: _Cfg())
    monkeypatch.setattr(record_chain, "AssessmentClient", lambda *a, **k: fake_client)

    with pytest.raises(SystemExit) as exc:
        record_chain.run(_record_chain_ns(json_file, str(tmp_path)))

    assert exc.value.code == 1
    error = capsys.readouterr().err
    assert "canonical chain key" in error
    assert "write may have committed" in error
    assert "do not retry automatically" in error
    assert fake_client.events == []


def test_record_chain_rejects_wrong_nonempty_generated_chain_key(
    tmp_path, monkeypatch, capsys
):
    title = "Chain whose receipt points at another row"
    json_file = _write_chain(tmp_path, title)

    class _WrongKeyClient(_FakeClient):
        def post(self, endpoint: str, payload: dict) -> dict:
            self.posts.append((endpoint, payload))
            return {"chain": {"chain_key": "different-chain"}}

    fake_client = _WrongKeyClient()
    monkeypatch.setattr(record_chain, "load_config", lambda *a, **k: _Cfg())
    monkeypatch.setattr(record_chain, "AssessmentClient", lambda *a, **k: fake_client)

    with pytest.raises(SystemExit) as exc:
        record_chain.run(_record_chain_ns(json_file, str(tmp_path)))

    assert exc.value.code == 1
    assert "canonical chain key" in capsys.readouterr().err
    assert fake_client.events == []


def test_record_chain_refuses_every_unknown_key_naming_its_home(tmp_path, monkeypatch, capsys):
    """A chain written from the adjudication template's words (`steps`, `impact`,
    a link's `slug`) is refused before the POST, each key named with where it
    belongs, instead of stored without its steps."""
    chain_file = tmp_path / "chain.json"
    chain_file.write_text(json.dumps({
        "title": "Acme IDOR to account takeover",
        "steps": ["VA-047", "VA-048"],
        "impact": "Any Acme account can be taken over.",
        "links": [{"entity_kind": "finding", "slug": "VA-047"}],
    }), encoding="utf-8")
    fake_client = _FakeClient()
    monkeypatch.setattr(record_chain, "load_config", lambda *a, **k: _Cfg())
    monkeypatch.setattr(record_chain, "AssessmentClient", lambda *a, **k: fake_client)

    with pytest.raises(SystemExit) as exc:
        record_chain.run(_record_chain_ns(str(chain_file), str(tmp_path)))

    assert exc.value.code == 1
    lines = capsys.readouterr().err.splitlines()
    by_key = {
        key: next(line for line in lines if f"payload.{key} is not allowed" in line)
        for key in ("steps", "impact", "links[0].slug")
    }
    assert "links" in by_key["steps"]
    assert "narrative" in by_key["impact"]
    assert "entity_ref" in by_key["links[0].slug"]
    assert fake_client.posts == []


def test_record_chain_names_each_backend_advisory_on_stderr(tmp_path, monkeypatch, capsys):
    """A chain whose evidence indexing met contention after it committed answers
    201 with an advisory; the CLI names it instead of leaving it in the JSON."""
    title = "Acme chain with contended evidence"
    json_file = _write_chain(tmp_path, title)

    class _AdvisoryClient(_FakeClient):
        def post(self, endpoint: str, payload: dict) -> dict:
            response = super().post(endpoint, payload)
            if endpoint == "attack-chains":
                response["advisories"] = [{
                    "kind": "artifact_index_contention",
                    "detail": "the chain write committed; re-run record-chain",
                }]
            return response

    fake_client = _AdvisoryClient()
    monkeypatch.setattr(record_chain, "load_config", lambda *a, **k: _Cfg())
    monkeypatch.setattr(record_chain, "AssessmentClient", lambda *a, **k: fake_client)

    record_chain.run(_record_chain_ns(json_file, str(tmp_path)))
    captured = capsys.readouterr()

    assert captured.out.strip() == _slug(title)
    assert "record-chain: advisory [artifact_index_contention] the chain write committed" in captured.err
