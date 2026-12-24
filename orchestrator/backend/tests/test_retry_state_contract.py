"""Blocked-technique retry state is a bounded, service-owned contract."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.services import state_manager
from app.services.engagements import get_engagement_or_404

from assess.commands.block_technique import RETRY_STATES as CLI_RETRY_STATES
from assess.commands.block_technique import (
    SETTLED_RETRY_STATES as CLI_SETTLED_RETRY_STATES,
)
from app.retry_state import SETTLED_RETRY_STATES, is_open_wall
from app.services.state_manager.chains import RETRY_STATES


ENGAGEMENT_KEY = "2026-09-08-120000-retry-state"


def test_retry_state_vocabulary_stays_in_sync_with_the_cli() -> None:
    assert CLI_RETRY_STATES == RETRY_STATES
    assert CLI_SETTLED_RETRY_STATES == SETTLED_RETRY_STATES


def test_only_settled_closes_a_wall() -> None:
    assert SETTLED_RETRY_STATES == frozenset({"settled"})
    assert not is_open_wall("settled")
    assert all(is_open_wall(state) for state in RETRY_STATES if state != "settled")


def _seed(client, engagements_dir: Path) -> int:
    engagement = engagements_dir / ENGAGEMENT_KEY
    engagement.mkdir(parents=True)
    (engagement / "engagement.json").write_text(
        json.dumps(
            {
                "key": ENGAGEMENT_KEY,
                "target": "https://example.com",
                "created_at": "2026-09-08T12:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    (engagement / "scope.json").write_text(
        json.dumps(
            {
                "hostname": "example.com",
                "hosts": ["example.com"],
                "status": "in_progress",
                "current_phase": "recon",
            }
        ),
        encoding="utf-8",
    )
    response = client.get(f"/engagements/{ENGAGEMENT_KEY}")
    assert response.status_code == 200, response.text
    return get_engagement_or_404(ENGAGEMENT_KEY).id


@pytest.mark.parametrize(
    "retry_state",
    [
        "pending",
        "no_retry",
        "retryable",
        "blocked",
        "blocked_on_dependency",
        "needs_authorization",
        "settled",
    ],
)
def test_blocked_technique_service_accepts_all_reviewed_retry_states(
    client,
    isolate_settings,
    retry_state: str,
) -> None:
    engagement_id = _seed(client, isolate_settings["engagements_dir"])

    record = state_manager.record_blocked_technique(
        engagement_id,
        technique_key=f"ssrf:host:{retry_state}",
        technique="SSRF",
        target_kind="host",
        target_ref="api.example.com",
        reason="reviewed block",
        retry_state=retry_state,
        evidence_ref="",
        notes="",
        provenance={"agent_name": "operator"},
    )

    assert record["retry_state"] == retry_state


def test_blocked_technique_service_rejects_unreviewed_retry_state(
    client,
    isolate_settings,
) -> None:
    engagement_id = _seed(client, isolate_settings["engagements_dir"])

    with pytest.raises(HTTPException, match="retry_state") as exc:
        state_manager.record_blocked_technique(
            engagement_id,
            technique_key="ssrf:host:forever",
            technique="SSRF",
            target_kind="host",
            target_ref="api.example.com",
            reason="unreviewed prose state",
            retry_state="never-again-probably",
            evidence_ref="",
            notes="",
            provenance={"agent_name": "operator"},
        )

    assert exc.value.status_code == 400


def test_blocked_technique_updates_append_auditable_revalidation_history(
    client,
    isolate_settings,
) -> None:
    engagement_id = _seed(client, isolate_settings["engagements_dir"])
    common = {
        "engagement_id": engagement_id,
        "technique_key": "ssrf:host:api",
        "technique": "SSRF",
        "target_kind": "host",
        "target_ref": "api.example.com",
        "evidence_ref": "evidence/egress.txt",
        "notes": "operator review required",
    }

    created = state_manager.record_blocked_technique(
        **common,
        reason="initial network wall",
        retry_state="pending",
        provenance={"source_name": "specialist-a"},
        revalidation_context={"actor": "specialist-a", "basis": "first observation"},
    )
    updated = state_manager.record_blocked_technique(
        **common,
        reason="second identity reproduced the wall",
        retry_state="blocked_on_dependency",
        provenance={"source_name": "verifier-b"},
        revalidation_context={
            "actor": "verifier-b",
            "basis": "independent identity replay",
        },
    )

    assert created["id"] == updated["id"]
    history = state_manager.list_blocked_technique_history(
        engagement_id, technique_key="ssrf:host:api"
    )
    assert [row["event_kind"] for row in history] == [
        "retry_state_changed",
        "created",
    ]
    assert history[0]["from_retry_state"] == "pending"
    assert history[0]["to_retry_state"] == "blocked_on_dependency"
    assert history[0]["reason"] == "second identity reproduced the wall"
    assert history[0]["provenance"] == {"source_name": "verifier-b"}
    assert history[0]["revalidation_context"] == {
        "actor": "verifier-b",
        "basis": "independent identity replay",
    }
    assert history[1]["reason"] == "initial network wall"
    assert history[1]["provenance"] == {"source_name": "specialist-a"}


def test_same_retry_state_is_recorded_as_revalidation(client, isolate_settings) -> None:
    engagement_id = _seed(client, isolate_settings["engagements_dir"])
    common = {
        "engagement_id": engagement_id,
        "technique_key": "auth:host:portal",
        "technique": "BFLA",
        "target_kind": "host",
        "target_ref": "portal.example.com",
        "reason": "requires an org-admin account",
        "retry_state": "needs_authorization",
        "evidence_ref": "",
        "notes": "",
        "provenance": {"source_name": "operator"},
    }
    state_manager.record_blocked_technique(
        **common, revalidation_context={"actor": "operator", "basis": "scope review"}
    )
    state_manager.record_blocked_technique(
        **common,
        revalidation_context={"actor": "operator", "basis": "resume review"},
    )

    history = state_manager.list_blocked_technique_history(
        engagement_id, technique_key="auth:host:portal"
    )
    assert [row["event_kind"] for row in history] == ["revalidated", "created"]
    assert history[0]["revalidation_context"]["basis"] == "resume review"


def test_blocked_technique_api_validates_state_and_exposes_bounded_history(
    client,
    isolate_settings,
) -> None:
    _seed(client, isolate_settings["engagements_dir"])
    endpoint = f"/engagements/{ENGAGEMENT_KEY}/assessment/blocked-techniques"
    payload = {
        "technique_key": "ssrf:host:api",
        "technique": "SSRF",
        "target_kind": "host",
        "target_ref": "api.example.com",
        "reason": "identity cannot reach the service",
        "retry_state": "blocked_on_dependency",
        "provenance": {"source_name": "specialist-a"},
        "revalidation_context": {
            "actor": "specialist-a",
            "basis": "account-bound replay",
        },
    }

    created = client.post(endpoint, json=payload)
    assert created.status_code == 201, created.text
    rejected = client.post(endpoint, json={**payload, "retry_state": "never again"})
    assert rejected.status_code == 422, rejected.text

    history = client.get(
        f"{endpoint}/history",
        params={"technique_key": "ssrf:host:api", "limit": 10},
    )
    assert history.status_code == 200, history.text
    assert len(history.json()) == 1
    assert history.json()[0]["revalidation_context"] == {
        "actor": "specialist-a",
        "basis": "account-bound replay",
    }


def _block(engagement_id: int, **overrides):
    values = {
        "technique_key": "sqli:surface:42",
        "technique": "SQLI",
        "target_kind": "surface",
        "target_ref": "42",
        "reason": "WAF answers every payload",
        "retry_state": "retryable",
        "evidence_ref": "",
        "notes": "",
        "provenance": {"source_name": "specialist-a"},
    }
    values.update(overrides)
    return state_manager.record_blocked_technique(engagement_id, **values)


def test_a_second_key_for_the_same_technique_and_target_is_refused_naming_the_row(
    client,
    isolate_settings,
) -> None:
    engagement_id = _seed(client, isolate_settings["engagements_dir"])
    existing = _block(engagement_id, technique_key="sqli-rescoped")

    with pytest.raises(HTTPException) as exc:
        _block(engagement_id, retry_state="no_retry")

    assert exc.value.status_code == 409
    detail = str(exc.value.detail)
    assert f"#{existing['id']}" in detail
    assert "technique_key=sqli-rescoped" in detail
    assert "--technique-key sqli-rescoped" in detail
    rows = state_manager.list_blocked_techniques(engagement_id)
    assert [(row["technique_key"], row["retry_state"]) for row in rows] == [
        ("sqli-rescoped", "retryable")
    ]


def test_the_existing_key_still_updates_its_row(client, isolate_settings) -> None:
    engagement_id = _seed(client, isolate_settings["engagements_dir"])
    existing = _block(engagement_id, technique_key="sqli-rescoped")

    updated = _block(
        engagement_id, technique_key="sqli-rescoped", retry_state="no_retry"
    )

    assert updated["id"] == existing["id"]
    assert updated["retry_state"] == "no_retry"


def test_rekeying_a_row_onto_another_rows_target_is_refused(
    client, isolate_settings
) -> None:
    engagement_id = _seed(client, isolate_settings["engagements_dir"])
    first = _block(engagement_id)
    _block(engagement_id, technique_key="sqli:surface:43", target_ref="43")

    with pytest.raises(HTTPException) as exc:
        _block(engagement_id, technique_key="sqli:surface:43", target_ref="42")

    assert exc.value.status_code == 409
    assert f"#{first['id']}" in str(exc.value.detail)


def test_rows_already_sharing_a_target_can_each_be_re_recorded(
    client, isolate_settings
) -> None:
    """Rows written before the check share a target; re-recording either one by
    its own key is how they are reconciled, so it stays allowed."""
    engagement_id = _seed(client, isolate_settings["engagements_dir"])
    first = _block(engagement_id, technique_key="sqli-rescoped")
    second = _block(engagement_id, technique_key="sqli:surface:42", target_ref="43")
    from app.services.state_manager import _common

    with _common.get_connection() as connection:
        connection.execute(
            "UPDATE assessment_blocked_techniques SET target_ref = '42' WHERE id = ?",
            (second["id"],),
        )

    reconciled = _block(engagement_id, technique_key="sqli:surface:42", retry_state="retryable")

    assert reconciled["id"] == second["id"]
    assert first["id"] != second["id"]


def test_concurrent_writes_under_two_keys_for_one_target_leave_one_row(
    client, isolate_settings, monkeypatch
) -> None:
    """The duplicate check and the insert are one atomic step: a second writer
    cannot pass the check while the first has checked and not yet inserted."""
    import threading

    from app.services.state_manager import chains

    engagement_id = _seed(client, isolate_settings["engagements_dir"])
    checked = threading.Barrier(2, timeout=1.0)
    original = chains._refuse_second_row_for_target

    def _check_then_wait(*args, **kwargs):
        original(*args, **kwargs)
        # Hold the window between check and insert open for the other writer.
        try:
            checked.wait()
        except threading.BrokenBarrierError:
            pass

    monkeypatch.setattr(chains, "_refuse_second_row_for_target", _check_then_wait)
    outcomes: list[object] = []

    def _write(key: str) -> None:
        try:
            outcomes.append(_block(engagement_id, technique_key=key))
        except HTTPException as exc:
            outcomes.append(exc.status_code)

    writers = [
        threading.Thread(target=_write, args=(key,))
        for key in ("sqli:surface:42", "sqli-rescoped")
    ]
    for writer in writers:
        writer.start()
    for writer in writers:
        writer.join(timeout=30)

    rows = state_manager.list_blocked_techniques(engagement_id)
    assert len(rows) == 1
    assert 409 in outcomes


def test_the_api_refuses_the_contradictory_row_with_409(client, isolate_settings) -> None:
    _seed(client, isolate_settings["engagements_dir"])
    endpoint = f"/engagements/{ENGAGEMENT_KEY}/assessment/blocked-techniques"
    payload = {
        "technique_key": "sqli-rescoped",
        "technique": "SQLI",
        "target_kind": "surface",
        "target_ref": "42",
        "reason": "WAF answers every payload",
        "retry_state": "retryable",
    }
    assert client.post(endpoint, json=payload).status_code == 201

    refused = client.post(
        endpoint,
        json={**payload, "technique_key": "sqli:surface:42", "retry_state": "no_retry"},
    )

    assert refused.status_code == 409, refused.text
    assert "sqli-rescoped" in refused.text


def test_a_settled_row_reopens_through_the_same_key(client, isolate_settings) -> None:
    engagement_id = _seed(client, isolate_settings["engagements_dir"])
    first = _block(engagement_id)

    settled = _block(
        engagement_id,
        retry_state="settled",
        reason="answered by the chain that reached the endpoint",
    )
    reopened = _block(engagement_id, retry_state="retryable", reason="new identity")

    assert settled["id"] == reopened["id"] == first["id"]
    assert settled["retry_state"] == "settled"
    assert reopened["retry_state"] == "retryable"
    history = state_manager.list_blocked_technique_history(
        engagement_id, technique_key="sqli:surface:42"
    )
    assert [
        (row["event_kind"], row["from_retry_state"], row["to_retry_state"])
        for row in history
    ] == [
        ("retry_state_changed", "settled", "retryable"),
        ("retry_state_changed", "retryable", "settled"),
        ("created", None, "retryable"),
    ]


def test_the_api_accepts_settled(client, isolate_settings) -> None:
    _seed(client, isolate_settings["engagements_dir"])
    endpoint = f"/engagements/{ENGAGEMENT_KEY}/assessment/blocked-techniques"

    created = client.post(
        endpoint,
        json={
            "technique_key": "sqli:surface:42",
            "technique": "SQLI",
            "target_kind": "surface",
            "target_ref": "42",
            "reason": "spent; the chain answered the question",
            "retry_state": "settled",
        },
    )

    assert created.status_code == 201, created.text
    assert created.json()["retry_state"] == "settled"


def test_the_refusal_says_how_to_move_the_existing_row(client, isolate_settings) -> None:
    engagement_id = _seed(client, isolate_settings["engagements_dir"])
    _block(engagement_id, technique_key="sqli-rescoped")

    with pytest.raises(HTTPException) as exc:
        _block(engagement_id, retry_state="settled")

    assert "--technique-key sqli-rescoped" in str(exc.value.detail)
    assert "--retry-state settled" in str(exc.value.detail)
