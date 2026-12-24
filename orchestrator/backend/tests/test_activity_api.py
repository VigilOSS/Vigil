"""Contract tests for the per-engagement activity-entries API (plan §1d).

Covers:
  - POST /activity-entries → 201 + returned row.
  - GET /activity-entries (plain list, ``q`` FTS filter, ``actor_kind`` +
    ``since`` filters).
  - extra="forbid" violations → 422.
  - The FTS virtual table round-trips ``body_markdown``.

Cascade-delete coverage lives in ``test_engagement_cascade_intel.py``.

These tests run against the final Phase B1 product.
"""
from __future__ import annotations

from tests.test_engagements_api import write_engagement


ENGAGEMENT_KEY = "2026-04-17-120100-activity"
BASE = f"/engagements/{ENGAGEMENT_KEY}/activity-entries"


def _seed_engagement(client, isolate_settings) -> None:
    write_engagement(isolate_settings["engagements_dir"], key=ENGAGEMENT_KEY)
    response = client.get(f"/engagements/{ENGAGEMENT_KEY}")
    assert response.status_code == 200, response.text


def _items(response) -> list[dict]:
    assert response.status_code == 200, response.text
    payload = response.json()
    # The list envelope wraps items under ``items`` — see
    # ``ListActivityEntriesResponse`` in ``app/api/intel_schemas.py``.
    assert isinstance(payload, dict), payload
    assert "items" in payload, payload
    return payload["items"]


def test_activity_entry_post_and_list(client, isolate_settings):
    _seed_engagement(client, isolate_settings)

    payload = {
        "occurred_at": "2026-04-17T12:30:00Z",
        "actor_kind": "operator",
        "actor_name": "alex",
        "title": "Ran nmap recon",
        "action": "nmap -sV target.example.com",
        "result": "Found 22, 80, 443 open",
        "artifact_ref": "artifacts/nmap.txt",
        "body_markdown": "## Recon\nTop ports 22/80/443.",
        "metadata": {"tool": "nmap", "duration_s": 31},
    }

    created = client.post(BASE, json=payload)
    assert created.status_code == 201, created.text
    row = created.json()
    assert row["title"] == "Ran nmap recon"
    assert row["actor_kind"] == "operator"
    assert row["actor_name"] == "alex"
    assert row["id"] > 0
    assert row["engagement_id"] > 0

    listing = _items(client.get(BASE))
    assert len(listing) == 1
    assert listing[0]["title"] == "Ran nmap recon"


def test_activity_entry_extra_forbid_returns_422(client, isolate_settings):
    _seed_engagement(client, isolate_settings)

    bad = client.post(
        BASE,
        json={"title": "x", "action": "y", "not_a_field": "should-reject"},
    )
    assert bad.status_code == 422, bad.text


def test_activity_entries_filter_by_actor_kind(client, isolate_settings):
    _seed_engagement(client, isolate_settings)

    client.post(BASE, json={"actor_kind": "operator", "title": "Op ran triage"})
    client.post(BASE, json={"actor_kind": "agent", "title": "Agent scanned"})
    client.post(BASE, json={"actor_kind": "hook", "title": "Hook fired"})

    all_items = _items(client.get(BASE))
    assert len(all_items) == 3

    ops = _items(client.get(BASE, params={"actor_kind": "operator"}))
    assert len(ops) == 1
    assert ops[0]["actor_kind"] == "operator"

    agents = _items(client.get(BASE, params={"actor_kind": "agent"}))
    assert len(agents) == 1
    assert agents[0]["actor_kind"] == "agent"


def test_activity_entries_fts_searches_body_markdown(client, isolate_settings):
    _seed_engagement(client, isolate_settings)

    client.post(
        BASE,
        json={
            "actor_kind": "agent",
            "actor_name": "osint-analyst",
            "title": "Subdomain enumeration",
            "body_markdown": "Ran amass; found 12 subdomains on api.example.com",
        },
    )
    client.post(
        BASE,
        json={
            "actor_kind": "agent",
            "actor_name": "nmap-runner",
            "title": "Port sweep",
            "body_markdown": "Scanned CIDR 10.0.0.0/24 with nmap",
        },
    )

    amass = _items(client.get(BASE, params={"q": "amass"}))
    assert len(amass) == 1
    assert amass[0]["title"] == "Subdomain enumeration"

    nmap = _items(client.get(BASE, params={"q": "nmap"}))
    assert len(nmap) == 1
    assert nmap[0]["title"] == "Port sweep"

    # Non-matching query → no items.
    empty = _items(client.get(BASE, params={"q": "definitely-no-match-xyz12345"}))
    assert empty == []


def test_activity_entries_since_filter_excludes_older_rows(client, isolate_settings):
    _seed_engagement(client, isolate_settings)

    early = client.post(
        BASE,
        json={
            "occurred_at": "2026-01-01T00:00:00Z",
            "actor_kind": "operator",
            "title": "Kickoff",
        },
    )
    assert early.status_code == 201, early.text
    late = client.post(
        BASE,
        json={
            "occurred_at": "2026-04-17T12:00:00Z",
            "actor_kind": "operator",
            "title": "Midpoint",
        },
    )
    assert late.status_code == 201, late.text

    filtered = _items(client.get(BASE, params={"since": "2026-03-01T00:00:00Z"}))
    titles = {row["title"] for row in filtered}
    assert "Midpoint" in titles, filtered
    assert "Kickoff" not in titles, filtered


def test_activity_timestamps_are_normalized_and_sorted_by_instant(
    client, isolate_settings
):
    _seed_engagement(client, isolate_settings)

    offset = client.post(
        BASE,
        json={
            "occurred_at": "2026-04-17T13:00:00+01:00",
            "title": "Earlier instant with later local clock",
        },
    )
    later = client.post(
        BASE,
        json={
            "occurred_at": "2026-04-17T12:30:00Z",
            "title": "Later instant",
        },
    )

    assert offset.status_code == 201, offset.text
    assert offset.json()["occurred_at"] == "2026-04-17T12:00:00Z"
    assert later.status_code == 201, later.text
    listing = _items(client.get(BASE))
    assert [row["title"] for row in listing] == [
        "Later instant",
        "Earlier instant with later local clock",
    ]


def test_activity_timestamp_filters_compare_instants_and_reject_invalid_values(
    client, isolate_settings
):
    _seed_engagement(client, isolate_settings)
    assert client.post(
        BASE,
        json={"occurred_at": "2026-04-17T12:00:00Z", "title": "Noon"},
    ).status_code == 201

    filtered = _items(
        client.get(BASE, params={"since": "2026-04-17T13:00:00+01:00"})
    )
    assert [row["title"] for row in filtered] == ["Noon"]

    invalid_post = client.post(
        BASE, json={"occurred_at": "not-a-timestamp", "title": "Invalid"}
    )
    assert invalid_post.status_code == 422, invalid_post.text
    invalid_filter = client.get(BASE, params={"since": "not-a-timestamp"})
    assert invalid_filter.status_code == 422, invalid_filter.text


def test_activity_timestamps_beyond_the_utc_range_are_refused_as_invalid(client, isolate_settings):
    """An instant whose UTC reading falls outside the calendar is a bad value, not a server error."""
    _seed_engagement(client, isolate_settings)

    for value in ("0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00"):
        posted = client.post(BASE, json={"occurred_at": value, "title": "Out of range"})
        assert posted.status_code == 422, posted.text
        filtered = client.get(BASE, params={"since": value})
        assert filtered.status_code == 422, filtered.text


def test_the_cli_forwards_only_a_finish_time_the_api_field_holds() -> None:
    """`vigil assess log` drops a longer `--occurred-at`, so the row is never refused for it."""
    from app.api.intel_schemas import ActivityEntryRecordRequest
    from assess.commands import log_entry

    field = ActivityEntryRecordRequest.model_fields["occurred_at"]
    assert [rule.max_length for rule in field.metadata if hasattr(rule, "max_length")] == [
        log_entry._OCCURRED_AT_MAX_LENGTH
    ]


def test_activity_entries_list_unknown_engagement_returns_404(client, isolate_settings):
    response = client.get("/engagements/does-not-exist/activity-entries")
    assert response.status_code == 404

    post = client.post(
        "/engagements/does-not-exist/activity-entries",
        json={"title": "x"},
    )
    assert post.status_code == 404


_DIGEST = "0123456789abcdef" * 4


def test_activity_entry_with_an_identity_digest_is_recorded_once(client, isolate_settings):
    """A retried or replayed write names its call by digest; the second write returns the first row."""
    _seed_engagement(client, isolate_settings)
    payload = {
        "actor_kind": "hook",
        "actor_name": "operator",
        "title": "Bash",
        "action": "bash: curl https://acme.example",
        "metadata": {"identity_digest": _DIGEST, "native_agent": {"client": "claude"}},
    }

    first = client.post(BASE, json=payload)
    again = client.post(BASE, json=payload)

    assert first.status_code == 201, first.text
    assert again.status_code == 200, again.text
    assert again.json()["id"] == first.json()["id"]
    assert len(_items(client.get(BASE))) == 1

    other = client.post(BASE, json={**payload, "metadata": {"identity_digest": "f" * 64}})
    assert other.status_code == 201, other.text
    assert len(_items(client.get(BASE))) == 2


def test_activity_entries_filter_by_identity_digest(client, isolate_settings):
    _seed_engagement(client, isolate_settings)
    client.post(BASE, json={"title": "a", "metadata": {"identity_digest": _DIGEST}})
    client.post(BASE, json={"title": "b"})

    found = client.get(BASE, params={"identity_digest": _DIGEST})
    missing = client.get(BASE, params={"identity_digest": "e" * 64})

    assert [row["title"] for row in _items(found)] == ["a"]
    assert found.json()["total"] == 1
    assert missing.json()["total"] == 0


def test_activity_entry_refuses_a_malformed_identity_digest(client, isolate_settings):
    _seed_engagement(client, isolate_settings)

    bad = client.post(BASE, json={"title": "a", "metadata": {"identity_digest": "ABC"}})

    assert bad.status_code == 422, bad.text
    assert "identity_digest" in bad.text
