"""Backend work-buffer (assessment_work_items) — derivation, atomic claim, verbs.

Exercises ADR 0013: the former per-engagement cases.db work_items queue folded
into the backend ledger, with the work item derived server-side from a
request-observation in one transaction (no dual write) and the dispatch/claim
verbs served over HTTP.
"""
import json

from app import db as db_module
from app.services import state_manager
from app.services.state_manager import _common

ENGAGEMENT_KEY = "2026-07-08-000000-workbuf"
BASE = f"/engagements/{ENGAGEMENT_KEY}/assessment"


def _seed(client, isolate_settings) -> None:
    eng = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    (eng / "sessions").mkdir(parents=True, exist_ok=True)
    (eng / "scope.json").write_text(
        json.dumps({"engagement_name": "WorkBuf", "targets": ["https://app.example"]}),
        encoding="utf-8",
    )
    assert client.get(f"/engagements/{ENGAGEMENT_KEY}").status_code == 200


def _observe(client, *, url, method="GET", case_type="api", **work_item):
    """POST a request-observation carrying a work_item derivation block."""
    wi = {"case_type": case_type, **work_item}
    return client.post(
        f"{BASE}/request-observations",
        json={
            "url": url,
            "method": method,
            "query_schema": {"q": "string"},
            "discovery_source": "test",
            "work_item": wi,
        },
    )


def _write_scope(isolate_settings, *, hosts, out_of_scope=()) -> None:
    """Rewrite scope.json with a REAL host allowlist (scope admission ACTIVE)."""
    eng = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    (eng / "scope.json").write_text(
        json.dumps(
            {
                "engagement_name": "WorkBuf",
                "targets": [f"https://{hosts[0]}"],
                "hosts": list(hosts),
                "out_of_scope": list(out_of_scope),
            }
        ),
        encoding="utf-8",
    )


def _seed_scoped(client, isolate_settings, *, hosts) -> None:
    eng = isolate_settings["engagements_dir"] / ENGAGEMENT_KEY
    (eng / "sessions").mkdir(parents=True, exist_ok=True)
    _write_scope(isolate_settings, hosts=hosts)
    assert client.get(f"/engagements/{ENGAGEMENT_KEY}").status_code == 200


def _fetch_by_unit(client, **body):
    """POST the fetch-by-unit claim door and return the raw response."""
    return client.post(f"{BASE}/work-items/fetch-by-unit", json=body)


def _ev_rank(unit) -> tuple:
    """The claim path's unit ORDER BY, as a Python sort key."""
    return (
        -int(unit["deep_required"]),
        -int(unit["total_score"]),
        -int(unit["risk_score"]),
        -int(unit["structure_score"]),
        int(unit["id"]),
    )


def test_observation_derives_one_work_item(client, isolate_settings):
    _seed(client, isolate_settings)
    resp = _observe(
        client,
        url="https://app.example/api/users",
        case_type="api",
        priority_score=42,
        priority_reason="api endpoint",
        cluster_key="gf:trust_surface",
        classifier_version="v-test",
        source="ingest-endpoints",
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["work_item"] is not None
    wi = body["work_item"]
    assert wi["type"] == "api"
    assert wi["priority_score"] == 42
    assert wi["cluster_key"] == "gf:trust_surface"
    assert wi["status"] == "pending"
    assert wi["request_variant_id"] == body["request_variant"]["id"]
    assert wi["queue_key"] == f"variant:{body['request_variant']['id']}:api"
    assert wi["host"] == "app.example"

    rows = client.get(f"{BASE}/work-items?type=api").json()
    assert len(rows) == 1
    assert rows[0]["url"] == "https://app.example/api/users"


def test_reingest_dedupes_and_refreshes_snapshot(client, isolate_settings):
    _seed(client, isolate_settings)
    _observe(client, url="https://app.example/api/x", case_type="api", priority_score=1)
    # Re-ingest same variant → same queue_key → UPSERT, not a second row.
    _observe(
        client,
        url="https://app.example/api/x",
        case_type="api",
        priority_score=9,
        response_status=200,
        response_snippet="hello",
    )
    rows = client.get(f"{BASE}/work-items?type=api").json()
    assert len(rows) == 1
    # Non-manual row: classifier facts refreshed on re-ingest.
    assert rows[0]["priority_score"] == 9
    assert rows[0]["response_status"] == 200
    assert rows[0]["response_snippet"] == "hello"


def test_manual_rows_protected_on_reingest(client, isolate_settings):
    _seed(client, isolate_settings)
    body = _observe(client, url="https://app.example/api/keep", case_type="api", priority_score=5).json()
    wid = body["work_item"]["id"]
    assert client.post(f"{BASE}/work-items/mark-manual", json={"ids": [wid]}).json()["affected"] == 1
    # Re-ingest with a different score must NOT clobber the manual row's score.
    _observe(client, url="https://app.example/api/keep", case_type="api", priority_score=99)
    rows = client.get(f"{BASE}/work-items?type=api").json()
    assert rows[0]["priority_score"] == 5
    assert rows[0]["classifier_version"] == "manual"


def test_fetch_by_priority_claims_top_k_and_routes(client, isolate_settings):
    _seed(client, isolate_settings)
    _observe(client, url="https://app.example/api/a", case_type="api", priority_score=10,
             cluster_key="gf:trust_surface")
    _observe(client, url="https://app.example/api/b", case_type="api", priority_score=90,
             cluster_key="gf:trust_surface")
    _observe(client, url="https://app.example/app.js", case_type="javascript", priority_score=50)

    resp = client.post(f"{BASE}/work-items/fetch-by-priority", json={"limit": 1, "agent": "auto"})
    claimed = resp.json()["claimed"]
    assert len(claimed) == 1
    # Highest priority first, routed to the canonical specialist for its type.
    assert claimed[0]["url"] == "https://app.example/api/b"
    assert claimed[0]["assigned_agent"] == "vulnerability-analyst"
    assert claimed[0]["status"] == "processing"

    # A second fetch cannot re-claim the same row (atomic claim).
    again = client.post(f"{BASE}/work-items/fetch-by-priority", json={"limit": 5, "agent": "auto"}).json()["claimed"]
    claimed_urls = {c["url"] for c in again}
    assert "https://app.example/api/b" not in claimed_urls
    # Remaining routable rows get claimed and routed by type.
    by_url = {c["url"]: c for c in again}
    assert by_url["https://app.example/api/a"]["assigned_agent"] == "vulnerability-analyst"
    assert by_url["https://app.example/app.js"]["assigned_agent"] == "source-analyzer"


def test_app_unit_scoring_links_work_items_and_fetch_claims_coherent_unit(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    for i in range(8):
        _observe(
            client,
            url=f"https://app.example/shop/item{i}",
            case_type="api",
            priority_score=90 - i,
            cluster_key="gf:idor",
        )
    for i in range(5):
        _observe(
            client,
            url=f"https://app.example/assets/file{i}.js",
            case_type="javascript",
            priority_score=100,
        )
    engagement = client.get(f"/engagements/{ENGAGEMENT_KEY}").json()
    state_manager.score_application_units(int(engagement["id"]))

    rows = client.get(f"{BASE}/work-items?status=pending").json()
    assert all(row["application_unit_id"] is not None for row in rows)
    shop_unit = next(
        unit
        for unit in client.get(f"{BASE}/application-units").json()
        if unit["path_prefix"] == "/shop"
    )
    response = _fetch_by_unit(client, unit_id=shop_unit["id"], agent="auto", limit=3)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["unit"]["id"] == shop_unit["id"]
    assert body["effective_limit"] == 3
    assert len(body["claimed"]) == 3
    assert all(row["url_path"].startswith("/shop/") for row in body["claimed"])
    assert all(row["assigned_agent"] == "vulnerability-analyst" for row in body["claimed"])


def test_fetch_by_unit_routes_low_signal_unknown_tail(
    client, isolate_settings
):
    # Unknown is a weak classification, not a terminal verdict. The low-signal
    # tail must remain claimable so coverage is not silently abandoned.
    _seed(client, isolate_settings)
    for i in range(4):
        _observe(
            client,
            url=f"https://app.example/junk/blob{i}",
            case_type="unknown",
            priority_score=0,
            cluster_key="",
        )
    engagement = client.get(f"/engagements/{ENGAGEMENT_KEY}").json()
    state_manager.score_application_units(int(engagement["id"]))

    # The rows DID form an application unit (otherwise the test is vacuous).
    pending = client.get(f"{BASE}/work-items?status=pending").json()
    assert pending and all(row["application_unit_id"] is not None for row in pending)

    body = _fetch_by_unit(client, agent="auto").json()
    assert body["claimed"]
    assert body["unit"] is not None
    assert all(
        row["assigned_agent"] == "vulnerability-analyst"
        for row in body["claimed"]
    )


def test_fetch_by_priority_routes_host_root_and_sourcemap(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    _observe(
        client,
        url="https://app.example/",
        case_type="host_root",
        priority_score=0,
    )
    _observe(
        client,
        url="https://app.example/static/app.js.map",
        case_type="sourcemap",
        priority_score=5,
    )

    body = client.post(
        f"{BASE}/work-items/fetch-by-priority",
        json={"agent": "auto", "limit": 10},
    ).json()

    claimed = {row["type"]: row for row in body["claimed"]}
    assert claimed["host_root"]["assigned_agent"] == "source-analyzer"
    assert claimed["sourcemap"]["assigned_agent"] == "source-analyzer"


def test_bare_ev_fetch_selects_highest_unsatisfied_unit_and_derives_limit(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    for i in range(14):
        _observe(
            client,
            url=f"https://app.example/api/order{i}",
            method="POST" if i == 0 else "GET",
            case_type="api",
            priority_score=20,
            cluster_key="gf:trust_surface",
        )
    for i in range(6):
        _observe(
            client,
            url=f"https://app.example/static/f{i}.css",
            case_type="stylesheet",
            priority_score=99,
        )
    engagement = client.get(f"/engagements/{ENGAGEMENT_KEY}").json()
    state_manager.score_application_units(int(engagement["id"]))

    response = _fetch_by_unit(client, agent="auto", path="/api", work_class="api")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["selection"] == "highest-ev-unsatisfied"
    assert body["unit"]["path_prefix"] == "/api"
    assert body["effective_limit"] > 0
    assert body["effective_limit_source"] == "depth-tier-and-saturation"
    assert body["claimed"]
    assert all(row["type"] == "api" for row in body["claimed"])


def test_fetch_by_unit_path_treats_sql_wildcards_as_literal(client, isolate_settings):
    _seed(client, isolate_settings)
    for suffix in ("one", "two"):
        _observe(
            client,
            url=f"https://app.example/shop/{suffix}",
            case_type="api",
            priority_score=20,
        )
    engagement = client.get(f"/engagements/{ENGAGEMENT_KEY}").json()
    state_manager.score_application_units(int(engagement["id"]))

    response = _fetch_by_unit(client, agent="auto", path="/shop%", work_class="api")
    assert response.status_code == 200, response.text
    assert response.json()["claimed"] == []
    assert response.json()["error"] == "no-unsatisfied-unit"


def test_fetch_by_unit_serializes_selection_and_claim(client, isolate_settings):
    _seed(client, isolate_settings)
    _observe(client, url="https://app.example/api/one", case_type="api", priority_score=20)
    engagement = client.get(f"/engagements/{ENGAGEMENT_KEY}").json()
    state_manager.score_application_units(int(engagement["id"]))
    statements: list[str] = []
    with _common.get_connection() as connection:
        connection.set_trace_callback(statements.append)

    state_manager.fetch_work_items_by_unit(
        int(engagement["id"]),
        unit_id=None,
        path="",
        work_class="api",
        limit=1,
        agent="auto",
    )

    assert any(statement.strip().upper() == "BEGIN IMMEDIATE" for statement in statements)


def test_legacy_work_item_unit_column_migration_keeps_foreign_key(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    with _common.get_connection() as connection:
        connection.execute("DROP TABLE assessment_work_items")
        connection.execute(
            """
            CREATE TABLE assessment_work_items (
                id INTEGER PRIMARY KEY,
                engagement_id INTEGER NOT NULL,
                coverage_item_id INTEGER,
                status TEXT NOT NULL DEFAULT 'pending',
                type TEXT NOT NULL DEFAULT 'unknown',
                priority_score INTEGER NOT NULL DEFAULT 0,
                cluster_key TEXT,
                consumed_at TEXT,
                host TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT ''
            )
            """
        )
        db_module._create_assessment_work_items_table(connection)
        foreign_keys = connection.execute(
            "PRAGMA foreign_key_list(assessment_work_items)"
        ).fetchall()

    assert any(
        row["from"] == "application_unit_id"
        and row["table"] == "assessment_application_units"
        and row["on_delete"] == "SET NULL"
        for row in foreign_keys
    )


def test_fetch_by_type_and_done(client, isolate_settings):
    _seed(client, isolate_settings)
    _observe(client, url="https://app.example/api/one", case_type="api")
    _observe(client, url="https://app.example/api/two", case_type="api")
    claimed = client.post(f"{BASE}/work-items/fetch", json={"type": "api", "limit": 1, "agent": "vuln-1"}).json()["claimed"]
    assert len(claimed) == 1
    assert claimed[0]["assigned_agent"] == "vuln-1"
    done = client.post(f"{BASE}/work-items/done", json={"ids": [claimed[0]["id"]]}).json()
    assert done["affected"] == 1
    stats = client.get(f"{BASE}/work-items/stats?by=status").json()
    counts = {r["status"]: r["count"] for r in stats["status"]}
    assert counts.get("done") == 1
    assert counts.get("pending") == 1


def test_release_returns_only_the_callers_own_claims_to_pending(client, isolate_settings):
    """A lane releasing its claims never knocks a sibling lane's claims back to pending."""
    _seed(client, isolate_settings)
    for path in ("one", "two", "three"):
        _observe(client, url=f"https://app.example/api/{path}", case_type="api")
    mine = client.post(f"{BASE}/work-items/fetch",
                       json={"type": "api", "limit": 2, "agent": "vuln-1"}).json()["claimed"]
    theirs = client.post(f"{BASE}/work-items/fetch",
                         json={"type": "api", "limit": 1, "agent": "vuln-2"}).json()["claimed"]
    mine_ids = [row["id"] for row in mine]
    sibling_id = theirs[0]["id"]

    released = client.post(f"{BASE}/work-items/release",
                           json={"ids": [*mine_ids, sibling_id, 999999], "agent": "vuln-1"})

    assert released.status_code == 200, released.text
    body = released.json()
    assert body["affected"] == 2
    assert sorted(body["ids"]) == sorted(mine_ids)
    assert body["not_released"] == [
        {"id": sibling_id, "status": "processing", "assigned_agent": "vuln-2"}
    ]
    assert body["missing"] == [999999]
    rows = {row["id"]: row for row in client.get(f"{BASE}/work-items").json()}
    assert all(rows[i]["status"] == "pending" and rows[i]["assigned_agent"] is None for i in mine_ids)
    assert rows[sibling_id]["status"] == "processing"
    assert rows[sibling_id]["assigned_agent"] == "vuln-2"


def test_release_requires_ids_and_the_claiming_agent(client, isolate_settings):
    _seed(client, isolate_settings)
    assert client.post(f"{BASE}/work-items/release", json={"ids": [], "agent": "vuln-1"}).status_code == 422
    assert client.post(f"{BASE}/work-items/release", json={"ids": [1], "agent": ""}).status_code == 422


def test_defer_cluster_and_reset_stale_and_retry(client, isolate_settings):
    _seed(client, isolate_settings)
    _observe(client, url="https://app.example/api/lo", case_type="api", cluster_key="gf:noise")
    _observe(client, url="https://app.example/api/lo2", case_type="api", cluster_key="gf:noise")
    deferred = client.post(f"{BASE}/work-items/defer-cluster",
                           json={"cluster_key": "gf:noise", "reason": "low-signal"}).json()
    assert deferred["affected"] == 2
    stats = client.get(f"{BASE}/work-items/stats?by=reason").json()
    assert any(r["terminal_reason"] == "low-signal" and r["count"] == 2 for r in stats["rows"])

    # error → retry-errors returns it to pending
    _observe(client, url="https://app.example/api/err", case_type="api")
    wid = client.get(f"{BASE}/work-items?type=api&status=pending").json()
    err_id = [r["id"] for r in wid if r["url"].endswith("/api/err")][0]
    client.post(f"{BASE}/work-items/error", json={"ids": [err_id]})
    retried = client.post(f"{BASE}/work-items/retry-errors", json={"max_retries": 3}).json()
    assert retried["affected"] == 1


def test_defer_dry_run_previews_without_mutating(client, isolate_settings):
    _seed(client, isolate_settings)
    first = _observe(
        client, url="https://app.example/api/preview-a",
        case_type="api", cluster_key="gf:preview",
    ).json()["work_item"]["id"]
    second = _observe(
        client, url="https://app.example/api/preview-b",
        case_type="api", cluster_key="gf:preview",
    ).json()["work_item"]["id"]

    preview = client.post(
        f"{BASE}/work-items/defer-cluster",
        json={"cluster_key": "gf:preview", "reason": "reviewed", "dry_run": True},
    )

    assert preview.status_code == 200, preview.text
    assert preview.json() == {
        "affected": 2,
        "ids": [first, second],
        "cluster_key": "gf:preview",
        "dry_run": True,
    }
    pending = client.get(f"{BASE}/work-items?status=pending").json()
    assert {row["id"] for row in pending} == {first, second}


def test_defer_items_chunks_large_id_sets_atomically(client, isolate_settings):
    _seed(client, isolate_settings)
    items = [
        {
            "queue_key": f"bulk:{index}",
            "url": f"https://app.example/bulk/{index}",
            "host": "app.example",
            "url_path": f"/bulk/{index}",
            "type": "api",
            "status": "pending",
        }
        for index in range(1200)
    ]
    for start in range(0, len(items), 500):
        inserted = client.post(
            f"{BASE}/work-items/bulk",
            json={"items": items[start:start + 500]},
        )
        assert inserted.status_code == 201, inserted.text
    ids = [row["id"] for row in client.get(f"{BASE}/work-items?status=pending").json()]
    assert len(ids) == 1200

    deferred = client.post(
        f"{BASE}/work-items/defer",
        json={"ids": [*ids, ids[0], ids[-1]], "reason": "batch-reviewed"},
    )

    assert deferred.status_code == 200, deferred.text
    assert deferred.json()["affected"] == 1200
    assert len(deferred.json()["ids"]) == 1200
    assert client.get(f"{BASE}/work-items?status=pending").json() == []


def test_work_item_rationale_update_and_host_status_filter(client, isolate_settings):
    _seed(client, isolate_settings)
    pending = _observe(
        client, url="https://app.example/api/pending", case_type="api"
    ).json()["work_item"]["id"]
    done = _observe(
        client, url="https://app.example/api/done", case_type="api"
    ).json()["work_item"]["id"]
    client.post(f"{BASE}/work-items/done", json={"ids": [done]})

    updated = client.post(
        f"{BASE}/work-items/update",
        json={"updates": [{"id": pending, "triage_rationale": "auth boundary lead"}]},
    )
    assert updated.status_code == 200, updated.text
    row = next(
        item for item in client.get(f"{BASE}/work-items?status=pending").json()
        if item["id"] == pending
    )
    assert row["triage_rationale"] == "auth boundary lead"

    stats = client.get(f"{BASE}/work-items/stats?by=host&status=pending")
    assert stats.status_code == 200, stats.text
    assert stats.json()["rows"] == [
        {"host": "app.example", "status": "pending", "count": 1}
    ]


def test_an_observation_or_work_item_naming_no_verb_records_unknown_not_get(
    client, isolate_settings
):
    """A producer that sends no method has no verb to claim: the request variant
    and the work item read UNKNOWN, never a GET that looks safe to send."""
    _seed(client, isolate_settings)
    resp = client.post(
        f"{BASE}/request-observations",
        json={
            "url": "https://app.example/api/voicemails/7/mark-deleted",
            "discovery_source": "test",
            "work_item": {"case_type": "api"},
        },
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["request_variant"]["method"] == "UNKNOWN"
    assert resp.json()["work_item"]["method"] == "UNKNOWN"

    resp = client.post(
        f"{BASE}/work-items/bulk",
        json={"items": [{
            "queue_key": "direct:https://app.example/api/voicemails/8",
            "url": "https://app.example/api/voicemails/8",
            "type": "api",
            "source": "test",
        }]},
    )
    assert resp.status_code == 201, resp.text
    rows = {row["url"]: row for row in client.get(f"{BASE}/work-items").json()}
    assert rows["https://app.example/api/voicemails/8"]["method"] == "UNKNOWN"


def test_direct_bulk_out_of_scope_skip(client, isolate_settings):
    _seed(client, isolate_settings)
    resp = client.post(
        f"{BASE}/work-items/bulk",
        json={"items": [{
            "queue_key": "skipped:out-of-scope:evil.example:https://evil.example/x",
            "url": "https://evil.example/x",
            "url_path": "/x",
            "method": "GET",
            "type": "unknown",
            "source": "ingest-endpoints",
            "status": "skipped",
            "cluster_key": "skipped:out-of-scope",
            "terminal_reason": "skipped:out-of-scope | evil.example",
        }]},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["count"] == 1
    rows = client.get(f"{BASE}/work-items?status=skipped").json()
    assert len(rows) == 1
    assert rows[0]["host"] == "evil.example"


def test_in_scope_observation_supersedes_stale_out_of_scope_skip(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    url = "https://app.example/api/reconsidered?q=1"
    skipped = client.post(
        f"{BASE}/work-items/bulk",
        json={"items": [{
            "queue_key": f"skipped:out-of-scope:app.example:{url}",
            "url": url,
            "url_path": "/api/reconsidered",
            "method": "GET",
            "type": "api",
            "source": "ingest-endpoints",
            "status": "skipped",
            "cluster_key": "skipped:out-of-scope",
            "terminal_reason": "skipped:out-of-scope | app.example",
        }]},
    )
    assert skipped.status_code == 201, skipped.text

    admitted = _observe(
        client,
        url=url,
        case_type="api",
        priority_score=42,
        cluster_key="gf:trust_surface",
    )

    assert admitted.status_code == 201, admitted.text
    work_item = admitted.json()["work_item"]
    assert work_item["status"] == "pending"
    assert work_item["queue_key"].startswith("variant:")
    stats = client.get(f"{BASE}/work-items/stats?by=status").json()
    counts = {row["status"]: row["count"] for row in stats["status"]}
    assert counts == {"pending": 1}
    assert stats["total"] == 1
    reasons = client.get(f"{BASE}/work-items/stats?by=reason").json()
    assert reasons["rows"] == []


def test_apply_updates_force_writes_status_and_type(client, isolate_settings):
    """The classify-work update path force-writes status/type/queue_key by id,
    bypassing the ingest UPSERT's manual-protection and lifecycle preservation."""
    _seed(client, isolate_settings)
    body = _observe(client, url="https://app.example/api/z", case_type="unknown", priority_score=0).json()
    wid = body["work_item"]["id"]
    # Force a retype + status flip + rescore by id.
    resp = client.post(f"{BASE}/work-items/update", json={"updates": [{
        "id": wid,
        "type": "api",
        "status": "skipped",
        "priority_score": 77,
        "cluster_key": "gf:idor",
        "classifier_version": "v-reclass",
    }]})
    assert resp.status_code == 200, resp.text
    assert resp.json()["affected"] == 1
    row = client.get(f"{BASE}/work-items?status=skipped").json()[0]
    assert row["type"] == "api"
    assert row["priority_score"] == 77
    assert row["cluster_key"] == "gf:idor"
    assert row["classifier_version"] == "v-reclass"


def test_resume_brief_reflects_work_buffer(client, isolate_settings):
    _seed(client, isolate_settings)
    _observe(client, url="https://app.example/api/rb", case_type="api", cluster_key="gf:trust_surface")
    brief = client.get(f"{BASE}/resume-brief").json()
    wb = brief["work_buffer"]
    assert wb["pending_total"] >= 1
    assert "gf:trust_surface" in wb["by_bucket"]


def test_fetch_by_priority_excludes_out_of_scope_before_the_limit(client, isolate_settings):
    """Top-priority out-of-scope rows must not starve the in-scope work beneath.

    Shaping the top-K AFTER the SQL LIMIT claims nothing here, and because the
    ordering is deterministic every retry re-selects the same excluded rows —
    the queue stalls permanently instead of degrading.
    """
    _seed_scoped(client, isolate_settings, hosts=["app.example", "cotenant.example"])
    _observe(client, url="https://cotenant.example/api/a", case_type="api", priority_score=90)
    _observe(client, url="https://cotenant.example/api/b", case_type="api", priority_score=80)
    _observe(client, url="https://app.example/api/c", case_type="api", priority_score=10)
    # The co-tenant is carved out mid-engagement, after its rows were recorded.
    _write_scope(
        isolate_settings,
        hosts=["app.example", "cotenant.example"],
        out_of_scope=["cotenant.example"],
    )

    body = client.post(
        f"{BASE}/work-items/fetch-by-priority", json={"limit": 2, "agent": "auto"}
    ).json()

    assert [row["url"] for row in body["claimed"]] == ["https://app.example/api/c"]
    assert {row["url"] for row in client.get(f"{BASE}/work-items?status=pending").json()} == {
        "https://cotenant.example/api/a",
        "https://cotenant.example/api/b",
    }


def test_fetch_by_unit_skips_unit_whose_pending_work_is_out_of_scope(client, isolate_settings):
    """A higher-EV unit with only out-of-scope pending work is not selectable.

    Without scope in the unit-selection EXISTS, that unit is re-selected on every
    call and claims zero rows, so the lower-EV in-scope unit is never reached.
    """
    _seed_scoped(client, isolate_settings, hosts=["app.example", "cotenant.example"])
    for i in range(14):
        _observe(
            client,
            url=f"https://cotenant.example/api/order{i}",
            method="POST" if i == 0 else "GET",
            case_type="api",
            priority_score=90,
            cluster_key="gf:trust_surface",
        )
    for i in range(3):
        _observe(
            client,
            url=f"https://app.example/shop/item{i}",
            case_type="api",
            priority_score=10,
            cluster_key="gf:idor",
        )
    engagement = client.get(f"/engagements/{ENGAGEMENT_KEY}").json()
    state_manager.score_application_units(int(engagement["id"]))
    units = {u["host"]: u for u in client.get(f"{BASE}/application-units").json()}
    # The fixture is only load-bearing if the out-of-scope unit really outranks
    # the in-scope one under the selection ORDER BY.
    assert _ev_rank(units["cotenant.example"]) < _ev_rank(units["app.example"])

    _write_scope(
        isolate_settings,
        hosts=["app.example", "cotenant.example"],
        out_of_scope=["cotenant.example"],
    )

    body = _fetch_by_unit(client, agent="auto", work_class="api").json()

    assert body["unit"] is not None, body
    assert body["unit"]["host"] == "app.example"
    assert body["claimed"]
    assert all(row["host"] == "app.example" for row in body["claimed"])


def _variants_for(path: str) -> list[dict]:
    with _common.get_connection() as connection:
        return [dict(row) for row in connection.execute(
            "SELECT id, method FROM assessment_request_variants WHERE normalized_path = ? ORDER BY id",
            (path,),
        ).fetchall()]


def test_a_known_verb_upgrades_the_unknown_variant_in_place(client, isolate_settings):
    """A verb-less row (js-mining, a bare URL) and a later `METHOD URL` line for
    the same route are one variant: the verb upgrades the UNKNOWN row in place,
    so its observations, coverage items and work item stay attached."""
    _seed(client, isolate_settings)
    url = "https://app.example/api/users?q=1"
    first = _observe(client, url=url, method="UNKNOWN")
    assert first.status_code == 201, first.text
    variant_id = first.json()["request_variant"]["id"]
    work_item_id = first.json()["work_item"]["id"]

    upgraded = _observe(client, url=url, method="GET")
    assert upgraded.status_code == 201, upgraded.text
    assert upgraded.json()["request_variant"]["id"] == variant_id
    assert upgraded.json()["request_variant"]["method"] == "GET"
    assert _variants_for("/api/users") == [{"id": variant_id, "method": "GET"}]
    rows = [row for row in client.get(f"{BASE}/work-items").json() if row["url_path"] == "/api/users"]
    assert [(row["id"], row["method"]) for row in rows] == [(work_item_id, "GET")]


def test_a_verb_less_row_folds_into_the_recorded_verb(client, isolate_settings):
    """The reverse order converges on the same single variant: a bare URL for a
    route a tool already recorded as GET adds an observation, not an UNKNOWN sibling."""
    _seed(client, isolate_settings)
    url = "https://app.example/api/accounts?q=1"
    recorded = _observe(client, url=url, method="GET")
    assert recorded.status_code == 201, recorded.text
    folded = _observe(client, url=url, method="UNKNOWN")
    assert folded.status_code == 201, folded.text
    assert folded.json()["request_variant"]["id"] == recorded.json()["request_variant"]["id"]
    assert _variants_for("/api/accounts") == [
        {"id": recorded.json()["request_variant"]["id"], "method": "GET"}
    ]


def test_a_second_known_verb_still_forks_its_own_variant(client, isolate_settings):
    _seed(client, isolate_settings)
    url = "https://app.example/api/orders?q=1"
    assert _observe(client, url=url, method="UNKNOWN").status_code == 201
    assert _observe(client, url=url, method="GET").status_code == 201
    assert _observe(client, url=url, method="POST").status_code == 201
    assert [row["method"] for row in _variants_for("/api/orders")] == ["GET", "POST"]


def test_a_verb_less_row_never_folds_into_a_non_get_variant(client, isolate_settings):
    """A bare URL says nothing about a write verb: beside a POST-only route it stays
    its own UNKNOWN variant instead of attaching to the POST one."""
    _seed(client, isolate_settings)
    url = "https://app.example/api/login?q=1"
    assert _observe(client, url=url, method="POST").status_code == 201
    assert _observe(client, url=url, method="UNKNOWN").status_code == 201
    assert [row["method"] for row in _variants_for("/api/login")] == ["POST", "UNKNOWN"]


def test_folding_a_verb_less_row_keeps_the_recorded_response_snapshot(client, isolate_settings):
    """A verb-less re-ingest carries no response; folding it into the GET variant
    must not erase the status and snippet the crawler recorded."""
    _seed(client, isolate_settings)
    url = "https://app.example/api/profile?q=1"
    recorded = _observe(
        client, url=url, method="GET", response_status=200, response_snippet='{"ok":true}'
    )
    assert recorded.status_code == 201, recorded.text
    assert _observe(client, url=url, method="UNKNOWN").status_code == 201
    rows = [row for row in client.get(f"{BASE}/work-items").json() if row["url_path"] == "/api/profile"]
    assert [(row["response_status"], row["response_snippet"]) for row in rows] == [(200, '{"ok":true}')]
