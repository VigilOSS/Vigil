"""W2 — coverage ledger: per-host route counts, real_app/OR-inclusion, and the
measured + VISIBLE coverage-state projection.

The ledger is the centerpiece: it makes an uncovered in-scope host obvious at a
glance. These tests pin the BLUNT route-count heuristic (>=6 live routes), the
OR-inclusion that catches small high-value APIs under the threshold, the
small-surface exclusion, the zero-route "discovery_incomplete" state, the WAF
"needs_browser_reprobe" surfacing, and
the rule that a RECORDED VERDICT (a finding) — not a mere completed dispatch —
is what flips a host to ``covered``.
"""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
from types import SimpleNamespace

from assess.lib import coverage_checks as cc
from assess.commands import coverage as coverage_cmd
from assess.lib.config import Config
from _fake_client import FakeAssessmentClient, StubClient, host_of


# --------------------------------------------------------------------------- #
# work-item seeding helpers
#
# The former per-engagement ``cases.db`` ``work_items`` table was folded into
# the orchestrator backend; ``load_route_stats_by_host`` now reads the buffer
# through ``client.get_all_pages("work-items")``. These helpers seed that same
# durable state on the backend-less ``FakeAssessmentClient`` instead of a local
# sqlite db.
# --------------------------------------------------------------------------- #


def _make_fake() -> FakeAssessmentClient:
    return FakeAssessmentClient()


def _insert_work_item(
    fake,
    *,
    queue_key: str,
    url: str,
    url_path: str,
    case_type: str = "api",
    status: str = "pending",
    response_status: int | None = 200,
    live_status: str | None = None,
) -> None:
    # ``add_row`` auto-derives the row's ``host`` column from ``url`` — the same
    # column ``load_route_stats_by_host`` groups on — so no host is passed here.
    fake.add_row(
        queue_key=queue_key,
        method="GET",
        url=url,
        url_path=url_path,
        type=case_type,
        source="test",
        status=status,
        response_status=response_status,
        live_status=live_status,
        query_params="{}",
        body_params="{}",
    )


def _cfg(eng_dir: Path) -> Config:
    return Config(
        base_url="http://127.0.0.1:18000",
        engagement_dir=str(eng_dir),
        engagement_key="2026-06-26-000000-ledger",
        agent_root=str(eng_dir / "agent"),
    )


def _empty_verdict() -> dict:
    return {
        "has_finding": False,
        "cleared": False,
        "finding_count": 0,
        "negative_count": 0,
        "verified_count": 0,
        "clearing_count": 0,
        "unverified_count": 0,
        "strongest_status": None,
        "max_severity": None,
        "auth_contexts": [],
        "verification_statuses": [],
        "slugs": [],
        "clearing_slugs": [],
        "unverified_slugs": [],
    }


def _verdict(**over) -> dict:
    """A host whose one finding has a final verification (it clears the host)."""
    base = _empty_verdict()
    base.update({"has_finding": True, "cleared": True, "finding_count": 1, "clearing_count": 1})
    base.update(over)
    return base


def _host_verdict(record_id: int = 3, *, clears: bool = True, problems=None) -> dict:
    return {
        "id": record_id,
        "host": "app.target.example",
        "verdict": "tested_clean",
        "probe_run_ids": [41],
        "reason": "tested clean",
        "agent_id": "VA-LANE-1",
        "clears": clears,
        "problems": list(problems or []),
    }


def _per_host_payload(*, hosts=None, finding_verdicts=None, host_verdicts=None) -> dict:
    return {
        "objectives": [
            "waf_tier",
            "service_inventory",
            "directory_fuzz",
            "tech_fingerprint",
            "osint",
        ],
        "hosts": hosts or [],
        "finding_verdicts": finding_verdicts or {},
        "host_verdicts": host_verdicts or {},
        "engagement_signals": {},
    }


def _host_row(host: str, *, waf: bool = False) -> dict:
    def cell(met: bool) -> dict:
        return {"met": met, "evidence": [], "deferred": False}

    return {
        "host": host,
        "outcomes": {
            "waf_tier": {**cell(waf), "waf_detected": waf},
            "service_inventory": cell(True),
            "directory_fuzz": cell(False),
            "tech_fingerprint": cell(False),
            "osint": cell(False),
        },
        "unmet_objectives": [],
        "deferred_objectives": [],
        "deferrals": [],
    }


def test_dispatch_host_lanes_resolve_concrete_application_units():
    dispatches = [
        {
            "agent_id": "va-1",
            "agent_role": "vulnerability-analyst",
            "application_unit_id": 7,
        },
        {
            "agent_id": "va-unattributed",
            "agent_role": "vulnerability-analyst",
            "application_unit_id": None,
        },
    ]
    units = [{"id": 7, "host": "app.example.com", "path_prefix": "/api"}]
    assert cc.dispatched_hosts_from_rows(dispatches, units) == {
        "app.example.com": ["vulnerability-analyst"]
    }


# --------------------------------------------------------------------------- #
# load_route_stats_by_host
# --------------------------------------------------------------------------- #


def test_route_stats_counts_distinct_live_paths():
    fake = _make_fake()
    base = "https://a.example.com"
    for i in range(3):
        _insert_work_item(
            fake, queue_key=f"k{i}", url=f"{base}/p{i}", url_path=f"/p{i}",
            response_status=200,
        )
    # Duplicate path (different query) — distinct by url_path, counts once.
    _insert_work_item(
        fake, queue_key="kdup", url=f"{base}/p0?x=1", url_path="/p0", response_status=200,
    )
    # A dead path: counts toward total but NOT live.
    _insert_work_item(
        fake, queue_key="kdead", url=f"{base}/dead", url_path="/dead",
        response_status=0, live_status="blackholed@5m",
    )
    # host_root crawl seed — excluded from routes entirely.
    _insert_work_item(
        fake, queue_key="kroot", url=base, url_path="/", case_type="host_root",
        response_status=200,
    )

    stats = cc.load_route_stats_by_host(fake)
    assert "a.example.com" in stats
    row = stats["a.example.com"]
    assert row["live_routes"] == 3
    assert row["total_routes"] == 4  # 3 live + 1 dead, host_root excluded


def test_route_stats_live_status_stamp_counts_as_live():
    fake = _make_fake()
    _insert_work_item(
        fake, queue_key="k1", url="https://b.example.com/x", url_path="/x",
        response_status=0, live_status="live@9m",
    )
    stats = cc.load_route_stats_by_host(fake)
    assert stats["b.example.com"]["live_routes"] == 1


def test_route_stats_detects_api_auth_graphql():
    fake = _make_fake()
    host = "https://api.example.com"
    _insert_work_item(fake, queue_key="kapi", url=f"{host}/api/v1/users", url_path="/api/v1/users")
    _insert_work_item(fake, queue_key="kauth", url=f"{host}/login", url_path="/login")
    _insert_work_item(fake, queue_key="kgql", url=f"{host}/graphql", url_path="/graphql")
    stats = cc.load_route_stats_by_host(fake)["api.example.com"]
    assert stats["api_like"] is True
    assert stats["auth_like"] is True
    assert stats["graphql_like"] is True


def test_route_stats_empty_buffer_is_empty():
    # The former "missing cases.db → {}" concept is gone now that the buffer
    # lives behind the backend; an EMPTY work-item buffer yields an empty map.
    assert cc.load_route_stats_by_host(_make_fake()) == {}


# --------------------------------------------------------------------------- #
# build_coverage_ledger — state machine
# --------------------------------------------------------------------------- #


def _ledger(**over):
    kwargs = dict(
        scope_data={"hosts": ["target.example", "*.target.example"]},
        route_stats_by_host={},
        per_host_payload=_per_host_payload(),
        dispatched_hosts={},
        route_threshold=6,
    )
    kwargs.update(over)
    return cc.build_coverage_ledger(**kwargs)


def _row_for(ledger: dict, host: str) -> dict:
    rows = {r["host"]: r for r in ledger["hosts"]}
    assert host in rows, f"{host} not in ledger: {list(rows)}"
    return rows[host]


def test_real_app_over_threshold_without_finding_is_uncovered():
    host = "app.target.example"
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 8, "total_routes": 8,
                                    "api_like": False, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=_per_host_payload(hosts=[_host_row(host)]),
    )
    row = _row_for(ledger, host)
    assert row["real_app"] is True
    assert row["route_count"] == 8
    assert row["coverage_state"] == "uncovered"
    assert row["has_recorded_verdict"] is False


def test_real_app_with_finding_is_covered():
    host = "app.target.example"
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 8, "total_routes": 8,
                                    "api_like": False, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=_per_host_payload(
            hosts=[_host_row(host)],
            finding_verdicts={host: _verdict(verified_count=1, strongest_status="active")},
        ),
    )
    row = _row_for(ledger, host)
    assert row["coverage_state"] == "covered"
    assert row["has_recorded_verdict"] is True
    assert row["finding_verdict"]["has_finding"] is True


def test_dedicated_lane_without_finding_stays_uncovered():
    """A shallow lane (completed dispatch) must NOT clear a host."""
    host = "app.target.example"
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 8, "total_routes": 8,
                                    "api_like": False, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=_per_host_payload(hosts=[_host_row(host)]),
        dispatched_hosts={host: ["vulnerability-analyst"]},
    )
    row = _row_for(ledger, host)
    assert row["dedicated_lane"] is True
    assert row["lane_roles"] == ["vulnerability-analyst"]
    assert row["coverage_state"] == "uncovered"


def test_small_api_under_threshold_is_real_app_via_or_inclusion():
    """Crown-jewel microservices are few-paths/high-value: the OR-inclusion
    keeps a 2-route API surface in the ledger as a real_app gap."""
    host = "api.target.example"
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 2, "total_routes": 2,
                                    "api_like": True, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=_per_host_payload(hosts=[_host_row(host)]),
    )
    row = _row_for(ledger, host)
    assert row["real_app"] is True
    assert row["api_auth_graphql"] is True
    assert row["coverage_state"] == "uncovered"


def test_parking_host_excluded():
    host = "parked.target.example"
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 1, "total_routes": 1,
                                    "api_like": False, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=_per_host_payload(hosts=[_host_row(host)]),
    )
    row = _row_for(ledger, host)
    assert row["real_app"] is False
    assert row["coverage_state"] == "excluded"


def test_a_zero_route_host_reads_discovery_incomplete_not_excluded():
    """No live route recorded is an unmeasured host, not a dead or parking one:
    the ledger names it with its own state, a count and the listing command."""
    host = "spa.target.example"
    ledger = _ledger(per_host_payload=_per_host_payload(hosts=[_host_row(host)]))
    row = _row_for(ledger, host)
    assert row["real_app"] is False
    assert row["coverage_state"] == "discovery_incomplete"
    assert ledger["summary"]["discovery_incomplete"] == 1
    assert ledger["summary"]["excluded"] == 0
    text = "\n".join(cc.render_coverage_ledger_text(ledger))
    assert "=> DISCOVERY-INCOMPLETE" in text
    assert "1 discovery-incomplete" in text
    assert "vigil assess coverage --state discovery_incomplete" in text


def test_a_host_whose_recorded_paths_all_answered_dead_is_excluded_not_discovery_incomplete():
    """An enumerated host whose every recorded path answered a non-live status was
    measured dead; only a host with no route answered live or dead is unmeasured."""
    fake = _make_fake()
    base = "https://gone.target.example"
    for index, status in enumerate((404, 410, 503)):
        _insert_work_item(fake, queue_key=f"k{index}", url=f"{base}/p{index}",
                          url_path=f"/p{index}", response_status=status)
    stats = cc.load_route_stats_by_host(fake)
    assert stats["gone.target.example"]["dead_routes"] == 3
    ledger = _ledger(route_stats_by_host=stats)
    row = _row_for(ledger, "gone.target.example")
    assert (row["route_count"], row["dead_routes"]) == (0, 3)
    assert row["coverage_state"] == "excluded"
    assert ledger["summary"]["discovery_incomplete"] == 0
    assert "routes=0 dead=3" in "\n".join(cc.render_coverage_ledger_text(ledger))


def test_a_host_whose_paths_never_answered_is_still_discovery_incomplete():
    """Ingested paths that no probe answered measure nothing: still unmeasured. The
    backend stores an unprobed path's status as 0 (its column default), never null."""
    fake = _make_fake()
    base = "https://spa.target.example"
    for index, status in enumerate((0, 0, None)):
        _insert_work_item(fake, queue_key=f"k{index}", url=f"{base}/p{index}",
                          url_path=f"/p{index}", response_status=status)
    stats = cc.load_route_stats_by_host(fake)
    assert stats["spa.target.example"]["dead_routes"] == 0
    row = _row_for(_ledger(route_stats_by_host=stats), "spa.target.example")
    assert row["coverage_state"] == "discovery_incomplete"


def test_a_zero_route_waf_host_needs_browser_reprobe():
    host = "waf.target.example"
    ledger = _ledger(per_host_payload=_per_host_payload(hosts=[_host_row(host, waf=True)]))
    assert _row_for(ledger, host)["coverage_state"] == "needs_browser_reprobe"


def test_waf_host_low_routes_needs_browser_reprobe():
    host = "waf.target.example"
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 2, "total_routes": 2,
                                    "api_like": False, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=_per_host_payload(hosts=[_host_row(host, waf=True)]),
    )
    row = _row_for(ledger, host)
    assert row["waf"] is True
    assert row["needs_browser_reprobe"] is True
    assert row["coverage_state"] == "needs_browser_reprobe"


def test_waf_host_with_finding_is_covered_not_reprobe():
    host = "waf.target.example"
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 2, "total_routes": 2,
                                    "api_like": False, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=_per_host_payload(
            hosts=[_host_row(host, waf=True)],
            finding_verdicts={host: _verdict()},
        ),
    )
    row = _row_for(ledger, host)
    assert row["coverage_state"] == "covered"


def test_finding_only_host_is_real_app_and_covered():
    """A host with a verdict but no recon routes is a real target — covered."""
    host = "admin.target.example"
    ledger = _ledger(
        per_host_payload=_per_host_payload(
            finding_verdicts={host: _verdict(max_severity="high")},
        ),
    )
    row = _row_for(ledger, host)
    assert row["real_app"] is True
    assert row["coverage_state"] == "covered"


def test_out_of_scope_host_excluded_from_ledger():
    host = "vendor.target.example"
    ledger = _ledger(
        scope_data={"hosts": ["*.target.example"], "out_of_scope": ["vendor.target.example"]},
        route_stats_by_host={host: {"live_routes": 9, "total_routes": 9,
                                    "api_like": True, "auth_like": False,
                                    "graphql_like": False}},
    )
    assert host not in {r["host"] for r in ledger["hosts"]}


def test_a_subdomain_of_a_literal_scope_host_is_listed_and_flagged_not_dropped():
    """Coverage (and the report gate) counts a literal root's subdomains while
    the scope oracle admits only the literal: the ledger shows such a host, flags it,
    and names the out_of_scope remedy instead of hiding it."""
    host = "cdn.target.example"
    ledger = _ledger(
        scope_data={"hosts": ["target.example"]},
        route_stats_by_host={host: dict(_EIGHT_ROUTES)},
    )
    row = _row_for(ledger, host)
    assert row["coverage_state"] == "uncovered"
    assert row["execution_scope_refused"] is True
    assert ledger["summary"]["execution_scope_refused"] == 1
    text = "\n".join(cc.render_coverage_ledger_text(ledger))
    assert "exec-refused" in text
    advisory = text[text.index("EXECUTION SCOPE"):]
    assert host in advisory and "out_of_scope" in advisory and "scope explain" in advisory


def test_units_on_hosts_execution_scope_refuses_are_named_with_the_remedy():
    units = [
        {"application_unit_id": 4, "host": "cdn.target.example", "path_prefix": "/"},
        {"application_unit_id": 5, "host": "target.example", "path_prefix": "/api"},
        {"application_unit_id": 6, "host": "cdn.target.example", "path_prefix": "/v2"},
    ]
    refused = cc.execution_refused_units(units, {"hosts": ["target.example"]})
    assert refused == [{"host": "cdn.target.example", "application_unit_ids": [4, 6]}]
    lines = cc.render_execution_refused_advisory(refused)
    assert "cdn.target.example" in lines[-1] and "4, 6" in lines[-1]
    assert any("out_of_scope" in line for line in lines)
    assert cc.execution_refused_units(units, {"hosts": ["*.target.example"]}) == []


def test_a_scope_listing_no_hosts_names_that_cause_not_the_literal_subdomain_one():
    """With no `hosts` allowlist coverage admits every host and the scope oracle none:
    the advisory says scope.json lists no hosts instead of blaming a literal's subdomains."""
    host = "app.target.example"
    ledger = _ledger(scope_data={"hosts": []}, route_stats_by_host={host: dict(_EIGHT_ROUTES)})
    assert _row_for(ledger, host)["execution_scope_refused"] is True
    text = "\n".join(cc.render_coverage_ledger_text(ledger))
    advisory = text[text.index("EXECUTION SCOPE"):]
    assert "lists no hosts" in advisory and "subdomains" not in advisory
    units = [{"application_unit_id": 4, "host": host, "path_prefix": "/"}]
    refused = cc.execution_refused_units(units, {"hosts": []})
    assert refused == [{"host": host, "application_unit_ids": [4]}]
    lines = cc.render_execution_refused_advisory(refused, scope_lists_no_hosts=True)
    assert "lists no hosts" in lines[0] and "subdomains" not in lines[0]


def test_a_completeness_deferred_host_reads_deferred_not_uncovered():
    """The report gate honours a coverage_completeness_deferral; the ledger
    renders the backend's deferral state instead of calling the host a gap."""
    host = "app.target.example"
    payload = _per_host_payload(hosts=[_host_row(host)])
    payload["completeness_deferrals"] = {
        "engagement_wide_decision_ids": [],
        "hosts": {host: [17]},
    }
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 8, "total_routes": 8,
                                    "api_like": False, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=payload,
    )
    row = _row_for(ledger, host)
    assert row["coverage_state"] == "deferred"
    assert row["completeness_deferral_ids"] == [17]
    assert ledger["summary"]["deferred"] == 1
    assert ledger["summary"]["uncovered"] == 0
    text = "\n".join(cc.render_coverage_ledger_text(ledger))
    assert "DEFERRED" in text and "decision 17" in text


def test_an_engagement_wide_completeness_deferral_defers_every_gap():
    host = "app.target.example"
    payload = _per_host_payload(hosts=[_host_row(host)])
    payload["completeness_deferrals"] = {
        "engagement_wide_decision_ids": [5],
        "hosts": {},
    }
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 8, "total_routes": 8,
                                    "api_like": False, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=payload,
    )
    assert _row_for(ledger, host)["completeness_deferral_ids"] == [5]
    assert _row_for(ledger, host)["coverage_state"] == "deferred"


def test_a_negative_only_verdict_renders_as_a_negative():
    host = "app.target.example"
    ledger = _ledger(
        route_stats_by_host={host: {"live_routes": 8, "total_routes": 8,
                                    "api_like": False, "auth_like": False,
                                    "graphql_like": False}},
        per_host_payload=_per_host_payload(
            hosts=[_host_row(host)],
            finding_verdicts={host: _verdict(finding_count=2, clearing_count=2, negative_count=2)},
        ),
    )
    assert _row_for(ledger, host)["coverage_state"] == "covered"
    text = "\n".join(cc.render_coverage_ledger_text(ledger))
    assert "verdict=negative(2)" in text


_EIGHT_ROUTES = {"live_routes": 8, "total_routes": 8, "api_like": False,
                 "auth_like": False, "graphql_like": False}


def test_an_unverified_finding_does_not_cover_and_is_named():
    host = "app.target.example"
    ledger = _ledger(
        route_stats_by_host={host: dict(_EIGHT_ROUTES)},
        per_host_payload=_per_host_payload(
            hosts=[_host_row(host)],
            finding_verdicts={host: _verdict(
                cleared=False, clearing_count=0, unverified_count=1,
                unverified_slugs=["VA-010"],
            )},
        ),
    )
    row = _row_for(ledger, host)
    assert row["real_app"] is True
    assert row["has_recorded_verdict"] is False
    assert row["coverage_state"] == "uncovered"
    text = "\n".join(cc.render_coverage_ledger_text(ledger))
    assert "VA-010" in text
    assert "vigil assess host-verdict record --host app.target.example" in text


def test_a_tested_clean_host_verdict_covers_the_host():
    host = "app.target.example"
    ledger = _ledger(
        route_stats_by_host={host: dict(_EIGHT_ROUTES)},
        per_host_payload=_per_host_payload(
            hosts=[_host_row(host)], host_verdicts={host: [_host_verdict()]},
        ),
    )
    row = _row_for(ledger, host)
    assert row["coverage_state"] == "covered"
    assert row["has_recorded_verdict"] is True
    assert row["host_verdict_ids"] == [3]
    text = "\n".join(cc.render_coverage_ledger_text(ledger))
    assert "verdict=tested-clean(1)" in text


def test_a_host_verdict_that_no_longer_clears_leaves_the_host_uncovered():
    host = "app.target.example"
    stale = _host_verdict(clears=False, problems=["probe run 41 has result_status blocked"])
    ledger = _ledger(
        route_stats_by_host={host: dict(_EIGHT_ROUTES)},
        per_host_payload=_per_host_payload(
            hosts=[_host_row(host)], host_verdicts={host: [stale]},
        ),
    )
    row = _row_for(ledger, host)
    assert row["coverage_state"] == "uncovered"
    text = "\n".join(cc.render_coverage_ledger_text(ledger))
    assert "host verdict 3 no longer clears it: probe run 41 has result_status blocked" in text


def test_route_stats_name_the_token_that_classified_the_host():
    fake = _make_fake()
    _insert_work_item(
        fake, queue_key="k1", url="https://blog.example.com/authors/jane",
        url_path="/authors/jane", response_status=200,
    )
    stats = cc.load_route_stats_by_host(fake)["blog.example.com"]
    assert stats["high_value_match"] == {"token": "/auth", "path": "/authors/jane"}
    ledger = _ledger(
        scope_data={"hosts": ["*.example.com"]},
        route_stats_by_host={"blog.example.com": stats},
    )
    row = _row_for(ledger, "blog.example.com")
    assert row["real_app"] is True
    assert "'/auth'" in row["real_app_reason"]
    assert "/authors/jane" in row["real_app_reason"]


def test_summary_counts_each_state():
    payload_hosts = [
        _host_row("covered.target.example"),
        _host_row("uncovered.target.example"),
        _host_row("waf.target.example", waf=True),
        _host_row("parked.target.example"),
    ]
    ledger = _ledger(
        route_stats_by_host={
            "covered.target.example": {"live_routes": 8, "total_routes": 8,
                                   "api_like": False, "auth_like": False, "graphql_like": False},
            "uncovered.target.example": {"live_routes": 8, "total_routes": 8,
                                     "api_like": False, "auth_like": False, "graphql_like": False},
            "waf.target.example": {"live_routes": 1, "total_routes": 1,
                               "api_like": False, "auth_like": False, "graphql_like": False},
            "parked.target.example": {"live_routes": 1, "total_routes": 1,
                                  "api_like": False, "auth_like": False, "graphql_like": False},
        },
        per_host_payload=_per_host_payload(
            hosts=payload_hosts,
            finding_verdicts={"covered.target.example": _verdict()},
        ),
    )
    summary = ledger["summary"]
    assert summary["covered"] == 1
    assert summary["uncovered"] == 1
    assert summary["needs_browser_reprobe"] == 1
    assert summary["excluded"] == 1
    assert summary["total"] == 4


# --------------------------------------------------------------------------- #
# command — end-to-end render
# --------------------------------------------------------------------------- #


class FakeClient(StubClient):
    def __init__(self, *, per_host_payload, dispatches=None):
        self._per_host_payload = per_host_payload
        self._dispatches = dispatches or []
        self.calls: list[str] = []
        # Folded-in work-item buffer the command reads via
        # ``load_route_stats_by_host`` → ``get_all_pages("work-items")``.
        self._rows: list[dict] = []
        self._next_id = 0

    def add_row(self, **fields) -> dict:
        row = dict(fields)
        self._next_id += 1
        row.setdefault("id", self._next_id)
        if "host" not in row and row.get("url"):
            row["host"] = host_of(row["url"])
        self._rows.append(row)
        return row

    def get_all_pages(self, endpoint: str, **kwargs):
        path = endpoint.partition("?")[0].strip("/")
        if path == "work-items":
            return list(self._rows)
        return []

    def get(self, endpoint: str):
        self.calls.append(endpoint)
        if endpoint == "coverage-readiness/by-host":
            return self._per_host_payload
        if endpoint == "application-units":
            return []
        raise AssertionError(f"unexpected endpoint {endpoint}")

    def list_dispatches(self, **filters):
        return self._dispatches


def _write_scope(eng_dir: Path, hosts: list[str]) -> None:
    (eng_dir / "scope.json").write_text(
        json.dumps({"hosts": hosts, "current_phase": "consume"}), encoding="utf-8"
    )


def test_command_json_output_flags_uncovered_gap(tmp_path, monkeypatch):
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir()
    _write_scope(eng_dir, ["target.example", "*.target.example"])

    payload = _per_host_payload(hosts=[_host_row("app.target.example")])
    fake = FakeClient(per_host_payload=payload)
    base = "https://app.target.example"
    for i in range(7):
        _insert_work_item(fake, queue_key=f"k{i}", url=f"{base}/p{i}", url_path=f"/p{i}")

    monkeypatch.setattr(coverage_cmd, "load_config", lambda _flag: _cfg(eng_dir))
    monkeypatch.setattr(coverage_cmd, "AssessmentClient", lambda *a, **k: fake)

    args = SimpleNamespace(engagement_dir=str(eng_dir), route_threshold=6, as_json=True)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        coverage_cmd.run(args)

    data = json.loads(out.getvalue())
    rows = {r["host"]: r for r in data["hosts"]}
    assert rows["app.target.example"]["coverage_state"] == "uncovered"
    assert data["summary"]["uncovered"] == 1


def test_command_text_output_surfaces_uncovered_block(tmp_path, monkeypatch):
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir()
    _write_scope(eng_dir, ["target.example", "*.target.example"])

    payload = _per_host_payload(hosts=[_host_row("app.target.example")])
    fake = FakeClient(per_host_payload=payload)
    base = "https://app.target.example"
    for i in range(7):
        _insert_work_item(fake, queue_key=f"k{i}", url=f"{base}/p{i}", url_path=f"/p{i}")

    monkeypatch.setattr(coverage_cmd, "load_config", lambda _flag: _cfg(eng_dir))
    monkeypatch.setattr(coverage_cmd, "AssessmentClient", lambda *a, **k: fake)

    args = SimpleNamespace(engagement_dir=str(eng_dir), route_threshold=6, as_json=False)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        coverage_cmd.run(args)

    text = out.getvalue()
    assert "app.target.example" in text
    assert "uncovered" in text.lower()


def _two_state_fake(eng_dir: Path) -> FakeClient:
    _write_scope(eng_dir, ["target.example", "*.target.example"])
    payload = _per_host_payload(
        hosts=[_host_row("app.target.example"), _host_row("spa.target.example")]
    )
    fake = FakeClient(per_host_payload=payload)
    base = "https://app.target.example"
    for i in range(7):
        _insert_work_item(fake, queue_key=f"k{i}", url=f"{base}/p{i}", url_path=f"/p{i}")
    return fake


def test_command_state_filter_lists_only_that_state_and_says_what_it_left_out(
    tmp_path, monkeypatch
):
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir()
    fake = _two_state_fake(eng_dir)
    monkeypatch.setattr(coverage_cmd, "load_config", lambda _flag: _cfg(eng_dir))
    monkeypatch.setattr(coverage_cmd, "AssessmentClient", lambda *a, **k: fake)

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        coverage_cmd.run(SimpleNamespace(
            engagement_dir=str(eng_dir), route_threshold=6, as_json=True,
            state="discovery_incomplete",
        ))
    data = json.loads(out.getvalue())
    assert [row["host"] for row in data["hosts"]] == ["spa.target.example"]
    assert data["state_filter"] == "discovery_incomplete"
    assert data["summary"]["total"] == 2
    assert data["summary"]["uncovered"] == 1

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        coverage_cmd.run(SimpleNamespace(
            engagement_dir=str(eng_dir), route_threshold=6, as_json=False,
            state="discovery_incomplete",
        ))
    text = out.getvalue()
    assert "spa.target.example" in text
    assert "app.target.example" not in text
    assert "1 of 2" in text


def test_command_state_filter_refused_outside_the_per_host_ledger(tmp_path, monkeypatch):
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir()
    monkeypatch.setattr(coverage_cmd, "load_config", lambda _flag: _cfg(eng_dir))
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            coverage_cmd.run(SimpleNamespace(
                engagement_dir=str(eng_dir), route_threshold=6, as_json=False,
                by_family=True, state="discovery_incomplete",
            ))
        except SystemExit as exc:
            assert exc.code == 2
        else:
            raise AssertionError("--state with --by-family was not refused")
    assert "--state" in err.getvalue()


class _GridClient(FakeClient):
    def __init__(self, grid):
        super().__init__(per_host_payload=_per_host_payload())
        self._grid = grid

    def get(self, endpoint: str):
        if endpoint.startswith("coverage-readiness/by-family"):
            return self._grid
        return super().get(endpoint)


def test_by_family_and_for_dispatch_name_units_execution_scope_refuses(tmp_path, monkeypatch):
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir()
    _write_scope(eng_dir, ["target.example"])
    grid = {"units": [{"application_unit_id": 9, "host": "cdn.target.example",
                       "port_class": "https", "path_prefix": "/", "deep_required": True,
                       "families": []}],
            "totals": {"units": 1, "cells": 0}}
    monkeypatch.setattr(coverage_cmd, "load_config", lambda _flag: _cfg(eng_dir))
    monkeypatch.setattr(coverage_cmd, "AssessmentClient", lambda *a, **k: _GridClient(grid))

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        coverage_cmd.run(SimpleNamespace(engagement_dir=str(eng_dir), route_threshold=6,
                                         as_json=False, by_family=True))
    assert "cdn.target.example (application-unit ids: 9)" in out.getvalue()

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        coverage_cmd.run(SimpleNamespace(engagement_dir=str(eng_dir), route_threshold=6,
                                         as_json=True, by_family=True))
    assert json.loads(out.getvalue()) == grid
    assert "out_of_scope" in err.getvalue()

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        coverage_cmd.run(SimpleNamespace(engagement_dir=str(eng_dir), route_threshold=6, as_json=False,
                                         for_dispatch=True, host="cdn.target.example"))
    assert "EXECUTION SCOPE" not in out.getvalue()
    assert "cdn.target.example" in err.getvalue()


# --------------------------------------------------------------------------- #
# dispatch reads are complete past one backend page
# --------------------------------------------------------------------------- #


class _PagedDispatchClient(FakeClient):
    """Answers ``list_dispatches`` the way the backend does: one window per call."""

    def __init__(self, *, dispatches, per_host_payload=None, units=None):
        super().__init__(per_host_payload=per_host_payload or _per_host_payload())
        self._all_dispatches = dispatches
        self._units = units or []
        self.dispatch_windows: list[tuple[int, int, dict]] = []

    def get(self, endpoint: str):
        if endpoint == "application-units":
            return self._units
        return super().get(endpoint)

    def list_dispatches(self, **filters):
        limit = int(filters.pop("limit", 100))
        offset = int(filters.pop("offset", 0))
        self.dispatch_windows.append((limit, offset, dict(filters)))
        rows = [
            row for row in self._all_dispatches
            if not filters.get("status") or row.get("status") == filters["status"]
        ]
        return rows[offset:offset + limit]


def _filler_dispatches(count: int, *, status: str = "completed") -> list[dict]:
    return [
        {"agent_id": f"filler-{index}", "agent_role": "recon-specialist",
         "status": status, "application_unit_id": None, "task": f"filler {index}"}
        for index in range(count)
    ]


def test_dedicated_lane_found_past_the_first_thousand_dispatches(tmp_path, monkeypatch):
    eng_dir = tmp_path / "eng"
    eng_dir.mkdir()
    _write_scope(eng_dir, ["app.target.example"])
    lane = {"agent_id": "va-late", "agent_role": "vulnerability-analyst",
            "status": "completed", "application_unit_id": 9}
    fake = _PagedDispatchClient(
        dispatches=[*_filler_dispatches(1000), lane],
        per_host_payload=_per_host_payload(hosts=[_host_row("app.target.example")]),
        units=[{"id": 9, "host": "app.target.example", "path_prefix": "/"}],
    )
    monkeypatch.setattr(coverage_cmd, "load_config", lambda _flag: _cfg(eng_dir))
    monkeypatch.setattr(coverage_cmd, "AssessmentClient", lambda *a, **k: fake)

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        coverage_cmd.run(SimpleNamespace(
            engagement_dir=str(eng_dir), route_threshold=6, as_json=True,
        ))

    rows = {r["host"]: r for r in json.loads(out.getvalue())["hosts"]}
    assert rows["app.target.example"]["dedicated_lane"] is True
    assert [window[1] for window in fake.dispatch_windows] == [0, 1000]


def test_prior_dispatch_dedup_reads_every_in_progress_dispatch():
    late = {"agent_id": "va-late", "agent_role": "vulnerability-analyst",
            "status": "in-progress", "task": "Hunt IDOR on /api/orders"}
    fake = _PagedDispatchClient(
        dispatches=[*_filler_dispatches(1000, status="in-progress"), late],
    )

    rows, degraded = cc.fetch_prior_dispatches(fake)

    assert degraded is False
    assert len(rows) == 1001
    assert rows[-1]["agent_id"] == "va-late"
    assert all(window[2] == {"status": "in-progress"} for window in fake.dispatch_windows)
