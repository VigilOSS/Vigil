"""The web host-verdict closeout obligation (ADR 0011, amended by ADR 0049).

An in-scope real-application host blocks the terminal web report edge
(``uncovered_high_route_hosts``) until one of three records clears it:

* a finding on the host whose verification is final (confirmed, downgraded,
  false_positive) or ``blocked``;
* a ``host_verdict`` ``tested_clean`` record citing the probe runs that tested
  the host, each validated on write and re-checked on read; or
* a ``coverage_completeness_deferral`` naming the host (or engagement-wide).

An unverified finding no longer clears a host; the blocker names its slug. The
blocker also names the rule that classified the host (route count, or the path
token and the path it matched) and the commands that clear it.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

from app import db as db_module
from app.services import state_manager


BASE_TMPL = "/engagements/{key}/assessment"
AUTHOR_AGENT_ID = "HOST-VERDICT-AUTHOR"
SIX_PATHS = ["/alpha", "/bravo", "/charlie", "/delta", "/echo", "/foxtrot"]


def _engagement(isolate_settings, client, key: str) -> str:
    eng = Path(isolate_settings["engagements_dir"]) / key
    (eng / "sessions").mkdir(parents=True, exist_ok=True)
    (eng / "engagement.json").write_text(
        json.dumps(
            {
                "key": key,
                "target": "https://example.com",
                "hostname": "example.com",
                "created_at": "2026-12-01T09:00:00Z",
                "engagement_type": "web",
            }
        ),
        encoding="utf-8",
    )
    (eng / "scope.json").write_text(
        json.dumps(
            {
                "hostname": "example.com",
                "hosts": ["example.com"],
                "scope_hosts": ["example.com"],
                "engagement_type": "web",
                "status": "in_progress",
                "current_phase": "consume-test",
            }
        ),
        encoding="utf-8",
    )
    (eng / "findings.md").write_text("# Findings\n", encoding="utf-8")
    assert client.get(f"/engagements/{key}").status_code == 200
    base = BASE_TMPL.format(key=key)
    dispatch = client.post(
        f"{base}/dispatches",
        json={
            "agent_id": AUTHOR_AGENT_ID,
            "agent_role": "vulnerability-analyst",
            "task": "Test Acme hosts",
        },
    )
    assert dispatch.status_code == 201, dispatch.text
    return base


def _routes(client, base: str, host: str, paths: list[str]) -> None:
    for path in paths:
        resp = client.post(
            f"{base}/request-observations",
            json={
                "url": f"https://{host}{path}",
                "method": "GET",
                "discovery_source": "test",
                "response_status": 200,
            },
        )
        assert resp.status_code == 201, resp.text


def _probe(
    client,
    base: str,
    *,
    host: str,
    result_status: str = "tested",
    attack_family: str = "idor",
    command_run_id: int | None = None,
    lens: str = "",
) -> int:
    payload = {
        "target_host": host,
        "target_path": "/alpha",
        "auth_context": "member",
        "input_slot": "path:id",
        "attack_family": attack_family,
        "tool_name": "manual",
        "agent_name": AUTHOR_AGENT_ID,
        "result_status": result_status,
        "evidence_ref": "scans/acme-probe.txt",
        "lens": lens,
    }
    if command_run_id is not None:
        payload["command_run_id"] = command_run_id
    resp = client.post(f"{base}/probe-runs", json=payload)
    assert resp.status_code == 201, resp.text
    return int(resp.json()["id"])


def _command_run(client, base: str, *, host: str, status: str = "completed", return_code: int = 0) -> int:
    resp = client.post(
        f"{base}/command-runs",
        json={
            "run_uuid": f"host-verdict-{uuid.uuid4().hex[:12]}",
            "command": f"curl -sS https://{host}/alpha",
            "argv": ["curl", "-sS", f"https://{host}/alpha"],
            "tool_name": "curl",
            "agent_name": AUTHOR_AGENT_ID,
            "phase": "consume-test",
            "status": status,
            "return_code": return_code,
            "timed_out": status == "timed_out",
            "target_host": host,
            "started_at": "2026-12-01T09:02:00Z",
            "completed_at": "2026-12-01T09:02:30Z",
        },
    )
    assert resp.status_code == 201, resp.text
    return int(resp.json()["id"])


def _finding(
    client,
    base: str,
    *,
    slug: str,
    host: str,
    severity: str = "low",
    workflow: str = "draft",
    path: str = "/alpha",
) -> None:
    resp = client.post(
        f"{base}/findings",
        json={
            "slug": slug,
            "title": f"Acme candidate {slug}",
            "severity": severity,
            "workflow_status": workflow,
            "verification_status": "unreviewed",
            "canonical_location": f"https://{host}{path}",
            "summary": "candidate",
            "source_name": "vulnerability-analyst",
            "provenance": {"agent_id": AUTHOR_AGENT_ID},
        },
    )
    assert resp.status_code == 201, resp.text


def _set_verification(slug: str, verification_status: str) -> None:
    with db_module.get_connection() as connection:
        connection.execute(
            "UPDATE assessment_findings SET verification_status = ? WHERE slug = ?",
            (verification_status, slug),
        )


def _record(client, base: str, *, host: str, probe_run_ids: list[int], reason: str = "Acme host tested clean"):
    return client.post(
        f"{base}/host-verdicts",
        json={
            "host": host,
            "probe_run_ids": probe_run_ids,
            "reason": reason,
            "agent_id": AUTHOR_AGENT_ID,
        },
    )


def _host_blockers(client, base: str) -> dict[str, dict]:
    resp = client.get(f"{base}/report-readiness")
    assert resp.status_code == 200, resp.text
    return {
        b["host"]: b
        for b in resp.json()["blockers"]
        if b["kind"] == "uncovered_high_route_hosts"
    }


# ---------------------------------------------------------------------------
# Clearing paths
# ---------------------------------------------------------------------------
def test_tested_clean_host_verdict_clears_the_host(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-clear")
    _routes(client, base, "app.example.com", SIX_PATHS)
    probe_id = _probe(client, base, host="app.example.com", result_status="no-signal")
    assert "app.example.com" in _host_blockers(client, base)

    resp = _record(client, base, host="app.example.com", probe_run_ids=[probe_id])

    assert resp.status_code == 201, resp.text
    record = resp.json()
    assert record["host"] == "app.example.com"
    assert record["verdict"] == "tested_clean"
    assert record["probe_run_ids"] == [probe_id]
    assert record["agent_id"] == AUTHOR_AGENT_ID
    assert record["id"] >= 1
    assert "app.example.com" not in _host_blockers(client, base)


def test_recording_a_host_verdict_refreshes_the_summary_report_gate(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-summary")
    _routes(client, base, "app.example.com", SIX_PATHS)
    probe_id = _probe(client, base, host="app.example.com", result_status="no-signal")
    before = client.get(f"{base}/summary")
    assert before.status_code == 200, before.text
    blockers_before = before.json()["report_blocker_count"]

    assert _record(client, base, host="app.example.com", probe_run_ids=[probe_id]).status_code == 201

    after = client.get(f"{base}/summary")
    assert after.status_code == 200, after.text
    assert after.json()["report_blocker_count"] == blockers_before - 1


def test_host_verdict_list_filters_by_host(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-list")
    app_probe = _probe(client, base, host="app.example.com")
    api_probe = _probe(client, base, host="api.example.com")
    assert _record(client, base, host="app.example.com", probe_run_ids=[app_probe]).status_code == 201
    assert _record(client, base, host="api.example.com", probe_run_ids=[api_probe]).status_code == 201

    every = client.get(f"{base}/host-verdicts")
    assert every.status_code == 200, every.text
    assert {row["host"] for row in every.json()} == {"app.example.com", "api.example.com"}

    one = client.get(f"{base}/host-verdicts", params={"host": "API.example.com"})
    assert one.status_code == 200, one.text
    rows = one.json()
    assert [row["host"] for row in rows] == ["api.example.com"]
    assert rows[0]["clears"] is True
    assert rows[0]["problems"] == []


def test_final_or_blocked_finding_clears_the_host(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-final")
    for host, slug, verification in (
        ("a.example.com", "VA-001", "confirmed"),
        ("b.example.com", "VA-002", "downgraded"),
        ("c.example.com", "VA-003", "false_positive"),
        ("d.example.com", "VA-004", "blocked"),
    ):
        _routes(client, base, host, SIX_PATHS)
        _finding(client, base, slug=slug, host=host)
        _set_verification(slug, verification)

    assert _host_blockers(client, base) == {}


def test_a_host_with_only_an_unverified_low_draft_is_not_cleared(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-draft")
    _routes(client, base, "app.example.com", SIX_PATHS)
    _finding(client, base, slug="VA-010", host="app.example.com", severity="low", workflow="draft")

    blocker = _host_blockers(client, base).get("app.example.com")

    assert blocker is not None
    assert blocker["unverified_finding_slugs"] == ["VA-010"]
    assert "VA-010" in blocker["detail"]


def test_pending_runtime_proof_finding_is_named_not_clearing(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-parked")
    _routes(client, base, "app.example.com", SIX_PATHS)
    _finding(client, base, slug="VA-011", host="app.example.com")
    _set_verification("VA-011", "pending_runtime_proof")

    blocker = _host_blockers(client, base)["app.example.com"]

    assert blocker["unverified_finding_slugs"] == ["VA-011"]


# ---------------------------------------------------------------------------
# What the blocker says
# ---------------------------------------------------------------------------
def test_blocker_names_the_classifying_token_and_path(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-token")
    # The superset token list stays: '/auth' still classifies '/authors/...'.
    _routes(client, base, "blog.example.com", ["/authors/jane"])

    blocker = _host_blockers(client, base)["blog.example.com"]

    assert blocker["classified_by"] == {
        "rule": "path_token",
        "token": "/auth",
        "path": "/authors/jane",
    }
    assert "'/auth'" in blocker["detail"]
    assert "/authors/jane" in blocker["detail"]


def test_blocker_names_the_route_count_rule_and_clearing_commands(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-routes")
    _routes(client, base, "app.example.com", SIX_PATHS)

    blocker = _host_blockers(client, base)["app.example.com"]

    assert blocker["classified_by"] == {"rule": "route_count", "route_count": 6, "threshold": 6}
    assert blocker["unverified_finding_slugs"] == []
    message = blocker["detail"]
    assert "vigil assess host-verdict record --host app.example.com" in message
    assert "coverage_completeness_deferral" in message


def test_verdict_whose_probe_later_turns_blocked_no_longer_clears(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-stale")
    _routes(client, base, "app.example.com", SIX_PATHS)
    probe_id = _probe(client, base, host="app.example.com")
    record = _record(client, base, host="app.example.com", probe_run_ids=[probe_id])
    assert record.status_code == 201, record.text
    assert "app.example.com" not in _host_blockers(client, base)

    # Re-recording the same probe under the same agent amends its verdict.
    assert _probe(client, base, host="app.example.com", result_status="blocked") == probe_id

    blocker = _host_blockers(client, base)["app.example.com"]
    stale = blocker["host_verdicts_not_clearing"]
    assert [row["id"] for row in stale] == [record.json()["id"]]
    assert str(probe_id) in stale[0]["problems"][0]
    assert "blocked" in stale[0]["problems"][0]


# ---------------------------------------------------------------------------
# Validation refusals
# ---------------------------------------------------------------------------
def test_refuses_an_unknown_probe_run(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-unknown")
    probe_id = _probe(client, base, host="app.example.com")

    resp = _record(client, base, host="app.example.com", probe_run_ids=[probe_id, 999_999])

    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert "999999" in detail
    assert "no probe run" in detail
    assert client.get(f"{base}/host-verdicts").json() == []


def test_refuses_a_probe_run_on_another_host(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-other")
    other = _probe(client, base, host="api.example.com")
    sub = _probe(client, base, host="www.app.example.com", lens="subdomain")

    resp = _record(client, base, host="app.example.com", probe_run_ids=[other, sub])

    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert f"probe run {other} targets api.example.com" in detail
    assert f"probe run {sub} targets www.app.example.com" in detail


def test_refuses_blocked_and_errored_probe_runs(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-status")
    blocked = _probe(client, base, host="app.example.com", result_status="blocked")
    errored = _probe(client, base, host="app.example.com", result_status="error", lens="err")

    resp = _record(client, base, host="app.example.com", probe_run_ids=[blocked, errored])

    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert f"probe run {blocked} has result_status blocked" in detail
    assert f"probe run {errored} has result_status error" in detail


def test_refuses_a_probe_whose_command_run_failed(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-failed")
    run_id = _command_run(client, base, host="app.example.com", status="failed", return_code=7)
    probe_id = _probe(client, base, host="app.example.com", command_run_id=run_id)

    resp = _record(client, base, host="app.example.com", probe_run_ids=[probe_id])

    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert f"probe run {probe_id}" in detail
    assert f"command run {run_id}" in detail
    assert "failed" in detail


def test_refuses_a_probe_whose_command_run_met_a_waf_challenge(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-waf")
    run_id = _command_run(client, base, host="app.example.com")
    probe_id = _probe(client, base, host="app.example.com", command_run_id=run_id)
    decision = client.post(
        f"{base}/dispatch-decisions",
        json={
            "kind": "egress_decision",
            "surfaced_to_user": True,
            "payload": {
                "subtype": "waf_challenge",
                "verdict": "waf_challenge",
                "reason": "interstitial body",
                "target_host": "app.example.com",
                "provenance": {"command_run_id": run_id},
            },
        },
    )
    assert decision.status_code == 201, decision.text

    resp = _record(client, base, host="app.example.com", probe_run_ids=[probe_id])

    assert resp.status_code == 422, resp.text
    detail = resp.json()["detail"]
    assert f"probe run {probe_id}" in detail
    assert "WAF challenge" in detail
    assert str(decision.json()["id"]) in detail


def test_refuses_an_empty_probe_run_list(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-empty")

    resp = _record(client, base, host="app.example.com", probe_run_ids=[])

    assert resp.status_code == 422, resp.text
    assert "probe_run_ids" in resp.text
    assert "record-probe" in resp.text


def test_refuses_a_blank_reason_and_a_hostless_value(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-blank")
    probe_id = _probe(client, base, host="app.example.com")

    blank = _record(client, base, host="app.example.com", probe_run_ids=[probe_id], reason="   ")
    hostless = _record(client, base, host="/alpha", probe_run_ids=[probe_id])

    assert blank.status_code == 422, blank.text
    assert "reason" in blank.text
    assert hostless.status_code == 422, hostless.text
    assert "host" in hostless.text


def test_probe_anchored_only_by_request_variant_targets_its_variant_host(client, isolate_settings):
    base = _engagement(isolate_settings, client, "2026-12-01-090000-hv-variant")
    _routes(client, base, "app.example.com", ["/alpha"])
    variant = client.get(f"{base}/request-variants").json()[0]
    resp = client.post(
        f"{base}/probe-runs",
        json={
            "request_variant_id": variant["id"],
            "auth_context": "member",
            "input_slot": "path",
            "attack_family": "idor",
            "tool_name": "manual",
            "agent_name": AUTHOR_AGENT_ID,
            "result_status": "tested",
            "evidence_ref": "scans/acme-probe.txt",
        },
    )
    assert resp.status_code == 201, resp.text

    record = _record(client, base, host="app.example.com", probe_run_ids=[int(resp.json()["id"])])

    assert record.status_code == 201, record.text


# ---------------------------------------------------------------------------
# Per-host projection (the coverage ledger reads it)
# ---------------------------------------------------------------------------
def test_per_host_projection_carries_clearing_state(client, isolate_settings):
    key = "2026-12-01-090000-hv-projection"
    base = _engagement(isolate_settings, client, key)
    engagement_id = int(client.get(f"/engagements/{key}").json()["id"])
    _finding(client, base, slug="VA-020", host="app.example.com")
    _finding(client, base, slug="VA-021", host="app.example.com", path="/bravo")
    _set_verification("VA-021", "confirmed")
    probe_id = _probe(client, base, host="api.example.com")
    assert _record(client, base, host="api.example.com", probe_run_ids=[probe_id]).status_code == 201

    body = state_manager.per_host_coverage(engagement_id)

    verdict = body["finding_verdicts"]["app.example.com"]
    assert verdict["has_finding"] is True
    assert verdict["cleared"] is True
    assert verdict["clearing_slugs"] == ["VA-021"]
    assert verdict["unverified_slugs"] == ["VA-020"]
    host_verdicts = body["host_verdicts"]["api.example.com"]
    assert [row["probe_run_ids"] for row in host_verdicts] == [[probe_id]]
    assert host_verdicts[0]["clears"] is True
