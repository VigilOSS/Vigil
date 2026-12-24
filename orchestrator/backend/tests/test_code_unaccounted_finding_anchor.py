"""A file whose only terminal receipt anchors on a finding that stopped
accounting for it says so.

A `finding` receipt accounts for a file only while its finding is reportable
and a root. Killing the finding, or linking it `variant_of` another, leaves
the queue row `done` and its receipts intact, so `admitted_files_unaccounted`
must name the finding, why it stopped counting, and the re-review that
accounts for the file again.
"""
from __future__ import annotations

from test_code_analysis_api import (
    _blocker,
    _claim_file_for_analysis,
    _create_code_parent_finding,
    _network_input_coverage,
    _owned,
    _seed_repo_files,
    _verify_code_finding,
)


def _close_as_finding(client, engagement_key: str, base: str, file_id: int, slug: str) -> int:
    claim = _claim_file_for_analysis(
        client, engagement_key, file_id, agent_name=f"acme-hunter-{slug.lower()}"
    )
    recorded = client.post(f"{base}/analysis-results", json=_owned(
        claim, queue_item_id=claim["id"], disposition="finding", finding_slug=slug,
        evidence=f"Acme parser defect {slug} on the admitted source path.",
    ))
    assert recorded.status_code == 201, recorded.text
    closed = client.post(f"{base}/analysis-queue/done", json=_owned(
        claim, item_ids=[claim["id"]], disposition="finding",
        cwe_coverage=_network_input_coverage(default_effort=80),
    ))
    assert closed.status_code == 200, closed.text
    return int(claim["id"])


def test_unaccounted_blocker_names_the_finding_that_stopped_accounting(
    client, isolate_settings
) -> None:
    engagement_key = "2026-12-24-acme-anchor-lapse"
    repo, files = _seed_repo_files(
        client, isolate_settings, engagement_key, repo_key="acme-anchor-lapse"
    )
    repo_id = int(repo["id"])
    base = f"/engagements/{engagement_key}/assessment/code"
    by_path = {str(row["file_path"]): int(row["id"]) for row in files}
    for slug in ("AC-001", "AC-002", "AC-003"):
        _create_code_parent_finding(
            client, engagement_key, repo_id, slug=slug, allow_remint=True
        )
    _close_as_finding(client, engagement_key, base, by_path["src/parser.py"], "AC-001")
    _close_as_finding(client, engagement_key, base, by_path["src/helpers.py"], "AC-002")

    before = client.get(f"{base}/readiness?target_phase=verify-variant").json()
    assert "admitted_files_unaccounted" not in {
        blocker["code"] for blocker in before["blockers"]
    }

    killed = _verify_code_finding(
        client, engagement_key, repo_id, "AC-001",
        disposition="false_positive",
        reason_code="not-reachable",
        reason_text="The Acme parser rejects the length before the copy.",
        details={"kill_check": 4, "kill_reason": "The length is bounded upstream."},
    )
    assert killed["finding"]["verification_status"] == "false_positive"
    linked = client.post(
        f"/engagements/{engagement_key}/assessment/findings/AC-002/links",
        json={"link_kind": "variant_of", "target_kind": "finding", "target_ref": "AC-003"},
    )
    assert linked.status_code == 200, linked.text

    after = client.get(f"{base}/readiness?target_phase=verify-variant").json()
    blocker = _blocker(after, "admitted_files_unaccounted")
    assert blocker["message"].startswith("Repository has 2 admitted file(s)")
    assert "2 of them were accounted only by `finding` receipts" in blocker["message"]
    assert "AC-001 is false_positive" in blocker["message"]
    assert "AC-002 is a variant of AC-003" in blocker["message"]
    assert "vigil assess code-dispatch reanalyze" in blocker["message"]
    assert blocker["finding_anchor_lapses"] == [
        {
            "finding_slug": "AC-001",
            "finding_status": "false_positive",
            "variant_of": None,
            "file_count": 1,
            "sample_paths": ["src/parser.py"],
            "omitted": 0,
        },
        {
            "finding_slug": "AC-002",
            "finding_status": "active",
            "variant_of": "AC-003",
            "file_count": 1,
            "sample_paths": ["src/helpers.py"],
            "omitted": 0,
        },
    ]


def _lapse_advisories(body: dict) -> list[dict]:
    return [row for row in body.get("advisories") or [] if row.get("kind") == "finding_anchor_lapsed"]


def test_the_kill_and_the_variant_link_name_the_files_they_unaccount(
    client, isolate_settings
) -> None:
    """The write that un-accounts a file says so, instead of leaving it to the
    next readiness read."""
    engagement_key = "2026-12-24-acme-anchor-lapse-write"
    repo, files = _seed_repo_files(
        client, isolate_settings, engagement_key, repo_key="acme-anchor-lapse-write"
    )
    repo_id = int(repo["id"])
    base = f"/engagements/{engagement_key}/assessment/code"
    by_path = {str(row["file_path"]): int(row["id"]) for row in files}
    for slug in ("AC-011", "AC-012", "AC-013"):
        _create_code_parent_finding(
            client, engagement_key, repo_id, slug=slug, allow_remint=True
        )
    _close_as_finding(client, engagement_key, base, by_path["src/parser.py"], "AC-011")
    _close_as_finding(client, engagement_key, base, by_path["src/helpers.py"], "AC-012")

    killed = _verify_code_finding(
        client, engagement_key, repo_id, "AC-011",
        disposition="false_positive",
        reason_code="not-reachable",
        reason_text="The Acme parser rejects the length before the copy.",
        details={"kill_check": 4, "kill_reason": "The length is bounded upstream."},
    )
    [kill_advisory] = _lapse_advisories(killed)
    assert "AC-011 is false_positive" in kill_advisory["detail"]
    assert "src/parser.py" in kill_advisory["detail"]
    assert "code-dispatch reanalyze" in kill_advisory["detail"]

    linked = client.post(
        f"/engagements/{engagement_key}/assessment/findings/AC-012/links",
        json={"link_kind": "variant_of", "target_kind": "finding", "target_ref": "AC-013"},
    )
    assert linked.status_code == 200, linked.text
    [link_advisory] = _lapse_advisories(linked.json())
    assert "AC-012 is a variant of AC-013" in link_advisory["detail"]
    assert "src/helpers.py" in link_advisory["detail"]
    assert "src/parser.py" not in link_advisory["detail"]

    related = client.post(
        f"/engagements/{engagement_key}/assessment/findings/AC-013/links",
        json={"link_kind": "related", "target_kind": "finding", "target_ref": "AC-012"},
    )
    assert related.status_code == 200, related.text
    assert _lapse_advisories(related.json()) == []


def test_a_merge_names_the_files_its_source_unaccounts(client, isolate_settings) -> None:
    engagement_key = "2026-12-24-acme-anchor-lapse-merge"
    repo, files = _seed_repo_files(
        client, isolate_settings, engagement_key, repo_key="acme-anchor-lapse-merge"
    )
    repo_id = int(repo["id"])
    base = f"/engagements/{engagement_key}/assessment/code"
    by_path = {str(row["file_path"]): int(row["id"]) for row in files}
    _create_code_parent_finding(client, engagement_key, repo_id, slug="AC-021", allow_remint=True)
    _create_code_parent_finding(
        client, engagement_key, repo_id, slug="AC-022", allow_remint=True, line=20
    )
    _close_as_finding(client, engagement_key, base, by_path["src/parser.py"], "AC-021")

    merged = client.post(
        f"/engagements/{engagement_key}/assessment/findings/merge",
        json={"source_slug": "AC-021", "target_slug": "AC-022",
              "reason": "same Acme parser defect"},
    )

    assert merged.status_code == 200, merged.text
    [advisory] = _lapse_advisories(merged.json())
    assert "AC-021 is merged" in advisory["detail"]
    assert "src/parser.py" in advisory["detail"]


def test_a_variant_retarget_does_not_re_announce_files_already_unaccounted(
    client, isolate_settings
) -> None:
    """Moving a live variant_of link to another parent, or linking a finding that
    was already killed, un-accounts nothing new, so no write re-announces it."""
    engagement_key = "2026-12-24-acme-anchor-lapse-retarget"
    repo, files = _seed_repo_files(
        client, isolate_settings, engagement_key, repo_key="acme-anchor-lapse-retarget"
    )
    repo_id = int(repo["id"])
    base = f"/engagements/{engagement_key}/assessment/code"
    findings = f"/engagements/{engagement_key}/assessment/findings"
    by_path = {str(row["file_path"]): int(row["id"]) for row in files}
    for slug in ("AC-031", "AC-032", "AC-033", "AC-034"):
        _create_code_parent_finding(
            client, engagement_key, repo_id, slug=slug, allow_remint=True
        )
    _close_as_finding(client, engagement_key, base, by_path["src/helpers.py"], "AC-031")
    _close_as_finding(client, engagement_key, base, by_path["src/parser.py"], "AC-034")

    linked = client.post(
        f"{findings}/AC-031/links",
        json={"link_kind": "variant_of", "target_kind": "finding", "target_ref": "AC-032"},
    )
    assert linked.status_code == 200, linked.text
    assert len(_lapse_advisories(linked.json())) == 1

    retargeted = client.patch(
        f"{findings}/AC-031/links/{linked.json()['id']}", json={"target_ref": "AC-033"},
    )
    assert retargeted.status_code == 200, retargeted.text
    assert _lapse_advisories(retargeted.json()) == []

    killed = _verify_code_finding(
        client, engagement_key, repo_id, "AC-034",
        disposition="false_positive",
        reason_code="not-reachable",
        reason_text="The Acme parser rejects the length before the copy.",
        details={"kill_check": 4, "kill_reason": "The length is bounded upstream."},
    )
    assert len(_lapse_advisories(killed)) == 1
    after_kill = client.post(
        f"{findings}/AC-034/links",
        json={"link_kind": "variant_of", "target_kind": "finding", "target_ref": "AC-032"},
    )
    assert after_kill.status_code == 200, after_kill.text
    assert _lapse_advisories(after_kill.json()) == []


def test_a_replayed_kill_names_the_files_it_unaccounted(client, isolate_settings) -> None:
    """A verify whose response was lost replays the committed kill; the replay
    carries the same anchor-lapse advisory the original response did."""
    engagement_key = "2026-12-24-acme-anchor-lapse-replay"
    repo, files = _seed_repo_files(
        client, isolate_settings, engagement_key, repo_key="acme-anchor-lapse-replay"
    )
    repo_id = int(repo["id"])
    base = f"/engagements/{engagement_key}/assessment/code"
    by_path = {str(row["file_path"]): int(row["id"]) for row in files}
    _create_code_parent_finding(client, engagement_key, repo_id, slug="AC-041", allow_remint=True)
    _close_as_finding(client, engagement_key, base, by_path["src/parser.py"], "AC-041")

    verify_requests: list[dict] = []
    original_post = client.post

    def recording_post(url, *args, **kwargs):
        if str(url).endswith("/findings/AC-041/verify"):
            verify_requests.append(kwargs["json"])
        return original_post(url, *args, **kwargs)

    client.post = recording_post
    try:
        killed = _verify_code_finding(
            client, engagement_key, repo_id, "AC-041",
            disposition="false_positive",
            reason_code="not-reachable",
            reason_text="The Acme parser rejects the length before the copy.",
            details={"kill_check": 4, "kill_reason": "The length is bounded upstream."},
        )
    finally:
        client.post = original_post
    assert len(_lapse_advisories(killed)) == 1

    replayed = client.post(
        f"/engagements/{engagement_key}/assessment/findings/AC-041/verify",
        json=verify_requests[-1],
    )
    assert replayed.status_code == 200, replayed.text
    assert replayed.json()["already_applied"] is True
    [advisory] = _lapse_advisories(replayed.json())
    assert "AC-041 is false_positive" in advisory["detail"]
    assert "src/parser.py" in advisory["detail"]


def test_progress_says_a_done_item_no_longer_accounts_for_its_file(client, isolate_settings) -> None:
    """`code-dispatch progress` on a done item whose only anchor was killed reads
    not accounted, with the reason, instead of only a consistent receipt set."""
    engagement_key = "2026-12-24-acme-anchor-lapse-progress"
    repo, files = _seed_repo_files(
        client, isolate_settings, engagement_key, repo_key="acme-anchor-lapse-progress"
    )
    repo_id = int(repo["id"])
    base = f"/engagements/{engagement_key}/assessment/code"
    by_path = {str(row["file_path"]): int(row["id"]) for row in files}
    _create_code_parent_finding(client, engagement_key, repo_id, slug="AC-051", allow_remint=True)
    item_id = _close_as_finding(client, engagement_key, base, by_path["src/parser.py"], "AC-051")

    before = client.get(f"{base}/analysis-queue/{item_id}/progress").json()
    assert before["accounted"] is True
    assert before["unaccounted_reason"] == ""

    _verify_code_finding(
        client, engagement_key, repo_id, "AC-051",
        disposition="false_positive",
        reason_code="not-reachable",
        reason_text="The Acme parser rejects the length before the copy.",
        details={"kill_check": 4, "kill_reason": "The length is bounded upstream."},
    )
    after = client.get(f"{base}/analysis-queue/{item_id}/progress").json()
    assert after["status"] == "done"
    assert after["accounted"] is False
    assert "AC-051 is false_positive" in after["unaccounted_reason"]
    assert "reanalyze" in after["unaccounted_reason"]


def test_merging_or_replaying_a_kill_of_a_variant_child_announces_nothing_new(
    client, isolate_settings
) -> None:
    """A finding that is already a variant child accounts for no file, so neither
    merging it nor replaying a kill of it re-announces the files its link lapsed."""
    engagement_key = "2026-12-24-acme-anchor-lapse-child"
    repo, files = _seed_repo_files(
        client, isolate_settings, engagement_key, repo_key="acme-anchor-lapse-child"
    )
    repo_id = int(repo["id"])
    base = f"/engagements/{engagement_key}/assessment/code"
    findings = f"/engagements/{engagement_key}/assessment/findings"
    by_path = {str(row["file_path"]): int(row["id"]) for row in files}
    for slug, line in (("AC-051", 10), ("AC-052", 20), ("AC-053", 30), ("AC-054", 40)):
        _create_code_parent_finding(
            client, engagement_key, repo_id, slug=slug, allow_remint=True, line=line
        )
    _close_as_finding(client, engagement_key, base, by_path["src/parser.py"], "AC-051")
    _close_as_finding(client, engagement_key, base, by_path["src/helpers.py"], "AC-054")
    for child in ("AC-051", "AC-054"):
        linked = client.post(
            f"{findings}/{child}/links",
            json={"link_kind": "variant_of", "target_kind": "finding", "target_ref": "AC-052"},
        )
        assert linked.status_code == 200, linked.text
        assert len(_lapse_advisories(linked.json())) == 1

    merged = client.post(
        f"{findings}/merge",
        json={"source_slug": "AC-051", "target_slug": "AC-053", "reason": "same Acme defect"},
    )
    assert merged.status_code == 200, merged.text
    assert _lapse_advisories(merged.json()) == []

    verify_requests: list[dict] = []
    original_post = client.post

    def recording_post(url, *args, **kwargs):
        if str(url).endswith("/findings/AC-054/verify"):
            verify_requests.append(kwargs["json"])
        return original_post(url, *args, **kwargs)

    client.post = recording_post
    try:
        killed = _verify_code_finding(
            client, engagement_key, repo_id, "AC-054",
            disposition="false_positive",
            reason_code="not-reachable",
            reason_text="The Acme helper never reaches the sink.",
            details={"kill_check": 4, "kill_reason": "Unreachable from any route."},
        )
    finally:
        client.post = original_post
    assert _lapse_advisories(killed) == []
    replayed = client.post(f"{findings}/AC-054/verify", json=verify_requests[-1])
    assert replayed.status_code == 200, replayed.text
    assert replayed.json()["already_applied"] is True
    assert _lapse_advisories(replayed.json()) == []
