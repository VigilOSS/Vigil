"""A transition blocker names every subject it holds, or how to read the rest.

A blocker is the list the operator works through before the edge opens, so a
blocker that names five of eight findings and ends in "..." leaves three to be
found some other way, and nothing on the line says how. Finding-slug blockers
are computed here and no other command lists them, so they name every slug.
App-unit blockers keep a sample and give the count left out and the command that
renders every unit.

Structural assertions over each blocker's detail: every subject, or the omitted
count and the follow-up command — not the surrounding wording.
"""
from __future__ import annotations

import pytest

from assess.commands import transition_phase

_SLUGS = [f"VA-{n:03d}" for n in range(1, 9)]


class _Client:
    def __init__(self, *, findings=(), artifacts=(), terminal_block=None):
        self._findings = list(findings)
        self._artifacts = list(artifacts)
        self._terminal_block = terminal_block

    def get(self, path):
        if path in ("findings?view=list", "findings"):
            return list(self._findings)
        if path == "application-units/terminal-block":
            return self._terminal_block
        if path.startswith("artifacts/search?"):
            if "offset=0" not in path:
                return []
            if "kind=" in path:
                kind = path.split("kind=", 1)[1].split("&", 1)[0]
                return [row for row in self._artifacts if row["kind"] == kind]
            if "finding=" in path:
                slug = path.split("finding=", 1)[1].split("&", 1)[0]
                return [row for row in self._artifacts if row["related_finding_slug"] == slug]
            return list(self._artifacts)
        return []

    def get_engagement(self, *_a, **_k):
        return {"items": []}


def _blocker(blockers, kind):
    matches = [row for row in blockers if row["kind"] == kind]
    assert len(matches) == 1, blockers
    return matches[0]["detail"]


def _names_every_slug(detail: str) -> None:
    for slug in _SLUGS:
        assert slug in detail, (slug, detail)


def test_missing_submission_qc_names_every_finding():
    findings = [{"slug": slug, "severity": "low", "verification_status": "confirmed",
                 "workflow_status": "reported"} for slug in _SLUGS]
    artifacts = [{"kind": "submission", "related_finding_slug": slug} for slug in _SLUGS]
    blockers = transition_phase._submission_qc_blockers(
        _Client(findings=findings, artifacts=artifacts))
    _names_every_slug(_blocker(blockers, "missing_submission_qc"))


def test_missing_blind_triage_names_every_finding():
    findings = [{"slug": slug, "severity": "medium", "verification_status": "confirmed",
                 "workflow_status": "reported"} for slug in _SLUGS]
    blockers = transition_phase._blind_triage_blockers(_Client(findings=findings))
    _names_every_slug(_blocker(blockers, "missing_blind_triage"))


@pytest.mark.parametrize(
    ("verification_status", "kind"),
    [("unreviewed", "unverified_high_findings"), ("confirmed", "missing_variant_pass")],
)
def test_exploit_entry_blockers_name_every_finding(verification_status, kind):
    findings = [{"slug": slug, "severity": "high", "verification_status": verification_status,
                 "workflow_status": "active"} for slug in _SLUGS]
    blockers = transition_phase._check_web_preconditions("exploit", _Client(findings=findings))
    _names_every_slug(_blocker(blockers, kind))


def _blue(slug: str, **fields) -> dict:
    return {"slug": slug, "severity": "high", "workflow_status": "active",
            "verification_status": "unreviewed", "details": {}, **fields}


@pytest.mark.parametrize(
    ("check", "findings", "kind"),
    [
        ("_blue_check_investigate_to_verify",
         [_blue(slug, workflow_status="draft") for slug in _SLUGS], "findings_still_draft"),
        ("_blue_check_investigate_to_verify", [_blue(slug) for slug in _SLUGS],
         "missing_mitre_techniques"),
        ("_blue_check_investigate_to_verify", [_blue(slug) for slug in _SLUGS],
         "missing_evidence_artifacts"),
        ("_blue_check_verify_to_respond", [_blue(slug) for slug in _SLUGS], "unreviewed_findings"),
        ("_blue_check_respond_to_report",
         [_blue(slug, verification_status="confirmed") for slug in _SLUGS],
         "missing_containment_closure"),
        ("_blue_check_report_to_complete", [_blue(slug) for slug in _SLUGS], "findings_not_closed"),
    ],
)
def test_blue_blockers_name_every_finding(check, findings, kind):
    blockers = getattr(transition_phase, check)(_Client(findings=findings))
    _names_every_slug(_blocker(blockers, kind))


def _unit(n: int) -> dict:
    return {"host": "app.acme.example", "path_prefix": f"/area-{n}"}


@pytest.mark.parametrize(
    ("terminal_block", "kind", "follow_up"),
    [
        ({"blocking": [{"unit": _unit(n)} for n in range(8)]}, "depth_unsatisfied_units",
         "`vigil assess check-phase-readiness --phase report`"),
        ({"blocking": [{"unit": _unit(n), "block_grain": "class", "uncovered_classes": ["sqli"]}
                       for n in range(8)]},
         "depth_uncovered_classes", "`vigil assess check-phase-readiness --phase report`"),
        ({"warned_under_observed": [{"unit": _unit(n)} for n in range(8)]},
         "depth_under_observed_units", "`vigil assess check-phase-readiness --phase report --json`"),
    ],
)
def test_depth_blockers_count_the_units_left_out_and_name_the_full_listing(
    terminal_block, kind, follow_up
):
    result = {"skipped": False, "blocking": [], "warned_under_observed": [],
              "deferral_count": 0, **terminal_block}
    detail = _blocker(
        transition_phase._depth_backstop_blockers(_Client(terminal_block=result)), kind)
    assert "+2 more" in detail
    assert follow_up in detail
    assert "/area-5" in detail and "/area-6" not in detail


def test_class_depth_blocker_names_open_coverage_items_and_the_resolve_verb():
    result = {
        "skipped": False,
        "warned_under_observed": [],
        "deferral_count": 0,
        "blocking": [{
            "unit": _unit(1),
            "block_grain": "class",
            "uncovered_classes": ["idor", "sqli"],
            "uncovered_class_coverage_items": {"sqli": [77, 78], "idor": [91]},
        }],
    }
    detail = _blocker(
        transition_phase._depth_backstop_blockers(_Client(terminal_block=result)),
        "depth_uncovered_classes",
    )
    assert "sqli: coverage items 77, 78" in detail
    assert "idor: coverage item 91" in detail
    assert "vigil assess resolve coverage-item <id>" in detail


# -- refusal routing: each refusal says what to do next ------------------------


def _run_wired(monkeypatch, tmp_path, *, scope, blockers, force=False, reason=""):
    """Run ``transition_phase.run`` with fixed precondition items."""
    import json
    from types import SimpleNamespace

    (tmp_path / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    recorded: list[dict] = []

    class _Recorder:
        def __init__(self, *_a, **_k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_e):
            return False

        def record_decision(self, payload):
            recorded.append(payload)
            return {"id": len(recorded)}

        def get(self, path):
            raise RuntimeError(f"no backend in this test ({path})")

        def get_all_pages(self, path, **_k):
            raise RuntimeError(f"no backend in this test ({path})")

    monkeypatch.setattr(transition_phase, "AssessmentClient", _Recorder)
    monkeypatch.setattr(transition_phase, "load_config", lambda *_a, **_k: SimpleNamespace(
        base_url="http://example.test", engagement_dir=str(tmp_path),
        engagement_key="eng", agent_root=str(tmp_path)))
    monkeypatch.setattr(transition_phase, "_check_preconditions", lambda *_a, **_k: list(blockers))
    transition_phase.run(SimpleNamespace(
        engagement_dir=str(tmp_path), target_phase=scope.pop("_target"), force=force,
        reason=reason, track="auto"))
    return recorded


def test_a_plain_refusal_names_the_audited_override(monkeypatch, tmp_path, capsys):
    blocker = {"kind": "finding_field_quality", "detail": "VA-001: missing structured fields"}
    with pytest.raises(SystemExit) as exit_info:
        _run_wired(monkeypatch, tmp_path, blockers=[blocker], scope={
            "engagement_type": "web", "current_phase": "exploit", "_target": "report"})
    assert exit_info.value.code == 1
    err = capsys.readouterr().err
    footer = err.split("[finding_field_quality]", 1)[1]
    assert "--force --reason" in footer
    assert "forced_transition_override" in footer


def test_unverified_high_findings_name_the_verifier_route():
    findings = [{"slug": "VA-001", "severity": "high", "verification_status": "unreviewed",
                 "workflow_status": "active"}]
    detail = _blocker(
        transition_phase._check_web_preconditions("exploit", _Client(findings=findings)),
        "unverified_high_findings")
    assert "--role vulnerability-analyst" in detail and "--finding-slugs VA-001" in detail
    assert "vigil assess finding verify" in detail


def test_a_non_overrideable_blocker_is_not_called_an_integrity_blocker(
    monkeypatch, tmp_path, capsys
):
    blocker = {"kind": "analysis_queue_active", "detail": "3 queue item(s) still active.",
               "overrideable": False}
    with pytest.raises(SystemExit):
        _run_wired(monkeypatch, tmp_path, blockers=[blocker], scope={
            "engagement_type": "code", "current_phase": "hunt", "_target": "verify-variant"})
    err = capsys.readouterr().err
    assert "integrity" not in err
    assert "cannot be overridden" in err and "[analysis_queue_active]" in err


@pytest.mark.parametrize(
    ("key", "label"),
    [("sample_paths", "src/acme/0.py"), ("sample_slugs", "CVH-0"), ("sample_item_ids", "7000")],
)
def test_code_readiness_blockers_render_every_sample_key(key, label):
    values = {
        "sample_paths": [f"src/acme/{i}.py" for i in range(10)],
        "sample_slugs": [f"CVH-{i}" for i in range(10)],
        "sample_item_ids": [7000 + i for i in range(10)],
    }[key]
    readiness = {"target_phase": "verify-variant", "transition_ready": False, "blockers": [{
        "code": "analysis_queue_active", "message": "12 queue item(s) still active.",
        "overrideable": True, key: values, "omitted": 2,
        "full_list": "vigil assess code-dispatch list --status pending",
    }]}

    class _Readiness:
        def get(self, _path):
            return readiness

    (blocker,) = [item for item in transition_phase._check_code_preconditions(
        "verify-variant", _Readiness()) if item["kind"] == "analysis_queue_active"]
    assert blocker["detail"].startswith("12 ")
    assert label in blocker["detail"]
    assert "+9 more" in blocker["detail"]
    assert "code-dispatch list --status pending" in blocker["detail"]
    assert blocker[key] == values and blocker["omitted"] == 2


def test_a_forced_override_records_the_blocked_item_ids(monkeypatch, tmp_path):
    blocker = {
        "kind": "analysis_queue_active", "detail": "12 queue item(s) still active.",
        "overrideable": True, "sample_item_ids": [7000, 7001], "omitted": 10,
        "full_list": "vigil assess code-dispatch list --status pending",
    }
    recorded = _run_wired(monkeypatch, tmp_path, blockers=[blocker], force=True,
                          reason="Acme accepted the queue", scope={
                              "engagement_type": "code", "current_phase": "hunt",
                              "_target": "verify-variant"})
    (override,) = [row for row in recorded if row["kind"] == "forced_transition_override"]
    (entry,) = override["payload"]["overridden_blockers"]
    assert entry["sample_item_ids"] == [7000, 7001]
    assert entry["omitted"] == 10
    assert entry["full_list"] == "vigil assess code-dispatch list --status pending"


# -- code `complete`: the backend's blind-triage blocker is deliverable QC ------


def _code_complete_readiness():
    return {"target_phase": "complete", "transition_ready": False, "blockers": [{
        "code": "findings_blind_triage_incomplete",
        "message": "2 verified Medium-or-above code finding(s) have no recorded blind-triage Accept verdict.",
        "overrideable": True, "gate": "deliverable_qc",
        "sample_slugs": ["CVH-1", "CVH-2"], "omitted": 0,
        "full_list": "vigil assess code-coverage --require-transition-ready complete --full-lists",
    }]}


class _CodeReadiness:
    def __init__(self, readiness):
        self._readiness = readiness

    def get(self, _path):
        return self._readiness


def test_a_forced_code_complete_overrides_the_backend_blind_triage_blocker(monkeypatch, tmp_path):
    blockers = transition_phase._check_code_preconditions(
        "complete", _CodeReadiness(_code_complete_readiness()))
    recorded = _run_wired(monkeypatch, tmp_path, blockers=blockers, force=True,
                          reason="Acme reviewed both findings out of band", scope={
                              "engagement_type": "code", "current_phase": "fuzz",
                              "_target": "complete"})
    (override,) = [row for row in recorded if row["kind"] == "forced_transition_override"]
    (entry,) = override["payload"]["overridden_blockers"]
    assert entry["kind"] == "findings_blind_triage_incomplete"
    assert entry["sample_slugs"] == ["CVH-1", "CVH-2"]


# -- blue respond -> report -----------------------------------------------------


class _BlueClient(_Client):
    def __init__(self, *, findings, entries):
        super().__init__(findings=findings)
        self._entries = entries

    def get_engagement(self, *_a, **_k):
        return {"items": list(self._entries)}


def _confirmed_blue(slug):
    return _blue(slug, verification_status="confirmed")


def test_a_no_containment_row_naming_another_finding_does_not_close_the_only_high():
    findings = [_confirmed_blue("FIND-001"), _blue("FIND-002", severity="medium",
                                                   verification_status="confirmed")]
    entries = [{"action": "no_containment_required", "title": "mitigated upstream",
                "metadata": {"finding_slug": "FIND-002"}}]
    blockers = transition_phase._blue_check_respond_to_report(
        _BlueClient(findings=findings, entries=entries))
    assert "FIND-001" in _blocker(blockers, "missing_containment_closure")


def test_a_no_containment_row_whose_text_names_another_finding_does_not_close_the_only_high():
    findings = [_confirmed_blue("FIND-001"), _blue("FIND-002", severity="medium",
                                                   verification_status="confirmed")]
    entries = [{"action": "no_containment_required", "title": "FIND-002 mitigated upstream"}]
    blockers = transition_phase._blue_check_respond_to_report(
        _BlueClient(findings=findings, entries=entries))
    assert "FIND-001" in _blocker(blockers, "missing_containment_closure")


def test_an_unnamed_no_containment_row_closes_the_only_high():
    findings = [_confirmed_blue("FIND-001")]
    entries = [{"action": "no_containment_required", "title": "mitigated upstream"}]
    blockers = transition_phase._blue_check_respond_to_report(
        _BlueClient(findings=findings, entries=entries))
    assert not [row for row in blockers if row["kind"] == "missing_containment_closure"]


def test_an_unnamed_no_containment_row_closes_nothing_when_two_highs_are_open():
    findings = [_confirmed_blue("FIND-001"), _confirmed_blue("FIND-003")]
    entries = [{"action": "no_containment_required", "title": "mitigated upstream"}]
    detail = _blocker(transition_phase._blue_check_respond_to_report(
        _BlueClient(findings=findings, entries=entries)), "missing_containment_closure")
    assert "FIND-001" in detail and "FIND-003" in detail


def test_the_blue_report_edge_advises_on_findings_with_no_review_verdict():
    findings = [_blue("FIND-004", severity="low"), _blue("FIND-005", severity="medium"),
                _blue("FIND-006", verification_status="false_positive")]
    items = transition_phase._blue_check_respond_to_report(_BlueClient(findings=findings, entries=[]))
    (advisory,) = [row for row in items if row["kind"] == "findings_without_review_verdict"]
    assert advisory["severity"] == "advisory"
    assert "FIND-004" in advisory["detail"] and "FIND-005" in advisory["detail"]
    assert "FIND-006" not in advisory["detail"]
    assert "vigil blue verify" in advisory["detail"]


def test_the_review_advisory_is_dropped_when_the_walk_already_blocks_on_it(
    monkeypatch, tmp_path, capsys
):
    unreviewed = {"kind": "unreviewed_findings", "detail": "1 active finding(s) unreviewed: FIND-007"}
    advisory = {"kind": "findings_without_review_verdict", "severity": "advisory",
                "detail": "1 finding(s) have no review verdict: FIND-007"}
    with pytest.raises(SystemExit):
        _run_wired(monkeypatch, tmp_path, blockers=[unreviewed, advisory], scope={
            "engagement_type": "blue", "current_phase": "verify", "_target": "report"})
    err = capsys.readouterr().err
    assert "[unreviewed_findings]" in err
    assert "findings_without_review_verdict" not in err
