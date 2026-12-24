"""`check-phase-readiness --phase X` exits nonzero for what `transition-phase X` refuses.

The command previews the edge into the phase: its exit code is 1 when the
transition would refuse (or a read fails, or ``--strict`` escalates an advisory),
and 0 for gates the transition only advises on — the per-scope-entry stage gate
and unresolved surfaces before ``report``. The preview items travel under
``transition_preview`` in ``--json``.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from assess.commands import check_phase_readiness as cpr
from assess.lib import coverage_checks


class _Client:
    def __init__(self, responses: dict):
        self.responses = responses

    def __enter__(self):
        return self

    def __exit__(self, *_e):
        return False

    def get(self, path):
        if path in self.responses:
            return self.responses[path]
        if path.startswith("phase-readiness?phase="):
            return {"stage_audit": {"applicable": False}}
        if path in ("services", "findings?view=list") or path.startswith("dispatches"):
            return []
        raise RuntimeError(f"no fixture for {path}")

    def get_all_pages(self, path, **_k):
        return self.get(path)

    def get_engagement(self, *_a, **_k):
        return {"applicable": False}


_GAP_REPORT = {
    "engagement_key": "eng", "required_stage": "consumption", "entries": [],
    "overall_gaps": ["scope-entry: app.acme.example — no-consumption-evidence"],
    "vendor_saas_pending_decision": [], "strict_vendor_saas": False, "ready": False,
    "explicit_literal_hosts": [],
}


def _wire(monkeypatch, tmp_path, responses):
    (tmp_path / "scope.json").write_text(
        json.dumps({"engagement_type": "web", "current_phase": "consume-test"}), encoding="utf-8")
    monkeypatch.setattr(cpr, "load_config", lambda *_a: SimpleNamespace(
        engagement_dir=str(tmp_path), engagement_key="eng", base_url="http://example.test"))
    monkeypatch.setattr(cpr, "AssessmentClient", lambda *_a: _Client(responses))
    monkeypatch.setattr(cpr, "exploit_projection", lambda *_a: ({}, [], False))
    monkeypatch.setattr(coverage_checks, "build_scope_gate_report",
                        lambda *_a, **_k: dict(_GAP_REPORT), raising=False)


def _args(tmp_path, phase, **overrides):
    values = dict(
        engagement_dir=str(tmp_path), phase=phase, as_json=True, verbose=False,
        strict_vendor_saas=False, by_host=False, include_discovered=False,
        auto_redispatch=False, max_recommendations=10, depth=False, by_app_unit=False,
        include_intel=False, strict=False, strict_deep=False,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


_READY_COVERAGE = {"ready": True, "surface_count": 3}
_BACKEND = {
    "coverage": _READY_COVERAGE,
    "depth_ledger": {"skipped": True, "units": [], "summary": {}},
    "intel": {"applicable": False},
}


def test_a_failed_scope_entry_gate_is_advisory_without_strict(monkeypatch, tmp_path, capsys):
    _wire(monkeypatch, tmp_path, {"phase-readiness?phase=consume-test": dict(_BACKEND)})

    cpr.run(_args(tmp_path, "consume-test"))

    projection = json.loads(capsys.readouterr().out)
    assert projection["scope_coverage"]["ready"] is False
    assert projection["ready"] is True
    assert projection["transition_preview"]["blockers"] == []


def test_strict_escalates_the_failed_scope_entry_gate(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path, {"phase-readiness?phase=consume-test": dict(_BACKEND)})

    with pytest.raises(SystemExit) as exit_info:
        cpr.run(_args(tmp_path, "consume-test", strict=True))
    assert exit_info.value.code == 1


def test_the_verify_preview_carries_the_consumption_gate_as_an_advisory(
    monkeypatch, tmp_path, capsys
):
    _wire(monkeypatch, tmp_path, {"phase-readiness?phase=verify": dict(_BACKEND)})

    cpr.run(_args(tmp_path, "verify"))

    preview = json.loads(capsys.readouterr().out)["transition_preview"]
    assert preview["target_phase"] == "verify"
    (gate,) = [item for item in preview["advisories"] if item["kind"] == "scope_stage_gaps"]
    assert "app.acme.example" in gate["detail"]


def test_exploit_exits_nonzero_on_what_the_exploit_edge_refuses(monkeypatch, tmp_path, capsys):
    findings = [{"slug": "VA-090", "severity": "high", "verification_status": "unreviewed",
                 "workflow_status": "active"}]
    _wire(monkeypatch, tmp_path, {
        "phase-readiness?phase=exploit": {"coverage": _READY_COVERAGE},
        "findings?view=list": findings,
    })

    with pytest.raises(SystemExit) as exit_info:
        cpr.run(_args(tmp_path, "exploit"))

    assert exit_info.value.code == 1
    preview = json.loads(capsys.readouterr().out)["transition_preview"]
    (blocker,) = preview["blockers"]
    assert blocker["kind"] == "unverified_high_findings" and "VA-090" in blocker["detail"]


def test_exploit_exits_zero_when_the_edge_would_pass(monkeypatch, tmp_path, capsys):
    _wire(monkeypatch, tmp_path, {"phase-readiness?phase=exploit": {"coverage": _READY_COVERAGE}})

    cpr.run(_args(tmp_path, "exploit"))

    assert json.loads(capsys.readouterr().out)["ready"] is True



def test_a_preview_past_a_skipped_phase_carries_its_gate():
    """`transition-phase report` from verify also walks the exploit gate, so the
    preview does too: an unverified high finding refuses the walk either way."""
    from assess.commands import transition_phase

    findings = [{"slug": "VA-091", "severity": "high", "verification_status": "unreviewed",
                 "workflow_status": "active"}]
    client = _Client({"findings?view=list": findings})

    def kinds(current_phase):
        return {
            item["kind"] for item in transition_phase.web_edge_preconditions(
                "report", client, engagement_dir="", engagement_key="eng",
                current_phase=current_phase, include_report_readiness=False,
            )
        }

    assert "unverified_high_findings" in kinds("verify")
    assert "unverified_high_findings" not in kinds("exploit")
