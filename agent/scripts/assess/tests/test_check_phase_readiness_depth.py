"""Coverage-grain unbundle (ADR 0012) — check-phase-readiness depth legibility.

The depth harness must be LEGIBLE: `signal_classes_uncovered` is surfaced in the
DEFAULT (non-JSON) text (previously --json only), and `--phase report` PREVIEWS
the depth ledger + the would-block set so the terminal depth block is visible
BEFORE `transition-phase report` enforces it. The ledger and would-block renders
are previews; the exit code follows the `transition-phase report` preview, which
refuses on the same depth blockers the transition does.

These tests cover:
  * `_render_depth_ledger` surfaces signal_classes_uncovered; DECISIVE units read
    "will block at report unless covered or deferred"; non-decisive units read
    advisory — even when the unit is family-`depth_satisfied`.
  * `_render_terminal_block_preview` renders both class- and family-grain
    would-block units (and nothing for a skipped/web-only result).
  * `check-phase-readiness --phase report` renders the ledger + would-block
    preview and exits 1 exactly when the transition would refuse on it.
"""
from __future__ import annotations

import json
from types import SimpleNamespace

from _fake_client import StubClient

from assess.commands import check_phase_readiness as cpr


def test_code_only_readiness_points_to_code_gate_before_web_fetch(monkeypatch, tmp_path, capsys):
    (tmp_path / "scope.json").write_text('{"engagement_type":"code"}', encoding="utf-8")
    monkeypatch.setattr(
        cpr,
        "load_config",
        lambda *_args: SimpleNamespace(
            engagement_dir=str(tmp_path), engagement_key="code-eng", base_url="http://unused"
        ),
    )
    monkeypatch.setattr(
        cpr,
        "AssessmentClient",
        lambda *_args: (_ for _ in ()).throw(AssertionError("web fetch must not run")),
    )
    with __import__("pytest").raises(SystemExit) as exit_info:
        cpr.run(SimpleNamespace(engagement_dir=tmp_path, phase="classify-map"))
    assert exit_info.value.code != 0
    assert "code-coverage --require-transition-ready classify-map" in capsys.readouterr().err


def test_code_only_web_phase_uses_current_code_track_for_pointer(monkeypatch, tmp_path, capsys):
    (tmp_path / "scope.json").write_text(
        '{"engagement_type":"code","current_phase":"hunt"}', encoding="utf-8"
    )
    monkeypatch.setattr(
        cpr,
        "load_config",
        lambda *_args: SimpleNamespace(
            engagement_dir=str(tmp_path), engagement_key="code-eng", base_url="http://unused"
        ),
    )
    with __import__("pytest").raises(SystemExit):
        cpr.run(SimpleNamespace(engagement_dir=tmp_path, phase="verify"))
    assert "code-coverage --require-transition-ready verify-variant" in capsys.readouterr().err


def test_web_only_code_phase_does_not_offer_code_gate(monkeypatch, tmp_path, capsys):
    (tmp_path / "scope.json").write_text(
        '{"engagement_type":"web","current_phase":"recon"}', encoding="utf-8"
    )
    monkeypatch.setattr(
        cpr,
        "load_config",
        lambda *_args: SimpleNamespace(
            engagement_dir=str(tmp_path), engagement_key="web-eng", base_url="http://unused"
        ),
    )
    with __import__("pytest").raises(SystemExit):
        cpr.run(SimpleNamespace(engagement_dir=tmp_path, phase="hunt"))
    assert "no code track" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# _render_depth_ledger — default text surfaces signal_classes_uncovered
# ---------------------------------------------------------------------------


def _ledger(units):
    return {
        "skipped": False,
        "summary": {"deep_required": len(units), "depth_satisfied": 1,
                    "depth_unsatisfied": 0},
        "units": units,
    }


_DECISIVE_SATISFIED_WITH_CLASS_GAP = {
    "unit": {"host": "api.example.com", "path_prefix": "/v2/orders",
             "depth_tier": "app-unit"},
    "depth_satisfied": True,          # family gate satisfied ...
    "decisive_surface": True,
    "confidence": "high",
    "ev_rank": 5,
    "missing_block": [],
    "missing_warn": [],
    "signal_classes_uncovered": ["sqli"],   # ... but a class is still uncovered
}


def test_render_depth_ledger_decisive_class_gap_reads_will_block():
    lines = cpr._render_depth_ledger(
        _ledger([_DECISIVE_SATISFIED_WITH_CLASS_GAP]), by_app_unit=False, phase="verify")
    text = "\n".join(lines)
    assert "per-class signal gaps" in text
    assert "api.example.com/v2/orders" in text
    assert "sqli" in text
    assert "will block at report unless covered or deferred" in text


def test_render_depth_ledger_non_decisive_class_gap_reads_advisory():
    non_decisive = {
        **_DECISIVE_SATISFIED_WITH_CLASS_GAP,
        "decisive_surface": False,
        "confidence": "low",
    }
    lines = cpr._render_depth_ledger(_ledger([non_decisive]), by_app_unit=False, phase="verify")
    text = "\n".join(lines)
    assert "sqli" in text
    assert "advisory; per-class gap" in text
    assert "will block at report" not in text


def test_render_depth_ledger_by_app_unit_also_surfaces_class_gap():
    lines = cpr._render_depth_ledger(
        _ledger([_DECISIVE_SATISFIED_WITH_CLASS_GAP]), by_app_unit=True, phase="verify")
    text = "\n".join(lines)
    assert "per-class signal gaps" in text
    assert "will block at report unless covered or deferred" in text


def _unsatisfied(n: int) -> dict:
    return {
        "unit": {"host": "app.acme.example", "path_prefix": f"/area-{n}", "depth_tier": "app-unit"},
        "depth_satisfied": False, "ev_rank": 10 - n,
        "missing_block": [{"family": "authz"}], "missing_warn": [],
        "signal_classes_uncovered": [],
    }


def test_render_depth_ledger_counts_the_unsatisfied_units_it_leaves_out():
    lines = cpr._render_depth_ledger(
        _ledger([_unsatisfied(n) for n in range(8)]), by_app_unit=False, phase="verify")
    text = "\n".join(lines)
    assert "/area-4 " in text and "/area-5 " not in text
    assert "+3 more" in text
    assert "`vigil assess check-phase-readiness --phase verify --by-app-unit`" in text


def test_render_depth_ledger_with_every_unit_shown_names_no_omission():
    lines = cpr._render_depth_ledger(
        _ledger([_unsatisfied(n) for n in range(5)]), by_app_unit=False, phase="verify")
    assert "more" not in "\n".join(lines)


def test_render_depth_ledger_no_class_gap_omits_section():
    clean = {**_DECISIVE_SATISFIED_WITH_CLASS_GAP, "signal_classes_uncovered": []}
    lines = cpr._render_depth_ledger(_ledger([clean]), by_app_unit=False, phase="verify")
    assert "per-class signal gaps" not in "\n".join(lines)


# ---------------------------------------------------------------------------
# _render_terminal_block_preview — the would-block set as a preview
# ---------------------------------------------------------------------------


def _would_block(blocking, deferral_count=0):
    return {
        "skipped": False,
        "blocking": blocking,
        "warned_under_observed": [],
        "deferred": [],
        "deferral_count": deferral_count,
    }


def test_terminal_block_preview_renders_class_grain():
    result = _would_block([{
        "unit": {"host": "api.example.com", "path_prefix": "/v2/orders"},
        "block_grain": "class",
        "uncovered_classes": ["sqli", "idor"],
        "missing_block_families": [],
    }])
    text = "\n".join(cpr._render_terminal_block_preview(result))
    assert "WOULD BLOCK" in text
    assert "uncovered BLOCK_HIGH class(es): sqli, idor" in text
    assert "api.example.com/v2/orders" in text


def test_terminal_block_preview_renders_family_grain():
    result = _would_block([{
        "unit": {"host": "auth.example.com", "path_prefix": "/login"},
        "block_grain": "family",
        "missing_block_families": ["access-control", "auth"],
    }])
    text = "\n".join(cpr._render_terminal_block_preview(result))
    assert "untested/undeferred/untouched" in text
    assert "access-control" in text


def test_terminal_block_preview_empty_and_skipped():
    assert cpr._render_terminal_block_preview({"skipped": True}) == []
    text = "\n".join(cpr._render_terminal_block_preview(_would_block([], deferral_count=3)))
    assert "no app unit would block" in text
    assert "3 depth_deferral(s) recorded" in text


# ---------------------------------------------------------------------------
# check-phase-readiness --phase report — preview integration (exit-0)
# ---------------------------------------------------------------------------


def _setup_report_env(monkeypatch, tmp_path, *, backend, depth_ledger, terminal_block):
    engagement = tmp_path / "agent" / "engagements" / "eng-web"
    engagement.mkdir(parents=True, exist_ok=True)
    (engagement / "scope.json").write_text(
        json.dumps({"engagement_type": "web", "current_phase": "exploit"}),
        encoding="utf-8")

    class _Client(StubClient):
        def get(self, path: str):
            if path == "phase-readiness?phase=report":
                return backend
            if path == "application-units/depth-ledger":
                return depth_ledger
            if path == "application-units/terminal-block":
                return terminal_block
            return []

        def get_engagement(self, path: str):
            return None

        def __exit__(self, *_exc):
            self.close()
            return False

    monkeypatch.setattr(cpr, "AssessmentClient", _Client)
    monkeypatch.setattr(
        cpr, "load_config",
        lambda *_a, **_k: SimpleNamespace(
            base_url="http://example.test",
            engagement_dir=str(engagement),
            engagement_key=engagement.name,
        ),
    )
    return engagement


def _report_args(engagement, **overrides):
    base = dict(
        engagement_dir=str(engagement),
        phase="report",
        as_json=False,
        strict=False,
        strict_deep=False,
        by_app_unit=False,
        depth=False,
        include_intel=False,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def test_phase_report_previews_ledger_and_would_block(monkeypatch, tmp_path, capsys):
    backend = {
        "report_readiness": {"ready": True, "blockers": [], "advisories": []},
        "intel": {},
    }
    eng = _setup_report_env(
        monkeypatch, tmp_path,
        backend=backend,
        depth_ledger=_ledger([_DECISIVE_SATISFIED_WITH_CLASS_GAP]),
        terminal_block=_would_block([{
            "unit": {"host": "api.example.com", "path_prefix": "/v2/orders"},
            "block_grain": "class",
            "uncovered_classes": ["sqli"],
            "missing_block_families": [],
        }]),
    )
    # report readiness is ready, but `transition-phase report` refuses on the
    # would-block unit, so the command exits 1 and names that blocker.
    with __import__("pytest").raises(SystemExit) as exit_info:
        cpr.run(_report_args(eng))
    assert exit_info.value.code == 1
    out = capsys.readouterr().out
    assert "[depth_uncovered_classes]" in out
    assert "depth ledger:" in out
    assert "per-class signal gaps" in out
    assert "will block at report unless covered or deferred" in out
    assert "depth backstop preview:" in out
    assert "WOULD BLOCK" in out
    assert "sqli" in out


def test_phase_report_preview_json_carries_would_block(monkeypatch, tmp_path, capsys):
    backend = {
        "report_readiness": {"ready": True, "blockers": [], "advisories": []},
        "intel": {},
    }
    eng = _setup_report_env(
        monkeypatch, tmp_path,
        backend=backend,
        depth_ledger=_ledger([_DECISIVE_SATISFIED_WITH_CLASS_GAP]),
        terminal_block=_would_block([{
            "unit": {"host": "api.example.com", "path_prefix": "/v2/orders"},
            "block_grain": "class",
            "uncovered_classes": ["sqli"],
            "missing_block_families": [],
        }]),
    )
    # --json path: the projection carries the depth ledger, the would-block set
    # and the transition preview's blocker for the downstream contract.
    with __import__("pytest").raises(SystemExit):
        cpr.run(_report_args(eng, as_json=True))
    payload = json.loads(capsys.readouterr().out)
    assert payload["ready"] is False
    assert [b["kind"] for b in payload["transition_preview"]["blockers"]] == ["depth_uncovered_classes"]
    assert payload["depth_ledger"]["units"][0]["signal_classes_uncovered"] == ["sqli"]
    assert payload["depth_would_block"]["blocking"][0]["block_grain"] == "class"
