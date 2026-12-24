"""vigil assess check-phase-readiness — ONE phase-aware readiness command.

This command folds five former standalone commands into one phase-keyed surface (no
aliases, no back-compat shims):

  * ``check-coverage``         → the surface-resolution gate, relayed every phase
  * ``check-scope-coverage``   → the per-scope-entry stage gate (``--require-stage``
    enum/collection/consumption, ``--by-host``, ``--auto-redispatch``)
  * ``check-report-readiness`` → ``--phase report`` (terminal report gate)
  * ``check-exploit-gate``     → the exploit PROJECTION folded into ``--phase exploit``
  * ``check-intel-readiness``  → the intel-closure advisory folded into
    ``--phase recon|consume|report`` (``--strict`` preserved)

Per-phase composition (depth-gate §6):

  * ``recon``   → enum evidence (old ``--require-stage enum``) + intel advisory
  * ``collect`` → collection evidence (old ``--require-stage collection``)
  * ``consume`` → consumption evidence (old ``--require-stage consumption``,
    incl. ``--by-host``/``--auto-redispatch``) + the depth ledger + intel advisory
  * ``verify``  → findings/verification readiness + depth carry-over
  * ``exploit`` → relayed coverage + the EXPLOIT PROJECTION
    (``{exploit_policy, approved_targets}``)
  * ``report``  → report-readiness blockers + intel advisory

Every phase then previews ``transition-phase <phase>`` from the web track's
current phase: the items the transition raises, each skipped phase's gate
included (unverified-high and variant-pass blockers into
``exploit``, the depth backstop and chain pass into ``report``, blind triage and
deliverable QC into ``complete``, and each edge's advisories), under
``transition_preview`` in ``--json``.

Exit code: 1 when ``transition-phase <phase>`` would refuse (a preview blocker,
or report readiness on ``report``/``complete``), when a read the command needs
fails, or when ``--strict``/``--strict-deep`` escalates an advisory item. The
per-scope-entry stage gate and unresolved surfaces are advisory on every edge
before ``report`` (ADR 0001 decision 2, ADR 0046 decision 3), so they exit 0
without ``--strict``.

Flag semantics:
  * ``--depth``           — show the depth ledger detail (consume/verify).
  * ``--by-app-unit``     — render the depth ledger broken out per app unit.
  * ``--by-host``         — C40 per-host outcome table (recon/collect/consume).
  * ``--auto-redispatch`` — per-failing-entry next-dispatch RECOMMENDATIONS.
  * ``--include-intel``   — force-include the intel advisory even on a phase
    that does not fold it by default.
  * ``--strict-deep``     — gate on app-unit DETECTION (default OFF; detection is
    warm-first). Escalates an unsatisfied deep_required unit to a non-zero exit.
  * ``--strict``          — CI-style: exit 1 on ANY open advisory item — an open
    intel-closure item, an open recon-pipeline stage gap (P-1, see below), a
    failed per-scope-entry stage gate, or unresolved surfaces. Does NOT imply
    ``--strict-deep``.
  * ``--json``            — emit the structured projection (the downstream contract).

P-1 (item 2.1) — recon-pipeline stage-completion audit. On the pipeline phases
(``recon``/``collect``) the backend folds a ``stage_audit`` block into the
phase-readiness payload: it diffs the command-run ledger
(``assessment_command_runs``) against a per-phase EXPECTED-STAGE checklist
(subdomain/dns → httpx → katana → gau → trufflehog; collect → nuclei) and flags
any stage that ``timed_out`` / produced ``partial_results`` / NEVER RAN. The gap
report is ADVISORY by default (WARN/report only); ``--strict`` escalates an open
stage gap to a non-zero exit. The EXPECTED-STAGE map lives backend-side in
``state_manager.phase_readiness.PHASE_EXPECTED_STAGES``.

The terminal ``report``/``complete`` hard block is INDEPENDENT of both ``--strict``
and ``--strict-deep`` — it lives on the ``transition-phase`` precondition, which
this command previews but never changes.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from assess.commands import transition_phase
from assess.lib import coverage_checks as cc
from assess.lib.client import AssessError, AssessmentClient
from assess.lib.code_record_input import fail
from assess.lib.config import load_config
from assess.lib.exploit_targets import exploit_projection
from assess.lib.phases import (
    CODE_PHASES,
    PHASE_INPUT_ALIASES,
    TERMINAL_PHASE,
    WEB_PHASES,
    canonical_phase,
)
from assess.lib.scope import load_scope


# This command handles the WEB engagement phases, in the canonical spellings
# from `assess.lib.phases` — the same values `transition-phase` persists to
# scope.json and the audit enum tags command runs with. The short `consume`
# form callers may type is resolved at the argparse boundary by
# `canonical_phase`; it never reaches the branching below.
PHASES = WEB_PHASES

_PHASE_ALIASES = PHASE_INPUT_ALIASES

_CLI_PHASE_CHOICES = (*PHASES, *CODE_PHASES, "complete", *_PHASE_ALIASES)

_INTEL_PHASES = frozenset({"recon", "consume-test", "report"})

_PHASE_REQUIRE_STAGE: dict[str, str | None] = {
    "recon": "enum",
    "collect": "collection",
    "consume-test": "consumption",
    "verify": None,
    "exploit": None,
    "report": None,
}

# ``report`` is a depth phase for RENDERING only: it previews the depth ledger
# and the would-block set (coverage-grain unbundle / ADR 0012) so the terminal
# depth block is legible BEFORE `transition-phase report` runs it. The render
# sets no exit code itself; the `transition-phase` preview, which raises the
# same depth blockers, does. (`--phase complete` reads the web track
# through the `report` gate, so it is not listed separately.)
_DEPTH_PHASES = frozenset({"consume-test", "verify", "report"})

_COVERAGE_PHASES = frozenset(
    {"recon", "collect", "consume-test", "verify", "exploit"}
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "check-phase-readiness",
        help=(
            "Phase-aware readiness: per-phase coverage/scope/depth/exploit/intel "
            "checks (consolidates check-coverage, check-scope-coverage, "
            "check-report-readiness, check-exploit-gate, check-intel-readiness)."
        ),
    )
    p.add_argument(
        "--phase",
        dest="phase",
        choices=_CLI_PHASE_CHOICES,
        required=True,
        help="Engagement phase to check readiness for; the exit code previews "
             "`transition-phase <phase>` (the `consume` short form resolves to "
             "the canonical `consume-test`).",
    )
    p.add_argument(
        "--depth",
        dest="depth",
        action="store_true",
        help="Show the depth-ledger detail (consume/verify phases).",
    )
    p.add_argument(
        "--by-app-unit",
        dest="by_app_unit",
        action="store_true",
        help="Render the depth ledger broken out per app unit (implies --depth).",
    )
    p.add_argument(
        "--by-host",
        dest="by_host",
        action="store_true",
        help=(
            "C40 — emit the per-host outcome table (WAF tier, service inventory, "
            "directory-fuzz, tech fingerprint, OSINT) for recon/collect/consume. "
            "Unmet objectives WARN but do not block."
        ),
    )
    p.add_argument(
        "--include-discovered",
        dest="include_discovered",
        action="store_true",
        help=(
            "Render the per-host matrix for ALL hosts with backend signal, "
            "including wildcard-discovered hosts (default: scope literals only, "
            "with a discovered-host summary)."
        ),
    )
    p.add_argument(
        "--auto-redispatch",
        dest="auto_redispatch",
        action="store_true",
        help=(
            "For every scope entry that FAILS the phase stage gate, emit a "
            "ready-to-run next-dispatch RECOMMENDATION (role + host context + "
            "dispatch-mode + skills). Never fires a dispatch. Only meaningful on "
            "phases with a stage gate (recon/collect/consume)."
        ),
    )
    p.add_argument(
        "--max-recommendations",
        dest="max_recommendations",
        type=int,
        default=10,
        help="Cap the number of --auto-redispatch recommendations (default 10).",
    )
    p.add_argument(
        "--strict-vendor-saas",
        dest="strict_vendor_saas",
        action="store_true",
        help=(
            "Fail the stage gate on undecided vendor-SaaS discoveries. Without "
            "this flag, pending vendor-SaaS decisions are reported but do not "
            "block phase advance."
        ),
    )
    p.add_argument(
        "--include-intel",
        dest="include_intel",
        action="store_true",
        help="Force-include the intel advisory even on a phase that omits it by default.",
    )
    p.add_argument(
        "--strict-deep",
        dest="strict_deep",
        action="store_true",
        help=(
            "Gate on app-unit DETECTION (default OFF — detection is warm-first). "
            "Exit non-zero when a deep_required app unit is depth-unsatisfied. "
            "Does NOT change what the terminal backstop blocks on."
        ),
    )
    p.add_argument(
        "--strict",
        dest="strict",
        action="store_true",
        help=(
            "CI-style: exit 1 on any open advisory item — an open intel-closure "
            "item, an open recon-pipeline stage gap (timed_out/partial/never-ran), "
            "a failed per-scope-entry stage gate, or unresolved surfaces. Without "
            "it the exit code previews `transition-phase <phase>`. Does NOT imply "
            "--strict-deep."
        ),
    )
    p.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit the structured JSON projection instead of the human summary.",
    )
    p.add_argument(
        "--verbose",
        dest="verbose",
        action="store_true",
        help="Dump per-scope-entry detail rows even when the stage gate passes.",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    cfg = load_config(args.engagement_dir)
    phase = canonical_phase(args.phase)
    scope_path = Path(cfg.engagement_dir) / "scope.json"
    scope = json.loads(scope_path.read_text(encoding="utf-8")) if scope_path.is_file() else {}
    from assess.lib.tracks import track_phases

    tracks = track_phases(scope)
    if phase in CODE_PHASES and "code" not in tracks:
        fail(
            "check-phase-readiness",
            f"{phase} is a code phase, but this engagement has no code track",
        )
    if "web" not in tracks and "code" not in tracks:
        fail(
            "check-phase-readiness",
            "this engagement has neither a web nor a code track to check",
        )
    if phase in CODE_PHASES or "web" not in tracks:
        print(
            "check-phase-readiness checks web phases; "
            + _code_readiness_pointer(tracks.get("code"), phase)
            + ".",
            file=sys.stderr,
        )
        sys.exit(1)

    # `complete` is the terminal state of every track. The web track's terminal
    # preconditions start from the report gate, so `--phase complete` previews
    # that gate; the verdicts produced during reporting are checked by
    # `transition-phase complete` itself.
    backend_phase = "report" if phase == TERMINAL_PHASE else phase
    projection: dict[str, Any] = {"phase": phase, "engagement_key": cfg.engagement_key}
    text_lines: list[str] = (
        [f"Web track readiness only. For code, {_code_readiness_pointer(tracks['code'], phase)}."]
        if "code" in tracks else []
    )
    if phase == TERMINAL_PHASE:
        text_lines.append(
            "complete: renders the web report gate below, then previews the rest of "
            "`transition-phase complete` (blind triage, submission QC, report QC, "
            "chain construction, the depth backstop)."
        )
    exit_nonzero = False

    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        try:
            backend = client.get(f"phase-readiness?phase={backend_phase}")
        except AssessError as exc:
            fail("check-phase-readiness", f"backend phase-readiness fetch failed: {exc}")
        if not isinstance(backend, dict):
            fail("check-phase-readiness", "unexpected response from backend")

        if backend_phase == "report":
            exit_nonzero |= _run_report_phase(
                client, args, backend, projection, text_lines
            )
            exit_nonzero |= _transition_preview(
            cfg, client, phase, projection, text_lines, current_phase=tracks.get("web", "")
        )
            projection["ready"] = not exit_nonzero
            _emit(args, projection, text_lines)
            if exit_nonzero:
                sys.exit(1)
            return

        coverage = backend.get("coverage")
        cov_ready, cov_ok, cov_blockers = cc.render_surface_coverage(coverage)
        projection["coverage"] = {"ready": cov_ready, "blockers": cov_blockers}
        if cov_ready:
            text_lines.extend(cov_ok)
        else:
            # info lines carry the advisories that stand beside the blockers.
            text_lines.extend([*cov_blockers, *cov_ok])
            text_lines.append(
                "  Not refused on this edge: unresolved surfaces block `transition-phase "
                "report` (report readiness); preview that gate with `--phase report`."
            )
            if args.strict:
                exit_nonzero = True

        # P-1 (item 2.1) — recon-pipeline stage-completion audit. The backend
        # folds a ``stage_audit`` block into the phase-readiness payload for the
        # pipeline phases (recon/collect). It is ADVISORY by default (WARN/report
        # only); --strict escalates an open stage gap to a non-zero exit,
        # alongside the existing --strict intel-closure escalation below.
        stage_audit = backend.get("stage_audit")
        if isinstance(stage_audit, dict) and stage_audit.get("applicable"):
            stage_has_open, stage_lines = cc.render_stage_audit(stage_audit)
            projection["stage_audit"] = stage_audit
            projection["stage_audit_open_gaps"] = bool(stage_has_open)
            text_lines.extend(stage_lines)
            if args.strict and stage_has_open:
                exit_nonzero = True

        stage = _PHASE_REQUIRE_STAGE.get(phase)
        scope_report: dict[str, Any] | None = None
        if stage is not None:
            scope_report, stage_failed = _run_scope_gate(
                cfg, client, args, stage
            )
            projection["scope_coverage"] = scope_report
            text_lines.extend(cc.render_scope_coverage_text(scope_report, verbose=args.verbose))
            # Advisory (ADR 0001 decision 2, ADR 0046 decision 3): the edge that
            # leaves this stage prints the same gaps and advances; --strict fails here.
            if stage_failed and args.strict:
                exit_nonzero = True

            if args.auto_redispatch:
                redispatch_block = _run_redispatch(cfg, client, args, scope_report, stage)
                projection["redispatch"] = redispatch_block
                text_lines.extend(cc.render_redispatch_section(redispatch_block))

        if args.by_host:
            literals = set((scope_report or {}).get("explicit_literal_hosts") or [])
            if scope_report is None:
                literals = _scope_literals_from_disk(cfg)
            by_host_section, per_host_warnings = _run_by_host(client, args, literals)
            if by_host_section is not None:
                projection["per_host_coverage"] = by_host_section
                projection["per_host_warnings"] = per_host_warnings
                text_lines.extend(
                    cc.render_per_host_section(by_host_section, per_host_warnings)
                )

        if phase in _DEPTH_PHASES or args.depth or args.by_app_unit:
            ledger = backend.get("depth_ledger")
            if ledger is None:
                try:
                    ledger = client.get("application-units/depth-ledger")
                except AssessError:
                    ledger = {"skipped": True, "units": [], "summary": {}}
            projection["depth_ledger"] = ledger
            text_lines.extend(
                _render_depth_ledger(ledger, by_app_unit=args.by_app_unit, phase=phase)
            )
            if args.strict_deep and _depth_unsatisfied(ledger):
                exit_nonzero = True

        if phase == "exploit":
            exploit_proj, exploit_lines, exploit_err = exploit_projection(
                cfg, load_scope(cfg.engagement_dir)
            )
            projection["exploit_policy"] = exploit_proj.get("exploit_policy")
            projection["approved_targets"] = exploit_proj.get("approved_targets")
            text_lines.extend(exploit_lines)
            if exploit_err:
                exit_nonzero = True

        if phase in _INTEL_PHASES or args.include_intel:
            intel = backend.get("intel")
            if intel is None:
                try:
                    intel = client.get_engagement("intel/readiness")
                except AssessError:
                    intel = None
            has_open, intel_lines = cc.render_intel_readiness(intel)
            projection["intel"] = intel if isinstance(intel, dict) else {}
            projection["intel_open_items"] = bool(has_open)
            text_lines.extend(intel_lines)
            if args.strict and has_open:
                exit_nonzero = True

        exit_nonzero |= _transition_preview(
            cfg, client, phase, projection, text_lines, current_phase=tracks.get("web", "")
        )

    projection["ready"] = not exit_nonzero
    _emit(args, projection, text_lines)
    if exit_nonzero:
        sys.exit(1)


def _transition_preview(
    cfg,
    client: AssessmentClient,
    phase: str,
    projection: dict[str, Any],
    text_lines: list[str],
    *,
    current_phase: str = "",
) -> bool:
    """Preview `transition-phase <phase>` from the web track's *current_phase*:
    every item the transition raises, including the gates of phases it skips.
    Returns whether it would refuse, which is this command's exit code without
    ``--strict``. The report gate rendered above is left out here, since the
    caller renders and gates on it already.
    """
    items = transition_phase.web_edge_preconditions(
        phase, client, engagement_dir=str(cfg.engagement_dir),
        engagement_key=cfg.engagement_key, current_phase=current_phase,
        include_report_readiness=phase not in ("report", TERMINAL_PHASE),
    )
    blockers = [item for item in items if item.get("severity", "block") != "advisory"]
    advisories = [item for item in items if item.get("severity", "block") == "advisory"]
    projection["transition_preview"] = {
        "target_phase": phase, "blockers": blockers, "advisories": advisories,
    }
    text_lines.append(
        f"transition-phase {phase} preview: {len(blockers)} blocker(s) it refuses on, "
        f"{len(advisories)} advisory note(s)"
        + (" (beside the report gate above)" if phase in ("report", TERMINAL_PHASE) else "")
        + ("." if not items else ":")
    )
    text_lines.extend(f"  - [{item['kind']}] {item['detail']}" for item in blockers)
    text_lines.extend(f"  - (advisory) [{item['kind']}] {item['detail']}" for item in advisories)
    return bool(blockers)


def _code_readiness_pointer(code_phase: str | None, phase: str) -> str:
    """Name the code readiness command that answers *phase* for the code track.

    A code phase (or `complete`) names its own gate. `ingest` is where the code
    track starts and has no gate to enter, so it names the gate that leaves it.
    A web phase names the code track's next gate, and the terminal one too when
    reporting: a report is final only once the code track can complete as well.
    Wherever it names the terminal gate it also names the deliverable reviews
    `transition-phase complete` checks, which that command does not read.
    """
    command = "`vigil assess code-coverage --require-transition-ready {}`"
    deliverable_qc = (
        "; `transition-phase complete` also requires a passing `submission_qc_verdict` "
        "for each registered submission and `report_qc_verdict` for a registered report.md"
    )
    if phase == CODE_PHASES[0]:
        return (
            f"{phase} has no entry gate; the gate that leaves it is "
            + command.format(CODE_PHASES[1])
        )
    if phase in (*CODE_PHASES, TERMINAL_PHASE):
        targets = [phase]
    elif code_phase == TERMINAL_PHASE:
        return (
            "the code track is complete; "
            + command.format(TERMINAL_PHASE)
            + " re-reads its terminal gate"
            + deliverable_qc
        )
    elif code_phase in CODE_PHASES:
        targets = [(*CODE_PHASES, TERMINAL_PHASE)[CODE_PHASES.index(code_phase) + 1]]
    else:
        targets = [CODE_PHASES[1]]
    if phase == "report" and TERMINAL_PHASE not in targets:
        targets.append(TERMINAL_PHASE)
    return "code readiness is owned by " + " and ".join(
        command.format(target) for target in targets
    ) + (deliverable_qc if TERMINAL_PHASE in targets else "")


def _run_report_phase(
    client: AssessmentClient,
    args: argparse.Namespace,
    backend: dict[str, Any],
    projection: dict[str, Any],
    text_lines: list[str],
) -> bool:
    """Render the report-readiness gate + intel advisory. Returns exit_nonzero."""
    exit_nonzero = False
    readiness = backend.get("report_readiness")
    rr_ready, rr_ok, rr_blockers, rr_advisories = cc.render_report_readiness(readiness)
    projection["report_readiness"] = readiness if isinstance(readiness, dict) else {}
    if rr_ready:
        text_lines.extend(rr_ok)
    else:
        exit_nonzero = True
        text_lines.extend(rr_blockers)
    text_lines.extend(rr_advisories)

    # Depth-harness PREVIEW (see _DEPTH_PHASES above): surface the depth ledger,
    # incl. per-class `signal_classes_uncovered`, and the would-block set.
    if "report" in _DEPTH_PHASES:
        ledger = backend.get("depth_ledger")
        if ledger is None:
            try:
                ledger = client.get("application-units/depth-ledger")
            except AssessError:
                ledger = {"skipped": True, "units": [], "summary": {}}
        projection["depth_ledger"] = ledger
        text_lines.extend(
            _render_depth_ledger(
                ledger, by_app_unit=getattr(args, "by_app_unit", False), phase="report"
            )
        )

        would_block = None
        try:
            would_block = client.get("application-units/terminal-block")
        except AssessError:
            would_block = None
        if isinstance(would_block, dict):
            projection["depth_would_block"] = would_block
            text_lines.extend(_render_terminal_block_preview(would_block))

    intel = backend.get("intel")
    if intel is None:
        try:
            intel = client.get_engagement("intel/readiness")
        except AssessError:
            intel = None
    has_open, intel_lines = cc.render_intel_readiness(intel)
    projection["intel"] = intel if isinstance(intel, dict) else {}
    projection["intel_open_items"] = bool(has_open)
    text_lines.extend(intel_lines)
    if args.strict and has_open:
        exit_nonzero = True
    projection["ready"] = not exit_nonzero
    return exit_nonzero


def _run_scope_gate(
    cfg,
    client: AssessmentClient,
    args: argparse.Namespace,
    stage: str,
) -> tuple[dict[str, Any], bool]:
    """Run the per-scope-entry stage gate. Returns (report, stage_failed).

    An unreadable scope.json exits 2; a failed backend read fails the command.
    """
    try:
        report = cc.build_scope_gate_report(
            client, engagement_dir=str(cfg.engagement_dir), engagement_key=cfg.engagement_key,
            stage=stage, strict_vendor_saas=bool(args.strict_vendor_saas),
        )
    except ValueError as exc:
        print(f"check-phase-readiness: {exc}", file=sys.stderr)
        sys.exit(2)
    except AssessError as exc:
        fail("check-phase-readiness", f"scope-entry {stage} gate read failed: {exc}")
    return report, (not report["ready"])


def _run_by_host(
    client: AssessmentClient,
    args: argparse.Namespace,
    literals: set[str],
) -> tuple[dict[str, Any] | None, list[str]]:
    """Fetch + annotate the C40 per-host outcome projection."""
    try:
        payload = client.get("coverage-readiness/by-host")
    except AssessError as exc:
        fail("check-phase-readiness", f"backend per-host coverage fetch failed: {exc}")
    section = cc.annotate_by_host_payload(payload if isinstance(payload, dict) else {})
    if not args.include_discovered:
        section = cc.filter_to_scope_literals(section, literals)
    warnings = cc.per_host_warning_lines(section)
    return section, warnings


def _scope_literals_from_disk(cfg) -> set[str]:
    """Explicit literal scope hosts (bare_host/url entries) read from scope.json.

    Used for the per-host literal filter on phases with no stage gate, where the
    scope report (and thus its ``explicit_literal_hosts``) was not built.
    """
    from assess.lib.scope import classify_scope_entry

    scope_path = Path(cfg.engagement_dir) / "scope.json"
    if not scope_path.is_file():
        return set()
    try:
        data = json.loads(scope_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    hosts = data.get("hosts") or []
    literals: set[str] = set()
    for raw in hosts if isinstance(hosts, list) else []:
        if not isinstance(raw, str) or not raw.strip():
            continue
        entry = classify_scope_entry(raw)
        if entry and entry.get("entry_kind") in ("bare_host", "url") and entry.get("host"):
            literals.add(entry["host"])
    return literals


def _run_redispatch(
    cfg,
    client: AssessmentClient,
    args: argparse.Namespace,
    scope_report: dict[str, Any],
    stage: str | None,
) -> dict[str, Any]:
    """Build the --auto-redispatch recommendation block."""
    if stage is None:
        return {
            "recommendations": [],
            "suppressed": [],
            "overflow": 0,
            "notes": [
                "--auto-redispatch is a no-op without a stage gate (recon/collect/"
                "consume phases only)."
            ],
        }
    prior_dispatches, dedup_degraded = cc.fetch_prior_dispatches(client)
    skills_root = cc._agent_skills_root_for_recommendations()
    return cc.build_redispatch_block(
        entries=scope_report["entries"],
        client=client,
        skills_root=skills_root,
        prior_dispatches=prior_dispatches,
        dedup_degraded=dedup_degraded,
        max_recommendations=int(args.max_recommendations),
        deny_entries=cc.out_of_scope_entries(load_scope(cfg.engagement_dir)),
    )


def _depth_unsatisfied(ledger: Any) -> bool:
    """True when the ledger reports ≥1 depth-unsatisfied deep_required unit."""
    if not isinstance(ledger, dict) or ledger.get("skipped"):
        return False
    summary = ledger.get("summary") or {}
    return int(summary.get("depth_unsatisfied", 0) or 0) > 0


_DEPTH_LEDGER_SAMPLES = 5


def _render_depth_ledger(ledger: Any, *, by_app_unit: bool, phase: str) -> list[str]:
    """Render the EV-ranked depth ledger as human lines.

    Without ``by_app_unit`` only the top unsatisfied units are listed, followed by
    how many were left out and the ``--by-app-unit`` command that lists every unit.
    """
    lines: list[str] = []
    lines.append("")
    if not isinstance(ledger, dict):
        lines.append("depth ledger: (unavailable)")
        return lines
    if ledger.get("skipped"):
        lines.append(f"depth ledger: skipped ({ledger.get('reason', 'web-only')})")
        return lines
    summary = ledger.get("summary") or {}
    deep = int(summary.get("deep_required", 0) or 0)
    satisfied = int(summary.get("depth_satisfied", 0) or 0)
    unsatisfied = int(summary.get("depth_unsatisfied", deep - satisfied) or 0)
    lines.append(
        f"depth ledger: {deep} deep_required unit(s), {satisfied} depth-satisfied, "
        f"{unsatisfied} unsatisfied (advisory, EV-ranked)"
    )
    units = ledger.get("units") or []
    if not units:
        lines.append("  (no deep_required app units scored yet)")
        return lines
    if by_app_unit:
        for u in units:
            unit = u.get("unit") or {}
            label = f"{unit.get('host', '?')}{unit.get('path_prefix', '/')}"
            tier = unit.get("depth_tier", "?")
            missing = [e.get("family") for e in (u.get("missing_block") or [])]
            warn = [e.get("family") for e in (u.get("missing_warn") or [])]
            verdict = "satisfied" if u.get("depth_satisfied") else "UNSATISFIED"
            lines.append(
                f"  - {label} [{tier}] ev={u.get('ev_rank', 0)} {verdict}"
            )
            if missing:
                lines.append(f"      missing (block): {', '.join(str(m) for m in missing)}")
            if warn:
                lines.append(f"      missing (warn):  {', '.join(str(m) for m in warn)}")
    else:
        unsatisfied_units = [u for u in units if not u.get("depth_satisfied")]
        top = unsatisfied_units[:_DEPTH_LEDGER_SAMPLES]
        for u in top:
            unit = u.get("unit") or {}
            label = f"{unit.get('host', '?')}{unit.get('path_prefix', '/')}"
            missing = [e.get("family") for e in (u.get("missing_block") or [])]
            lines.append(
                f"  ! {label} [{unit.get('depth_tier', '?')}] ev={u.get('ev_rank', 0)} "
                f"missing: {', '.join(str(m) for m in missing) or '(dispatch obligation)'}"
            )
        left_out = len(unsatisfied_units) - len(top)
        if left_out > 0:
            lines.append(
                f"  +{left_out} more unsatisfied unit(s); every unit: "
                f"`vigil assess check-phase-readiness --phase {phase} --by-app-unit`"
            )
        if not top:
            lines.append("  (all deep_required units depth-satisfied)")

    # Per-class signal gaps (coverage-grain unbundle / ADR 0012). Always surfaced
    # — including for units that are family-`depth_satisfied` — because a specific
    # BLOCK_HIGH class flagged via gf coverage_items can still be uncovered while
    # the family looks covered. For DECISIVE / high-confidence units this is a
    # deferred-terminal obligation (it will block `transition-phase report`); for
    # the rest it is advisory. WS3 Part D: previously --json only.
    flagged = [u for u in units if (u.get("signal_classes_uncovered") or [])]
    if flagged:
        lines.append(
            "  per-class signal gaps (BLOCK_HIGH class flagged, not class-tested):"
        )
        for u in flagged:
            unit = u.get("unit") or {}
            label = f"{unit.get('host', '?')}{unit.get('path_prefix', '/')}"
            classes = ", ".join(str(c) for c in u["signal_classes_uncovered"])
            decisive = (
                bool(u.get("decisive_surface"))
                or str(u.get("confidence") or "") == "high"
            )
            if decisive:
                lines.append(
                    f"    - {label}: {classes} — will block at report unless "
                    "covered or deferred"
                )
            else:
                lines.append(f"    - {label}: {classes} (advisory; per-class gap)")
    return lines


def _render_terminal_block_preview(result: Any) -> list[str]:
    """Render the terminal depth-block WOULD-BLOCK set as a phase-`report`
    preview (coverage-grain unbundle / ADR 0012).

    This is a legibility preview only — it lists the app units that WOULD block
    `transition-phase report`/`complete` and how to clear each. The exit code
    comes from the transition preview, which raises the same blockers. WEB-ONLY: a ``skipped`` result (code/blue) renders nothing.
    """
    lines: list[str] = []
    if not isinstance(result, dict) or result.get("skipped"):
        return lines
    blocking = result.get("blocking") or []
    deferral_count = int(result.get("deferral_count") or 0)
    lines.append("")
    if not blocking:
        lines.append(
            "depth backstop preview: no app unit would block the report/complete "
            f"transition ({deferral_count} depth_deferral(s) recorded)."
        )
        return lines
    lines.append(
        f"depth backstop preview: {len(blocking)} app unit(s) WOULD BLOCK the "
        "report/complete transition unless covered or deferred "
        f"({deferral_count} depth_deferral(s) recorded):"
    )
    for b in blocking:
        unit = b.get("unit") or {}
        label = f"{unit.get('host', '?')}{unit.get('path_prefix', '/')}"
        if b.get("block_grain") == "class":
            classes = ", ".join(
                str(c) for c in (b.get("uncovered_classes") or [])
            ) or "?"
            lines.append(
                f"  x {label} — uncovered BLOCK_HIGH class(es): {classes}"
            )
        else:
            fams = ", ".join(
                str(f) for f in (b.get("missing_block_families") or [])
            ) or "?"
            lines.append(
                f"  x {label} — untested/undeferred/untouched; missing family: {fams}"
            )
    lines.append(
        "  -> cover the class/family (tested/signal probe or evidence-bearing "
        "coverage-item), record a depth_deferral naming the class(es), or "
        "transition with --force --reason. Preview only; this command never blocks."
    )
    return lines


def _emit(args: argparse.Namespace, projection: dict[str, Any], text_lines: list[str]) -> None:
    if args.as_json:
        print(json.dumps(projection, ensure_ascii=False, indent=2))
    else:
        for line in text_lines:
            print(line)
