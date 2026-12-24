"""Reusable coverage / readiness checks shared by ``check-phase-readiness``.

Command consolidation folded three standalone CLI commands into the one
phase-aware ``check-phase-readiness`` command. To preserve their behavior, the
reusable bodies of the deleted commands live
here as importable helpers:

  * ``check-coverage``        → :func:`render_surface_coverage` (surface-
    resolution gate over ``/coverage-readiness``).
  * ``check-scope-coverage``  → the per-scope-entry audit (:func:`build_scope_coverage_report`
    + :func:`build_redispatch_block` + the ``--by-host`` annotation helpers +
    all the C40 / ``--auto-redispatch`` machinery), plus the text renderers.
  * ``check-report-readiness`` → :func:`render_report_readiness` (terminal
    report gate over ``/report-readiness``).
  * ``check-intel-readiness`` → :func:`render_intel_readiness` (advisory intel-
    closure view; red engagements only).

The new command imports these and composes them per phase. The backend gates
(``coverage_readiness`` / ``report_readiness`` / ``per_host_coverage`` /
``depth_ledger`` / intel readiness) and their HTTP routes are UNCHANGED — this
module is CLI-side glue only.
"""
from __future__ import annotations

import ipaddress
import itertools
import json
from pathlib import Path
from typing import Any

from assess.lib.classify_buckets import BUCKET_SKILLS, classify_from_fields
from assess.lib.client import MAX_PAGE_WALK, AssessError, AssessmentClient
from assess.lib.scope import (
    classify_scope_entry,
    coverage_host_admitted,
    entry_matches_host,
    host_admitted,
    host_from_token,
    host_in_scope,
    host_is_vendor_saas,
    out_of_scope_entries,
    scope_entries,
)


# ===========================================================================
# surface-coverage — surface-resolution gate (former check-coverage body)
# ===========================================================================
# The three surface-coverage blocker blocks, in emission order: the payload key,
# its header, and whether each item also carries its follow-up condition. Only
# the high-risk block adds the resolve-them line after its items.
_SURFACE_COVERAGE_BLOCKS: tuple[tuple[str, str, bool], ...] = (
    ("unresolved_surfaces", "Discovered surfaces linked to a reportable finding:", False),
    (
        "partially_covered_surfaces",
        "Partially covered surfaces linked to a reportable finding need follow-up:",
        True,
    ),
    ("high_risk_deferred_surfaces", "High-risk surfaces cannot remain deferred:", False),
)

#: Surface ids printed inline in the finding-host advisory before the rest are
#: counted and pointed at the full read.
_FINDING_HOST_SURFACE_ID_LIMIT = 10


def _finding_host_surface_lines(readiness: dict) -> list[str]:
    """The advisory for open surfaces that only share a host with a finding."""
    rows = [row for row in readiness.get("finding_host_surfaces") or [] if isinstance(row, dict)]
    if not rows:
        return []
    ids = [str(row.get("id")) for row in rows if row.get("id") is not None]
    shown = ", ".join(ids[:_FINDING_HOST_SURFACE_ID_LIMIT])
    omitted = len(ids) - min(len(ids), _FINDING_HOST_SURFACE_ID_LIMIT)
    more = f" and {omitted} more" if omitted else ""
    return [
        f"surface coverage advisory: {len(rows)} open surface(s) share a host with a "
        f"reportable finding but no finding link (surface {shown}{more}); they do not "
        "block. `vigil assess fetch coverage-readiness` lists every one under "
        "finding_host_surfaces. Resolve each with `vigil assess resolve surface <id> "
        "--status covered|not_applicable --rationale \"...\"`, or link the surface a "
        "finding was found on with `vigil assess finding link <slug> --target-kind "
        "surface --target-id <id>`."
    ]


def render_surface_coverage(readiness: Any) -> tuple[bool, list[str], list[str]]:
    """Render the surface-coverage gate from a ``/coverage-readiness`` payload.

    Returns ``(ready, info_lines, blocker_lines)``. ``ready`` is the gate
    verdict; ``blocker_lines`` enumerate the finding-linked discovered and
    partially-covered surfaces and the high-risk deferred ones. ``info_lines``
    carry the success line when ready and, either way, the advisory for open
    surfaces that only share a host with a finding. The caller decides exit
    code + stream.
    """
    if not isinstance(readiness, dict):
        return False, [], ["surface-coverage: unexpected response from backend"]

    advisory = _finding_host_surface_lines(readiness)
    if readiness.get("ready", False):
        count = readiness.get("surface_count")
        if count == 0:
            # Ready only because there is nothing to judge, which is not the
            # same verdict as every recorded surface being covered.
            return True, [
                "surface coverage: nothing to check — 0 surfaces recorded; record "
                "them with `vigil assess record-surface` or `vigil assess ingest "
                "endpoints <source>`"
            ], []
        if type(count) is int:
            return True, [f"surface coverage: ok ({count} surfaces checked)", *advisory], []
        return True, ["surface coverage: ok", *advisory], []

    blockers: list[str] = []
    for key, header, with_followup in _SURFACE_COVERAGE_BLOCKS:
        items = readiness.get(key) or []
        if not items:
            continue
        blockers.append(header)
        for item in items:
            # The id is what `resolve surface <id>` takes.
            surface_id = item.get("id")
            label = f"surface {surface_id} | " if surface_id is not None else ""
            line = f"  - {label}{item.get('surface_type')} | {item.get('target_descriptor')}"
            if with_followup:
                line += f" | {item.get('followup_condition')}"
            blockers.append(line)
    if readiness.get("high_risk_deferred_surfaces"):
        blockers.append(
            "Resolve them as covered or not_applicable before finishing Test/Report."
        )
    return False, advisory, blockers


# ===========================================================================
# check-report-readiness — terminal report gate (old check_report_readiness.py)
# ===========================================================================
def _report_line(item: object) -> str:
    """Render a blocker/advisory dict into a single human line (kind/slug/detail)."""
    if not isinstance(item, dict):
        return ""
    slug = item.get("slug")
    slugs = item.get("slugs")
    detail = item.get("detail", "")
    prefix = f"{item.get('kind', 'item')}"
    if slug:
        prefix = f"{prefix} | {slug}"
    elif isinstance(slugs, list) and slugs:
        prefix = f"{prefix} | {', '.join(str(s) for s in slugs)}"
    return f"  - {prefix}: {detail}"


def render_report_readiness(readiness: Any) -> tuple[bool, list[str], list[str], list[str]]:
    """Render the report-readiness gate from a ``/report-readiness`` payload.

    Returns ``(ready, ok_lines, blocker_lines, advisory_lines)``. Advisories
    (L1-1/L1-8/S21) are surfaced loudly but never affect the exit code — only
    real blockers / not-ready cause a non-zero exit (preserved from the old
    ``check-report-readiness`` semantics).
    """
    if not isinstance(readiness, dict):
        return False, [], ["check-report-readiness: unexpected response from backend"], []

    advisories = [a for a in (readiness.get("advisories") or []) if isinstance(a, dict)]
    advisory_lines: list[str] = []
    if advisories:
        advisory_lines.append("Advisories (not blocking — disposition recommended):")
        for advisory in advisories:
            rendered = _report_line(advisory)
            if rendered:
                advisory_lines.append(rendered)

    if readiness.get("ready", False):
        return True, ["report readiness: ok"], [], advisory_lines

    blocker_lines = ["Final report blockers remain:"]
    for blocker in readiness.get("blockers") or []:
        rendered = _report_line(blocker)
        if rendered:
            blocker_lines.append(rendered)
        if isinstance(blocker, dict) and blocker.get("kind") == "coverage":
            # The payload carries the coverage readiness the blocker counted, so
            # the surfaces it names print here rather than behind another read.
            _cov_ready, _cov_ok, surface_lines = render_surface_coverage(
                readiness.get("coverage")
            )
            blocker_lines.extend(f"    {line}" for line in surface_lines)
    return False, [], blocker_lines, advisory_lines


# ===========================================================================
# check-intel-readiness — advisory intel-closure view (old check_intel_readiness.py)
# ===========================================================================
def render_intel_readiness(data: Any) -> tuple[bool, list[str]]:
    """Render the intel-closure advisory from a ``/intel/readiness`` payload.

    Returns ``(has_open_items, lines)``. ``has_open_items`` drives the old
    ``--strict`` exit (exit 1 when any open item is present). Blue / non-red
    engagements report not-applicable and never have open items. The lines are
    the same advisory block the old command printed.
    """
    if not isinstance(data, dict):
        return False, ["check-intel-readiness: unexpected response from backend"]

    if not data.get("applicable", True):
        return False, [
            "intel readiness: not applicable for engagement_type="
            f"{data.get('engagement_type', 'unknown')!r} (red engagements only)."
        ]

    open_high = data.get("open_high_cves") or []
    open_leads = data.get("open_leads") or []
    exploited_unlinked = data.get("exploited_unlinked_cves") or []
    dangling = data.get("dangling_links") or []
    total = len(open_high) + len(open_leads) + len(exploited_unlinked) + len(dangling)

    if total == 0:
        return False, ["intel readiness: ok — no open CVEs, leads, or dangling links"]

    lines = [f"Open intel needing a disposition ({total}):"]
    if open_high:
        lines.append(f"- open PoC-backed high CVEs ({len(open_high)}):")
        for row in open_high:
            lines.append(
                f"  - id={row.get('id')} {row.get('cve_id')} cvss {row.get('cvss_score')} "
                f"[{row.get('validation_status')}] {row.get('affected_component') or ''}".rstrip()
            )
    if exploited_unlinked:
        lines.append(f"- exploited CVEs with no linked finding ({len(exploited_unlinked)}):")
        for row in exploited_unlinked:
            lines.append(
                f"  - id={row.get('id')} {row.get('cve_id')} {row.get('affected_component') or ''}".rstrip()
            )
    if dangling:
        lines.append(f"- dangling linked_finding_slug references ({len(dangling)}):")
        for row in dangling:
            lines.append(
                f"  - id={row.get('id')} {row.get('cve_id')} → {row.get('linked_finding_slug')} "
                f"({row.get('reason')}: {row.get('workflow_status') or 'no such finding'})"
            )
    if open_leads:
        lines.append(f"- open leads ({len(open_leads)}):")
        for row in open_leads:
            lines.append(f"  - id={row.get('id')} [{row.get('lead_status')}] {row.get('title')}")
    lines.append(
        "\nDisposition by id: "
        "`vigil assess intel update cve <id> --inline '{\"validation_status\": \"ruled_out\"}'` "
        "or `intel update note <id> --inline '{\"lead_status\": \"resolved\"}'`."
    )
    return True, lines


def render_stage_audit(audit: Any) -> tuple[bool, list[str]]:
    """Render the recon-pipeline stage-completion audit (item 2.1 / P-1).

    Consumes the ``stage_audit`` block the backend folds into the
    ``/phase-readiness`` payload for the recon/collect pipeline phases. Returns
    ``(has_open_gaps, lines)`` — ``has_open_gaps`` drives the ``--strict`` exit
    (exit 1 when ≥1 expected stage timed out / produced partial results / never
    ran). Without ``--strict`` the block is a WARN/report only and the caller
    leaves the exit code untouched.

    A phase with no EXPECTED-STAGE checklist (``applicable=False``) renders
    nothing, so the caller can append unconditionally.
    """
    if not isinstance(audit, dict) or not audit.get("applicable", False):
        return False, []

    phase = str(audit.get("phase") or "")
    expected = [s for s in (audit.get("expected_stages") or [])]
    gaps = [g for g in (audit.get("gaps") or []) if isinstance(g, dict)]
    settled = _settled_stage_lines(audit)

    if not gaps:
        return False, [
            f"stage-completion audit ({phase} pipeline): ok — none of the "
            f"{len(expected)} expected stage(s) is open"
        ] + settled

    lines = [
        f"stage-completion audit ({phase} pipeline): {len(gaps)} open stage gap(s) "
        f"of {len(expected)} expected:"
    ]
    lines.extend(f"  - {line}" for line in stage_gap_lines(gaps))
    lines.append(f"  {STAGE_GAP_RESOLUTION}")
    lines.extend(settled)
    return True, lines


def _settled_stage_lines(audit: dict) -> list[str]:
    """Stages that are not gaps without a clean run: deferred on record, or
    left off the checklist because the scope gives them nothing to do."""
    lines: list[str] = []
    for row in audit.get("deferred_stages") or []:
        if not isinstance(row, dict):
            continue
        ids = ", ".join(str(i) for i in row.get("decision_ids") or [])
        lines.append(
            f"  ~ {row.get('stage')} ({row.get('label')}): deferred by coverage_deferral "
            f"decision {ids}: {row.get('reason') or 'no reason recorded'}"
        )
    for row in audit.get("not_applicable_stages") or []:
        if isinstance(row, dict):
            lines.append(
                f"  ~ {row.get('stage')} ({row.get('label')}): not applicable: {row.get('reason')}"
            )
    return lines


#: How an open pipeline-stage gap is resolved: a clean re-run satisfies the
#: stage, and a stage deferral (the record the audit reads) reports it deferred.
STAGE_GAP_RESOLUTION = (
    "Re-run each stage that is still worth running; for a stage skipped on purpose "
    "record `vigil assess agent decision --kind coverage_deferral --surfaced-to-user "
    "--payload-json '{\"engagement_wide\": true, \"deferred_stages\": [\"<stage>\"], "
    "\"reason\": \"<why>\"}'`, which reports the stage as deferred."
)


def stage_gap_lines(gaps: list[dict]) -> list[str]:
    """One line per open stage gap: stage, label, disposition and offending runs."""
    lines = []
    for gap in gaps:
        ids = [i for i in (gap.get("command_run_ids") or [])]
        ids_str = (
            f" [run(s) {', '.join('#' + str(i) for i in ids)}]" if ids else ""
        )
        disposition = str(gap.get("disposition") or "gap")
        verb = "never ran" if disposition == "never_ran" else disposition
        lines.append(f"{gap.get('stage')} ({gap.get('label')}): {verb}{ids_str}")
    return lines


# ===========================================================================
# check-scope-coverage — per-scope-entry audit (old check_scope_coverage.py body)
# ===========================================================================

# Services count as "live" when the backend state is anything except
# `down`/`filtered`/`unreachable`. This denylist keeps the audit optimistic
# during backend schema evolution (new state values default to counting as live).
_NON_LIVE_SERVICE_STATES: frozenset[str] = frozenset({"down", "filtered", "unreachable"})


# Mirror of `state_manager.PER_HOST_OBJECTIVES`. Kept duplicated here to avoid
# importing backend modules into the CLI; the test asserts the lists agree.
PER_HOST_OBJECTIVES: tuple[str, ...] = (
    "waf_tier",
    "service_inventory",
    "directory_fuzz",
    "tech_fingerprint",
    "osint",
)


# Canonical specialist names referenced in dispatch hints below. Centralizing
# them keeps a future role-file rename from silently leaving stale references in
# the hint strings; the regression test asserts each value has a matching
# `agent/agents/<name>.md` file on disk.
_HINT_RECON_SPECIALIST = "recon-specialist"
_HINT_OSINT_ANALYST = "osint-analyst"


# Mirror of the backend's ``coverage_readiness._TECH_SCAN_SOURCE_TOKENS``: a
# tech-component row counts as fingerprinting when its ``source_name`` is empty
# or contains one of these. The hint below lists them; the test asserts the two
# sets agree.
_TECH_FINGERPRINT_SOURCES: tuple[str, ...] = (
    "whatweb",
    "httpx",
    "wappalyzer",
    "nuclei",
    "nikto",
    "nmap",
    "recon-specialist",
    "wafw00f",
    "wafw0of",
    "source-analyzer",
    "operator",
)
# WAF families the backend classifies by ``component`` name; the test asserts
# each is one it recognises. Any other vendor is recorded as a structured
# measurement with verdict ``detected``.
_HINT_WAF_VENDOR_EXAMPLES: tuple[str, ...] = ("Cloudflare", "Akamai", "Imperva")


# Per-objective remediation hint: the durable row that closes the objective
# (what `per_host_coverage` reads), who records it, and the deferral that
# closes it on purpose. Operators read this when the gate WARNs. "Current"
# means not superseded; a tech-component row carrying provenance.waf answers
# waf_tier only.
_DEFERRAL_HINT = (
    "OR record `vigil assess agent decision --kind coverage_deferral "
    "--payload-json '{{\"host\": \"{host}\", \"deferred_objectives\": "
    "[\"{objective}\"], \"reason\": \"...\"}}' --surfaced-to-user`"
)
_OBJECTIVE_DISPATCH_HINTS: dict[str, str] = {
    "waf_tier": (
        "closed by a current tech-component intel row whose component names a known "
        f"WAF/CDN family (e.g. {', '.join(_HINT_WAF_VENDOR_EXAMPLES)}), for every host, or "
        "by a structured WAF measurement in provenance.waf, for the hosts it names: provenance "
        "{{\"command_run_id\": <run>, \"waf\": {{\"verdict\": \"detected\"|\"none_detected\", "
        "\"hosts\": [\"{host}\"]}}}} (a measured negative counts; `vigil assess contract "
        "intel record tech-component`). The cited run must have completed successfully "
        "and record each named host as its target (its target_host, or the target its "
        "wafw00f argv names); a measurement citing a host-list run with no target_host is "
        "refused, so measure each host with a single-target run. Dispatch "
        f"{_HINT_RECON_SPECIALIST} with skill web-recon (wafw00f) to measure it, "
    ) + _DEFERRAL_HINT,
    "service_inventory": (
        "closed by an assessment_services row for the host whose state is not down, "
        "filtered or unreachable, or by any assessment_surfaces row for the host. "
        f"Dispatch {_HINT_RECON_SPECIALIST} or ingest endpoints via "
        "`vigil assess ingest endpoints <source>`, "
    ) + _DEFERRAL_HINT,
    "directory_fuzz": (
        "closed by any assessment_surfaces row for the host (`vigil assess "
        f"record-surface`). Dispatch {_HINT_RECON_SPECIALIST} with skill "
        "directory-fuzzing (when the program disallows directory brute-force, defer it), "
    ) + _DEFERRAL_HINT,
    "tech_fingerprint": (
        "closed by any current tech-component intel row without provenance.waf whose "
        "source_name is empty or contains one of: "
        f"{', '.join(_TECH_FINGERPRINT_SOURCES)}, for every host. Dispatch {_HINT_RECON_SPECIALIST} "
        "with web-recon, "
    ) + _DEFERRAL_HINT,
    "osint": (
        "closed by any current person or breach-record intel row, or tech-component "
        "intel row without provenance.waf, for every host. Dispatch "
        f"{_HINT_OSINT_ANALYST} (when OSINT is out of scope, defer it with "
        "`\"engagement_wide\": true` in place of the host), "
    ) + _DEFERRAL_HINT,
}


# stage gap -> base role. enum is recon's job, collection is the
# surface-collector's, consumption is the vulnerability analyst's.
_STAGE_TO_ROLE: dict[str, str] = {
    "enum": "recon-specialist",
    "collection": "surface-collector",
    "consumption": "vulnerability-analyst",
}
_STAGE_PARALLEL_ROLE: dict[str, str] = {
    "enum": "source-analyzer",
}

# role -> default dispatch-mode (mirrors operator-core per-role defaults).
_ROLE_TO_MODE: dict[str, str] = {
    "recon-specialist": "hypothesis-driven",
    "source-analyzer": "item-iterating",
    "surface-collector": "item-iterating",
    "vulnerability-analyst": "item-iterating",
    "fuzzer": "variant-rotation",
}

# Fixed skills for the non-data-driven stages.
_ENUM_SKILLS: tuple[str, ...] = ("web-recon", "subdomain-enumeration")
_COLLECTION_SKILLS: tuple[str, ...] = ("surface-collection", "gau-triage")

# Generic / trust-delegation / environment buckets that don't map to a single
# testing skill (intentionally absent from BUCKET_SKILLS). When the dominant
# bucket is one of these, OR the pending items split roughly evenly across >= 3
# buckets, the recommendation degrades to a ranked shortlist flagged
# confidence=low rather than forcing one guess.
_AMBIGUOUS_BUCKETS: frozenset[str] = frozenset(
    {
        "interestingparams",
        "interestingext",
        "trust_surface",
        "debug_logic",
    }
)

# gap token (from _build_entry_report) -> stage name; ordered earliest-first.
_GAP_TO_STAGE: tuple[tuple[str, str], ...] = (
    ("no-enum", "enum"),
    ("no-collection", "collection"),
    ("pending-work-remains", "consumption"),
    ("work-stuck-processing-or-error", "consumption"),
    ("work-buffer-missing", "consumption"),
)

# A high-volume consumption gap (many untested pending items on one dominant
# bucket) is fuzzing-shaped: rotate payloads with the fuzzer.
_FUZZER_VOLUME_THRESHOLD = 100

# Dispatch lifecycle status values, mirrored from the backend literals. A
# dispatch is "active" (in-flight) only while ``in-progress``; the rest are
# terminal. Dedup only suppresses against ACTIVE dispatches.
_DISPATCH_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"completed", "failed", "aborted", "blocked"}
)
_DISPATCH_ACTIVE_STATUSES: frozenset[str] = frozenset({"in-progress"})


def _explicit_literal_scope_hosts(entries: list[dict[str, Any]]) -> set[str]:
    """Hosts authored explicitly in ``scope.json`` (bare host or URL entry).

    Wildcard entries are excluded — a vendor-SaaS subdomain under wildcard
    expansion is the genuinely ambiguous case the Vendor-SaaS scope checkpoint
    exists to resolve; an explicit literal is already the operator's in-scope
    decision.
    """
    return {
        entry["host"]
        for entry in entries
        if entry.get("entry_kind") in ("bare_host", "url") and entry.get("host")
    }


def _vendor_saas_decided_hosts(client: AssessmentClient) -> set[str]:
    """Hosts that already carry a vendor-SaaS ``scope_decision`` row.

    Uses ``list_all_decisions`` (paginated) so older decisions on long-running
    engagements are not silently dropped. A backend failure returns the empty
    set (the gate fires conservatively).
    """
    try:
        rows = client.list_all_decisions(kind="scope_decision")
    except AssessError:
        return set()
    decisions: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
        host = host_from_token(str(payload.get("host") or payload.get("target") or ""))
        if host:
            decisions.add(host)
    return decisions


def _bucket_of_cluster_key(cluster_key: str) -> str:
    """Map a stored ``cluster_key`` to its gf bucket name, or ``""``."""
    key = (cluster_key or "").strip()
    if key.startswith("gf:"):
        return key[len("gf:"):]
    return ""


def _pending_buckets_for_host(
    client: AssessmentClient,
    entry: dict[str, Any],
    deny_entries: list[dict[str, Any]] = (),
) -> dict[str, int]:
    """Tally untested/unconsumed work-item buckets for a scope entry's host(s).

    Mirrors the consumption gate's definition (S8): a row is unconsumed when it
    is ``pending`` with no ``terminal_reason``, OR stuck in ``processing``, OR in
    ``error`` — in every case ``type != 'host_root'``. Reuses the stored
    ``cluster_key`` (``gf:<bucket>``) when present, re-classifying otherwise.
    Returns ``{bucket_name: count}`` summed across matching hosts. Reads the
    backend work buffer; an empty buffer yields ``{}``.
    """
    tally: dict[str, int] = {}
    for row in client.get_all_pages("work-items"):
        if not isinstance(row, dict):
            continue
        if str(row.get("type") or "") == "host_root":
            continue
        status = str(row.get("status") or "")
        terminal_reason = str(row.get("terminal_reason") or "")
        if not (
            (status == "pending" and terminal_reason == "")
            or status == "processing"
            or status == "error"
        ):
            continue
        # Prefer the row's stored ``host`` column (lowercased hostname, no port)
        # over re-parsing the URL.
        host = str(row.get("host") or "")
        if not host or not entry_matches_host(entry, host) or host_in_scope(host, deny_entries):
            continue
        bucket = _bucket_of_cluster_key(str(row.get("cluster_key") or ""))
        if not bucket:
            # Pass the row's context so this fallback agrees with the stored
            # classification: `cloud_metadata` / `object-storage` carry their
            # signal in the URL authority or query, which the url_path-only pass
            # cannot see at all.
            assignment = classify_from_fields(
                case_type=str(row.get("type") or "unknown"),
                url_path=str(row.get("url_path") or ""),
                query_params=str(row.get("query_params") or "{}"),
                body_params=str(row.get("body_params") or "{}"),
                path_params=str(row.get("path_params") or "{}"),
                url=row.get("url"),
                source=row.get("source"),
                live_status=row.get("live_status"),
            )
            bucket = _bucket_of_cluster_key(str(assignment.get("cluster_key") or ""))
        tally[bucket] = tally.get(bucket, 0) + 1
    return tally


def _skill_resolves(skills_root: Path | None, name: str) -> bool:
    """True when ``agent/skills/<name>/SKILL.md`` exists on disk.

    A ``None``/missing skills root means we cannot verify — treat as resolving.
    """
    if skills_root is None or not skills_root.is_dir():
        return True
    return (skills_root / name / "SKILL.md").is_file()


def _validate_skills(
    skills_root: Path | None,
    names: tuple[str, ...],
) -> tuple[list[str], list[str]]:
    """Split ``names`` into (resolved, dropped) by on-disk SKILL.md presence."""
    resolved: list[str] = []
    dropped: list[str] = []
    seen: set[str] = set()
    for name in names:
        if name in seen:
            continue
        seen.add(name)
        if _skill_resolves(skills_root, name):
            resolved.append(name)
        else:
            dropped.append(name)
    return resolved, dropped


def _agent_skills_root_for_recommendations() -> Path | None:
    """Resolve ``agent/skills`` for skill validation, reusing contracts' logic."""
    try:
        from assess.lib.contracts import _agent_skills_root
    except Exception:
        return None
    try:
        root = _agent_skills_root()
    except Exception:
        return None
    return root if root.is_dir() else None


def _consumption_skill_selection(
    bucket_tally: dict[str, int],
) -> dict[str, Any]:
    """Pick role + skills + confidence for a consumption gap from the tally."""
    pending_total = sum(bucket_tally.values())
    mapped = sorted(
        (
            (bucket, count)
            for bucket, count in bucket_tally.items()
            if bucket in BUCKET_SKILLS
        ),
        key=lambda kv: (-kv[1], kv[0]),
    )

    if not mapped:
        return {
            "role": "vulnerability-analyst",
            "skills": (),
            "confidence": "low",
            "dominant_bucket": None,
            "dominant_count": 0,
            "pending_total": pending_total,
            "reason": (
                "no pending item maps to a recognizable vuln class "
                "(all unbucketed/generic) — triage the buffer or pick a skill "
                "by hand"
            ),
        }

    top_bucket, top_count = mapped[0]
    distinct_mapped = len(mapped)
    second_count = mapped[1][1] if distinct_mapped > 1 else 0

    split_evenly = distinct_mapped >= 3 and second_count * 2 >= top_count

    if split_evenly:
        shortlist: list[str] = []
        for bucket, _ in mapped:
            for skill in BUCKET_SKILLS[bucket]:
                if skill not in shortlist:
                    shortlist.append(skill)
                    break
        return {
            "role": "vulnerability-analyst",
            "skills": tuple(shortlist),
            "confidence": "low",
            "dominant_bucket": None,
            "dominant_count": top_count,
            "pending_total": pending_total,
            "reason": (
                "pending items split roughly evenly across "
                f"{distinct_mapped} buckets ("
                + ", ".join(f"{b}:{c}" for b, c in mapped)
                + ") — ranked shortlist, pick per surface"
            ),
        }

    role = "vulnerability-analyst"
    if top_count >= _FUZZER_VOLUME_THRESHOLD:
        role = "fuzzer"
    return {
        "role": role,
        "skills": tuple(BUCKET_SKILLS[top_bucket]),
        "confidence": "high",
        "dominant_bucket": top_bucket,
        "dominant_count": top_count,
        "pending_total": pending_total,
        "reason": (
            f"dominant pending bucket '{top_bucket}' ({top_count} untested "
            f"item(s))"
            + (
                f"; high volume (>= {_FUZZER_VOLUME_THRESHOLD}) -> fuzzer"
                if role == "fuzzer"
                else ""
            )
        ),
    }


def _ambiguous_dominant(bucket_tally: dict[str, int]) -> bool:
    """True when the single largest bucket is a generic/ambiguous one."""
    if not bucket_tally:
        return False
    ranked = sorted(bucket_tally.items(), key=lambda kv: (-kv[1], kv[0]))
    return ranked[0][0] in _AMBIGUOUS_BUCKETS


def _gap_stage_for_entry(entry: dict[str, Any]) -> str | None:
    """Return the earliest unmet stage for an entry, or ``None`` if clean."""
    gaps = set(entry.get("gaps", []))
    for token, stage in _GAP_TO_STAGE:
        if token in gaps:
            return stage
    return None


def _build_recommendation(
    *,
    entry: dict[str, Any],
    stage: str,
    client: AssessmentClient,
    skills_root: Path | None,
    deny_entries: list[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Build a single recommendation dict for a failing scope entry+stage."""
    host = entry["host"]
    dropped_skills: list[str] = []

    if stage == "consumption":
        bucket_tally = _pending_buckets_for_host(client, entry, deny_entries)
        selection = _consumption_skill_selection(bucket_tally)
        if selection["confidence"] == "high" and _ambiguous_dominant(bucket_tally):
            shortlist: list[str] = []
            for bucket, _ in sorted(
                ((b, c) for b, c in bucket_tally.items() if b in BUCKET_SKILLS),
                key=lambda kv: (-kv[1], kv[0]),
            ):
                for skill in BUCKET_SKILLS[bucket]:
                    if skill not in shortlist:
                        shortlist.append(skill)
                        break
            selection = {
                **selection,
                "skills": tuple(shortlist),
                "confidence": "low",
                "dominant_bucket": None,
                "reason": (
                    "dominant pending bucket is generic/ambiguous "
                    f"({sorted(bucket_tally.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]})"
                    " — ranked shortlist, pick per surface"
                ),
            }
        role = selection["role"]
        raw_skills = selection["skills"]
        confidence = selection["confidence"]
        dominant_bucket = selection["dominant_bucket"]
        pending_total = selection["pending_total"]
        reason = selection["reason"]
    else:
        role = _STAGE_TO_ROLE[stage]
        raw_skills = _ENUM_SKILLS if stage == "enum" else _COLLECTION_SKILLS
        confidence = "high"
        dominant_bucket = None
        pending_total = int(entry.get("work_queued", {}).get("pending", 0))
        reason = (
            "no enumeration evidence under this entry"
            if stage == "enum"
            else "no collection evidence (surfaces/work_items) under this entry"
        )

    skills, dropped_skills = _validate_skills(skills_root, tuple(raw_skills))
    mode = _ROLE_TO_MODE.get(role, "item-iterating")
    parallel_role = _STAGE_PARALLEL_ROLE.get(stage)

    command = _format_start_command(role=role, mode=mode, skills=skills)
    task_skeleton = _format_task_skeleton(
        host=host,
        stage=stage,
        dominant_bucket=dominant_bucket,
        pending_total=pending_total,
        confidence=confidence,
    )

    return {
        "scope_entry": entry["scope_entry"],
        "host": host,
        "stage": stage,
        "role": role,
        "parallel_role": parallel_role,
        "dispatch_mode": mode,
        "skills": skills,
        "dropped_skills": dropped_skills,
        "confidence": confidence,
        "dominant_bucket": dominant_bucket,
        "pending_count": pending_total,
        "reason": reason,
        "command": command,
        "task_skeleton": task_skeleton,
    }


def _format_start_command(
    *,
    role: str,
    mode: str,
    skills: list[str],
) -> str:
    parts = [
        "vigil assess agent start",
        f"--role {role}",
        f"--dispatch-mode {mode}",
    ]
    if skills:
        parts.append(f"--skills {','.join(skills)}")
    return " ".join(parts)


def _format_task_skeleton(
    *,
    host: str,
    stage: str,
    dominant_bucket: str | None,
    pending_total: int,
    confidence: str,
) -> str:
    if stage == "enum":
        return (
            f"Enumerate {host}: no enumeration evidence recorded. Establish live "
            "services / surfaces so collection and consumption have real data."
        )
    if stage == "collection":
        return (
            f"Collect URLs/surfaces for {host}: enumeration produced hosts but no "
            "collection evidence (surfaces/work_items). Populate the work buffer."
        )
    if dominant_bucket:
        return (
            f"Test {host}: {pending_total} untested pending item(s), dominant "
            f"cluster '{dominant_bucket}'. Validate the surface, produce durable "
            "evidence, defer the rest with a reason."
        )
    return (
        f"Test {host}: {pending_total} untested pending item(s) with no single "
        f"dominant vuln class (confidence={confidence}). Triage the shortlisted "
        "skills against the actual surfaces before committing."
    )


def build_redispatch_block(
    *,
    entries: list[dict[str, Any]],
    client: AssessmentClient,
    skills_root: Path | None,
    prior_dispatches: list[dict[str, Any]] | None,
    dedup_degraded: bool,
    max_recommendations: int,
    deny_entries: list[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Assemble the full --auto-redispatch recommendation block."""
    prior_index = _index_prior_dispatches(prior_dispatches or [])
    recommendations: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []

    for entry in entries:
        stage = _gap_stage_for_entry(entry)
        if stage is None:
            continue
        rec = _build_recommendation(
            entry=entry, stage=stage, client=client, skills_root=skills_root,
            deny_entries=deny_entries,
        )
        key = _dispatch_dedup_key(rec["role"], rec["task_skeleton"])
        if key in prior_index:
            suppressed.append(
                {
                    "host": rec["host"],
                    "role": rec["role"],
                    "stage": rec["stage"],
                    "reason": (
                        f"prior dispatch already exists for role={rec['role']} "
                        "with the same task "
                        f"(agent_id={prior_index[key]})"
                    ),
                }
            )
            continue
        recommendations.append(rec)

    overflow = 0
    cap = max(0, int(max_recommendations)) if max_recommendations is not None else 10
    if max_recommendations is not None and len(recommendations) > cap:
        overflow = len(recommendations) - cap
        recommendations = recommendations[:cap]

    notes: list[str] = []
    if dedup_degraded:
        notes.append(
            "dedup degraded: prior-dispatch fetch failed; recommendations are "
            "NOT de-duplicated against existing dispatches"
        )
    if overflow:
        notes.append(
            f"{overflow} more failing entr(y/ies) past --max-recommendations "
            f"({cap}) not shown"
        )
    dropped_any = sorted(
        {s for rec in recommendations for s in rec.get("dropped_skills", [])}
    )
    if dropped_any:
        notes.append(
            "dropped non-resolving skill(s) (no SKILL.md on disk): "
            + ", ".join(dropped_any)
        )

    return {
        "recommendations": recommendations,
        "suppressed": suppressed,
        "overflow": overflow,
        "notes": notes,
    }


def _dispatch_dedup_key(role: Any, task: Any) -> tuple[str, str]:
    return (
        str(role or "").strip(),
        " ".join(str(task or "").strip().lower().split()),
    )


def _index_prior_dispatches(rows: list[dict[str, Any]]) -> dict[tuple[str, str], str]:
    """Map exact ``(role, normalized task)`` pairs to prior dispatch ids."""
    index: dict[tuple[str, str], str] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        role = str(row.get("agent_role") or row.get("role") or "").strip()
        task = str(row.get("task") or "").strip()
        if not role or not task:
            continue
        key = _dispatch_dedup_key(role, task)
        if key not in index:
            index[key] = str(row.get("agent_id") or row.get("id") or "")
    return index


_DISPATCH_PAGE_SIZE = 1000


def list_every_dispatch(client: AssessmentClient, **filters: Any) -> list[dict[str, Any]]:
    """Every dispatch row matching ``filters``, paged until a short page.

    Raises ``AssessError`` when the backend never returns a short page, so a
    caller never mistakes the rows read so far for the whole ledger.
    """
    rows: list[dict[str, Any]] = []
    offset = 0
    for _page in range(MAX_PAGE_WALK):
        page = client.list_dispatches(limit=_DISPATCH_PAGE_SIZE, offset=offset, **filters)
        rows.extend(page)
        if len(page) < _DISPATCH_PAGE_SIZE:
            return rows
        offset += len(page)
    raise AssessError(
        f"dispatches: stopped after {MAX_PAGE_WALK} pages ({len(rows)} rows) "
        "without reaching a short page; the dispatch ledger read is incomplete"
    )


def fetch_prior_dispatches(
    client: AssessmentClient,
) -> tuple[list[dict[str, Any]], bool]:
    """Fetch ACTIVE prior dispatches for dedup. Returns ``(rows, degraded)``."""
    try:
        rows = list_every_dispatch(client, status="in-progress")
    except AssessError:
        return [], True
    rows = rows if isinstance(rows, list) else []
    active = [
        row
        for row in rows
        if not (
            isinstance(row, dict)
            and str(row.get("status") or "").strip().lower()
            in _DISPATCH_TERMINAL_STATUSES
        )
    ]
    return active, False


# ---------------------------------------------------------------------------
# Host extraction helpers
# ---------------------------------------------------------------------------
#: Request methods a ``METHOD URL`` descriptor leads with (``post/patch/delete``
#: joins several). Mirror of the backend ``coverage_readiness.HTTP_METHOD_TOKENS``.
_HTTP_METHOD_TOKENS: frozenset[str] = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "trace", "connect"}
)


def _endpoint_host(endpoint: str) -> str:
    """Return the lowercased host portion of a service endpoint / surface
    target descriptor, reading past a leading request method to its URL."""
    raw = (endpoint or "").strip().lower()
    if not raw:
        return ""
    tokens = raw.split()
    first = tokens[0]
    if all(part in _HTTP_METHOD_TOKENS for part in first.split("/")):
        if len(tokens) < 2:
            return ""
        first = tokens[1]
    if "://" in first:
        return host_from_token(first)
    ipv6_host = _ipv6_endpoint_host(first)
    if ipv6_host:
        return ipv6_host
    return host_from_token(first)


def _ipv6_endpoint_host(endpoint: str) -> str:
    first = endpoint.strip().strip("'\"<>()").rstrip(",;").rstrip(".").lower()
    if not first or first.count(":") < 2:
        return ""
    if first.startswith("["):
        return host_from_token(first)
    host, _, port = first.rpartition(":")
    if port.isdigit() and _ip_literal(host):
        return _ip_literal(host)
    return _ip_literal(first)


def _ip_literal(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return ""


# ---------------------------------------------------------------------------
# Per-entry roll-up
# ---------------------------------------------------------------------------
def _build_entry_report(
    *,
    entry: dict[str, Any],
    services: list[dict[str, Any]],
    surfaces: list[dict[str, Any]],
    work_by_host: dict[str, dict[str, int]],
    scope_metadata: dict[str, dict[str, Any]],
    required_stage: str | None,
    buffer_present: bool = True,
    deny_entries: list[dict[str, Any]] = (),
) -> dict[str, Any]:
    live_hosts_set: set[str] = set()
    live_host_samples: list[str] = []
    total_services = 0

    for svc in services:
        endpoint_host = _endpoint_host(str(svc.get("endpoint") or ""))
        if not entry_matches_host(entry, endpoint_host) or host_in_scope(endpoint_host, deny_entries):
            continue
        total_services += 1
        state = str(svc.get("state") or "").lower()
        if state in _NON_LIVE_SERVICE_STATES:
            continue
        if endpoint_host and endpoint_host not in live_hosts_set:
            live_hosts_set.add(endpoint_host)
            if len(live_host_samples) < 10:
                live_host_samples.append(endpoint_host)

    surface_hosts: set[str] = set()
    surfaces_count = 0
    for surface in surfaces:
        descriptor = str(surface.get("target_descriptor") or "")
        host = _endpoint_host(descriptor)
        if not entry_matches_host(entry, host) or host_in_scope(host, deny_entries):
            continue
        surfaces_count += 1
        if host:
            surface_hosts.add(host)

    host_work = (
        _aggregate_matching_work(entry, work_by_host, deny_entries)
        if entry["entry_kind"] in ("wildcard", "pattern", "cidr")
        else work_by_host.get(entry["host"], {})
    )
    work_queued = {
        "pending": int(host_work.get("pending", 0)),
        "processing": int(host_work.get("processing", 0)),
        "done": int(host_work.get("done", 0)),
        "skipped": int(host_work.get("skipped", 0)),
        "error": int(host_work.get("error", 0)),
        "pending_without_terminal_reason": int(host_work.get("pending_without_terminal_reason", 0)),
    }
    work_total = sum(
        work_queued[key] for key in ("pending", "processing", "done", "skipped", "error")
    )

    enum_evidence: list[str] = []
    if entry["entry_kind"] in ("bare_host", "url"):
        enum_evidence.append("bare_host")
    if live_hosts_set:
        enum_evidence.append("services")
    if surface_hosts:
        enum_evidence.append("surfaces")
    if work_total > 0:
        enum_evidence.append("work_items")
    enum_attempted = bool(enum_evidence)

    collection_evidence: list[str] = []
    if surfaces_count > 0:
        collection_evidence.append("surfaces")
    if work_total > 0:
        collection_evidence.append("work_items")
    collection_attempted = bool(collection_evidence)

    metadata = scope_metadata.get(_scope_metadata_lookup_key(entry), {})
    entry_status = str(metadata.get("status") or "").lower()

    gaps: list[str] = []
    if entry["entry_kind"] in ("wildcard", "pattern") and enum_attempted and not live_hosts_set:
        gaps.append("no-live-hosts")
    if required_stage is None:
        pass
    elif required_stage == "enum":
        if not enum_attempted:
            gaps.append("no-enum")
    elif required_stage == "collection":
        if not enum_attempted:
            gaps.append("no-enum")
        if not collection_attempted:
            gaps.append("no-collection")
    elif required_stage == "consumption":
        if not enum_attempted:
            gaps.append("no-enum")
        if not collection_attempted:
            gaps.append("no-collection")
        if not _consumption_satisfied(
            work_queued,
            entry_status,
            buffer_present=buffer_present,
            has_surfaces=surfaces_count > 0,
        ):
            if entry_status != "deferred":
                if not buffer_present and surfaces_count > 0:
                    gaps.append("work-buffer-missing")
                elif work_queued.get("processing", 0) > 0 or work_queued.get("error", 0) > 0:
                    gaps.append("work-stuck-processing-or-error")
                else:
                    gaps.append("pending-work-remains")
            else:
                gaps.append("pending-work-remains")

    return {
        "scope_entry": entry["scope_entry"],
        "entry_kind": entry["entry_kind"],
        "host": entry["host"],
        "enum_attempted": enum_attempted,
        "enum_evidence": enum_evidence,
        "total_services": total_services,
        "live_hosts": len(live_hosts_set),
        "live_host_samples": live_host_samples,
        "surfaces_count": surfaces_count,
        "collection_attempted": collection_attempted,
        "collection_evidence": collection_evidence,
        "work_queued": work_queued,
        "status": entry_status or None,
        "gaps": gaps,
    }


def _aggregate_matching_work(
    entry: dict[str, Any],
    work_by_host: dict[str, dict[str, int]],
    deny_entries: list[dict[str, Any]] = (),
) -> dict[str, int]:
    """Sum per-host work counts for an entry that matches many hosts."""
    aggregate: dict[str, int] = {}
    for host, counts in work_by_host.items():
        if not entry_matches_host(entry, host) or host_in_scope(host, deny_entries):
            continue
        for key, val in counts.items():
            aggregate[key] = aggregate.get(key, 0) + int(val)
    return aggregate


def _consumption_satisfied(
    work_queued: dict[str, int],
    entry_status: str,
    *,
    buffer_present: bool = True,
    has_surfaces: bool = False,
) -> bool:
    """Return True when the consumption gate is satisfied.

    S8 — stuck (``processing``/``error``) work is NOT consumed. S9 — a missing
    work buffer with real surfaces is missing/lost work, NOT a silent pass.
    A ``status=deferred`` scope entry is a valid terminal state.
    """
    if entry_status == "deferred":
        return True
    if not buffer_present and has_surfaces:
        return False
    if int(work_queued.get("processing", 0)) > 0:
        return False
    if int(work_queued.get("error", 0)) > 0:
        return False
    if int(work_queued.get("pending", 0)) == 0:
        return True
    if int(work_queued.get("pending_without_terminal_reason", 0)) == 0:
        return True
    return False


# ---------------------------------------------------------------------------
# scope.json metadata helpers
# ---------------------------------------------------------------------------
def _extract_scope_metadata(scope_data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Parse optional per-host status metadata from scope.json."""
    metadata: dict[str, dict[str, Any]] = {}
    raw_map = scope_data.get("host_metadata")
    if isinstance(raw_map, dict):
        for host, info in raw_map.items():
            if isinstance(host, str) and isinstance(info, dict):
                normalized_key = _normalize_scope_metadata_key(host)
                if normalized_key:
                    metadata[normalized_key] = dict(info)

    raw_deferred = scope_data.get("deferred_hosts")
    if isinstance(raw_deferred, list):
        for host in raw_deferred:
            if isinstance(host, str):
                normalized_key = _normalize_scope_metadata_key(host)
                if not normalized_key:
                    continue
                bucket = metadata.setdefault(normalized_key, {})
                if "status" not in bucket:
                    bucket["status"] = "deferred"
    return metadata


def _normalize_scope_metadata_key(raw: str) -> str:
    entry = classify_scope_entry(raw)
    if entry is None:
        return ""
    return _scope_metadata_lookup_key(entry)


def _scope_metadata_lookup_key(entry: dict[str, Any]) -> str:
    if entry["entry_kind"] == "wildcard":
        return f"wildcard:{entry['host']}"
    return f"host:{entry['host']}"


# ---------------------------------------------------------------------------
# backend work buffer
# ---------------------------------------------------------------------------
def _load_work_items_by_host(client: AssessmentClient) -> dict[str, dict[str, int]]:
    """Return a ``{host: {status: count, ...}}`` rollup from the backend work buffer.

    Tracks ``pending_without_terminal_reason`` so the consumption gate can
    distinguish "really pending" from "deferred by work-buffer reclassify". ``host_root``
    crawl seeds are excluded from that count. An empty buffer yields an empty map.
    """
    agg: dict[str, dict[str, int]] = {}
    for row in client.get_all_pages("work-items"):
        if not isinstance(row, dict):
            continue
        # Prefer the row's stored ``host`` column over re-parsing the URL.
        host = str(row.get("host") or "")
        if not host:
            continue
        status = str(row.get("status") or "")
        bucket = agg.setdefault(host, {})
        bucket[status] = bucket.get(status, 0) + 1
        if (
            status == "pending"
            and str(row.get("terminal_reason") or "") == ""
            and str(row.get("type") or "") != "host_root"
        ):
            bucket["pending_without_terminal_reason"] = (
                bucket.get("pending_without_terminal_reason", 0) + 1
            )
    return agg


# ---------------------------------------------------------------------------
# W2 — per-host route stats for the coverage ledger
# ---------------------------------------------------------------------------
# A "route" is a distinct LIVE ``url_path`` for the host. "Live" is a BLUNT
# heuristic: a row whose ``live_status`` ledger stamp begins with ``live`` (the
# dispatch-time liveness stamp, e.g. ``live@9m``), OR whose ``response_status``
# is in a live HTTP band (2xx/3xx, or an auth/method-gated 401/403/405 — the
# route still EXISTS and answers). ``host_root`` crawl seeds are not routes. A
# "dead" route is a path that is not live and whose recorded ``response_status``
# falls outside that band (404, 5xx, or 0 for no answer); a path no probe answered
# is neither.
_LIVE_RESPONSE_EXTRA: frozenset[int] = frozenset({401, 403, 405})

# url_path fragments that flag a high-value API / auth / GraphQL surface. The
# ledger's real_app OR-inclusion uses these so a few-path crown-jewel
# microservice (UNDER the route threshold) is still treated as a real app.
_API_PATH_TOKENS: tuple[str, ...] = (
    "/api/", "/api.", "/rest/", "/v1/", "/v2/", "/v3/", "/graphql", "/gql",
    "/swagger", "/openapi", "/oauth", "/jsonrpc", "/.well-known/",
)
_API_PATH_SUFFIXES: tuple[str, ...] = (".json", "/api", "/graphql", "/v1", "/v2", "/v3")
_AUTH_PATH_TOKENS: tuple[str, ...] = (
    "/login", "/signin", "/sign-in", "/auth", "/oauth", "/sso", "/saml",
    "/oidc", "/session", "/logout", "/register", "/signup", "/password",
    "/mfa", "/2fa", "/token", "/authorize",
)
_GRAPHQL_PATH_TOKENS: tuple[str, ...] = ("/graphql", "/gql", "/graphiql")


def _path_match(path: str, tokens: tuple[str, ...], suffixes: tuple[str, ...] = ()) -> str | None:
    """The token or suffix ``path`` matches (a deliberate superset: ``/auth``
    also matches ``/authors``), or None. Mirrors the backend report gate's
    ``coverage.py:_web_path_high_value_match`` over the same lists."""
    low = (path or "").lower()
    if not low:
        return None
    for tok in tokens:
        if tok in low:
            return tok
    for suf in suffixes:
        if low.endswith(suf):
            return suf
    return None


def _response_is_live(response_status: Any) -> bool:
    if not isinstance(response_status, int):
        return False
    if 200 <= response_status < 400:
        return True
    return response_status in _LIVE_RESPONSE_EXTRA


def load_route_stats_by_host(client: AssessmentClient) -> dict[str, dict[str, Any]]:
    """Return ``{host: {live_routes, dead_routes, total_routes, api_like,
    auth_like, graphql_like, high_value_match}}`` from the backend work buffer.

    Mirrors :func:`_load_work_items_by_host` (same stored-``host`` grouping) but
    counts DISTINCT ``url_path`` per host instead of status rows, and flags
    API/auth/GraphQL surfaces for the ledger's real_app OR-inclusion.
    ``high_value_match`` names the token and the first (sorted) path it matched,
    or None. An empty buffer yields an empty map.
    """
    acc: dict[str, dict[str, Any]] = {}
    for row in client.get_all_pages("work-items"):
        if not isinstance(row, dict):
            continue
        if str(row.get("type") or "").lower() == "host_root":
            continue
        path = str(row.get("url_path") or "").strip()
        if not path:
            continue
        # Prefer the row's stored ``host`` column over re-parsing the URL.
        host = str(row.get("host") or "")
        if not host:
            continue
        response_status = row.get("response_status")
        live_status = str(row.get("live_status") or "")
        bucket = acc.setdefault(
            host,
            {
                "_live_paths": set(),
                "_answered_paths": set(),
                "_all_paths": set(),
                "api_like": False,
                "auth_like": False,
                "graphql_like": False,
                "_matches": {},
            },
        )
        bucket["_all_paths"].add(path)
        if live_status.strip().lower().startswith("live") or _response_is_live(response_status):
            bucket["_live_paths"].add(path)
        elif isinstance(response_status, int) and response_status > 0:
            # A real HTTP answer outside the live band. 0 is the backend's column
            # default for a path no probe answered, so it measures nothing.
            bucket["_answered_paths"].add(path)
        for flag, tokens, suffixes in (
            ("api_like", _API_PATH_TOKENS, _API_PATH_SUFFIXES),
            ("auth_like", _AUTH_PATH_TOKENS, ()),
            ("graphql_like", _GRAPHQL_PATH_TOKENS, ()),
        ):
            token = _path_match(path, tokens, suffixes)
            if token is not None:
                bucket[flag] = True
                bucket["_matches"].setdefault(path, token)

    return {
        host: {
            "live_routes": len(bucket["_live_paths"]),
            "dead_routes": len(bucket["_answered_paths"] - bucket["_live_paths"]),
            "total_routes": len(bucket["_all_paths"]),
            "api_like": bucket["api_like"],
            "auth_like": bucket["auth_like"],
            "graphql_like": bucket["graphql_like"],
            "high_value_match": _first_match(bucket["_matches"]),
        }
        for host, bucket in acc.items()
    }


def _first_match(matches: dict[str, str]) -> dict[str, str] | None:
    if not matches:
        return None
    path = min(matches)
    return {"token": matches[path], "path": path}


# ---------------------------------------------------------------------------
# Overall gate and rendering
# ---------------------------------------------------------------------------
def _vendor_saas_hosts_pending_decision(
    *,
    services: list[dict[str, Any]],
    surfaces: list[dict[str, Any]],
    work_by_host: dict[str, dict[str, int]],
    decided_hosts: set[str],
) -> list[tuple[str, str]]:
    """Return ``[(host, vendor), ...]`` for vendor-SaaS hosts lacking a decision."""
    seen: dict[str, str] = {}
    # services -> surfaces -> work rows, the order the first-wins vendor
    # attribution below depends on.
    for host in itertools.chain(
        (_endpoint_host(str(svc.get("endpoint") or "")) for svc in services),
        (_endpoint_host(str(s.get("target_descriptor") or "")) for s in surfaces),
        work_by_host,
    ):
        vendor = host_is_vendor_saas(host)
        if host and vendor and host not in decided_hosts and host not in seen:
            seen[host] = vendor
    return sorted(seen.items())


def _collect_overall_gaps(entries: list[dict[str, Any]], required_stage: str | None) -> list[str]:
    if required_stage is None:
        return []
    messages: list[str] = []
    for entry in entries:
        stage_gaps = [g for g in entry.get("gaps", []) if g != "no-live-hosts"]
        if not stage_gaps:
            continue
        for gap in stage_gaps:
            messages.append(f"scope-entry: {entry['scope_entry']} — {gap}")
    return messages


def build_scope_coverage_report(
    *,
    engagement_key: str,
    scope_data: dict[str, Any],
    services: list[dict[str, Any]],
    surfaces: list[dict[str, Any]],
    work_by_host: dict[str, dict[str, int]],
    decided_hosts: set[str],
    required_stage: str | None,
    buffer_present: bool,
    strict_vendor_saas: bool,
) -> dict[str, Any]:
    """Build the per-scope-entry coverage report (old check-scope-coverage core).

    The report dict is the same shape the old command emitted under ``--json``
    (minus the ``per_host_coverage`` / ``redispatch`` sections, which the caller
    attaches). ``ready`` is the stage-gate verdict.
    """
    entries = scope_entries(scope_data)
    # OOS carve-outs must not be counted toward the in-scope wildcard that would
    # otherwise match them — else an out-of-scope host inflates live/service/work
    # tallies and can help satisfy a stage gate.
    deny_entries = out_of_scope_entries(scope_data)

    scope_metadata = _extract_scope_metadata(scope_data)

    report_entries: list[dict[str, Any]] = []
    for entry in entries:
        report_entries.append(
            _build_entry_report(
                entry=entry,
                services=services,
                surfaces=surfaces,
                work_by_host=work_by_host,
                scope_metadata=scope_metadata,
                required_stage=required_stage,
                buffer_present=buffer_present,
                deny_entries=deny_entries,
            )
        )

    explicit_literal_hosts = _explicit_literal_scope_hosts(entries)
    vendor_saas_pending = _vendor_saas_hosts_pending_decision(
        services=services,
        surfaces=surfaces,
        work_by_host=work_by_host,
        decided_hosts=decided_hosts | explicit_literal_hosts,
    )

    overall_gaps = _collect_overall_gaps(report_entries, required_stage)
    if vendor_saas_pending and required_stage is not None and strict_vendor_saas:
        for host, vendor in vendor_saas_pending:
            overall_gaps.append(
                f"vendor-saas: {host} (vendor={vendor}) has no scope_decision recorded "
                f"(record via `vigil assess agent decision --kind scope_decision --host {host} --vendor {vendor} --choice ...`)"
            )
    ready = not overall_gaps

    return {
        "engagement_key": engagement_key,
        "required_stage": required_stage,
        "entries": report_entries,
        "overall_gaps": overall_gaps,
        "vendor_saas_pending_decision": [
            {"host": host, "vendor": vendor} for host, vendor in vendor_saas_pending
        ],
        "strict_vendor_saas": strict_vendor_saas,
        "ready": ready,
        "explicit_literal_hosts": sorted(explicit_literal_hosts),
    }


def build_scope_gate_report(
    client: AssessmentClient,
    *,
    engagement_dir: str,
    engagement_key: str,
    stage: str,
    strict_vendor_saas: bool = False,
) -> dict[str, Any]:
    """Read scope.json and the backend rows the per-scope-entry gate needs,
    then build its report.

    Raises ``ValueError`` naming the problem when scope.json is missing,
    unreadable or has a non-list ``hosts``; backend read errors
    (``AssessError``) propagate. Callers decide how a failure exits.
    """
    scope_path = Path(engagement_dir) / "scope.json"
    if not scope_path.is_file():
        raise ValueError(f"scope.json not found at {scope_path}")
    try:
        scope_data = json.loads(scope_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"unable to read scope.json: {exc}") from exc
    if not isinstance(scope_data, dict) or not isinstance(scope_data.get("hosts") or [], list):
        raise ValueError("scope.json `hosts` must be a list")

    services = client.get("services")
    pager = getattr(client, "get_all_pages", None)
    surfaces = pager("surfaces") if callable(pager) else client.get("surfaces")
    decided_hosts = _vendor_saas_decided_hosts(client)
    work_by_host = _load_work_items_by_host(client)
    return build_scope_coverage_report(
        engagement_key=engagement_key,
        scope_data=scope_data,
        services=services if isinstance(services, list) else [],
        surfaces=surfaces if isinstance(surfaces, list) else [],
        work_by_host=work_by_host,
        decided_hosts=decided_hosts,
        required_stage=stage,
        # The backend work buffer is the single store: "present" means it has rows.
        buffer_present=bool(work_by_host),
        strict_vendor_saas=strict_vendor_saas,
    )


def render_scope_coverage_text(report: dict[str, Any], *, verbose: bool) -> list[str]:
    """Render the per-scope-entry report as text lines (old _render_text)."""
    lines: list[str] = []
    entries = report["entries"]
    ready = report["ready"]
    stage = report["required_stage"]
    if ready:
        header = "scope-coverage: ok"
        if stage:
            header = f"{header} (stage={stage})"
    else:
        where = f"stage={stage}; " if stage else ""
        header = (
            f"scope-coverage: gaps ({where}advisory: transition-phase does not "
            "refuse on these)"
        )
    lines.append(header)
    if not entries:
        lines.append("  (no scope entries in scope.json `hosts`)")
        return lines

    if not verbose and ready:
        for entry in entries:
            live = entry["live_hosts"]
            samples = ", ".join(entry["live_host_samples"][:3]) if entry["live_host_samples"] else "-"
            lines.append(
                f"  - {entry['scope_entry']} [{entry['entry_kind']}] live={live} "
                f"surfaces={entry['surfaces_count']} "
                f"enum={'y' if entry['enum_attempted'] else 'n'} "
                f"collect={'y' if entry['collection_attempted'] else 'n'} "
                f"pending={entry['work_queued']['pending']} samples={samples}"
            )
        return lines

    for entry in entries:
        lines.append(f"  - {entry['scope_entry']} [{entry['entry_kind']}] host={entry['host']}")
        lines.append(f"      enum: attempted={entry['enum_attempted']} evidence={entry['enum_evidence']}")
        lines.append(
            f"      live_hosts={entry['live_hosts']} total_services={entry['total_services']} samples={entry['live_host_samples']}"
        )
        lines.append(
            f"      collection: attempted={entry['collection_attempted']} evidence={entry['collection_evidence']} surfaces={entry['surfaces_count']}"
        )
        lines.append(f"      work_queued={entry['work_queued']}")
        if entry.get("status"):
            lines.append(f"      status={entry['status']}")
        if entry["gaps"]:
            lines.append(f"      gaps={entry['gaps']}")

    if report["overall_gaps"]:
        lines.append("gaps:")
        for msg in report["overall_gaps"]:
            lines.append(f"  - {msg}")

    vendor_saas_pending = report.get("vendor_saas_pending_decision") or []
    if vendor_saas_pending:
        lines.append("vendor-saas-pending-decision:")
        for row in vendor_saas_pending:
            lines.append(
                f"  - {row['host']} (vendor={row['vendor']}) — record a "
                f"scope_decision via `vigil assess agent decision "
                f"--kind scope_decision --host {row['host']} --vendor {row['vendor']} "
                f"--choice ...` before recon dispatch"
            )
    return lines


# ---------------------------------------------------------------------------
# C40 — per-host outcome rendering helpers
# ---------------------------------------------------------------------------
def annotate_by_host_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize the backend per-host payload into a stable rendering shape."""
    objectives_from_payload = payload.get("objectives") if isinstance(payload, dict) else None
    if not isinstance(objectives_from_payload, list) or not objectives_from_payload:
        objectives = list(PER_HOST_OBJECTIVES)
    else:
        objectives = [str(name) for name in objectives_from_payload if isinstance(name, str)]

    raw_hosts = payload.get("hosts") if isinstance(payload, dict) else None
    hosts: list[dict[str, Any]] = []
    if isinstance(raw_hosts, list):
        for row in raw_hosts:
            if not isinstance(row, dict):
                continue
            host = str(row.get("host") or "").strip().lower()
            if not host:
                continue
            outcomes_payload = row.get("outcomes")
            outcomes: dict[str, dict[str, Any]] = {}
            for name in objectives:
                cell = (
                    outcomes_payload.get(name)
                    if isinstance(outcomes_payload, dict)
                    else None
                )
                if not isinstance(cell, dict):
                    cell = {"met": False, "evidence": [], "deferred": False}
                outcomes[name] = {
                    "met": bool(cell.get("met")),
                    "evidence": list(cell.get("evidence") or []),
                    "deferred": bool(cell.get("deferred")),
                }
                if "waf_detected" in cell:
                    # None is "not measured on this host" (ADR 0015), never False.
                    detected = cell["waf_detected"]
                    outcomes[name]["waf_detected"] = None if detected is None else bool(detected)
                if "engagement_waf_intel" in cell:
                    outcomes[name]["engagement_waf_intel"] = bool(cell["engagement_waf_intel"])
            unmet = [
                name
                for name in objectives
                if not outcomes[name]["met"] and not outcomes[name]["deferred"]
            ]
            deferred_objectives = sorted(
                {name for name in objectives if outcomes[name]["deferred"]}
            )
            hosts.append(
                {
                    "host": host,
                    "outcomes": outcomes,
                    "unmet_objectives": unmet,
                    "deferred_objectives": deferred_objectives,
                    "deferrals": row.get("deferrals") or [],
                }
            )
    engagement_signals = (
        payload.get("engagement_signals") if isinstance(payload, dict) else None
    )
    excluded = payload.get("excluded_host_values") if isinstance(payload, dict) else None
    return {
        "objectives": objectives,
        "hosts": hosts,
        "engagement_signals": engagement_signals if isinstance(engagement_signals, dict) else {},
        # Values the backend refused as hosts (a bare path, an HTTP method, a
        # glob, a single label, an unscoped loopback name) or excluded as
        # carved out by out_of_scope, listed in full.
        "excluded_host_values": [
            entry for entry in (excluded if isinstance(excluded, list) else []) if isinstance(entry, dict)
        ],
    }


def filter_to_scope_literals(
    section: dict[str, Any],
    scope_literals: set[str],
) -> dict[str, Any]:
    """FU1 — fold wildcard-discovered hosts into a summary row."""
    if not scope_literals:
        return section

    literal_hosts: list[dict[str, Any]] = []
    discovered_hosts: list[dict[str, Any]] = []
    for row in section.get("hosts", []):
        host = str(row.get("host", "")).strip().lower()
        if host in scope_literals:
            literal_hosts.append(row)
        else:
            discovered_hosts.append(row)

    if not discovered_hosts:
        return section

    objectives = section.get("objectives", list(PER_HOST_OBJECTIVES))
    unmet_counter: dict[str, int] = {obj: 0 for obj in objectives}
    hosts_with_unmet = 0
    hosts_with_deferral = 0
    for row in discovered_hosts:
        if row.get("unmet_objectives"):
            hosts_with_unmet += 1
        if row.get("deferrals"):
            hosts_with_deferral += 1
        for objective in row.get("unmet_objectives", []):
            unmet_counter[objective] = unmet_counter.get(objective, 0) + 1

    top_unmet = sorted(
        (
            (objective, count)
            for objective, count in unmet_counter.items()
            if count > 0
        ),
        key=lambda kv: (-kv[1], kv[0]),
    )[:3]

    summary = {
        "discovered_count": len(discovered_hosts),
        "hosts_with_unmet_count": hosts_with_unmet,
        "hosts_with_deferral_count": hosts_with_deferral,
        "top_unmet_objectives": [
            {"objective": objective, "host_count": count}
            for objective, count in top_unmet
        ],
    }
    return {
        **section,
        "hosts": literal_hosts,
        "discovered_summary": summary,
    }


def per_host_warning_lines(section: dict[str, Any]) -> list[str]:
    """Build human-readable per-objective warning lines."""
    warnings: list[str] = []
    for row in section.get("hosts", []):
        host = row.get("host", "")
        for objective in row.get("unmet_objectives", []):
            hint = _OBJECTIVE_DISPATCH_HINTS.get(
                objective,
                "dispatch the appropriate specialist or record a coverage_deferral",
            )
            try:
                rendered_hint = hint.format(host=host, objective=objective)
            except (KeyError, IndexError):
                rendered_hint = hint
            warnings.append(
                f"host {host} unmet objective {objective} — {rendered_hint}"
            )
    return warnings


def render_per_host_section(section: dict[str, Any], warnings: list[str]) -> list[str]:
    """Emit the human-readable per-host outcome table as lines."""
    lines: list[str] = []
    hosts = section.get("hosts", [])
    objectives = section.get("objectives", list(PER_HOST_OBJECTIVES))
    discovered_summary = section.get("discovered_summary")
    excluded = section.get("excluded_host_values") or []
    lines.append("")
    lines.append("per-host coverage outcomes (C40 — WARN-only):")
    if excluded:
        reasons: dict[str, int] = {}
        for entry in excluded:
            reason = str(entry.get("reason") or "not a host")
            reasons[reason] = reasons.get(reason, 0) + 1
        breakdown = "; ".join(f"{count} {reason}" for reason, count in sorted(reasons.items()))
        lines.append(
            f"  ~ {len(excluded)} service/surface/deferral value(s) excluded from the host set "
            f"({breakdown}). Rerun with --json to list each one under "
            "per_host_coverage.excluded_host_values (source, id, value, reason)."
        )
    signals = section.get("engagement_signals") or {}
    for entry in signals.get("unsupported_scope_entries") or []:
        lines.append(
            f"  ! scope.json {entry.get('list')} entry '{entry.get('entry')}' matches no host "
            f"({entry.get('problem')}); "
            + (
                "the hosts it was meant to carve out read as in scope. Replace it with "
                "`vigil engagement remove-oos` / `add-oos`."
                if entry.get("list") == "out_of_scope"
                else "replace it with a supported root (`vigil engagement add-host`)."
            )
        )
    if not hosts and not discovered_summary:
        lines.append("  (no hosts with backend signal — recon dispatch is the next step)")
        return lines
    if hosts:
        lines.append("  objectives: " + ", ".join(objectives))
        unknown_waf = False
        for row in hosts:
            host = row.get("host", "")
            outcomes = row.get("outcomes", {})
            cells: list[str] = []
            for objective in objectives:
                cell = outcomes.get(objective) or {}
                if cell.get("deferred"):
                    marker = "D"
                elif cell.get("met"):
                    marker = "Y"
                elif cell.get("waf_detected") is None and cell.get("engagement_waf_intel"):
                    marker = "?"
                    unknown_waf = True
                else:
                    marker = "N"
                cells.append(f"{objective}={marker}")
            lines.append(f"  - {host}: {', '.join(cells)}")
        if unknown_waf:
            lines.append(
                "  ? waf_tier: not measured on this host; engagement-level WAF intel names "
                "no host, so whether a WAF fronts it is unknown (still unmet)."
            )
    if discovered_summary:
        count = discovered_summary.get("discovered_count", 0)
        with_unmet = discovered_summary.get("hosts_with_unmet_count", 0)
        with_deferral = discovered_summary.get("hosts_with_deferral_count", 0)
        top_unmet = discovered_summary.get("top_unmet_objectives") or []
        top_unmet_str = (
            ", ".join(
                f"{entry['objective']} ({entry['host_count']})" for entry in top_unmet
            )
            or "—"
        )
        lines.append(
            f"  + {count} discovered host(s) outside the scope literals: "
            f"{with_unmet} unmet, {with_deferral} with deferrals. "
            f"top unmet objectives: {top_unmet_str}. "
            "Pass --include-discovered for the full matrix."
        )
    if warnings:
        lines.append("per-host-warnings (WARN-only; does not block phase advance):")
        for line in warnings:
            lines.append(f"  ! {line}")
    return lines


# ---------------------------------------------------------------------------
# --auto-redispatch rendering
# ---------------------------------------------------------------------------
def render_redispatch_section(block: dict[str, Any]) -> list[str]:
    """Emit the human-readable --auto-redispatch recommendations as lines."""
    lines: list[str] = []
    recommendations = block.get("recommendations", [])
    suppressed = block.get("suppressed", [])
    notes = block.get("notes", [])
    lines.append("")
    lines.append("auto-redispatch recommendations (RECOMMENDATION-ONLY — nothing was dispatched):")
    if not recommendations and not suppressed and not notes:
        lines.append("  (no failing scope entries — nothing to recommend)")
        return lines
    for rec in recommendations:
        lines.append(
            f"  - {rec['host']} [{rec['stage']} gap] "
            f"confidence={rec['confidence']} role={rec['role']}"
        )
        lines.append(f"      {rec['command']}")
        if rec.get("parallel_role"):
            lines.append(f"      note: run {rec['parallel_role']} in parallel for this stage")
        lines.append(f"      task: {rec['task_skeleton']}")
        lines.append(f"      why: {rec['reason']}")
    if suppressed:
        lines.append("  suppressed (prior dispatch already covers the gap):")
        for row in suppressed:
            lines.append(f"    - {row['reason']}")
    if notes:
        lines.append("  notes:")
        for note in notes:
            lines.append(f"    ! {note}")
    return lines


# ---------------------------------------------------------------------------
# W2 — the coverage ledger (measured + VISIBLE per-host coverage state)
# ---------------------------------------------------------------------------
# The ledger answers, per in-scope host: how many live routes, is it a real app,
# was a dedicated lane run, is there a RECORDED VERDICT, and therefore — at a
# glance — is it COVERED or an UNCOVERED gap. A host is "covered" ONLY with a
# recorded outcome, by the report gate's rule: a finding with a final or blocked
# verification, or a tested-clean host verdict that still clears; an unverified
# finding or a completed dispatch (a shallow lane) does NOT clear it. A real-app host the backend's ``completeness_deferrals`` names
# (the report gate's coverage_completeness_deferral escape) is DEFERRED. A host with
# no route recorded as live or dead is DISCOVERY_INCOMPLETE: route discovery
# measured nothing, which a client-routed SPA, an edge path blocklist or an API
# that authenticates before routing produce as readily as a dead or parking host,
# so it is never labelled excluded. A non-real_app host is excluded when its
# recorded paths all answered dead (measured dead) or when it has some live routes
# under the route threshold and no API/auth/GraphQL surface (a blunt small-surface
# heuristic, not a measured parking verdict); a WAF-fronted host with a low curl route
# count is surfaced for browser reprobe rather than silently dropped. The ledger
# is advisory: the report gate reads only recorded routes (ADR 0011).

# Ledger coverage-state vocabulary (string constants, stable for consumers).
COVERAGE_STATE_COVERED = "covered"
COVERAGE_STATE_UNCOVERED = "uncovered"
COVERAGE_STATE_DEFERRED = "deferred"
COVERAGE_STATE_NEEDS_BROWSER_REPROBE = "needs_browser_reprobe"
COVERAGE_STATE_DISCOVERY_INCOMPLETE = "discovery_incomplete"
COVERAGE_STATE_EXCLUDED = "excluded"
COVERAGE_STATES: tuple[str, ...] = (
    COVERAGE_STATE_COVERED,
    COVERAGE_STATE_DEFERRED,
    COVERAGE_STATE_UNCOVERED,
    COVERAGE_STATE_NEEDS_BROWSER_REPROBE,
    COVERAGE_STATE_DISCOVERY_INCOMPLETE,
    COVERAGE_STATE_EXCLUDED,
)


def _empty_route_stats() -> dict[str, Any]:
    return {
        "live_routes": 0,
        "dead_routes": 0,
        "total_routes": 0,
        "api_like": False,
        "auth_like": False,
        "graphql_like": False,
    }


def compute_real_app(
    *,
    route_count: int,
    api_auth_graphql: bool,
    has_finding: bool,
    threshold: int,
    has_host_verdict: bool = False,
    high_value_match: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Decide whether a host is a real_app worth covering, with a reason.

    real_app = (>= threshold live routes) OR (exposes an API/auth/GraphQL
    surface) OR (already carries a finding or a host verdict). The OR-inclusion
    catches small high-value APIs under the blunt route threshold; the finding
    and verdict clauses keep a host an agent tested that recon under-enumerated
    from being mislabeled parking. ``high_value_match`` (token and path) is named
    in the reason, as the report blocker names it.
    """
    if has_finding:
        return True, "finding recorded on host"
    if has_host_verdict:
        return True, "host verdict recorded on host"
    if route_count >= threshold:
        return True, f">={threshold} live routes ({route_count})"
    if api_auth_graphql:
        if high_value_match:
            return True, (
                f"path {high_value_match.get('path')} matched the API/auth/GraphQL "
                f"token '{high_value_match.get('token')}' (under route threshold)"
            )
        return True, "exposes API/auth/GraphQL surface (under route threshold)"
    return False, f"<{threshold} live routes and no API/auth/GraphQL surface"


def compute_coverage_state(
    *,
    waf: bool,
    route_count: int,
    threshold: int,
    real_app: bool,
    has_recorded_verdict: bool,
    completeness_deferred: bool = False,
    dead_routes: int = 0,
) -> str:
    """The ledger state machine. ``covered`` wins (a verdict closes the host);
    a real-app host a completeness deferral names is ``deferred``, as the report
    gate reads it; a WAF host whose curl route count is below the threshold is
    surfaced for a browser reprobe (curl undercounts behind a WAF); a
    non-real_app host with no route recorded as live or dead
    (``dead_routes``) is ``discovery_incomplete`` (nothing measured it); any
    other non-real_app host, including one whose recorded paths all answered
    dead, is excluded; everything else is an UNCOVERED gap."""
    if real_app and has_recorded_verdict:
        return COVERAGE_STATE_COVERED
    if real_app and completeness_deferred:
        return COVERAGE_STATE_DEFERRED
    if waf and route_count < threshold:
        return COVERAGE_STATE_NEEDS_BROWSER_REPROBE
    if not real_app and route_count == 0 and dead_routes == 0:
        return COVERAGE_STATE_DISCOVERY_INCOMPLETE
    if not real_app:
        return COVERAGE_STATE_EXCLUDED
    return COVERAGE_STATE_UNCOVERED


def dispatched_hosts_from_rows(
    rows: list[dict[str, Any]],
    application_units: list[dict[str, Any]],
) -> dict[str, list[str]]:
    """Map unit-attributed dispatch rows to ``{host: [roles]}`` lanes."""
    unit_hosts = {
        int(unit["id"]): host_from_token(str(unit.get("host") or ""))
        for unit in application_units
        if isinstance(unit, dict) and unit.get("id") is not None
    }
    out: dict[str, list[str]] = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        unit_id = row.get("application_unit_id")
        try:
            host = unit_hosts.get(int(unit_id)) if unit_id is not None else None
        except (TypeError, ValueError):
            host = None
        if not host:
            continue
        role = str(row.get("agent_role") or row.get("role") or "").strip()
        roles = out.setdefault(host, [])
        if role and role not in roles:
            roles.append(role)
    return out


def _waf_cell(per_host_row: dict[str, Any] | None) -> dict[str, Any]:
    return ((per_host_row or {}).get("outcomes") or {}).get("waf_tier") or {}


def _host_waf_flag(per_host_row: dict[str, Any] | None) -> bool:
    """Whether a WAF fronts, or may front, the host.

    ``waf_detected`` is the measured answer; on an unmeasured host (None)
    engagement-level WAF intel still routes a thin host to a browser reprobe,
    which ``_host_waf_measured`` lets the ledger mark as unconfirmed.
    """
    cell = _waf_cell(per_host_row)
    detected = cell.get("waf_detected")
    if detected is None:
        return bool(cell.get("engagement_waf_intel"))
    return bool(detected)


def _host_waf_measured(per_host_row: dict[str, Any] | None) -> bool:
    return _waf_cell(per_host_row).get("waf_detected") is not None


def _coverage_admits(
    host: str,
    scope_data: dict[str, Any],
    allow_entries: list[dict[str, str]],
    deny_entries: list[dict[str, str]],
) -> bool:
    """Coverage admission as the backend gates read it (``coverage_host_admitted``);
    an allowlist whose entries no shape accepts admits nothing."""
    if scope_data.get("hosts") and not allow_entries:
        return False
    return coverage_host_admitted(host, allow_entries, deny_entries)


def execution_refused_units(
    units: list[dict[str, Any]], scope_data: dict[str, Any]
) -> list[dict[str, Any]]:
    """Application-units whose host the scope oracle does not admit, grouped per host.

    Coverage reads a literal scope root as covering its subdomains (and every host
    when scope.json lists none), so units can exist on a host ``scope explain``
    does not admit. Nothing is excluded here: the caller names them so the
    operator can carve the host out or add it to scope.
    """
    allow_entries = scope_entries(scope_data)
    deny_entries = out_of_scope_entries(scope_data)
    by_host: dict[str, list[int]] = {}
    for unit in units or []:
        if not isinstance(unit, dict):
            continue
        host = host_from_token(str(unit.get("host") or ""))
        if not host or host_admitted(host, allow_entries, deny_entries):
            continue
        if not _coverage_admits(host, scope_data, allow_entries, deny_entries):
            continue  # not coverage either: nothing for scope to reconcile
        unit_id = unit.get("application_unit_id", unit.get("id"))
        ids = by_host.setdefault(host, [])
        if isinstance(unit_id, int) and unit_id not in ids:
            ids.append(unit_id)
    return [
        {"host": host, "application_unit_ids": sorted(ids)}
        for host, ids in sorted(by_host.items())
    ]


_EXECUTION_REFUSED_REMEDY = (
    "Coverage counts a literal scope.json host's subdomains, but the scope oracle (`scope "
    "explain`) admits only the literal, so these hosts are not yours to probe. Not targets: "
    "add each host to scope.json `out_of_scope` (the carve-out wins and its units drop on "
    "the next re-score). Targets: add them to `hosts`. `vigil assess scope explain <host>` "
    "shows the verdict."
)
_EXECUTION_REFUSED_NO_HOSTS_REMEDY = (
    "scope.json lists no hosts, so coverage counts every host while the scope oracle (`scope "
    "explain`) admits none: no host is yours to probe yet. Add the targets to scope.json "
    "`hosts` and anything else to `out_of_scope`. `vigil assess scope explain <host>` shows "
    "the verdict."
)


def _execution_refused_remedy(scope_lists_no_hosts: bool) -> str:
    return _EXECUTION_REFUSED_NO_HOSTS_REMEDY if scope_lists_no_hosts else _EXECUTION_REFUSED_REMEDY


def render_execution_refused_advisory(
    refused: list[dict[str, Any]], *, scope_lists_no_hosts: bool = False
) -> list[str]:
    """Advisory lines for :func:`execution_refused_units`; empty when there are none.
    ``scope_lists_no_hosts`` (no ``hosts`` allowlist) names that cause instead."""
    if not refused:
        return []
    unit_count = sum(len(row["application_unit_ids"]) for row in refused)
    lines = [
        f"EXECUTION SCOPE: {unit_count} application-unit(s) on {len(refused)} host(s) "
        f"the scope oracle does not admit. {_execution_refused_remedy(scope_lists_no_hosts)}"
    ]
    for row in refused:
        ids = ", ".join(str(unit_id) for unit_id in row["application_unit_ids"]) or "none recorded"
        lines.append(f"  ! {row['host']} (application-unit ids: {ids})")
    return lines


def build_coverage_ledger(
    *,
    scope_data: dict[str, Any],
    route_stats_by_host: dict[str, dict[str, Any]],
    per_host_payload: dict[str, Any],
    dispatched_hosts: dict[str, list[str]],
    route_threshold: int = 6,
) -> dict[str, Any]:
    """Assemble the per-host coverage ledger.

    Joins the backend work-buffer route stats with the backend per-host C40
    outcomes and the finding-VERDICT projection, scoped to in-scope hosts
    (out-of-scope carve-outs win). Hosts with at least one signal (routes,
    backend outcome row, verdict, or lane) become ledger rows; in-scope scope
    LITERALS that have no signal at all are surfaced separately as
    ``unprobed_hosts`` (recon never reached them) rather than silently dropped.
    """
    allow_entries = scope_entries(scope_data)
    deny_entries = out_of_scope_entries(scope_data)
    literal_hosts = _explicit_literal_scope_hosts(allow_entries)

    per_host_rows = {
        str(row.get("host")): row
        for row in (per_host_payload.get("hosts") or [])
        if isinstance(row, dict) and row.get("host")
    }
    finding_verdicts = per_host_payload.get("finding_verdicts")
    if not isinstance(finding_verdicts, dict):
        finding_verdicts = {}
    host_verdicts = per_host_payload.get("host_verdicts")
    if not isinstance(host_verdicts, dict):
        host_verdicts = {}
    deferrals = per_host_payload.get("completeness_deferrals")
    if not isinstance(deferrals, dict):
        deferrals = {}
    deferred_host_ids = deferrals.get("hosts") if isinstance(deferrals.get("hosts"), dict) else {}
    engagement_wide_ids = [
        int(value) for value in deferrals.get("engagement_wide_decision_ids") or []
    ]

    signal_hosts = (
        set(route_stats_by_host)
        | set(per_host_rows)
        | set(finding_verdicts)
        | set(host_verdicts)
        | set(dispatched_hosts)
    )

    rows: list[dict[str, Any]] = []
    summary = {
        "total": 0,
        "covered": 0,
        "deferred": 0,
        "uncovered": 0,
        "needs_browser_reprobe": 0,
        "discovery_incomplete": 0,
        "excluded": 0,
        "real_app": 0,
        "unprobed": 0,
        "execution_scope_refused": 0,
    }

    for host in sorted(signal_hosts):
        # Coverage admission, as the report gate reads scope; a host the scope
        # oracle does not admit stays listed and flagged rather than silently dropped.
        if not _coverage_admits(host, scope_data, allow_entries, deny_entries):
            continue
        execution_scope_refused = not host_admitted(host, allow_entries, deny_entries)
        stats = route_stats_by_host.get(host) or _empty_route_stats()
        route_count = int(stats.get("live_routes", 0))
        dead_routes = int(stats.get("dead_routes", 0))
        total_routes = int(stats.get("total_routes", 0))
        api_auth_graphql = bool(
            stats.get("api_like") or stats.get("auth_like") or stats.get("graphql_like")
        )
        verdict = finding_verdicts.get(host) if isinstance(finding_verdicts.get(host), dict) else None
        records = [
            record for record in host_verdicts.get(host) or [] if isinstance(record, dict)
        ]
        clearing_records = [record for record in records if record.get("clears")]
        # The report gate's rule (ADR 0011): a finding with a final or blocked
        # verification, or a tested-clean host verdict whose probe runs still
        # back it. An unverified finding is named, never counted.
        has_recorded_verdict = bool(verdict and verdict.get("cleared")) or bool(clearing_records)
        per_host_row = per_host_rows.get(host)
        waf = _host_waf_flag(per_host_row)
        waf_measured = _host_waf_measured(per_host_row)
        lane_roles = sorted(dispatched_hosts.get(host, []))
        dedicated_lane = bool(lane_roles)
        deferral_ids = [
            int(value) for value in deferred_host_ids.get(host) or []
        ] + engagement_wide_ids

        real_app, real_app_reason = compute_real_app(
            route_count=route_count,
            api_auth_graphql=api_auth_graphql,
            has_finding=bool(verdict and verdict.get("has_finding")),
            threshold=route_threshold,
            has_host_verdict=bool(records),
            high_value_match=stats.get("high_value_match"),
        )
        state = compute_coverage_state(
            waf=waf,
            route_count=route_count,
            threshold=route_threshold,
            real_app=real_app,
            has_recorded_verdict=has_recorded_verdict,
            completeness_deferred=bool(deferral_ids),
            dead_routes=dead_routes,
        )

        rows.append(
            {
                "host": host,
                "scope_kind": "literal" if host in literal_hosts else "wildcard-discovered",
                "route_count": route_count,
                "dead_routes": dead_routes,
                "total_routes": total_routes,
                "real_app": real_app,
                "real_app_reason": real_app_reason,
                "api_auth_graphql": api_auth_graphql,
                "waf": waf,
                "waf_measured": waf_measured,
                "needs_browser_reprobe": state == COVERAGE_STATE_NEEDS_BROWSER_REPROBE,
                "dedicated_lane": dedicated_lane,
                "lane_roles": lane_roles,
                "has_recorded_verdict": has_recorded_verdict,
                "finding_verdict": verdict,
                "unverified_finding_slugs": list((verdict or {}).get("unverified_slugs") or []),
                "host_verdict_ids": [record.get("id") for record in clearing_records],
                "host_verdicts_not_clearing": [
                    {"id": record.get("id"), "problems": list(record.get("problems") or [])}
                    for record in records
                    if not record.get("clears")
                ],
                "completeness_deferral_ids": deferral_ids,
                "coverage_objectives": (per_host_row.get("outcomes") if per_host_row else None),
                "unmet_objectives": (per_host_row.get("unmet_objectives") if per_host_row else []),
                "coverage_state": state,
                "execution_scope_refused": execution_scope_refused,
            }
        )
        summary["total"] += 1
        summary[state] += 1
        if execution_scope_refused:
            summary["execution_scope_refused"] += 1
        if real_app:
            summary["real_app"] += 1

    unprobed = sorted(
        host
        for host in literal_hosts
        if host not in signal_hosts and host_admitted(host, allow_entries, deny_entries)
    )
    summary["unprobed"] = len(unprobed)

    return {
        "route_threshold": route_threshold,
        "hosts": rows,
        "unprobed_hosts": unprobed,
        "scope_lists_no_hosts": not allow_entries,
        "summary": summary,
    }


_LEDGER_STATE_LABEL: dict[str, str] = {
    COVERAGE_STATE_COVERED: "COVERED",
    COVERAGE_STATE_DEFERRED: "DEFERRED",
    COVERAGE_STATE_UNCOVERED: "UNCOVERED",
    COVERAGE_STATE_NEEDS_BROWSER_REPROBE: "NEEDS-BROWSER-REPROBE",
    COVERAGE_STATE_DISCOVERY_INCOMPLETE: "DISCOVERY-INCOMPLETE",
    COVERAGE_STATE_EXCLUDED: "excluded",
}

DISCOVERY_INCOMPLETE_LIST_COMMAND = "vigil assess coverage --state discovery_incomplete"


def render_coverage_ledger_text(ledger: dict[str, Any]) -> list[str]:
    """Render the ledger as text. The uncovered gap is made obvious at a glance:
    a dedicated UNCOVERED block follows the table, then the WAF reprobe list,
    the discovery-incomplete count with its listing command, and any unprobed
    scope literals. A ``state_filter`` ledger says how many hosts it left out."""
    lines: list[str] = []
    threshold = ledger.get("route_threshold", 6)
    summary = ledger.get("summary", {})
    rows = ledger.get("hosts", [])

    lines.append(
        f"coverage ledger (route-threshold={threshold} — BLUNT heuristic; "
        f"real_app = >={threshold} live routes OR API/auth/GraphQL surface OR a finding or host verdict)"
    )
    lines.append(
        "  summary: "
        f"{summary.get('total', 0)} host(s) | "
        f"{summary.get('covered', 0)} covered | "
        f"{summary.get('deferred', 0)} deferred | "
        f"{summary.get('uncovered', 0)} UNCOVERED | "
        f"{summary.get('needs_browser_reprobe', 0)} needs-browser-reprobe | "
        f"{summary.get('discovery_incomplete', 0)} discovery-incomplete (not measured) | "
        f"{summary.get('excluded', 0)} excluded | "
        f"{summary.get('unprobed', 0)} unprobed"
    )
    state_filter = ledger.get("state_filter")
    if state_filter:
        lines.append(
            f"  showing {len(rows)} of {summary.get('total', 0)} host(s): --state {state_filter} "
            "(the summary counts every host; drop --state for the full ledger)"
        )
    if not rows and state_filter:
        lines.append(f"  (no host is in state {state_filter})")
        return lines
    if not rows and not ledger.get("unprobed_hosts"):
        lines.append("  (no in-scope hosts with signal yet — run recon first)")
        return lines

    for row in rows:
        label = _LEDGER_STATE_LABEL.get(row["coverage_state"], row["coverage_state"])
        verdict = row.get("finding_verdict") or {}
        clearing_count = int(verdict.get("clearing_count") or 0) if verdict.get("cleared") else 0
        negative_count = int(verdict.get("negative_count") or 0)
        parts = []
        if clearing_count and negative_count and negative_count == clearing_count:
            # Every clearing finding on the host is a false_positive: tested, not a bug.
            parts.append(f"negative({negative_count})")
        elif clearing_count and negative_count:
            parts.append(f"finding({clearing_count - negative_count})+negative({negative_count})")
        elif clearing_count:
            parts.append(f"finding({clearing_count})")
        if row.get("host_verdict_ids"):
            parts.append(f"tested-clean({len(row['host_verdict_ids'])})")
        vshort = "+".join(parts) if row.get("has_recorded_verdict") and parts else "-"
        flags = []
        if row.get("waf"):
            flags.append("waf" if row.get("waf_measured", True) else "waf?")
        if row.get("api_auth_graphql"):
            flags.append("api/auth")
        if row.get("dedicated_lane"):
            flags.append("lane")
        if row.get("execution_scope_refused"):
            flags.append("exec-refused")
        flag_str = f" [{','.join(flags)}]" if flags else ""
        if row["coverage_state"] == COVERAGE_STATE_DEFERRED:
            label += " (" + ", ".join(
                f"decision {decision_id}" for decision_id in row["completeness_deferral_ids"]
            ) + ")"
        dead = f" dead={row['dead_routes']}" if row.get("dead_routes") else ""
        lines.append(
            f"  - {row['host']}{flag_str}  routes={row['route_count']}{dead}"
            f"  real_app={'y' if row['real_app'] else 'n'}"
            f"  verdict={vshort}  => {label}"
        )

    uncovered = [r for r in rows if r["coverage_state"] == COVERAGE_STATE_UNCOVERED]
    if uncovered:
        lines.append("")
        lines.append(
            "UNCOVERED real_app host(s) — no recorded outcome. A host is covered by "
            "a finding whose verification is confirmed, downgraded, false_positive "
            "or blocked, or by a tested-clean host verdict citing the probe runs "
            "that tested it (`vigil assess host-verdict record --host <host> "
            "--probe-run-id <id> --reason \"...\" --agent-id <id>`); an unverified "
            "finding or a completed dispatch does NOT count. Accept the gap for a "
            "host that was not tested with `vigil assess agent decision --kind "
            "coverage_completeness_deferral --payload-json "
            "'{\"host\": \"<host>\", \"reason\": \"...\"}' --surfaced-to-user`:"
        )
        for row in uncovered:
            lane = (
                f"lane={','.join(row['lane_roles'])}" if row.get("lane_roles") else "no lane"
            )
            lines.append(
                f"  ! {row['host']} ({row['route_count']} live routes, {lane}) "
                f"— {row['real_app_reason']}"
            )
            slugs = row.get("unverified_finding_slugs") or []
            if slugs:
                verdict = row.get("finding_verdict") or {}
                total = int(verdict.get("unverified_count") or len(slugs))
                more = (
                    f" and {total - len(slugs)} more (`vigil assess finding list --q {row['host']}`)"
                    if total > len(slugs)
                    else ""
                )
                lines.append(
                    f"      unverified findings (do not cover it): {', '.join(slugs)}{more}"
                )
            for stale in row.get("host_verdicts_not_clearing") or []:
                lines.append(
                    f"      host verdict {stale.get('id')} no longer clears it: "
                    + "; ".join(str(problem) for problem in stale.get("problems") or [])
                )
            lines.append(
                f"      tested clean? `vigil assess host-verdict record --host {row['host']} "
                "--probe-run-id <id> --reason \"...\" --agent-id <id>`"
            )

    reprobe = [r for r in rows if r["coverage_state"] == COVERAGE_STATE_NEEDS_BROWSER_REPROBE]
    if reprobe:
        lines.append("")
        lines.append(
            "WAF-fronted host(s) with low curl route count — NEEDS BROWSER REPROBE "
            "(curl undercounts behind a WAF; not 'covered'):"
        )
        for row in reprobe:
            lines.append(f"  ! {row['host']} ({row['route_count']} curl routes)")

    incomplete = int(summary.get(COVERAGE_STATE_DISCOVERY_INCOMPLETE, 0) or 0)
    if incomplete and state_filter != COVERAGE_STATE_DISCOVERY_INCOMPLETE:
        lines.append("")
        lines.append(
            f"DISCOVERY INCOMPLETE: {incomplete} in-scope host(s) with no route recorded as live or dead. "
            "Not measured as dead, parking or empty: a client-routed SPA, an edge path "
            "blocklist or an API that authenticates before routing also yields zero routes. "
            "Enumerate a host's routes before judging its coverage. List them: "
            f"`{DISCOVERY_INCOMPLETE_LIST_COMMAND}`"
        )

    refused = [row for row in rows if row.get("execution_scope_refused")]
    refused_total = int(summary.get("execution_scope_refused", 0) or 0)
    if refused_total:
        lines.append("")
        lines.append(
            f"EXECUTION SCOPE: {refused_total} host(s) carry coverage the scope oracle "
            f"does not admit (flagged exec-refused). "
            f"{_execution_refused_remedy(bool(ledger.get('scope_lists_no_hosts')))}"
        )
        for row in refused:
            lines.append(f"  ! {row['host']} ({row['coverage_state']})")
        if len(refused) < refused_total:
            lines.append(
                f"  ({refused_total - len(refused)} more outside this --state; drop --state to list them)"
            )

    unprobed = ledger.get("unprobed_hosts") or []
    if unprobed:
        lines.append("")
        lines.append(
            "unprobed in-scope literal(s) — recon recorded no signal at all "
            "(enumerate before judging coverage):"
        )
        for host in unprobed:
            lines.append(f"  ? {host}")

    return lines


# ---------------------------------------------------------------------------
# A1 — the by-family coverage grid (per application-unit × attack-family)
# ---------------------------------------------------------------------------
# The by-family grid is the finer-grained sibling of the per-host ledger: it
# projects, per deep-required application-unit, one cell PER expected attack-
# family — so a unit that is "covered" at the host level but has an untouched
# SQLi class is visibly a gap. The backend owns the projection
# (``coverage-readiness/by-family``); these renderers are CLI-side glue over the
# pinned payload shape:
#
#   {"units": [{"application_unit_id", "host", "port_class", "path_prefix",
#               "deep_required", "families": [{"family", "expected_reason",
#               "status", "probe_count", "covering_probe_count", "has_finding",
#               "finding_id"}]}],
#    "totals": {"units", "cells", "covered", "missing_block", "missing_warn",
#               "deferred", "with_finding"}}
#
# ``status`` ∈ covered | missing_block | missing_warn | deferred.

_FAMILY_LEDGER_STATUS_LABEL: dict[str, str] = {
    "covered": "COVERED",
    "missing_block": "MISSING-BLOCK",
    "missing_warn": "missing-warn",
    "deferred": "deferred",
}


def _family_cell_is_gap(fam: dict[str, Any]) -> bool:
    """A family cell is a coverage GAP when its status is a missing_* verdict, or
    (for any unrecognized status) when no covering probe has landed on it yet
    (``covering_probe_count == 0``). A ``covered`` cell is never a gap, and a
    ``deferred`` cell is a deliberate decision (like a per-host deferral), so it
    is not surfaced as an unaddressed gap either."""
    status = str(fam.get("status") or "")
    if status in ("covered", "deferred"):
        return False
    if status in ("missing_block", "missing_warn"):
        return True
    return int(fam.get("covering_probe_count") or 0) == 0


def _family_finding_flag(fam: dict[str, Any]) -> str:
    """Return a ``finding#<id>`` (or bare ``finding``) flag for a linked cell, else ``""``."""
    if not fam.get("has_finding"):
        return ""
    finding_id = fam.get("finding_id")
    return f"finding#{finding_id}" if finding_id is not None else "finding"


def render_family_ledger_text(payload: dict[str, Any]) -> list[str]:
    """Render the by-family coverage grid as text lines.

    One block per application-unit (header carries host / port_class /
    path_prefix / deep-required), then one line per expected family cell. A GAP
    cell (missing_block / missing_warn, or no covering probe) is marked ``GAP``;
    a covered cell shows its verdict plus ``covering/total covering`` probe
    counts; a finding-linked cell is flagged ``finding#<id>`` so the three read
    distinctly at a glance. The leading ``totals:`` line summarizes the grid.
    """
    if not isinstance(payload, dict):
        return ["coverage by-family: unexpected response from backend"]

    units = [u for u in (payload.get("units") or []) if isinstance(u, dict)]
    totals = payload.get("totals") if isinstance(payload.get("totals"), dict) else {}

    lines: list[str] = [
        "coverage by-family (per application-unit × attack-family — a GAP cell "
        "has no covering probe; a covered cell shows its verdict + probe counts):"
    ]
    lines.append(
        "  totals: "
        f"{totals.get('units', 0)} unit(s) | "
        f"{totals.get('cells', 0)} cell(s) | "
        f"{totals.get('covered', 0)} covered | "
        f"{totals.get('missing_block', 0)} missing-block | "
        f"{totals.get('missing_warn', 0)} missing-warn | "
        f"{totals.get('deferred', 0)} deferred | "
        f"{totals.get('with_finding', 0)} with finding"
    )
    if not units:
        lines.append("  (no application-units recorded yet)")
        return lines

    for unit in units:
        host = str(unit.get("host") or "")
        port_class = str(unit.get("port_class") or "")
        path_prefix = str(unit.get("path_prefix") or "")
        deep = "deep-required" if unit.get("deep_required") else "shallow-ok"
        unit_id = unit.get("application_unit_id")
        header = f"  - unit#{unit_id} {host}"
        if port_class:
            header += f" [{port_class}]"
        if path_prefix:
            header += f" {path_prefix}"
        header += f"  ({deep})"
        lines.append(header)

        families = [f for f in (unit.get("families") or []) if isinstance(f, dict)]
        if not families:
            lines.append("      (no expected families for this unit)")
            continue
        for fam in families:
            family = str(fam.get("family") or "")
            status = str(fam.get("status") or "")
            label = _FAMILY_LEDGER_STATUS_LABEL.get(status, status or "?")
            probe_count = int(fam.get("probe_count") or 0)
            covering = int(fam.get("covering_probe_count") or 0)
            marker = "GAP " if _family_cell_is_gap(fam) else "    "
            reason = str(fam.get("expected_reason") or "")
            reason_str = f" ({reason})" if reason else ""
            finding_flag = _family_finding_flag(fam)
            finding_str = f"  {finding_flag}" if finding_flag else ""
            lines.append(
                f"      {marker}{family}{reason_str}: {label} "
                f"[{covering}/{probe_count} covering]{finding_str}"
            )
    return lines


def render_dispatch_coverage_block(
    payload: dict[str, Any],
    *,
    host: str,
    path_prefix: str | None = None,
) -> list[str]:
    """Render a paste-ready ``COVERAGE:`` block for a specialist dispatch prompt.

    Keeps the by-family units on ``host`` (and ``path_prefix`` when given; the
    ``--for-dispatch`` read is already scoped to them by the backend) and lists,
    per application-unit, which attack-families are already covered and which
    remain OPEN gaps — so a dispatch can hand the specialist the measured
    coverage picture plus an OPEN objective instead of a prescriptive technique
    cage. Makes no backend call. NOTE: ``host``/``path_prefix`` scope by application-unit here — this is
    deliberately NOT the surface-id sense of ``--surface`` on ``coverage --attempts``.
    """
    host_l = (host or "").strip().lower()
    prefix = (path_prefix or "").strip()
    units = [
        u
        for u in (payload.get("units") or [])
        if isinstance(u, dict) and str(u.get("host") or "").strip().lower() == host_l
    ]
    if prefix:
        units = [u for u in units if str(u.get("path_prefix") or "") == prefix]

    scope = f"{host_l}{prefix}"
    lines: list[str] = [
        f"COVERAGE: {scope} (coverage-driven dispatch context — hunt the OPEN "
        "gaps below and form your own hypotheses; this is a map, not a script):"
    ]
    if not units:
        lines.append(
            f"  (no recorded coverage expectation for {scope} yet — treat the "
            "whole surface as open and enumerate first)"
        )
        return lines

    for unit in units:
        pp = str(unit.get("path_prefix") or "")
        deep = "deep-required" if unit.get("deep_required") else "shallow-ok"
        covered_fams: list[str] = []
        deferred_fams: list[str] = []
        open_fams: list[str] = []
        for fam in unit.get("families") or []:
            if not isinstance(fam, dict):
                continue
            name = str(fam.get("family") or "")
            if _family_cell_is_gap(fam):
                open_fams.append(name)
            elif str(fam.get("status") or "") == "deferred":
                deferred_fams.append(name)
            else:
                flag = _family_finding_flag(fam)
                covered_fams.append(f"{name}({flag})" if flag else name)
        lines.append(f"  unit {host_l}{pp} [{deep}]")
        lines.append(
            f"    covered: {', '.join(covered_fams) if covered_fams else '(none)'}"
        )
        if deferred_fams:
            lines.append(f"    deferred: {', '.join(deferred_fams)}")
        lines.append(
            f"    OPEN gaps: {', '.join(open_fams) if open_fams else '(none)'}"
        )
    return lines


# Re-exports the consolidated CLI command and tests expect from this module.
__all__ = [
    "BUCKET_SKILLS",
    "render_surface_coverage",
    "build_scope_gate_report",
    "render_report_readiness",
    "render_intel_readiness",
    "render_stage_audit",
    "build_scope_coverage_report",
    "build_redispatch_block",
    "fetch_prior_dispatches",
    "list_every_dispatch",
    "annotate_by_host_payload",
    "filter_to_scope_literals",
    "per_host_warning_lines",
    "render_scope_coverage_text",
    "render_per_host_section",
    "render_redispatch_section",
    "load_route_stats_by_host",
    "build_coverage_ledger",
    "compute_real_app",
    "compute_coverage_state",
    "dispatched_hosts_from_rows",
    "render_coverage_ledger_text",
    "render_family_ledger_text",
    "render_dispatch_coverage_block",
    "COVERAGE_STATE_COVERED",
    "COVERAGE_STATE_UNCOVERED",
    "COVERAGE_STATE_NEEDS_BROWSER_REPROBE",
    "COVERAGE_STATE_DISCOVERY_INCOMPLETE",
    "COVERAGE_STATE_EXCLUDED",
    "COVERAGE_STATES",
    "execution_refused_units",
    "render_execution_refused_advisory",
]
