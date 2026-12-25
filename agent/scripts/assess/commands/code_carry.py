"""vigil assess code-carry — carry byte-identical review across a source generation.

A refresh (`code-ingest` of an updated source) promotes a new generation and
retires every queue row, receipt and trigger of the replaced one. After
`code-index sync`, this verb previews (`--dry-run`) or applies the backend's
carry: each review whose file, receipt anchors, cited callables, indexer,
obligations and dependencies are unchanged is written forward as a new
current-generation attempt labelled `carried_from_generation`; every other
file gets one closed refusal reason and owes a normal attempt.

The summary counts every set in full and names the read that lists it
(`--list SET`); samples say how many rows they leave out. Each run writes
``tools/analysis-state/refresh/<repo_id>/<to_generation>/summary.json`` and
``owed-queue.json``: the owed files a queued attempt clears, in the shape
`code-dispatch queue` reads, paged from the live owed set. A kept file whose
carried finding is not current yet is owed its rebind or re-verify instead
(`owed_reason: finding_not_current`), so it is listed but never queued.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from assess.lib.client import AGGREGATE_READ_TIMEOUT_SECONDS, AssessmentClient, AssessError
from assess.lib.config import load_config
from assess.lib.contract_registry import (
    CARRY_REFUSAL_REASONS,
    CARRY_SETS,
    CODE_SNAPSHOT_STALE_REASONS,
    MAX_CARRY_PAGE,
    OWED_REASONS,
)

# The reasons `--reason` filters each set by (the backend's
# `code_generation_carry.CARRY_REASONS_BY_SET`).
CARRY_REASONS_BY_SET: dict[str, tuple[str, ...]] = {
    "refused": CARRY_REFUSAL_REASONS,
    "owed": OWED_REASONS,
    "findings": CODE_SNAPSHOT_STALE_REASONS,
}
# Rows a `--list` page reads when --limit is omitted.
DEFAULT_LIST_LIMIT = 200
# Rows each actionable set samples in the human summary before naming its read.
SUMMARY_SAMPLE_ROWS = 5
# Why an owed row is owed (`OWED_REASONS`): a file with no attempt that counts
# and none done owes an initial attempt (the owed queue); a kept file whose
# carried `finding` attempt cites a live finding bound to the replaced
# generation owes that finding's rebind or re-verify; a file whose current
# attempt is done but does not count owes a `code-dispatch reanalyze`, which an
# initial queue item would conflict with.
OWED_NO_ACCOUNTED_ATTEMPT, OWED_FINDING_NOT_CURRENT, OWED_REANALYSIS_REQUIRED = OWED_REASONS

_FILE_SET_LABELS = (
    ("unchanged", "unchanged", "identical bytes"),
    ("changed", "changed", "bytes differ"),
    ("metadata_only", "metadata-only", "identical bytes; churn/CVE-history ranking moved"),
    ("renamed", "renamed", "identical bytes, new path (never carries)"),
    ("new", "new", "admitted only in the active generation"),
    ("retired", "retired", "admitted only in the replaced generation"),
)


def refresh_state_dir(engagement_dir: str | Path, repo_id: int, to_generation: int) -> Path:
    """Where a carry writes its summary and owed queue for one generation."""
    return (
        Path(engagement_dir) / "tools" / "analysis-state" / "refresh"
        / str(int(repo_id)) / str(int(to_generation))
    )


def _positive_int(value: str) -> int:
    if not value.isdigit() or int(value) < 1:
        raise argparse.ArgumentTypeError("must be an integer >= 1")
    return int(value)


def _non_negative_int(value: str) -> int:
    if not value.isdigit():
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return int(value)


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "code-carry",
        help="Preview or apply carrying byte-identical review across a source generation",
        description=(
            "Judge every terminal attempt of the replaced generation against the active one "
            "and carry the byte-identical reviews forward as current, labelled "
            "carried_from_generation. Run after `code-index sync`; --dry-run previews."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  vigil assess code-carry --repo-id 3 --dry-run\n"
            "  vigil assess code-carry --repo-id 3\n"
            "  vigil assess code-carry --repo-id 3 --list refused --reason content_changed\n"
            "  vigil assess code-carry --repo-id 3 --list owed --limit 500 --offset 500\n"
            "  vigil assess code-carry --repo-id 3 --list findings --reason cited_source_unchanged\n\n"
            "Sets: " + ", ".join(CARRY_SETS) + ".\n"
            "`--reason` filters refused by carry refusal reason ("
            + ", ".join(CARRY_REFUSAL_REASONS) + "), owed by owed reason ("
            + ", ".join(OWED_REASONS) + ") and findings by stale reason ("
            + ", ".join(CODE_SNAPSHOT_STALE_REASONS) + ").\n"
            "Shape: vigil assess contract code-carry"
        ),
    )
    p.add_argument("--repo-id", type=_positive_int, required=True, help="Repository ID")
    p.add_argument(
        "--from-generation", type=_positive_int, default=None, metavar="G",
        help="Replaced generation to carry from (default: the one before the active generation)",
    )
    p.add_argument(
        "--dry-run", action="store_true",
        help="Preview: judge and write the summary and owed queue, carry nothing",
    )
    p.add_argument(
        "--list", dest="list_set", choices=CARRY_SETS, default=None, metavar="SET",
        help="Page one set in full instead of the summary: " + ", ".join(CARRY_SETS),
    )
    p.add_argument(
        "--reason", default=None,
        choices=tuple(dict.fromkeys(
            CARRY_REFUSAL_REASONS + OWED_REASONS + CODE_SNAPSHOT_STALE_REASONS
        )),
        metavar="R",
        help=(
            "With --list refused: a carry refusal reason. With --list owed: an owed reason. "
            "With --list findings: a stale reason"
        ),
    )
    p.add_argument(
        "--limit", type=_positive_int, default=None,
        help=f"With --list: rows per page (default {DEFAULT_LIST_LIMIT}, at most {MAX_CARRY_PAGE})",
    )
    p.add_argument(
        "--offset", type=_non_negative_int, default=None, help="With --list: rows to skip",
    )
    p.add_argument(
        "--json", dest="as_json", action="store_true",
        help="Emit the backend summary or page as JSON",
    )
    p.set_defaults(func=run)


def _refuse_misplaced_options(args) -> None:
    problems: list[str] = []
    list_set = getattr(args, "list_set", None)
    if list_set is None:
        problems += [
            f"{flag} requires --list"
            for field, flag in (("reason", "--reason"), ("limit", "--limit"), ("offset", "--offset"))
            if getattr(args, field, None) is not None
        ]
    else:
        if getattr(args, "dry_run", False):
            problems.append(
                "--list is a read and carries nothing, so --dry-run does not apply to it"
            )
        reason = getattr(args, "reason", None)
        if reason is not None and reason not in CARRY_REASONS_BY_SET.get(list_set, ()):
            problems.append(
                f"--reason {reason} does not filter --list {list_set}: --reason filters "
                "--list refused by carry refusal reason (" + ", ".join(CARRY_REFUSAL_REASONS)
                + "), --list owed by owed reason (" + ", ".join(OWED_REASONS)
                + ") and --list findings by stale reason ("
                + ", ".join(CODE_SNAPSHOT_STALE_REASONS) + ")"
            )
        limit = getattr(args, "limit", None)
        if limit is not None and limit > MAX_CARRY_PAGE:
            problems.append(f"--limit is at most {MAX_CARRY_PAGE}")
    if problems:
        print("ERROR: " + "; ".join(problems), file=sys.stderr)
        raise SystemExit(2)


def carry_page_endpoint(
    repo_id: int,
    set_name: str,
    *,
    from_generation: int | None = None,
    reason: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
) -> str:
    query: list[tuple[str, object]] = [("set", set_name)]
    if from_generation is not None:
        query.append(("from_generation", from_generation))
    if reason is not None:
        query.append(("reason", reason))
    if limit is not None:
        query.append(("limit", limit))
    if offset is not None:
        query.append(("offset", offset))
    return f"code/repos/{int(repo_id)}/carry?" + urlencode(query)


def _list_command(repo_id: object, from_generation: object, set_name: str) -> str:
    origin = f" --from-generation {from_generation}" if from_generation is not None else ""
    return f"vigil assess code-carry --repo-id {repo_id}{origin} --list {set_name}"


def _require_object(value: object, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AssessError(f"code-carry: backend returned a non-object {what}")
    return value


# ---------------------------------------------------------------------------
# --list
# ---------------------------------------------------------------------------


def _detail_text(detail: object) -> str:
    if not isinstance(detail, dict) or not detail:
        return ""
    return json.dumps(detail, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _row_line(set_name: str, row: dict[str, Any]) -> str:
    if set_name == "renamed":
        return f"{row.get('file_id', '?')!s:>8}  {row.get('from_path', '?')} -> {row.get('to_path', '?')}"
    if set_name == "kept":
        return (
            f"{row.get('file_id', '?')!s:>8}  origin {row.get('origin_queue_item_id', '?')!s:>7}  "
            f"carried {row.get('carried_queue_item_id') or '-'!s:>7}  "
            f"{str(row.get('disposition') or ''):<10}  {row.get('file_path', '')}"
        )
    if set_name == "refused":
        return (
            f"{row.get('file_id', '?')!s:>8}  {str(row.get('reason') or ''):<18}  "
            f"{row.get('file_path', '')}  {_detail_text(row.get('detail'))}".rstrip()
        )
    if set_name == "owed":
        next_step = f"  next: {row['next']}" if row.get("next") else ""
        return (
            f"{row.get('file_id', '?')!s:>8}  {str(row.get('classification') or ''):<12}  "
            f"{'new' if row.get('new') else '':<3}  "
            f"{str(row.get('owed_reason') or ''):<20}  {row.get('file_path', '')}{next_step}"
        )
    if set_name == "dependents":
        targets = [target for target in row.get("targets") or [] if isinstance(target, dict)]
        named = ", ".join(
            f"{target.get('file_path', '?')} ({target.get('change', '?')}, {target.get('edge', '?')})"
            for target in targets
        )
        omitted = int(row.get("targets_omitted") or 0)
        more = f", {omitted} more" if omitted else ""
        return f"{row.get('file_id', '?')!s:>8}  {row.get('file_path', '')} -> {named}{more}"
    if set_name == "findings":
        return (
            f"{str(row.get('slug') or ''):<10}  {str(row.get('reason') or ''):<24}  "
            f"{str(row.get('severity') or ''):<8}  {str(row.get('verification_status') or ''):<22}  "
            f"gen {row.get('bound_generation', '?')!s:<4}  {row.get('cited_path') or ''}"
        )
    return f"{row.get('file_id', '?')!s:>8}  {row.get('file_path', '')}"


def _print_page(page: dict[str, Any], args) -> None:
    rows = [row for row in page.get("rows") or [] if isinstance(row, dict)]
    set_name = str(page.get("set") or "")
    offset = int(page.get("offset") or 0)
    total = int(page.get("total") or 0)
    state = (
        f"applied, run {page.get('run_id')}" if page.get("applied")
        else "preview: not applied"
    )
    reason = f" reason={page['reason']}" if page.get("reason") else ""
    span = f"rows {offset + 1}-{offset + len(rows)}" if rows else "no rows"
    print(
        f"=== code-carry repo {page.get('repo_id')} generation {page.get('from_generation')} -> "
        f"{page.get('to_generation')}: {set_name}{reason} ({span} of {total}; {state}) ==="
    )
    for row in rows:
        print(_row_line(set_name, row))
    if page.get("has_more"):
        more = _list_command(page.get("repo_id", args.repo_id), page.get("from_generation"), set_name)
        if page.get("reason"):
            more += f" --reason {page['reason']}"
        if args.limit is not None:
            more += f" --limit {args.limit}"
        print(f"More rows: {more} --offset {offset + len(rows)}")


def _run_list(cfg, args) -> None:
    endpoint = carry_page_endpoint(
        args.repo_id,
        args.list_set,
        from_generation=args.from_generation,
        reason=args.reason,
        limit=args.limit if args.limit is not None else DEFAULT_LIST_LIMIT,
        offset=args.offset,
    )
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        page = _require_object(client.get(endpoint), "carry page")
    if args.as_json:
        print(json.dumps(page, indent=2, ensure_ascii=False))
        return
    _print_page(page, args)


# ---------------------------------------------------------------------------
# Summary, artifacts
# ---------------------------------------------------------------------------


def owed_queue_items(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The owed files a queued attempt clears, as `code-dispatch queue` items.

    Each names the file by id (stable across generations) with its repository
    and path for the reader. No priority: the backend fills each file's stored
    `analysis_priority` at queue time, which a classification after this
    summary may still change. A `finding_not_current` row is left out: its
    kept attempt stands, and the finding's rebind or re-verify clears it.
    """
    return [
        {
            "repo_id": int(row["repo_id"]),
            "file_id": int(row["file_id"]),
            "file_path": str(row["file_path"]),
        }
        for row in rows
        if row.get("owed_reason", OWED_NO_ACCOUNTED_ATTEMPT) == OWED_NO_ACCOUNTED_ATTEMPT
    ]


def _all_owed_rows(client, summary: dict[str, Any]) -> list[dict[str, Any]]:
    """Every row of the live owed set, paged in full.

    Never the summary's sample: an idempotent re-apply returns the recorded
    run, and work since then (a queued file, a rebound finding) has moved what
    is owed.
    """
    rows: list[dict[str, Any]] = []
    offset = 0
    while True:
        page = _require_object(
            client.get(carry_page_endpoint(
                int(summary["repo_id"]), "owed",
                from_generation=int(summary["from_generation"]),
                limit=MAX_CARRY_PAGE, offset=offset,
            )),
            "owed page",
        )
        batch = [row for row in page.get("rows") or [] if isinstance(row, dict)]
        rows.extend(batch)
        if not page.get("has_more") or not batch:
            return rows
        offset += len(batch)


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def write_refresh_artifacts(
    engagement_dir: str | Path, summary: dict[str, Any], owed_rows: list[dict[str, Any]]
) -> tuple[Path, Path]:
    """Write ``summary.json`` (labelled ``preview`` unless applied) and ``owed-queue.json``."""
    directory = refresh_state_dir(
        engagement_dir, int(summary["repo_id"]), int(summary["to_generation"])
    )
    summary_path = directory / "summary.json"
    owed_path = directory / "owed-queue.json"
    _write_json(summary_path, {"preview": not summary.get("applied"), **summary})
    _write_json(owed_path, owed_queue_items(owed_rows))
    return summary_path, owed_path


def _count(value: object) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "?"


def _sample_lines(block: dict[str, Any], set_name: str) -> list[str]:
    rows = [row for row in block.get("rows") or [] if isinstance(row, dict)]
    shown = rows[:SUMMARY_SAMPLE_ROWS]
    lines = [f"      {_row_line(set_name, row).strip()}" for row in shown]
    omitted = int(block.get("total") or 0) - len(shown)
    if shown and omitted > 0:
        lines.append(f"      ... {omitted:,} more not shown: {block.get('full_list')}")
    return lines


def _by_reason_text(by_reason: dict[str, Any], order: tuple[str, ...]) -> str:
    """Every counted reason, in *order* first; one the mirror does not know still prints."""
    known = [reason for reason in order if reason in by_reason]
    unknown = sorted(reason for reason in by_reason if reason not in order)
    return " | ".join(
        f"{reason} {_count(by_reason.get(reason))}"
        for reason in (*known, *unknown)
        if by_reason.get(reason)
    )


def print_summary(
    summary: dict[str, Any], *, summary_path: Path | None, owed_path: Path | None,
    queued_total: int, reanalysis_rows: list[dict[str, Any]] | None = None,
) -> None:
    repo_id = summary.get("repo_id")
    origin = summary.get("from_generation")
    active = summary.get("to_generation")
    applied = bool(summary.get("applied"))
    sets = summary.get("sets") or {}
    files = summary.get("files") or {}
    review = summary.get("review") or {}
    state = f"applied, run {summary.get('run_id')}" if applied else "preview: nothing carried yet"
    print(
        f"=== Source refresh: {summary.get('repo_name')} (repo_id {repo_id}) generation "
        f"{origin} -> {active} ({state}) ==="
    )
    boundary = summary.get("boundary_changed")
    print(
        "Boundary: "
        + ("changed" if boundary else "unchanged" if boundary is False else "unknown (a sealed manifest was unreadable)")
        + " | Indexer: "
        + _indexer_text(summary)
    )
    print(
        f"Files ({_count(files.get('admitted'))} admitted, was "
        f"{_count(files.get('previous_admitted'))})"
    )
    for key, label, meaning in _FILE_SET_LABELS:
        block = sets.get(key) or {}
        print(
            f"  {label:<14} {_count(files.get(key)):>7}  {meaning:<50}  list: {block.get('full_list', _list_command(repo_id, origin, key))}"
        )

    refused = review.get("refused") or {}
    owed = review.get("owed") or {}
    print(
        f"Review work from generation {origin} "
        f"({_count(review.get('prior_terminal_attempts'))} prior attempts judged)"
    )
    kept_block = sets.get("kept") or {}
    pending_rebind = int(review.get("kept_pending_rebind") or 0)
    pending_text = (
        f"; {pending_rebind:,} pending finding rebind (owed until rebound or re-verified)"
        if pending_rebind else ""
    )
    print(
        f"  {'kept':<14} {_count(review.get('kept')):>7}  "
        f"{('carried as current' if applied else 'would carry as current') + f', labelled carried_from_generation {origin}' + pending_text:<50}  "
        f"list: {kept_block.get('full_list', '')}"
    )
    refused_block = sets.get("refused") or {}
    reasons = _by_reason_text(refused.get("by_reason") or {}, CARRY_REFUSAL_REASONS)
    print(
        f"  {'refused':<14} {_count(refused.get('total')):>7}  {reasons or 'none':<50}  "
        f"list: {refused_block.get('full_list', '')} [--reason R]"
    )
    for line in _sample_lines(refused_block, "refused"):
        print(line)
    owed_block = sets.get("owed") or {}
    queue_text = f" ; queue: {owed_path}" if owed_path is not None else ""
    finding_not_current = int(owed.get(OWED_FINDING_NOT_CURRENT) or 0)
    reanalysis_total = int(owed.get(OWED_REANALYSIS_REQUIRED) or 0)
    owed_parts = [f"new {_count(owed.get('new'))}", f"unclassified {_count(owed.get('unclassified'))}"]
    if finding_not_current:
        owed_parts.append(f"finding not current {finding_not_current:,}")
    if reanalysis_total:
        owed_parts.append(f"reanalysis required {reanalysis_total:,}")
    print(
        f"  {'owed':<14} {_count(owed.get('total')):>7}  "
        f"{'files with no accounted terminal attempt (' + ', '.join(owed_parts) + ')':<50}  "
        f"list: {owed_block.get('full_list', '')}{queue_text}"
    )
    for line in _sample_lines(owed_block, "owed"):
        print(line)
    dependents_block = sets.get("dependents") or {}
    print(
        f"  {'dependents':<14} {_count((summary.get('dependents') or {}).get('total')):>7}  "
        f"{'kept files importing/calling a moved file (advisory)':<50}  "
        f"list: {dependents_block.get('full_list', '')}"
    )
    for line in _sample_lines(dependents_block, "dependents"):
        print(line)

    findings = summary.get("findings") or {}
    findings_block = sets.get("findings") or {}
    finding_reasons = _by_reason_text(findings.get("by_reason") or {}, CODE_SNAPSHOT_STALE_REASONS)
    print(
        f"Findings bound to an earlier generation: {_count(findings.get('stale_total'))} stale"
        + (f" ({finding_reasons})" if finding_reasons else "")
        + f" — list: {findings_block.get('full_list', '')} [--reason R]"
    )
    for line in _sample_lines(findings_block, "findings"):
        print(line)
    if int((findings.get("by_reason") or {}).get("cited_source_unchanged") or 0):
        print(
            "      cited_source_unchanged findings rebind without a new verdict: "
            "vigil assess contract finding rebind"
        )

    _print_threat_model(summary)
    artifacts = [str(path) for path in summary.get("stale_planning_artifacts") or []]
    if artifacts:
        print(f"Planning artifacts made stale: {', '.join(artifacts)}")
    leads = summary.get("leads") or {}
    print(
        f"Leads: {_count(leads.get('carried'))} carried (identical hash), "
        f"{_count(leads.get('stale'))} stale — vigil assess code-lead list --repo-id {repo_id} "
        "--include-superseded"
    )
    print(
        f"Not carried in this version: {_count(summary.get('variants_stale'))} variant "
        f"receipt(s) and {_count(summary.get('fuzz_stale'))} fuzz decision/campaign row(s) "
        f"of generation {origin}"
    )

    if summary_path is not None:
        label = "" if applied else " (preview)"
        print(f"Summary{label}: {summary_path}")
        not_queued = [
            f"{count:,} {reason}"
            for count, reason in (
                (finding_not_current, OWED_FINDING_NOT_CURRENT),
                (reanalysis_total, OWED_REANALYSIS_REQUIRED),
            )
            if count
        ]
        rebind_note = (
            f"; not queued: {', '.join(not_queued)}" if not_queued else ""
        )
        print(f"Owed queue{label} ({queued_total:,} file(s){rebind_note}): {owed_path}")
    _print_reanalysis(repo_id, origin, reanalysis_total, reanalysis_rows or [])
    print("\nNext:")
    if not applied:
        print(f"  vigil assess code-carry --repo-id {repo_id} --from-generation {origin}")
        return
    if queued_total:
        print(
            "  Dispatch the code-architect for the owed files only: classify them, re-attest the "
            "threat model, and update call-graph.json and attack-hypotheses.json for "
            f"generation {active}"
        )
        if owed_path is not None:
            print(f"  vigil assess code-dispatch queue {owed_path}")
    if finding_not_current:
        print(
            f"  Rebind (cited source unchanged) or re-verify the finding each kept "
            f"finding_not_current file cites; each row names its finding rebind or verify: "
            f"{owed_block.get('full_list') or _list_command(repo_id, origin, 'owed')}"
        )
    print("  vigil assess code-coverage")


def _print_reanalysis(
    repo_id: object, origin: object, total: int, rows: list[dict[str, Any]]
) -> None:
    """The reanalyze each `reanalysis_required` file owes, bounded, with the full read."""
    if not total:
        return
    full_list = (
        f"{_list_command(repo_id, origin, 'owed')} --reason {OWED_REANALYSIS_REQUIRED}"
    )
    print(
        f"Reanalysis ({total:,} file(s) whose current attempt is done but does not count; "
        f"an initial queue item would conflict): list: {full_list}"
    )
    shown = rows[:SUMMARY_SAMPLE_ROWS]
    for row in shown:
        print(f"  {row.get('file_path', '')}: {row.get('next', '')}")
    if total > len(shown):
        print(f"  ... {total - len(shown):,} more not shown: {full_list}")


# What each threat-model carry refusal reason means; keys pinned against the
# backend `code_generation_carry.THREAT_MODEL_CARRY_REFUSAL_REASONS`.
_THREAT_REFUSAL_MEANINGS = {
    "model_not_from_generation": "the model on record is not that generation's",
    "tier_unrecorded": (
        "the earlier generation predates tier stamping, so whether a moved file was "
        "critical then is unknown"
    ),
    "critical_files_moved": "a moved file is critical in either generation",
    "unclassified_files": "a changed, new or renamed file is still unclassified",
}


# What each `index_unrecorded.cause` (`INDEX_UNRECORDED_CAUSES`) means.
_INDEX_UNRECORDED_TEXT = {
    "predates_recording": (
        "the earlier generation predates index and tier recording (missing: {missing})"
    ),
    "index_never_synced": "the earlier generation was replaced without syncing a structural index",
}


def _indexer_text(summary: dict[str, Any]) -> str:
    indexer_changed = summary.get("indexer_changed")
    if indexer_changed is None:
        unrecorded = summary.get("index_unrecorded") or {}
        missing = ", ".join(str(item) for item in unrecorded.get("missing") or []) or "unknown"
        why = _INDEX_UNRECORDED_TEXT.get(
            str(unrecorded.get("cause") or ""),
            "the earlier generation's index identity was not recorded (missing: {missing})",
        ).format(missing=missing)
        return f"unknown ({why}), so nothing carries"
    return "changed, so nothing carries" if indexer_changed else "unchanged"


def _refusal_file_sets(refusal: dict[str, Any]) -> list[str]:
    """Each non-empty file set a threat-model carry refusal names, bounded as the backend sent it."""
    named: list[str] = []
    for key, block in refusal.items():
        if not isinstance(block, dict) or not int(block.get("total") or 0):
            continue
        rows = ", ".join(
            f"{row.get('file_path', '?')} ({row.get('change', '?')})"
            for row in block.get("rows") or [] if isinstance(row, dict)
        )
        omitted = int(block.get("rows_omitted") or 0)
        more = f" and {omitted:,} more" if omitted else ""
        if omitted and block.get("full_list"):
            more += f" (list: {block['full_list']})"
        named.append(f"{key.replace('_', ' ')} {_count(block.get('total'))}: {rows}{more}")
    return named


def _print_threat_model(summary: dict[str, Any]) -> None:
    threat = summary.get("threat_model") or {}
    repo_id = summary.get("repo_id")
    origin = summary.get("from_generation")
    generation = threat.get("generation")
    if threat.get("current"):
        carried = threat.get("carried_from_generation")
        label = f", carried from generation {carried}" if carried is not None else ""
        print(f"Threat model: current (generation {generation}{label})")
        return
    head = (
        f"Threat model: generation {generation} (stale)"
        if generation is not None else "Threat model: none recorded"
    )
    if threat.get("carry_allowed"):
        print(
            f"{head} — every moved file is classified and none is critical, so it may be "
            f"carried: vigil assess code-record threat-model {repo_id} --carried-from {origin}"
        )
        return
    refusal = threat.get("carry_refusal") or {}
    reason = str(refusal.get("reason") or "unknown")
    if reason == "model_not_from_generation":
        recorded = refusal.get("recorded_generation")
        on_record = (
            f"the model on record is generation {recorded}'s" if recorded is not None
            else "no model is on record"
        )
        print(
            f"{head} — not carryable from generation {origin} ({on_record}); record one with "
            "`vigil assess code-record threat-model`"
        )
        return
    meaning = _THREAT_REFUSAL_MEANINGS.get(reason)
    parts = [
        f"{head} — not carryable from generation {origin} ({reason}"
        + (f": {meaning}" if meaning else "") + ")"
    ]
    parts += _refusal_file_sets(refusal)
    parts.append(
        str(refusal.get("next") or "Re-attest via the code-architect and record it with "
            "`vigil assess code-record threat-model`")
    )
    print(". ".join(parts))


def run(args) -> None:
    _refuse_misplaced_options(args)
    cfg = load_config(args.engagement_dir)
    if args.list_set is not None:
        _run_list(cfg, args)
        return
    payload: dict[str, Any] = {"dry_run": bool(args.dry_run)}
    if args.from_generation is not None:
        payload["from_generation"] = args.from_generation
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        summary = _require_object(
            client.post(
                f"code/repos/{args.repo_id}/carry", payload,
                read_timeout=AGGREGATE_READ_TIMEOUT_SECONDS,
            ),
            "carry summary",
        )
        for field in ("repo_id", "from_generation", "to_generation"):
            if not isinstance(summary.get(field), int):
                raise AssessError(
                    f"code-carry: backend summary carries no integer {field}; "
                    + (
                        "the apply may have committed, so read it back with "
                        f"`vigil assess code-carry --repo-id {args.repo_id} --list kept` "
                        "and do not retry automatically"
                        if not args.dry_run else "nothing was carried"
                    )
                )
        owed_rows = _all_owed_rows(client, summary)
    engagement_dir = getattr(cfg, "engagement_dir", "") or ""
    summary_path = owed_path = None
    if engagement_dir:
        summary_path, owed_path = write_refresh_artifacts(engagement_dir, summary, owed_rows)
    else:
        print(
            "WARN code-carry: no engagement directory, so the summary and owed queue were "
            "not written",
            file=sys.stderr,
        )
    if args.as_json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return
    print_summary(
        summary, summary_path=summary_path, owed_path=owed_path,
        queued_total=len(owed_queue_items(owed_rows)),
        reanalysis_rows=[
            row for row in owed_rows if row.get("owed_reason") == OWED_REANALYSIS_REQUIRED
        ],
    )
