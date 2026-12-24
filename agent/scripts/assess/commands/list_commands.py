"""vigil assess list-commands — per-phase catalog of helper-owned assess commands.

The operator and specialists used to scan the full contract table (or the
kali-exec verb menu) just to answer "which command do I run in phase N". This
command is the commands analogue of `list-skills` / `list-references`: a compact,
grouped-by-phase index sourced from `assess.lib.contracts` (the CommandContract
registry via `contracts.all_command_contracts()`), so it never drifts from the
real CLI — a new command with a `phase` tag is picked up automatically. The
`kali` dispatcher renders as ONE catalog row (its 27 tool wrappers are NOT
flattened into the default view — that expansion is what made the surface read
as "too many commands"); `--kali-only` expands it into the per-tool `kali <verb>`
rows via `contracts.kali_verb_contracts()`.

Each row points at `vigil assess contract <verb>` for the FULL schema (author-
supplied fields, helper defaults, allowed fields, examples). This command is
discovery; `contract` is the detail.

Filters:
  --phase <N>   show only commands meaningful in a canonical engagement phase
                (kali_audit.ALLOWED_PHASES; the `consume` short alias for
                `consume-test` is accepted, and a code track phase such as
                `hunt` lists its audit tag's slice, `code-hunt`).
  --goal <g>    show only commands tagged with a cross-cutting intent goal
                (contracts.COMMAND_GOALS); AND-composes with --phase.
  --kali-only   expand the collapsed `kali` row into its per-tool `kali <verb>`
                runtime-tool wrappers.
  --grep <s>    substring filter on command name or summary; matching rows
                print their summary in full.
  --json        emit the structured rows (the downstream contract) instead of
                the grouped human table.

Phase-agnostic utilities (an empty `phase` tuple — recorded/queried in any
phase, e.g. resume-brief, artifact, http) are grouped separately at the bottom
of the default view and omitted from a `--phase` filter.
"""
from __future__ import annotations

import argparse
import json

from assess.lib import catalog_table, contracts
from assess.lib.phases import CODE_PHASES, PHASE_INPUT_ALIASES, code_audit_tag


# `--phase` accepts every canonical phase, the declared input aliases, and the
# code track phases `agent start` stores in a code lane's packet; all resolve to
# the catalogue's audit-tag vocabulary via phases.code_audit_tag.
_PHASE_CHOICES = (*contracts.CATALOG_PHASES, *PHASE_INPUT_ALIASES, *CODE_PHASES)

# `--goal` accepts the canonical cross-cutting goal vocabulary (a command's
# `goals` tags are a subset of this). Sourced from contracts so a new goal is
# auto-covered as a valid filter value.
_GOAL_CHOICES = contracts.COMMAND_GOALS


# The `kali` dispatcher renders as ONE catalog row. Its catalog summary points
# at the two drill-down paths so the tool wrappers stay discoverable without
# inflating the default view. The count is derived from the contract registry
# (KALI_VERBS) so it can never drift. This hint is applied only at the catalog
# render layer — `vigil assess contract kali` keeps its descriptive summary.
_KALI_ROOT_HINT = (
    f"{len(contracts.KALI_VERBS)} Kali tool wrappers — `--kali-only` to list, "
    "`contract kali <tool>` to expand"
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "list-commands",
        help="List helper-owned assess commands grouped by engagement phase",
        description=(
            "Per-phase catalog of `vigil assess` commands, sourced from the "
            "contract registry. Use this to find which command to run in a "
            "phase; each row points at `vigil assess contract <verb>` for the "
            "full schema. Mirrors list-skills / list-references."
        ),
    )
    p.add_argument(
        "--phase",
        dest="phase",
        choices=_PHASE_CHOICES,
        default=None,
        help=(
            "Show only commands meaningful in this phase (canonical "
            "kali_audit.ALLOWED_PHASES vocabulary; `consume` is accepted as the "
            "short alias for `consume-test`, and a code track phase such as "
            "`hunt` lists the commands tagged with its audit tag, `code-hunt`)."
        ),
    )
    p.add_argument(
        "--goal",
        dest="goal",
        choices=_GOAL_CHOICES,
        default=None,
        help=(
            "Show only commands tagged with this cross-cutting intent goal "
            "(contracts.COMMAND_GOALS). AND-composes with --phase."
        ),
    )
    p.add_argument(
        "--kali-only",
        dest="kali_only",
        action="store_true",
        help="Restrict to `kali <verb>` runtime-tool wrappers.",
    )
    p.add_argument(
        "--grep",
        dest="grep",
        default=None,
        help=(
            "Show only commands whose name or summary contains this substring; "
            "matching rows print their summary in full."
        ),
    )
    p.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit JSON rows instead of the default grouped-by-phase table.",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    phase_filter = code_audit_tag(args.phase) if args.phase else None

    rows = _collect_rows(kali_only=args.kali_only)
    if args.grep:
        term = args.grep.lower().strip()
        rows = [r for r in rows if term in f"{r['name']} {r['summary']}".lower()]
    if phase_filter:
        rows = [r for r in rows if phase_filter in r["phases"]]
    if args.goal:
        rows = [r for r in rows if args.goal in r["goals"]]

    if args.as_json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return

    if not rows:
        print("(no commands found)")
        return

    _print_grouped(rows, phase_filter=phase_filter, full=bool(args.grep))


def _row(contract: contracts.CommandContract) -> dict:
    # The collapsed `kali` root row shows the drill-down hint (not the contract's
    # own summary); every other row shows its real summary. `kali` is True for
    # both the collapsed root and the per-verb rows so JSON consumers can key on it.
    is_kali_root = contract.name == "kali"
    return {
        "name": contract.name,
        "summary": _KALI_ROOT_HINT if is_kali_root else contract.summary,
        "phases": list(contract.phase),
        "goals": list(contract.goals),
        "kali": is_kali_root or contract.name.startswith("kali "),
        "contract": f"vigil assess contract {contract.name}",
    }


def _collect_rows(*, kali_only: bool = False) -> list[dict]:
    # Default catalog renders `kali` as ONE dispatcher row; --kali-only expands
    # it into the individual `kali <verb>` tool wrappers. Both sources come from
    # the contract registry so the catalog never drifts from the real CLI.
    source = (
        contracts.kali_verb_contracts()
        if kali_only
        else contracts.all_command_contracts()
    )
    return sorted((_row(contract) for contract in source), key=lambda r: r["name"])


def _print_grouped(rows: list[dict], *, phase_filter: str | None, full: bool = False) -> None:
    by_phase: dict[str, list[dict]] = {}
    agnostic: list[dict] = []
    for row in rows:
        if row["phases"]:
            for phase in row["phases"]:
                by_phase.setdefault(phase, []).append(row)
        else:
            agnostic.append(row)

    if phase_filter:
        phases = [phase_filter]
    else:
        # Canonical CATALOG_PHASES order, only phases that actually have rows.
        phases = [p for p in contracts.CATALOG_PHASES if by_phase.get(p)]

    printed = False
    shown: list[dict] = []
    for phase in phases:
        group = sorted(by_phase.get(phase, []), key=lambda r: r["name"])
        if not group:
            continue
        if printed:
            print()
        print(f"## phase: {phase}")
        _print_table(group, full=full)
        shown.extend(group)
        printed = True

    # Phase-agnostic utilities only in the unfiltered view.
    if not phase_filter and agnostic:
        if printed:
            print()
        print("## phase-agnostic (utilities usable in any phase)")
        _print_table(sorted(agnostic, key=lambda r: r["name"]), full=full)
        shown.extend(agnostic)

    # A row listed under several phases is one command: count each once. Every
    # table caps at the same width, so one width decides what any table cut.
    unique = {row["name"]: row["summary"] for row in shown}
    summaries = list(unique.values())
    if summaries:
        width = catalog_table.column_width(summaries, "SUMMARY", full=full)
        footer = catalog_table.cut_footer(summaries, width, noun="summaries")
        if footer:
            print()
            print(footer)


def _print_table(rows: list[dict], *, full: bool = False) -> None:
    name_w = max(len("COMMAND"), max(len(r["name"]) for r in rows))
    summ_w = catalog_table.column_width([r["summary"] for r in rows], "SUMMARY", full=full)
    header = f"{'COMMAND':<{name_w}}  {'SUMMARY':<{summ_w}}  CONTRACT"
    print(header)
    print("-" * len(header))
    for row in rows:
        summary = catalog_table.fit(row["summary"], summ_w)
        print(f"{row['name']:<{name_w}}  {summary:<{summ_w}}  {row['contract']}")
