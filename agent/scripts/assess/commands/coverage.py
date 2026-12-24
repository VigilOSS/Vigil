"""vigil assess coverage — the coverage ledger.

A READ-ONLY, REPORTING projection: per in-scope host it shows route count,
real_app?, dedicated_lane?, finding verdict, the computed coverage-state, and
the C40 objectives — so an uncovered in-scope host is obvious at a glance. A
host with no route recorded as live or dead reads ``discovery_incomplete`` (not
measured), never ``excluded``; ``--state <state>`` lists the hosts in one state. Hosts are
admitted as the report gate reads scope, so a subdomain of a literal scope host
that the scope oracle (``scope explain``) does not admit is listed and flagged
``exec-refused``, never dropped.

The ledger joins three sources:
  * backend work buffer  → distinct LIVE url_path (route count) +
    API/auth/GraphQL surface signal (``coverage_checks.load_route_stats_by_host``);
  * the backend per-host C40 projection (``coverage-readiness/by-host``), which
    now also carries the per-host finding-VERDICT join;
  * the dispatch list (``dispatches``) → which hosts had a dedicated lane.

A host is "covered" ONLY with a RECORDED OUTCOME, read by the same rule as the
report gate (ADR 0011): a finding whose verification is confirmed, downgraded,
false_positive or blocked, or a tested-clean host verdict
(``vigil assess host-verdict record``) whose probe runs still back it — NOT an
unverified finding and NOT a mere completed dispatch. This command does NOT gate
anything; report readiness does. It only measures and surfaces.
"""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from urllib.parse import quote, urlencode

from assess.lib import coverage_checks as cc
from assess.lib.client import AssessError, AssessmentClient
from assess.lib.config import load_config
from assess.lib.finding_render import warn_untrusted_data
from assess.lib.list_output import ListPage, lookahead_limit, page_from_backend, report_page
from assess.lib.scope import load_scope, scope_entries


_MAX_ATTEMPTS_LIMIT = 5000


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "coverage",
        help=(
            "Coverage ledger (read-only). Default: per-host route count, "
            "real_app, dedicated lane, finding and host verdicts, computed coverage-state. "
            "--by-family: the per application-unit × attack-family GAP grid. "
            "--for-dispatch --host <h>: a paste-ready COVERAGE block for a "
            "dispatch prompt. --attempts: the recorded probe-attempt ledger."
        ),
        description=(
            "Four read-only views over engagement coverage:\n"
            "  (default)        per-host coverage ledger.\n"
            "  --by-family      per application-unit × attack-family grid "
            "(GAP cells have no covering probe).\n"
            "  --for-dispatch   a COVERAGE: block scoped to --host [--path-prefix], "
            "reusing the by-family grid, to paste into a specialist dispatch "
            "instead of a prescriptive technique cage.\n"
            "  --attempts       the recorded probe-attempt ledger (read side of "
            "record-probe), grouped by lens × result_status with finding linkage.\n\n"
            "Scoping vocabulary: on the default/grid views, --host / --path-prefix "
            "select application-units (grid rows). Under --attempts, --surface is a "
            "surface-id and --host is the target-host filter — keep the two straight."
        ),
    )
    p.add_argument(
        "--route-threshold",
        dest="route_threshold",
        type=int,
        default=6,
        help=(
            "Distinct LIVE url_path count at/above which a host counts as a "
            "real_app on routes alone (default: 6). BLUNT heuristic; a small "
            "high-value API/auth/GraphQL surface UNDER the threshold is still "
            "treated as a real_app via OR-inclusion. (default per-host view only.)"
        ),
    )
    p.add_argument(
        "--state",
        dest="state",
        default="",
        choices=cc.COVERAGE_STATES,
        help=(
            "(default per-host view only) List only the hosts in this coverage-state; "
            "the summary still counts every host. discovery_incomplete = no route "
            "recorded as live or dead (not measured); excluded = every recorded path "
            "answered dead, or some live routes under --route-threshold and no "
            "API/auth/GraphQL surface."
        ),
    )
    p.add_argument(
        "--by-family",
        dest="by_family",
        action="store_true",
        help=(
            "Render the per application-unit × attack-family coverage grid from "
            "`coverage-readiness/by-family`: GAP cells (missing_block/missing_warn "
            "or zero covering probes) are marked, covered cells show the verdict + "
            "covering/total probe counts, and finding-linked cells are flagged."
        ),
    )
    p.add_argument(
        "--for-dispatch",
        dest="for_dispatch",
        action="store_true",
        help=(
            "Emit a paste-ready COVERAGE: block for a dispatch prompt, scoped to "
            "--host (required) and optional --path-prefix. Reads the by-family "
            "grid scoped to that host/prefix and lists covered vs OPEN-gap "
            "families so the dispatch hands the specialist a map + open "
            "objective, not a technique cage. A failed grid read exits non-zero."
        ),
    )
    p.add_argument(
        "--attempts",
        dest="attempts",
        action="store_true",
        help=(
            "Read the recorded probe-attempt ledger (the read side of record-probe) "
            "grouped by lens × result_status, each row carrying its finding linkage. "
            "Filters: --finding <slug> / --surface <id> / --host / --attack-family / "
            "--result-status / --lens / --limit / --offset. Use it to dedup against "
            "what a lens/family already tried on a host before dispatching more."
        ),
    )
    p.add_argument(
        "--host",
        dest="host",
        default="",
        help=(
            "Application-unit host to scope --for-dispatch (REQUIRED there) or "
            "--by-family to, or the target-host filter under --attempts. NOTE: for the "
            "grid this is a host, NOT the --surface surface-id."
        ),
    )
    p.add_argument(
        "--path-prefix",
        dest="path_prefix",
        default="",
        help="Optional application-unit path-prefix to further scope --for-dispatch or --by-family.",
    )
    # --attempts filters (a surface-ID here, NOT a host; use --host for host).
    p.add_argument("--finding", dest="finding", default="",
                   help="(--attempts) Filter to attempts linked to this finding slug (e.g. VA-047).")
    p.add_argument("--surface", dest="surface", default="",
                   help="(--attempts) Filter to attempts under this surface id (a surface-ID, not a host).")
    p.add_argument("--attack-family", dest="attack_family", default="",
                   help="(--attempts) Filter to a vuln-class attack_family token (e.g. idor, ssrf, sqli).")
    p.add_argument("--result-status", dest="result_status", default="", metavar="TOKEN",
                   help="(--attempts) Filter to an EXACT result_status token (tested|signal|attempted|blocked|no-signal|error).")
    p.add_argument("--lens", dest="lens", default="",
                   help="(--attempts) Filter to the free-text lens/mindset the probe ran under.")
    p.add_argument("--limit", type=int, default=50, help="(--attempts) Max rows (default 50).")
    p.add_argument("--offset", type=int, default=0, help="(--attempts) Row offset.")
    p.add_argument(
        "--paginate",
        action="store_true",
        help="(--attempts) Fetch every matching attempt page from --offset.",
    )
    p.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit the structured payload as JSON (raw by-family payload under --by-family/--for-dispatch; raw attempts payload under --attempts).",
    )
    p.set_defaults(func=run)


def _empty_per_host_payload() -> dict:
    return {
        "objectives": list(cc.PER_HOST_OBJECTIVES),
        "hosts": [],
        "finding_verdicts": {},
        "host_verdicts": {},
        "engagement_signals": {},
    }


_BY_FAMILY_ROUTE = "coverage-readiness/by-family"


def _fetch_by_family(cfg, *, host: str = "", path_prefix: str = "") -> dict:
    """Read the by-family grid, scoped to ``host``/``path_prefix`` when given.

    A failed or malformed read raises: an empty grid would read as "nothing
    recorded yet" for an engagement whose coverage is simply unknown.
    """
    params = [("host", host)] if host else []
    if path_prefix:
        params.append(("path_prefix", path_prefix))
    endpoint = (
        f"{_BY_FAMILY_ROUTE}?{urlencode(params, quote_via=quote)}" if params else _BY_FAMILY_ROUTE
    )
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        try:
            payload = client.get(endpoint)
        except AssessError as exc:
            raise AssessError(
                f"coverage: backend {endpoint} read failed ({exc}); no grid rendered"
            ) from exc
    units = payload.get("units") if isinstance(payload, dict) else None
    if (
        not isinstance(units, list)
        or any(not isinstance(unit, dict) for unit in units)
        or not isinstance(payload.get("totals"), dict)
    ):
        raise AssessError(
            f"coverage: malformed backend {endpoint} response; no grid rendered"
        )
    return payload


def _execution_refused_advisory(cfg, payload: dict) -> list[str]:
    """Advisory lines naming grid units on hosts the scope oracle does not admit (nothing is dropped).

    Without a readable scope.json the check cannot run; stderr says so and the grid
    still renders.
    """
    try:
        scope_data = load_scope(cfg.engagement_dir)
        refused = cc.execution_refused_units(payload.get("units") or [], scope_data)
        scope_lists_no_hosts = not scope_entries(scope_data)
    except (SystemExit, OSError, ValueError) as exc:
        print(
            f"coverage: execution-scope check skipped ({exc}); units on hosts the scope oracle "
            "does not admit are not named",
            file=sys.stderr,
        )
        return []
    return cc.render_execution_refused_advisory(refused, scope_lists_no_hosts=scope_lists_no_hosts)


def _run_for_dispatch(args: argparse.Namespace, cfg) -> None:
    host = (getattr(args, "host", "") or "").strip()
    if not host:
        print(
            "coverage --for-dispatch: --host <h> is required "
            "(scopes the COVERAGE block to one application-unit host)",
            file=sys.stderr,
        )
        sys.exit(2)
    path_prefix = (getattr(args, "path_prefix", "") or "").strip()
    payload = _fetch_by_family(cfg, host=host, path_prefix=path_prefix)
    # Operator advice, not part of the block a specialist receives: stderr.
    for line in _execution_refused_advisory(cfg, payload):
        print(f"coverage: {line}", file=sys.stderr)
    if getattr(args, "as_json", False):
        # The backend scoped the grid, and its totals, to --host
        # [--path-prefix]; the JSON keeps that scope and those units (the ones
        # the text COVERAGE block renders) with the scoped totals beside them.
        scoped = {
            "scope": {"host": host.lower(), "path_prefix": path_prefix or None},
            "units": payload["units"],
            "totals": payload["totals"],
        }
        print(json.dumps(scoped, indent=2, ensure_ascii=False))
        return
    for line in cc.render_dispatch_coverage_block(
        payload, host=host, path_prefix=path_prefix or None
    ):
        print(line)


def _run_by_family(args: argparse.Namespace, cfg) -> None:
    payload = _fetch_by_family(
        cfg,
        host=(getattr(args, "host", "") or "").strip(),
        path_prefix=(getattr(args, "path_prefix", "") or "").strip(),
    )
    advisory = _execution_refused_advisory(cfg, payload)
    if getattr(args, "as_json", False):
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        for line in advisory:
            print(f"coverage: {line}", file=sys.stderr)
        return
    for line in cc.render_family_ledger_text(payload):
        print(line)
    if advisory:
        print("")
        for line in advisory:
            print(line)


# ── --attempts: the read side of the probe ledger (folded in from list-attempts)
def _attempts_query(
    args: argparse.Namespace,
    *,
    limit_override: int | None = None,
    offset_override: int | None = None,
) -> str:
    params: list[tuple[str, str]] = []
    if getattr(args, "finding", ""):
        params.append(("finding", args.finding))
    if getattr(args, "surface", ""):
        params.append(("surface_id", args.surface))
    if getattr(args, "host", ""):
        params.append(("target_host", args.host))
    if getattr(args, "attack_family", ""):
        params.append(("attack_family", args.attack_family))
    if getattr(args, "result_status", ""):
        params.append(("result_status", args.result_status))
    if getattr(args, "lens", ""):
        params.append(("lens", args.lens))
    limit = args.limit if limit_override is None else limit_override
    offset = args.offset if offset_override is None else offset_override
    params.append(("limit", str(limit)))
    params.append(("offset", str(offset)))
    return "attempts?" + urlencode(params, quote_via=quote)


def _attempt_finding_cell(row: dict) -> str:
    """Render a row's finding linkage as ``slug (severity)`` — or ``-`` if unlinked."""
    slug = str(row.get("finding_slug") or "").strip()
    if not slug:
        return "-"
    severity = str(row.get("finding_severity") or "").strip()
    return f"{slug} ({severity})" if severity else slug


def _render_attempts_table(rows: list[dict]) -> str:
    """Render attempts as a table GROUPED by ``lens × result_status``.

    Rows with no lens group under ``(no-lens)``; each group prints a header line
    then its member rows, so "which mindset produced which verdict" reads at a
    glance. Every row carries its finding linkage (slug + severity).
    """
    if not rows:
        return "(no attempts matched)"

    groups: dict[tuple[str, str], list[dict]] = {}
    for row in rows:
        lens = str(row.get("lens") or "").strip() or "(no-lens)"
        status = str(row.get("result_status") or "").strip() or "(no-status)"
        groups.setdefault((lens, status), []).append(row)

    header = [
        "id", "host", "path", "port", "auth_context", "attack_family",
        "http", "signal", "tool", "agent", "finding", "created_at",
    ]
    out: list[str] = []
    for (lens, status) in sorted(groups):
        members = groups[(lens, status)]
        out.append(f"== lens={lens} | result_status={status} ({len(members)}) ==")
        out.append("\t".join(header))
        for row in members:
            http = row.get("observed_http_status")
            http_str = "-" if http is None else str(http)
            values = [
                str(row.get("id", "")),
                str(row.get("target_host") or ""),
                str(row.get("target_path") or ""),
                str(row.get("target_port") or "-"),
                str(row.get("auth_context") or "-"),
                str(row.get("attack_family") or "-"),
                http_str,
                str(row.get("signal_type") or "-"),
                str(row.get("tool_name") or "-"),
                str(row.get("agent_name") or "-"),
                _attempt_finding_cell(row),
                str(row.get("created_at") or ""),
            ]
            out.append("\t".join(values))
        out.append("")
    return "\n".join(out).rstrip("\n")


def _require_attempts_payload(payload) -> list[dict]:
    malformed = not isinstance(payload, dict)
    rows = payload.get("attempts") if isinstance(payload, dict) else None
    count = payload.get("count") if isinstance(payload, dict) else None
    malformed = malformed or not isinstance(rows, list)
    malformed = malformed or not isinstance(count, int) or isinstance(count, bool)
    malformed = malformed or (isinstance(rows, list) and count != len(rows))
    malformed = malformed or (
        isinstance(rows, list)
        and any(
            not isinstance(row, dict)
            or not isinstance(row.get("id"), int)
            or isinstance(row.get("id"), bool)
            or row["id"] < 1
            or not isinstance(row.get("target_host"), str)
            or not isinstance(row.get("target_path"), str)
            or not isinstance(row.get("result_status"), str)
            for row in rows
        )
    )
    if malformed:
        raise AssessError("coverage --attempts: malformed backend response")
    return rows


def _attempts_continuation(args: argparse.Namespace, *, offset: int) -> str:
    parts = ["vigil", "assess", "coverage", "--attempts"]
    for flag, value in (
        ("--finding", args.finding),
        ("--surface", args.surface),
        ("--host", args.host),
        ("--attack-family", args.attack_family),
        ("--result-status", args.result_status),
        ("--lens", args.lens),
    ):
        if value:
            parts.extend((flag, str(value)))
    parts.extend(("--limit", str(args.limit), "--offset", str(offset)))
    return shlex.join(parts)


def _run_attempts(args: argparse.Namespace, cfg) -> None:
    limit = int(args.limit)
    offset = int(args.offset)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        if getattr(args, "paginate", False):
            rows: list[dict] = []
            next_offset = offset
            while True:
                page_rows = _require_attempts_payload(
                    client.get(
                        _attempts_query(
                            args,
                            limit_override=limit,
                            offset_override=next_offset,
                        )
                    )
                )
                rows.extend(page_rows)
                if len(page_rows) < limit:
                    break
                next_offset += len(page_rows)
        else:
            request_limit, used_lookahead = lookahead_limit(
                limit, maximum=_MAX_ATTEMPTS_LIMIT
            )
            rows = _require_attempts_payload(
                client.get(
                    _attempts_query(
                        args,
                        limit_override=request_limit,
                        offset_override=offset,
                    )
                )
            )

    if getattr(args, "paginate", False):
        exact_total = offset + len(rows) if rows or offset == 0 else None
        page = ListPage(
            rows=rows,
            offset=offset,
            total=exact_total,
            total_at_least=exact_total,
            has_more=False,
        )
    else:
        page = page_from_backend(
            rows,
            limit=limit,
            offset=offset,
            used_lookahead=used_lookahead,
        )
    report_page(
        page,
        noun="probe attempts",
        continuation_command=_attempts_continuation(
            args, offset=page.offset + len(page.rows)
        ),
    )
    rows = page.rows
    if rows:
        warn_untrusted_data()
    if getattr(args, "as_json", False):
        print(json.dumps({"attempts": rows, "count": len(rows)}, indent=2, ensure_ascii=False))
        return
    print(_render_attempts_table(rows))


def _refuse_unscoped_view(args: argparse.Namespace) -> None:
    """Refuse a scope flag the chosen view cannot apply, rather than ignore it.

    --host and --path-prefix scope --by-family and --for-dispatch; --attempts
    takes --host as its target-host filter; the per-host ledger lists every host,
    or the hosts in one ``--state``.
    """
    attempts = getattr(args, "attempts", False)
    scoped_views = getattr(args, "for_dispatch", False) or getattr(args, "by_family", False)
    flags = [
        flag
        for flag, value, applies in (
            ("--host", getattr(args, "host", ""), scoped_views or attempts),
            ("--path-prefix", getattr(args, "path_prefix", ""), scoped_views),
            ("--state", getattr(args, "state", ""), not (scoped_views or attempts)),
        )
        if (value or "").strip() and not applies
    ]
    if flags:
        print(
            f"coverage: {' and '.join(flags)} cannot scope this view. --host and --path-prefix "
            "scope --by-family and --for-dispatch; --attempts takes --host as its target-host "
            "filter; the default per-host ledger lists every host and takes --state alone.",
            file=sys.stderr,
        )
        sys.exit(2)


def run(args: argparse.Namespace) -> None:
    _refuse_unscoped_view(args)
    cfg = load_config(args.engagement_dir)

    # A1 / C4a: the by-family grid and the --for-dispatch COVERAGE block both
    # project the SAME `coverage-readiness/by-family` route; --for-dispatch asks
    # the backend for --host [--path-prefix] only. Both are guarded by getattr
    # so the per-host path (and its tests, which build args without these
    # flags) is untouched.
    if getattr(args, "attempts", False):
        _run_attempts(args, cfg)
        return
    if getattr(args, "for_dispatch", False):
        _run_for_dispatch(args, cfg)
        return
    if getattr(args, "by_family", False):
        _run_by_family(args, cfg)
        return

    scope_data = load_scope(cfg.engagement_dir)

    route_stats: dict[str, dict] = {}
    per_host_payload = _empty_per_host_payload()
    dispatched_hosts: dict[str, list[str]] = {}

    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        try:
            route_stats = cc.load_route_stats_by_host(client)
        except AssessError as exc:
            print(
                f"coverage: backend work-buffer fetch failed ({exc}); "
                "rendering ledger without route stats",
                file=sys.stderr,
            )
        try:
            payload = client.get("coverage-readiness/by-host")
            if isinstance(payload, dict):
                per_host_payload = payload
        except AssessError as exc:
            print(
                f"coverage: backend per-host fetch failed ({exc}); "
                "rendering route/scope-only ledger",
                file=sys.stderr,
            )
        try:
            dispatches = cc.list_every_dispatch(client)
            application_units = client.get("application-units")
            dispatched_hosts = cc.dispatched_hosts_from_rows(
                dispatches,
                application_units if isinstance(application_units, list) else [],
            )
        except AssessError as exc:
            print(
                f"coverage: backend dispatch/application-unit read failed ({exc}); "
                "dedicated_lane is unknown and renders as no lane",
                file=sys.stderr,
            )
            dispatched_hosts = {}

    ledger = cc.build_coverage_ledger(
        scope_data=scope_data,
        route_stats_by_host=route_stats,
        per_host_payload=per_host_payload,
        dispatched_hosts=dispatched_hosts,
        route_threshold=args.route_threshold,
    )
    state = (getattr(args, "state", "") or "").strip()
    if state:
        ledger["state_filter"] = state
        ledger["hosts"] = [row for row in ledger["hosts"] if row["coverage_state"] == state]

    if args.as_json:
        print(json.dumps(ledger, indent=2, ensure_ascii=False))
        return

    for line in cc.render_coverage_ledger_text(ledger):
        print(line)
