"""vigil assess arjun-sweep — gated hidden-parameter discovery, end to end.

Collapses the three-step flow the LLM routinely gets wrong into ONE synchronous,
audited command:

    arjun-select (live + dynamic + template-deduped + param-poor, per method)
      -> kali arjun -i <list>.<M> -m <M>   (one blocking call per method)
      -> ingest-arjun                       (fold discovered params into the buffer)

``--timeout`` (default 300 s) bounds the WHOLE sweep, because the caller blocks on
it as one command: each method's arjun call gets the smaller of
``--stage-timeout`` and the time left, and a method left with no usable time is
reported deferred rather than run past the caller's budget.

The three recurring foot-guns this removes:
  * running the union list under a SINGLE ``-m`` (so POST/JSON/XML body surfaces
    get scanned as GET and their hidden body params are missed) — arjun-sweep
    scans each method-list under its own ``-m``;
  * forgetting ``ingest-arjun`` (so discovered params never reach the work buffer
    and never auto-route to gf:ssrf/lfi/idor/sqli) — arjun-sweep always ingests;
  * a run SIZED TO NOT FINISH (slow rate × ``--stable`` multi-pass × high ``-T``
    × a large/junk list) that is SIGTERM-killed after a couple of targets and
    reports a FALSE 0 — arjun-sweep favours COMPLETION by default (``--stable``
    is opt-in, ``-T`` is short so dead targets fail fast, and ``--max-targets``
    caps each method-list to a size that can actually finish in the budget) and
    flags any run that still times out as INCOMPLETE rather than a negative.

``--passive`` is intentionally NOT offered here (it needs a single ``-u`` host to
harvest, which the ``-i`` batch flow has no place for — run a focused
``vigil assess kali arjun -u <url> --passive`` for that).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from assess.commands import arjun_select, ingest_arjun
from assess.commands.kali_arjun import ensure_arjun_artifact
from assess.commands.kali_sweep import aggregate_exit_code
from assess.lib.client import AssessmentClient
from assess.lib.config import load_config
from assess.lib.kali import (
    add_required_kali_flags,
    count_list_targets,
    incomplete_list_run_warning,
    kali_args_to_kwargs,
    kali_exec,
)
from assess.lib.kali_output import kali_exit_code

# Per-method total target cap. Sized so a sweep at the default config (rate 10,
# no --stable, -T 7) plausibly FINISHES inside --stage-timeout instead of being
# killed mid-list. select_targets orders param-poor (highest-yield) first, so the
# cap keeps the best targets; the rest are deferred and reported, never silently
# dropped. 0 = unlimited (opt out of sizing).
_DEFAULT_MAX_TARGETS = 100

# Per-method arjun call cap, matching the 600 s blocking-call ceiling so a
# single-method sweep fits one blocking call.
_DEFAULT_STAGE_TIMEOUT = 600

# A method arm left with less than this much of the sweep-wide --timeout is
# deferred instead of started: arjun cannot finish a list that fast, and a
# near-zero run would only produce an incomplete artifact. Capped at --timeout
# itself so a deliberately small sweep budget still runs its first method.
_MIN_ARM_SECONDS = 30

# Arjun only accepts these four -m modes (kali_arjun._ARJUN_METHODS). A work-item
# method is a raw HTTP verb, so map body verbs (PUT/PATCH/DELETE) onto arjun's
# body mode (POST) and HEAD onto GET — otherwise `arjun -m PUT` fails outright and
# its empty {} artifact reads as a false negative.
_ARJUN_MODES = frozenset({"GET", "POST", "XML", "JSON"})


def _arjun_mode(method: str) -> str:
    m = (method or "GET").strip().upper() or "GET"
    if m in _ARJUN_MODES:
        return m
    if m == "HEAD":
        return "GET"
    # PUT / PATCH / DELETE and any other body-bearing verb -> arjun's POST mode.
    return "POST"


def _ensure_json_artifact(json_host: Path, *, incomplete: bool) -> None:
    """Ensure a per-method Arjun JSON artifact exists and is marked if partial.

    The per-method paths are pre-created here, so no parent directory is made.
    """
    ensure_arjun_artifact(json_host, incomplete=incomplete)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "arjun-sweep",
        help="Gated hidden-param discovery end to end: select -> per-method arjun -> ingest.",
    )
    add_required_kali_flags(p)
    # Selection gates (mirror arjun-select).
    p.add_argument("--include-unknown", dest="include_unknown", action="store_true",
                   help="Also include rows with NULL/unknown live_status (default: live only). "
                        "Admits historic/Wayback junk that arjun wastes a slow pass on — prefer "
                        "confirming liveness with ingest-httpx first.")
    p.add_argument("--max-per-host", dest="max_per_host", type=int, default=0,
                   help="Cap selected templates per origin (politeness; 0 = unlimited).")
    p.add_argument("--param-poor-only", dest="param_poor_only", action="store_true",
                   help="Emit ONLY rows with <=1 known param (highest hidden-param yield).")
    p.add_argument("--max-targets", dest="max_targets", type=int, default=_DEFAULT_MAX_TARGETS,
                   help=f"Cap targets scanned PER METHOD so the run finishes in --stage-timeout "
                        f"(default {_DEFAULT_MAX_TARGETS}; 0 = unlimited). Deferred targets are reported, "
                        "not dropped — raise it or re-run for the remainder.")
    # Arjun tuning — defaults favour COMPLETION over per-target thoroughness,
    # because a sweep that does not finish reports a false 0.
    p.add_argument("--rate-limit", dest="rate_limit", default="10",
                   help="arjun --rate-limit req/s (default 10; gated lists are still real traffic).")
    p.add_argument("--stable", dest="stable", action="store_true",
                   help="Enable arjun --stable (multi-pass, higher accuracy but MUCH slower). OFF by "
                        "default so the sweep finishes; turn on for a small focused re-run.")
    p.add_argument("-T", "--http-timeout", dest="http_timeout", default="7",
                   help="arjun -T per-request HTTP timeout in seconds (default 7 so a dead/slow "
                        "target fails fast instead of burning the budget).")
    p.add_argument("-w", dest="wordlist", default="",
                   help="arjun -w wordlist (default arjun's full db/large.txt; pass a smaller list to go faster).")
    p.add_argument("-t", dest="threads", default="", help="arjun -t threads.")
    p.add_argument("--stage-timeout", dest="stage_timeout", type=int,
                   default=_DEFAULT_STAGE_TIMEOUT,
                   help=f"Per-method arjun call cap in seconds (default {_DEFAULT_STAGE_TIMEOUT}; "
                        "the sweep as a whole is bounded by --timeout).")
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    cfg = load_config(getattr(args, "engagement_dir", None))
    eng_dir = Path(cfg.engagement_dir)
    eng_key = cfg.engagement_key

    # Read the whole work buffer from the backend; select_targets operates on the
    # row dicts (url/url_path/method/type/status/live_status/*_params columns are
    # all present on a full work-item row).
    client = AssessmentClient(cfg.base_url, cfg.engagement_key)
    try:
        rows = client.get_all_pages("work-items")
    finally:
        client.close()
    drop_stats: dict = {}
    targets = arjun_select.select_targets(
        rows,
        include_unknown=bool(args.include_unknown),
        max_per_host=int(args.max_per_host),
        param_poor_only=bool(args.param_poor_only),
        stats=drop_stats,
    )
    notice = arjun_select.unknown_method_notice(drop_stats)
    if notice:
        print(f"arjun-sweep: {notice}", file=sys.stderr)
    if not targets:
        msg = "arjun-sweep: 0 targets after gating."
        if rows and not args.include_unknown:
            msg += (
                " work_items may have no live_status — run `vigil assess ingest httpx` "
                "to populate liveness, or pass --include-unknown."
            )
        print(msg, file=sys.stderr)
        print(json.dumps({"verb": "arjun-sweep", "selected": 0, "drops": drop_stats}, indent=2))
        return

    if args.include_unknown:
        print(
            f"arjun-sweep: --include-unknown admitted unconfirmed-live targets ({len(targets)} "
            "total). Historic/Wayback rows (dead .nsf/.do, 301s, PDFs) make arjun burn a slow "
            "pass for nothing — confirm liveness with `vigil assess ingest httpx` and drop "
            "--include-unknown for a trustworthy run.",
            file=sys.stderr,
        )

    # Group by arjun MODE (not the raw HTTP verb): PUT/PATCH/DELETE collapse onto
    # POST, HEAD onto GET, so every run uses a -m arjun actually accepts. Dedupe
    # URLs within a mode (a route exposed as both POST and PUT would otherwise
    # appear twice in the POST list).
    by_method: dict[str, list[str]] = {}
    _seen: dict[str, set[str]] = {}
    for method, url in targets:
        mode = _arjun_mode(method)
        if url in _seen.setdefault(mode, set()):
            continue
        _seen[mode].add(url)
        by_method.setdefault(mode, []).append(url)

    out_dir = eng_dir / "scans" / "arjun-sweep"
    out_dir.mkdir(parents=True, exist_ok=True)

    max_targets = int(args.max_targets)
    stage_timeout = int(args.stage_timeout)
    # Resolved once: the audit attribution and the caller-ceiling check run per
    # CLI invocation, and the ceiling-checked --timeout is the sweep budget.
    audit_kw = kali_args_to_kwargs(args)
    sweep_budget = int(audit_kw["timeout"])
    min_arm = min(_MIN_ARM_SECONDS, sweep_budget)
    started = time.monotonic()
    per_method: list[dict] = []
    for method, urls in sorted(by_method.items()):
        remaining = int(sweep_budget - (time.monotonic() - started))
        if remaining < min_arm:
            print(
                f"arjun-sweep: deferring {method} ({len(urls)} route(s)): only "
                f"{max(remaining, 0)}s of the sweep-wide --timeout {sweep_budget}s is left. "
                "Its hidden params are a HOLE, not a clean 0 — re-run arjun-sweep for it.",
                file=sys.stderr,
            )
            per_method.append({
                "method": method,
                "routes": len(urls),
                "deferred": len(urls),
                "status": "deferred",
                "incomplete": True,
                "run_id": None,
                "resolved_argv": [],
                "json": None,
            })
            continue
        arm_timeout = min(stage_timeout, remaining)
        if arm_timeout < stage_timeout:
            print(
                f"arjun-sweep: {method} gets {arm_timeout}s, not its {stage_timeout}s "
                f"--stage-timeout: that is what is left of the sweep-wide --timeout "
                f"{sweep_budget}s.",
                file=sys.stderr,
            )
        deferred = 0
        if max_targets > 0 and len(urls) > max_targets:
            deferred = len(urls) - max_targets
            print(
                f"arjun-sweep: {method} list has {len(urls)} targets; scanning the first "
                f"{max_targets} (param-poor first) to finish in --stage-timeout, deferring "
                f"{deferred}. Raise --max-targets or re-run for the rest.",
                file=sys.stderr,
            )
            urls = urls[:max_targets]

        list_host = out_dir / f"{method}.txt"
        list_host.write_text("\n".join(urls) + "\n", encoding="utf-8")
        list_container = f"/engagements/{eng_key}/scans/arjun-sweep/{method}.txt"
        json_host = out_dir / f"{method}.json"
        json_container = f"/engagements/{eng_key}/scans/arjun-sweep/{method}.json"

        cmd = ["arjun", "-i", list_container, "-m", method, "-oJ", json_container]
        if args.wordlist:
            cmd.extend(["-w", args.wordlist])
        if args.stable:
            cmd.append("--stable")
        if args.rate_limit:
            cmd.extend(["--rate-limit", str(args.rate_limit)])
        if args.http_timeout:
            cmd.extend(["-T", str(args.http_timeout)])
        if args.threads:
            cmd.extend(["-t", str(args.threads)])

        kw = dict(audit_kw)
        kw["intent"] = f"arjun-sweep: hidden {method} param discovery on {len(urls)} gated routes"
        kw["timeout"] = arm_timeout
        print(f"arjun-sweep: scanning {len(urls)} {method} route(s)...", file=sys.stderr)
        result = kali_exec(cmd, tool_name="arjun", **kw)

        # Incomplete-run guard: a method run that times out scanned only part of
        # its list, so its params are NOT a negative. Flag it loudly and mark the
        # per-method record incomplete so the summary never reads as "swept GET+POST".
        note = incomplete_list_run_warning(
            tool=f"arjun ({method})",
            total_targets=count_list_targets(list_host),
            timed_out=getattr(result, "timed_out", False),
            return_code=getattr(result, "return_code", None),
            stdout_preview=getattr(result, "stdout_preview", "") or "",
            stderr_preview=getattr(result, "stderr_preview", "") or "",
        )
        if note:
            print(f"WARN {note}", file=sys.stderr)

        # arjun writes no -oJ file on 0 findings; guarantee one so ingest always
        # has a file to read (mirrors kali_arjun._ensure_json_artifact). When this
        # method run was incomplete, write the sentinel (not a bare {}) so ingest
        # never reads the empty artifact as a clean negative.
        _ensure_json_artifact(json_host, incomplete=bool(note))

        ingest_arjun.run(SimpleNamespace(
            json_file=str(json_host),
            source="arjun",
            default_method=method,
            engagement_dir=str(eng_dir),
        ))
        per_method.append({
            "method": method,
            "routes": len(urls),
            "deferred": deferred,
            "status": getattr(result, "status", "unknown"),
            "incomplete": bool(note),
            "run_id": getattr(result, "run_id", None),
            # Surface the actual argv that ran (post header/IP-pin injection) so
            # the composed sweep is as transparent as a single typed verb.
            "resolved_argv": list(getattr(result, "resolved_argv", []) or []),
            "json": str(json_host),
        })

    any_incomplete = any(r["incomplete"] for r in per_method)
    deferred_methods = [r["method"] for r in per_method if r["status"] == "deferred"]
    # Same worst-arm rule the value sweep uses (one shared implementation): a
    # per-method arm whose terminal status means "no usable output" is a hole,
    # not a negative, and a sweep where EVERY method arm died must not exit 0 —
    # that is the false green this verb is most exposed to, because it is the
    # one an operator leaves running unattended.
    exit_code = aggregate_exit_code(
        r["status"] for r in per_method if r["status"] != "deferred"
    )
    failed = [r for r in per_method if kali_exit_code(r["status"])]
    print(json.dumps({
        "verb": "arjun-sweep",
        "selected": len(targets),
        "by_method": {m: len(u) for m, u in sorted(by_method.items())},
        "runs": per_method,
        "incomplete": any_incomplete,
        "failed_methods": [r["method"] for r in failed],
        "deferred_methods": deferred_methods,
        "drops": drop_stats,
    }, ensure_ascii=False, indent=2))
    if failed:
        breakdown = ", ".join(f"{r['method']}={r['status']}" for r in failed)
        print(
            f"arjun-sweep: {len(failed)}/{len(per_method)} method arm(s) produced no "
            f"usable output ({breakdown}); their hidden-param results are a HOLE, not a "
            "clean 0."
            + (
                f" Every arm died — exiting {exit_code}."
                if exit_code
                else " The remaining arm(s) completed, so the exit code stays 0."
            ),
            file=sys.stderr,
        )
    if exit_code:
        sys.exit(exit_code)
