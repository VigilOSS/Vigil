"""vigil assess code-dispatch — analysis queue dispatch engine for the code analysis pipeline."""
from __future__ import annotations

import argparse
from fnmatch import fnmatch
import hashlib
import json
import re
import shlex
import signal
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import urlencode

if TYPE_CHECKING:
    import psutil

from assess.lib.code_audit import write_json_snapshot
from assess.lib.client import (
    DEFAULT_READ_TIMEOUT_SECONDS,
    AssessError,
    AssessmentClient,
    AssessTransportError,
)
from assess.lib.config import load_config, resolve_input_path
from assess.lib.skip_reasons import CODE_SKIP_REASONS
from assess.lib.code_snapshot import MAX_JSON_ARTIFACT_BYTES, read_bounded_regular_file
from assess.lib.code_structural_identity import parse_code_file_page
from assess.lib.vocabulary import vocabulary_key

_CODE_FILE_LOOKUP_PAGE_SIZE = 10000
_MAX_QUEUE_IDS_FILE_BYTES = 64 * 1024
_MAX_QUEUE_LOOKUP_MATCHES = 10000
_MAX_QUEUE_NORMALIZED_ITEMS = 10000
_MAX_QUEUE_INPUT_BYTES = MAX_JSON_ARTIFACT_BYTES
_QUEUE_SUBMISSION_BATCH_SIZE = 200
_MAX_QUEUE_REPORTED_OUTCOMES = 200
# Submitting a queue batch is not one insert per row: the backend merges each
# item's triggers, synchronizes its file's priority and revalidates the
# canonical attempt. A full batch therefore cannot be held to the 10s default
# response budget; the per-row allowance matches bulk artifact registration.
_QUEUE_SUBMISSION_SECONDS_PER_ITEM = 0.2
# The analysis-queue listing's own server-side default page, used for the
# one-page diagnostic read that explains an empty claim.
_QUEUE_LISTING_PAGE_SIZE = 200
# The listing's server-side maximum, used when specific row IDs have to be
# located; bounded pages keep an id lookup from walking an unbounded queue.
_QUEUE_LOOKUP_PAGE_SIZE = 1000
_MAX_QUEUE_LOOKUP_PAGES = 50
_MAX_REPORTED_UNCLAIMED_IDS = 100
_PROCESS_DESCRIPTOR_PATH = re.compile(r"/(?:dev|proc/self)/fd/[0-9]+")
_DONE_DISPOSITIONS = ("clean", "finding", "suspicious", "skipped")
# A lease that ends without a review verdict closes with its own verb, not
# `done`: (verb, what it records, its trailing arguments).
_LEASE_CLOSING_VERBS = {
    "needs-context": (
        "needs-context", "A review that needs more context", "[expansion-json-file]",
    ),
    "error": ("error", "An analysis that failed", "[notes]"),
}

# Mirrors the backend's QueueAdoptLeaseRequest default and QueueResetStaleRequest
# bounds so one window definition drives both recovery verbs. Pinned by
# orchestrator/backend/tests/test_code_lease_adoption.py.
_DEFAULT_ADOPTION_STALE_MINUTES = 10
_MIN_ADOPTION_STALE_MINUTES = 1
_MAX_ADOPTION_STALE_MINUTES = 1440

_PATH_SCOPE_HELP = (
    "--path-prefix PATH keeps rows whose repository-relative path is PATH or "
    "lies under it, matched by whole segments and case-sensitively "
    "(src/auth never matches src/auth_extra). --path-glob GLOB matches the "
    "path with the case-sensitive fnmatch dialect `queue` uses. Both repeat: "
    "values of one flag are alternatives, and every other filter must also "
    "match.\n"
)


# Rows `list-triggers` prints by default. A larger selection prints this page
# and says on stderr how many rows it left out and the command for the rest, so
# a lane never floods its context with hundreds of rows by accident.
TRIGGER_PRINT_PAGE = 200

_ACTION_HELP: dict[str, str] = {
    "stats": (
        "Usage: vigil assess code-dispatch stats [--repo-id ID]\n\n"
        "Print current and historical analysis-queue counts.\n"
        "--repo-id ID counts only that published repository's rows; an id that "
        "names no published repository is refused. `vigil assess code-coverage` "
        "prints every repository's admitted, finished and reviewed files.\n"
    ),
    "list": (
        "Usage: vigil assess code-dispatch list [--status STATUS] [--agent-id ID] [--repo-id ID] "
        "[--classification TIER] [--batch-theme THEME] [--queue-mode MODE] "
        "[--stale-minutes N] [--path-prefix PATH]... [--path-glob GLOB]... "
        "[--limit N] [--offset N] [--show-tokens] [--json|--ids-only]\n\n"
        "Page the current-generation analysis queue without claiming anything.\n"
        "Rows are ordered exactly as fetch claims them (priority desc, id asc).\n"
        "Every row carries AGE (seconds since the lease last proved life) and "
        "RCPT (receipts already recorded against it).\n"
        "--show-tokens adds each row's lease_token to the table. That token is "
        "the capability that spends the lease, so this is how a lane that lost "
        "it — compaction, a client restart, a subagent that did not persist it "
        "— reads it back and resumes heartbeat/record/done on the same attempt "
        "instead of discarding the work. `--json` carries it unconditionally (with "
        "--json, --show-tokens adds nothing and is ignored), "
        "and `progress <item-id>` prints it for one row.\n"
        "--stale-minutes N narrows the page to processing rows whose lease has "
        "not proved life inside that window — the same abandonment measure "
        "`reset-stale N` and `adopt-lease --stale-minutes N` apply, though both "
        "additionally refuse a row that is not the canonical latest attempt.\n"
        "--json and --ids-only both emit a payload `fetch --ids-file` accepts, so "
        "explicit IDs stay recoverable after the queue-submission output scrolls.\n"
        "--json emits a page object with items, item_ids and pagination metadata; "
        "fetch emits a claim array. Diagnostics go to stderr.\n"
        f"{_PATH_SCOPE_HELP}"
    ),
    "adopt-lease": (
        "Usage: vigil assess code-dispatch adopt-lease <item-id> <agent-id> "
        "--from-agent NAME --from-lease TOKEN --reason TEXT [--stale-minutes N]\n\n"
        "Move one abandoned processing lease to a replacement agent, keeping "
        "every accumulated row value and every receipt the dead lease wrote.\n"
        "--from-agent/--from-lease are the exact identity `list` showed; the "
        "swap only lands on that lease.\n"
        f"--stale-minutes (default {_DEFAULT_ADOPTION_STALE_MINUTES}) is the "
        "window inside which the lease counts as LIVE; a live lease is "
        "refused, never adopted.\n"
        "Use reset-stale instead when the abandoned attempt recorded nothing "
        "worth keeping — it clears ownership and supersedes its receipts.\n"
    ),
    "progress": (
        "Usage: vigil assess code-dispatch progress <item-id> [--json]\n\n"
        "Read back what one queue attempt already carries: recorded receipts, "
        "the CWE families they cover, the full family set closeout enforces, "
        "the families it still needs, the lease identity chain, and the current "
        "coverage-integrity projection.\n"
        "This is the pre-closeout read: it answers both \"which families does "
        "`done` require for this file\" and \"what is my lease token\" without "
        "a refused write.\n"
    ),
    "fetch": (
        "Usage: vigil assess code-dispatch fetch <limit> <agent-id> "
        "[--repo-id ID] [--classification TIER] [--batch-theme THEME] "
        "[--queue-mode MODE] [--ids-file PATH] [--path-prefix PATH]... "
        "[--path-glob GLOB]...\n\n"
        "Atomically claim matching current queue items for one analysis worker.\n"
        "<agent-id> is the dispatch agent_id the worker runs under, never the "
        "role name; heartbeat, results and closeouts repeat it.\n"
        "Every filter, including the path scope, is applied inside the claim, "
        "so no row outside it is leased.\n"
        f"{_PATH_SCOPE_HELP}"
    ),
    "heartbeat": (
        "Usage: vigil assess code-dispatch heartbeat "
        "<item-id> <agent-id> <lease-token> [--keepalive [--every SECONDS] "
        "[--owner-pid PID] [--max-lifetime SECONDS]]\n"
        "       vigil assess code-dispatch heartbeat --keepalive --claims-file PATH "
        "[--every SECONDS] [--owner-pid PID] [--max-lifetime SECONDS]\n\n"
        "Renew the exact active lease for one claimed queue item.\n"
        "--keepalive renews it every --every seconds (default 240, 30-599) until the "
        "backend refuses the lease: exit 0 when the item closed under this lease, 1 when "
        "the lease was reset, adopted or reclaimed, on any other refusal, or after 3 "
        "consecutive transport/5xx failures. The lease is the only stop condition; "
        "never share a stop file. SIGINT or SIGTERM stops it (exit 130/143) and leaves "
        "the lease held.\n"
        "--keepalive --claims-file PATH renews every lease in a `code-dispatch fetch` "
        "output (or its audit snapshot) from one background process per lane. Each "
        "lease stops on its own answer; the process runs while any lease is live and "
        "exits 0 only when every item closed under its lease.\n"
        "A keepalive also ends with its owner (exit 1, leases left to go stale for "
        "reset-stale or adopt-lease): when the --owner-pid process exits (pass $PPID "
        "from the lane's shell; without it the owner is derived from the process tree "
        "when it can be), when the dispatch named by the lease's agent-id is no longer "
        "in-progress, or after --max-lifetime seconds (default 14400, 60-86400). It "
        "names what it watches on start.\n"
    ),
    "done": (
        "Usage: vigil assess code-dispatch done <item-id> <agent-id> "
        "<lease-token> <disposition> <cwe-coverage> [notes] "
        "[--dry-run] [--skip-reason <reason>]\n\n"
        f"Valid dispositions: {', '.join(_DONE_DISPOSITIONS)}.\n"
        "<cwe-coverage> is a JSON file path, inline JSON, or - to read stdin, holding "
        "an array such as [{\"family\":\"ssrf\",\"effort\":80}] (a "
        "{\"cwe_coverage\": [...]} wrapper is unwrapped). Give one entry per family you "
        "reviewed; on a critical or high file each applicable family it leaves out is "
        "recorded at effort 0 (a coverage gap the coverage harness reports). Read the "
        "applicable set with `code-dispatch progress <item-id>` (or the claim's "
        "`applicable_vuln_classes`) before closing, never from the queue item's own "
        "`slot_types`.\n"
        "<notes> is a trailing positional and is REQUIRED when "
        "disposition=clean; it is optional for every other disposition.\n"
        f"--skip-reason is required when disposition=skipped, one of: "
        f"{', '.join(CODE_SKIP_REASONS)}.\n"
        "--dry-run renders the exact payload and has the backend run every check "
        "the close runs (lease, receipts, evidence, coverage) without writing "
        "anything.\n"
    ),
    "error": (
        "Usage: vigil assess code-dispatch error "
        "<item-id> <agent-id> <lease-token> [notes]\n\n"
        "Close the exact active lease as an analysis error.\n"
    ),
    "needs-context": (
        "Usage: vigil assess code-dispatch needs-context "
        "<item-id> <agent-id> <lease-token> [expansion-json-file]\n\n"
        "Close the exact active lease while recording the missing context.\n"
    ),
    "release": (
        "Usage: vigil assess code-dispatch release <item-id> <agent-id> "
        "<lease-token> --reason TEXT\n\n"
        "Hand one leased row back to unleased `pending` without recording a "
        "verdict for the file.\n"
        "This is the verb for a lane that is holding work it cannot review — "
        "another lane owns the file, the lane is being retired, the scope "
        "changed. `clean` and `skipped` would both be false, and "
        "`needs-context` claims the reviewer looked and needed more.\n"
        "The reason is appended to the row's analysis notes and the attempt's "
        "receipts are superseded, exactly as `reset-stale` does — so release "
        "only after `progress` shows nothing worth keeping, or use "
        "`adopt-lease` to move the work to its new owner instead.\n"
    ),
    "reset-stale": (
        "Usage: vigil assess code-dispatch reset-stale <minutes> "
        "[--repo-id ID] [--batch-theme THEME] [--queue-mode MODE] "
        "[--path-prefix PATH]... [--path-glob GLOB]...\n\n"
        "Return processing leases older than the threshold to pending.\n"
        "Every filter is the one `list --stale-minutes N` previews with, so a "
        "lane reaps its own window instead of every lane's. With no filter "
        "this is the engagement-wide sweep it has always been.\n"
        f"{_PATH_SCOPE_HELP}"
    ),
    "retry-error": (
        "Usage: vigil assess code-dispatch retry-error <id1,id2,...> [reason]\n\n"
        "Create current retry attempts for errored queue items.\n"
    ),
    "retry-needs-context": (
        "Usage: vigil assess code-dispatch retry-needs-context "
        "<id1,id2,...> <reason>\n\n"
        "Create current retry attempts after supplying the missing context.\n"
    ),
    "queue": (
        "Usage: vigil assess code-dispatch queue <queue-items-json-file>\n\n"
        "Submit canonical initial analysis items.\n"
    ),
    "reanalyze": (
        "Usage: vigil assess code-dispatch reanalyze "
        "<queue-items-json-file> <reason>\n\n"
        "Create new current attempts that supersede prior analysis attempts.\n"
    ),
    "requeue-triggers": (
        "Usage: vigil assess code-dispatch requeue-triggers <triggers-json-file>\n\n"
        "Turn cross-file and depth_floor triggers into linked current analysis attempts.\n"
        "A depth_floor trigger whose family cannot occur in its file settles without a "
        "re-review: resolve-triggers <file> not_applicable \"<why>\" while it is pending. "
        "Requeued, it is queued; stderr names the `withdraw` of the inserted attempts "
        "that returns it to pending.\n"
    ),
    "withdraw": (
        "Usage: vigil assess code-dispatch withdraw <id1,id2,...> --reason TEXT\n"
        "       vigil assess code-dispatch withdraw --ids-file PATH --reason TEXT\n\n"
        "Take back pending directed attempts `requeue-triggers` inserted that no "
        "lease has ever claimed, when the attempt before is a current successful "
        "review. Each withdrawn row is removed, the file's earlier review is its "
        "current verdict again, and the triggers the row carried are pending again "
        "with the reason, so `resolve-triggers` can settle them. A claimed (even if "
        "released), completed, initial, reanalysis or metadata-refresh row, or an "
        "owed attempt trigger context was merged into, is refused with the reason; "
        "the rest still withdraw, and any refusal exits 1.\n"
    ),
    "list-triggers": (
        "Usage: vigil assess code-dispatch list-triggers [status] "
        "[--origin depth_floor|cross_file] [--vuln-class FAMILY]... "
        "[--path-prefix PATH]... [--repo-id N] [--summary] [--limit N] [--offset N] "
        "[--all] [--include-superseded]\n\n"
        "List triggers, defaulting to pending; `all` lists every status, and a status no "
        "trigger carries is refused with the statuses the backend writes. stdout is the JSON row array that "
        "requeue-triggers and resolve-triggers take unchanged, at most "
        f"{TRIGGER_PRINT_PAGE} rows unless --limit or --all says otherwise (--offset "
        "starts later in the selection); --summary prints only counts by origin x "
        "vuln_class x status and the distinct target files. stderr always counts the "
        "selected rows by origin, and names the rows not printed with the command for "
        "the next page. --include-superseded also lists the history a reopened review "
        "or a context-tag change superseded.\n"
        "--vuln-class and --path-prefix repeat (values of one flag are alternatives); "
        "--path-prefix matches the target file path by whole segments, case-sensitively, "
        "as `list --path-prefix` does. --repo-id filters on the backend.\n"
    ),
    "resolve-triggers": (
        "Usage: vigil assess code-dispatch resolve-triggers <triggers-json-file> "
        "<external_context_unavailable|source_equivalent_analyzed|not_applicable|reviewed_at_sufficient_depth> "
        "<note>\n"
        "       vigil assess code-dispatch resolve-triggers --amend "
        "<triggers-json-file> <note>\n\n"
        "Resolve triggers that cannot or should not produce another queue attempt.\n"
        "reviewed_at_sufficient_depth settles only a depth_floor trigger: the file was "
        "read at depth and its recorded effort understates it (the note says how).\n"
        "--amend appends a dated correction to closed triggers' resolution notes, "
        "addressed by trigger_id; the status and the original note are kept.\n"
    ),
}


def maybe_print_action_help(tokens: list[str]) -> None:
    """Render action help before argparse.REMAINDER consumes help flags as data."""
    if len(tokens) >= 2 and any(token in {"-h", "--help"} for token in tokens[1:]):
        help_text = _ACTION_HELP.get(tokens[0])
        if help_text:
            print(help_text)
            raise SystemExit(0)


def register(subparsers) -> None:
    p = subparsers.add_parser("code-dispatch", help="Code analysis queue dispatch engine")
    p.add_argument(
        "action",
        choices=tuple(_ACTION_HELP),
        help="stats|list|progress|fetch|heartbeat|done|error|needs-context|release|adopt-lease|reset-stale|retry-error|retry-needs-context|queue|reanalyze|requeue-triggers|withdraw|list-triggers|resolve-triggers",
    )
    p.add_argument("extra", nargs=argparse.REMAINDER, help="Action-specific arguments")
    p.set_defaults(func=run)


def run(args) -> None:
    action = args.action
    extra = args.extra or []

    if action not in _ACTION_HELP:
        print(f"Unknown action: {action}", file=sys.stderr)
        print(f"Actions: {', '.join(_ACTION_HELP)}", file=sys.stderr)
        raise SystemExit(1)

    cfg = load_config(args.engagement_dir)

    if action == "stats":
        _stats(cfg, _parse_stats_options(extra).get("repo_id"))
    elif action == "list":
        filters, output = _parse_list_filters(extra)
        _list(cfg, filters, output)
    elif action == "progress":
        if len(extra) < 1:
            print("Usage: code-dispatch progress <item-id> [--json]", file=sys.stderr)
            sys.exit(1)
        flags = [token for token in extra[1:] if token != "--json"]
        if flags:
            print(
                f"ERROR: unknown code-dispatch progress option: {flags[0]}",
                file=sys.stderr,
            )
            sys.exit(1)
        _progress(cfg, extra[0], as_json="--json" in extra[1:])
    elif action == "adopt-lease":
        if len(extra) < 2:
            print(
                "Usage: code-dispatch adopt-lease <item-id> <agent-id> "
                "--from-agent NAME --from-lease TOKEN --reason TEXT "
                "[--stale-minutes N]",
                file=sys.stderr,
            )
            sys.exit(1)
        _adopt_lease(cfg, extra[0], extra[1], _parse_adopt_lease_options(extra[2:]))
    elif action == "fetch":
        if len(extra) < 2:
            print(
                "Usage: code-dispatch fetch <limit> <agent-id> "
                "[--repo-id ID] [--classification TIER] [--batch-theme THEME] "
                "[--queue-mode MODE] [--ids-file PATH] [--path-prefix PATH]... "
                "[--path-glob GLOB]...",
                file=sys.stderr,
            )
            sys.exit(1)
        _fetch(cfg, int(extra[0]), extra[1], _parse_fetch_filters(extra[2:]))
    elif action == "done":
        if len(extra) < 5:
            print(
                "Usage: code-dispatch done <item-id> <agent-id> <lease-token> <disposition> <cwe-coverage> [notes] [--dry-run] [--skip-reason <reason>]\n"
                f"Valid dispositions: {', '.join(_DONE_DISPOSITIONS)}\n"
                "<cwe-coverage> is a JSON file path, inline JSON, or - (stdin) holding an "
                "array like [{\"family\":\"ssrf\",\"effort\":80}]\n"
                "<notes> is required when disposition=clean\n"
                f"--skip-reason is required when disposition=skipped, one of: "
                f"{', '.join(CODE_SKIP_REASONS)}",
                file=sys.stderr,
            )
            sys.exit(1)
        notes_parts: list[str] = []
        dry_run = False
        dry_run_seen = False
        skip_reason = ""
        skip_reason_seen = False
        tokens = list(extra[5:])
        idx = 0
        while idx < len(tokens):
            token = tokens[idx]
            if token == "--dry-run":
                if dry_run_seen:
                    print("ERROR: --dry-run was specified more than once", file=sys.stderr)
                    sys.exit(1)
                dry_run_seen = True
                dry_run = True
                idx += 1
            elif token == "--skip-reason":
                if skip_reason_seen:
                    print("ERROR: --skip-reason was specified more than once", file=sys.stderr)
                    sys.exit(1)
                if (
                    idx + 1 >= len(tokens)
                    or not tokens[idx + 1].strip()
                    or tokens[idx + 1].startswith("-")
                ):
                    print("ERROR: --skip-reason requires a value", file=sys.stderr)
                    sys.exit(1)
                skip_reason_seen = True
                skip_reason = tokens[idx + 1]
                idx += 2
            elif token.startswith("-"):
                print(f"ERROR: unknown code-dispatch done option: {token}", file=sys.stderr)
                sys.exit(1)
            else:
                notes_parts.append(token)
                idx += 1
        notes = " ".join(notes_parts)
        _done(
            cfg, extra[0], extra[1], extra[2], extra[3], extra[4], notes,
            dry_run=dry_run, skip_reason=skip_reason,
        )
    elif action == "heartbeat":
        usage = (
            "Usage: code-dispatch heartbeat <item-id> <agent-id> <lease-token> "
            "[--keepalive [--every SECONDS] [--owner-pid PID] [--max-lifetime SECONDS]]\n"
            "       code-dispatch heartbeat --keepalive --claims-file PATH [--every SECONDS] "
            "[--owner-pid PID] [--max-lifetime SECONDS]"
        )
        if "--claims-file" in extra:
            index = extra.index("--claims-file")
            if index + 1 >= len(extra) or "--claims-file" in extra[index + 1:]:
                print(f"ERROR: --claims-file takes one fetch JSON path\n{usage}", file=sys.stderr)
                sys.exit(1)
            claims_path = extra[index + 1]
            options = [*extra[:index], *extra[index + 2:]]
            if options and not options[0].startswith("--"):
                print(
                    "ERROR: --claims-file names the leases itself; drop the "
                    f"<item-id> <agent-id> <lease-token> positionals\n{usage}",
                    file=sys.stderr,
                )
                sys.exit(1)
            keepalive = _parse_keepalive_options(options)
            if keepalive is None:
                print(
                    "ERROR: --claims-file only applies with --keepalive; renew one lease "
                    f"once with the positional form\n{usage}",
                    file=sys.stderr,
                )
                sys.exit(1)
            _keepalive(
                cfg, _claim_leases(resolve_input_path(claims_path, cfg.engagement_dir)),
                keepalive,
            )
            return
        if len(extra) < 3:
            print(usage, file=sys.stderr)
            sys.exit(1)
        keepalive = _parse_keepalive_options(extra[3:])
        if keepalive is None:
            _heartbeat(cfg, extra[0], extra[1], extra[2])
        else:
            _keepalive(
                cfg, [(_validate_single_id(extra[0]), extra[1], extra[2])], keepalive
            )
    elif action == "error":
        if len(extra) < 3:
            print("Usage: code-dispatch error <item-id> <agent-id> <lease-token> [notes]", file=sys.stderr)
            sys.exit(1)
        _error(cfg, extra[0], extra[1], extra[2], " ".join(extra[3:]))
    elif action == "needs-context":
        if len(extra) < 3:
            print("Usage: code-dispatch needs-context <item-id> <agent-id> <lease-token> [expansion-json-file]", file=sys.stderr)
            sys.exit(1)
        expansion_file = extra[3] if len(extra) > 3 else None
        _needs_context(cfg, extra[0], extra[1], extra[2], expansion_file)
    elif action == "release":
        if len(extra) < 3:
            print(
                "Usage: code-dispatch release <item-id> <agent-id> "
                "<lease-token> --reason TEXT",
                file=sys.stderr,
            )
            sys.exit(1)
        release_options = _parse_release_options(extra[3:])
        _release(
            cfg, extra[0], extra[1], extra[2], str(release_options["reason"])
        )
    elif action == "reset-stale":
        if not extra:
            print(
                "Usage: code-dispatch reset-stale <minutes> [--repo-id ID] "
                "[--batch-theme THEME] [--queue-mode MODE] "
                "[--path-prefix PATH]... [--path-glob GLOB]...",
                file=sys.stderr,
            )
            sys.exit(1)
        if re.fullmatch(r"[0-9]+", extra[0]) is None:
            print("ERROR: code-dispatch reset-stale requires minutes >= 1", file=sys.stderr)
            sys.exit(1)
        minutes = int(extra[0])
        if minutes < 1:
            print("ERROR: code-dispatch reset-stale requires minutes >= 1", file=sys.stderr)
            sys.exit(1)
        _reset_stale(cfg, minutes, _parse_reset_stale_options(extra[1:]))
    elif action == "retry-error":
        if not extra:
            print("Usage: code-dispatch retry-error <id1,id2,...> [reason]", file=sys.stderr)
            sys.exit(1)
        reason = " ".join(extra[1:])
        _retry_error(cfg, extra[0], reason)
    elif action == "retry-needs-context":
        if len(extra) < 2:
            print("Usage: code-dispatch retry-needs-context <id1,id2,...> <reason>", file=sys.stderr)
            sys.exit(1)
        _retry_needs_context(cfg, extra[0], " ".join(extra[1:]))
    elif action == "queue":
        if len(extra) != 1:
            print("Usage: code-dispatch queue <queue-items-json-file>", file=sys.stderr)
            sys.exit(1)
        _queue(cfg, extra[0], mode="initial")
    elif action == "reanalyze":
        if len(extra) < 2 or not " ".join(extra[1:]).strip():
            print(
                "Usage: code-dispatch reanalyze <queue-items-json-file> <reason>",
                file=sys.stderr,
            )
            sys.exit(1)
        _queue(cfg, extra[0], mode="reanalysis", reason=" ".join(extra[1:]))
    elif action == "requeue-triggers":
        if not extra:
            print("Usage: code-dispatch requeue-triggers <triggers-json-file>", file=sys.stderr)
            sys.exit(1)
        _requeue_triggers(cfg, extra[0])
    elif action == "withdraw":
        _withdraw(cfg, *_parse_withdraw_options(extra))
    elif action == "list-triggers":
        status_filter, selection = _parse_list_triggers_options(extra)
        _list_triggers(cfg, status_filter, selection)
    elif action == "resolve-triggers":
        if extra and extra[0] == "--amend":
            if len(extra) < 3:
                print(
                    "Usage: code-dispatch resolve-triggers --amend <triggers-json-file> <note>",
                    file=sys.stderr,
                )
                sys.exit(1)
            _resolve_triggers(cfg, extra[1], None, " ".join(extra[2:]), amend=True)
            return
        if len(extra) < 3:
            print(
                "Usage: code-dispatch resolve-triggers <triggers-json-file> "
                "<external_context_unavailable|source_equivalent_analyzed|not_applicable|reviewed_at_sufficient_depth> <note>\n"
                "       code-dispatch resolve-triggers --amend <triggers-json-file> <note>",
                file=sys.stderr,
            )
            sys.exit(1)
        _resolve_triggers(cfg, extra[0], extra[1], " ".join(extra[2:]))


def _validate_id_list(id_list: str) -> list[int]:
    """Validate and parse comma-separated ID list."""
    if re.fullmatch(r"[1-9][0-9]*(?:,[1-9][0-9]*)*", id_list) is None:
        print("ERROR: id-list must contain positive integer IDs separated by commas", file=sys.stderr)
        sys.exit(1)
    return [int(value) for value in id_list.split(",")]


def _validate_single_id(value: str) -> int:
    if re.fullmatch(r"[1-9][0-9]*", value) is None:
        print("ERROR: item-id must be one positive integer", file=sys.stderr)
        raise SystemExit(1)
    return int(value)


def _parse_stats_options(tokens: list[str]) -> dict[str, Any]:
    """Parse `stats`'s only option; any other token refuses before a request."""
    return _parse_verb_options(
        tokens,
        verb="stats",
        fields={"--repo-id": "repo_id"},
        int_options={"repo_id": _IntOption(minimum=1)},
    )


def _stats(cfg, repo_id: int | None = None) -> None:
    endpoint = 'code/analysis-queue/stats'
    if repo_id is not None:
        endpoint += f"?{urlencode({'repo_id': repo_id})}"
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.get(endpoint)

    if isinstance(result, dict):
        scope = f" (repo {repo_id})" if repo_id is not None else ""
        print(f"=== Code Analysis Queue Stats{scope} ===")
        for key in ('pending', 'processing', 'done', 'error', 'needs_context'):
            val = result.get(key, 0)
            print(f"  {key}: {val}")
        total = result.get(
            'total',
            sum(result.get(k, 0) for k in ('pending', 'processing', 'done', 'error', 'needs_context')),
        )
        print(f"  total: {total}")
        reference_items = result.get('reference_repo_items') or []
        for key, val in result.items():
            if key not in (
                'pending', 'processing', 'done', 'error', 'needs_context', 'total',
                'reference_repo_items', 'repo_id',
            ):
                print(f"  {key}: {val}")
        if reference_items:
            # These rows exist and can never be claimed: `fetch` hands out no
            # work from a repository that owes no review. Counting them would
            # describe a queue that never drains; omitting them silently would
            # lose a demoted repository's rows, so they are named here.
            print(
                "\nExcluded from the counts above — a reference repository owns no "
                "queue obligation and is never handed work:"
            )
            for row in reference_items:
                repo_id = row.get('repo_id')
                print(
                    f"  {row.get('repo_key')} (repo {repo_id}): "
                    f"{row.get('queue_items')} row(s) — see "
                    f"`vigil assess code-dispatch list --repo-id {repo_id}`"
                )
        if not total and repo_id is not None and not reference_items:
            print(
                f"\nRepo {repo_id} has no current queue rows: none of its files has been "
                "queued for review. Classification does not populate the queue; "
                "`vigil assess code-dispatch queue <queue-items-json-file>` does."
            )
        elif not total and repo_id is None:
            # An all-zero queue reads like lost work. It is not: the queue has
            # exactly one writer, and classification is not it.
            print(
                "\nThe analysis queue is empty — classification does not populate it. "
                "Run `vigil assess code-dispatch queue <queue-items-json-file>` to "
                "queue classified files; `analyzed` counts require queue receipts."
            )
    else:
        print(json.dumps(result, indent=2, ensure_ascii=False))


def _ids_from_file(path_value: str) -> list[int]:
    path_value = resolve_input_path(path_value)
    path = Path(path_value)
    is_process_descriptor = _PROCESS_DESCRIPTOR_PATH.fullmatch(path_value) is not None
    if not is_process_descriptor and not path.is_file():
        print(f"Queue ids file not found: {path_value}", file=sys.stderr)
        raise SystemExit(1)
    try:
        with path.open("rb") as handle:
            payload = handle.read(_MAX_QUEUE_IDS_FILE_BYTES + 1)
    except OSError as exc:
        print(f"Could not read queue ids file {path_value}: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    if len(payload) > _MAX_QUEUE_IDS_FILE_BYTES:
        print(
            f"Queue ids file exceeds {_MAX_QUEUE_IDS_FILE_BYTES} bytes",
            file=sys.stderr,
        )
        raise SystemExit(1)
    try:
        text = payload.decode("utf-8").strip()
    except UnicodeDecodeError:
        print("Queue ids file must be valid UTF-8", file=sys.stderr)
        raise SystemExit(1) from None
    try:
        raw = json.loads(text)
    except json.JSONDecodeError:
        tokens = [token for token in text.replace(",", " ").split() if token]
        if not tokens or any(re.fullmatch(r"[1-9][0-9]*", token) is None for token in tokens):
            print(
                "Queue ids file must contain a non-empty JSON array or positive id list",
                file=sys.stderr,
            )
            raise SystemExit(1)
        try:
            return sorted({int(token) for token in tokens})
        except ValueError:
            print("Queue ids file contains an invalid id", file=sys.stderr)
            raise SystemExit(1) from None
    except (ValueError, RecursionError):
        print("Queue ids file contains invalid or excessively complex JSON", file=sys.stderr)
        raise SystemExit(1) from None
    if type(raw) is int and re.fullmatch(r"[1-9][0-9]*", text):
        raw = [raw]
    if isinstance(raw, dict):
        raw = raw.get("item_ids", raw.get("ids"))
    if not isinstance(raw, list) or not raw:
        print("Queue ids file must contain a non-empty JSON array or id list", file=sys.stderr)
        raise SystemExit(1)
    if any(type(value) is not int or value <= 0 for value in raw):
        print("Queue ids file contains a non-positive or non-integer id", file=sys.stderr)
        raise SystemExit(1)
    return sorted(set(raw))


# Repeatable path-scope flags shared by `list` and `fetch`. The backend owns
# their matching rules; values are sorted so one filter set is one request.
_PATH_SCOPE_OPTIONS = {"--path-prefix": "path_prefix", "--path-glob": "path_glob"}


def _add_path_scope_value(scopes: dict[str, list[str]], option: str, value: str) -> None:
    if not value.strip():
        print(f"ERROR: {option} requires a value", file=sys.stderr)
        raise SystemExit(1)
    values = scopes.setdefault(_PATH_SCOPE_OPTIONS[option], [])
    if value not in values:
        values.append(value)
        values.sort()


# `reset-stale` reaps leases; its scope must be expressible exactly as the
# read-only preview (`list --stale-minutes N`) expresses it, or a lane cannot
# rehearse the sweep it is about to run.
_RESET_STALE_OPTIONS = {
    "--repo-id": "repo_id",
    "--batch-theme": "batch_theme",
    "--queue-mode": "queue_mode",
    **_PATH_SCOPE_OPTIONS,
}


class _IntOption(NamedTuple):
    """An option whose value must be an integer inside a stated range.

    A ``maximum`` of ``None`` means open-ended, which is the whole difference
    between the two refusal sentences these verbs print. ``keep_text`` is for
    `list`, whose filters go straight into a query string and so stay the digits
    the operator typed rather than becoming ints and back.
    """

    minimum: int
    maximum: int | None = None
    keep_text: bool = False


def _parse_verb_options(
    tokens: list[str],
    *,
    verb: str,
    fields: dict[str, str],
    int_options: dict[str, _IntOption] | None = None,
    switch: Callable[[str], bool] | None = None,
) -> dict[str, Any]:
    """Walk one code-dispatch verb's `--flag value` tokens into its fields.

    One rule for every verb that parses its own tokens: an unknown or
    value-less flag refuses, a repeated flag refuses, an empty value refuses, a
    path-scope flag accumulates through :func:`_add_path_scope_value`, an
    integer field is range-checked, and the path scopes merge LAST so their key
    order never depends on typing order. What is not the same fact stays with
    the verb — the required-field sentence and the default window after the
    walk, and `list`'s output modes in ``switch``, which consumes a one-token
    flag itself and owns its own refusals.
    """
    bounded = int_options or {}
    options: dict[str, Any] = {}
    path_scopes: dict[str, list[str]] = {}
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if switch is not None and switch(token):
            index += 1
            continue
        field = fields.get(token)
        if field is None or index + 1 >= len(tokens):
            print(
                f"Unknown or incomplete code-dispatch {verb} option: {token}",
                file=sys.stderr,
            )
            raise SystemExit(1)
        value = tokens[index + 1]
        if token in _PATH_SCOPE_OPTIONS:
            _add_path_scope_value(path_scopes, token, value)
            index += 2
            continue
        if field in options:
            print(f"ERROR: {token} was specified more than once", file=sys.stderr)
            raise SystemExit(1)
        bounds = bounded.get(field)
        if bounds is None:
            if not value.strip():
                print(f"ERROR: {token} requires a value", file=sys.stderr)
                raise SystemExit(1)
            options[field] = value
        elif re.fullmatch(r"[0-9]+", value) is None or not (
            bounds.minimum <= int(value)
            and (bounds.maximum is None or int(value) <= bounds.maximum)
        ):
            allowed = (
                f">= {bounds.minimum}"
                if bounds.maximum is None
                else f"between {bounds.minimum} and {bounds.maximum}"
            )
            print(f"ERROR: {token} requires an integer {allowed}", file=sys.stderr)
            raise SystemExit(1)
        else:
            options[field] = value if bounds.keep_text else int(value)
        index += 2
    options.update(path_scopes)
    return options


def _parse_reset_stale_options(tokens: list[str]) -> dict[str, object]:
    """Parse the lane scope the sweep is confined to; absent means engagement-wide."""
    return _parse_verb_options(
        tokens,
        verb="reset-stale",
        fields=_RESET_STALE_OPTIONS,
        int_options={"repo_id": _IntOption(minimum=1)},
    )


def _parse_release_options(tokens: list[str]) -> dict[str, object]:
    """Parse the mandatory release reason.

    The reason is the only durable record of why a claimed file carries no
    verdict, so the verb refuses to run without it.
    """
    options = _parse_verb_options(
        tokens, verb="release", fields={"--reason": "reason"}
    )
    if "reason" not in options:
        print(
            "ERROR: code-dispatch release requires --reason TEXT; it is the only "
            "record of why this file was handed back with no verdict",
            file=sys.stderr,
        )
        raise SystemExit(1)
    return options


def _parse_withdraw_options(tokens: list[str]) -> tuple[list[int], str]:
    """`<id1,id2,...> --reason TEXT` or `--ids-file PATH --reason TEXT`."""
    usage = (
        "Usage: code-dispatch withdraw <id1,id2,...> --reason TEXT\n"
        "       code-dispatch withdraw --ids-file PATH --reason TEXT"
    )
    positional = tokens[0] if tokens and not tokens[0].startswith("--") else None
    options = _parse_verb_options(
        tokens[1:] if positional is not None else tokens,
        verb="withdraw",
        fields={"--reason": "reason", "--ids-file": "ids_file"},
    )
    if (positional is None) == ("ids_file" not in options) or "reason" not in options:
        print(usage, file=sys.stderr)
        print(
            "ERROR: name the queue items once (an id list or --ids-file) and give "
            "--reason; the reason is kept on every trigger the withdrawal returns",
            file=sys.stderr,
        )
        raise SystemExit(1)
    ids = (
        _validate_id_list(positional)
        if positional is not None
        else _ids_from_file(str(options["ids_file"]))
    )
    return sorted(set(ids)), str(options["reason"])


def _parse_fetch_filters(tokens: list[str]) -> dict[str, object]:
    filters: dict[str, object] = {}
    path_scopes: dict[str, list[str]] = {}
    index = 0
    options = {
        "--repo-id": "repo_id",
        "--classification": "classification",
        "--batch-theme": "batch_theme",
        "--queue-mode": "queue_mode",
        "--ids-file": "ids_file",
        **_PATH_SCOPE_OPTIONS,
    }
    while index < len(tokens):
        option = tokens[index]
        field = options.get(option)
        if field is None or index + 1 >= len(tokens):
            print(f"Unknown or incomplete code-dispatch fetch option: {option}", file=sys.stderr)
            raise SystemExit(1)
        value = tokens[index + 1]
        if option in _PATH_SCOPE_OPTIONS:
            _add_path_scope_value(path_scopes, option, value)
        elif field == "repo_id":
            try:
                filters[field] = int(value)
            except ValueError:
                print("--repo-id must be an integer", file=sys.stderr)
                raise SystemExit(1) from None
        elif field == "ids_file":
            filters["item_ids"] = _ids_from_file(value)
        else:
            filters[field] = value
        index += 2
    for field in ("path_prefix", "path_glob"):
        if field in path_scopes:
            filters[field] = path_scopes[field]
    return filters


# Flag -> query field, in the canonical order the query string is built, so the
# same filter set always produces the same endpoint regardless of typing order.
_LIST_FILTER_OPTIONS = (
    ("--status", "status"),
    ("--agent-id", "agent_name"),
    ("--repo-id", "repo_id"),
    ("--classification", "classification"),
    ("--batch-theme", "batch_theme"),
    ("--queue-mode", "queue_mode"),
    ("--stale-minutes", "stale_minutes"),
    ("--path-prefix", "path_prefix"),
    ("--path-glob", "path_glob"),
    ("--limit", "limit"),
    ("--offset", "offset"),
)
_LIST_INT_MINIMUMS = {"repo_id": 1, "stale_minutes": 1, "limit": 1, "offset": 0}
# A render-only key, never a query field: it is not in `_LIST_FILTER_OPTIONS`,
# which is what `_list` builds the query string from.
_LIST_SHOW_TOKENS_FIELD = "show_tokens"


def _parse_list_filters(tokens: list[str]) -> tuple[dict[str, str | list[str]], str]:
    """Parse `code-dispatch list` flags into query fields plus an output mode.

    ``show_tokens`` lands in the returned mapping but is deliberately absent
    from ``_LIST_FILTER_OPTIONS``, which is the only source the query builder
    reads — so a render flag can never become a server-side filter the backend
    would reject.
    """
    output = "table"
    show_tokens = False

    def _output_mode(token: str) -> bool:
        """Consume one output-mode flag; the refusals are its own."""
        nonlocal output, show_tokens
        if token == "--show-tokens":
            if show_tokens:
                print(
                    "ERROR: --show-tokens was specified more than once",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            show_tokens = True
        elif token in {"--json", "--ids-only"}:
            if output != "table":
                print(
                    "ERROR: choose either --json or --ids-only, not both",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            output = "json" if token == "--json" else "ids"
        else:
            return False
        if show_tokens and output == "ids":
            print(
                "ERROR: --ids-only prints item ids only, so it cannot show lease "
                "tokens; use --json (every row carries its lease_token) or the "
                "table with --show-tokens",
                file=sys.stderr,
            )
            raise SystemExit(1)
        return True

    values: dict[str, str | list[str]] = _parse_verb_options(
        tokens,
        verb="list",
        fields=dict(_LIST_FILTER_OPTIONS),
        int_options={
            field: _IntOption(minimum=minimum, keep_text=True)
            for field, minimum in _LIST_INT_MINIMUMS.items()
        },
        switch=_output_mode,
    )
    if show_tokens and output == "json":
        print(
            "note: --show-tokens ignored with --json; every JSON row already "
            "carries its lease_token",
            file=sys.stderr,
        )
    elif show_tokens:
        values[_LIST_SHOW_TOKENS_FIELD] = "1"
    return values, output


def _format_lease_age(seconds: object) -> str:
    """Render a lease age compactly enough to scan a page of rows.

    The exact second count stays in `--json`; the table needs the magnitude that
    decides whether an operator looks closer, not the precision.
    """
    if type(seconds) is not int or seconds < 0:
        return "-"
    if seconds < 60:
        return f"{seconds}s"
    minutes, remaining_seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m"
    hours, remaining_minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h{remaining_minutes:02d}m"
    days, remaining_hours = divmod(hours, 24)
    return f"{days}d{remaining_hours:02d}h"


def _warn_if_page_is_partial(result: dict, output: str) -> None:
    """Say so on stderr when an ids file is only part of the queue.

    This verb exists because the insertion output truncates and its IDs become
    unrecoverable. A listing that silently stops at the page limit reproduces
    that failure one layer down, and `--ids-only` is where it would bite hardest:
    its whole purpose is to be redirected straight into a file that the operator
    then hands to `fetch --ids-file`, so a short page is a short claim set with
    nothing on stdout to reveal it. The table form already says "More rows".
    """
    if not result.get("has_more"):
        return
    listed = len(result.get("item_ids") or [])
    offset = int(result.get("offset", 0) or 0)
    total = result.get("total", "?")
    print(
        f"code-dispatch list: this page carries {listed} of {total} matching rows "
        f"(offset {offset}). Re-run with --offset {offset + listed} and concatenate, "
        f"or raise --limit, before using the output as an ids file.",
        file=sys.stderr,
    )


def _list(cfg, filters: dict[str, str | list[str]], output: str) -> None:
    """Render one bounded page of the current-generation analysis queue."""
    query = urlencode(
        [
            (field, value)
            for _flag, field in _LIST_FILTER_OPTIONS
            if field in filters
            for value in (
                filters[field] if isinstance(filters[field], list) else [filters[field]]
            )
        ]
    )
    endpoint = "code/analysis-queue" + (f"?{query}" if query else "")
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.get(endpoint)

    if not isinstance(result, dict):
        print(
            "Backend returned a non-object analysis-queue listing", file=sys.stderr
        )
        raise SystemExit(1)
    if output in {"json", "ids"}:
        if output == "ids":
            print(json.dumps(result.get("item_ids") or []))
        else:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        _warn_if_page_is_partial(result, output)
        return

    items = [item for item in (result.get("items") or []) if isinstance(item, dict)]
    total = result.get("total", len(items))
    offset = int(result.get("offset", 0) or 0)
    show_tokens = bool(filters.get(_LIST_SHOW_TOKENS_FIELD))
    print(f"=== Code Analysis Queue ({len(items)} of {total}, offset {offset}) ===")
    if not items:
        print("No current-generation queue rows matched these filters.")
        return
    lease_header = f"  {'LEASE':<38}" if show_tokens else ""
    print(
        f"{'ID':>8}  {'STATUS':<13}  {'MODE':<17}  {'PRI':>4}  {'CLASS':<10}  "
        f"{'AGE':>8}  {'RCPT':>6}  {'THEME':<21}  {'AGENT':<17}{lease_header}  FILE"
    )
    for item in items:
        lease_cell = (
            f"  {str(item.get('lease_token') or '-'):<38}" if show_tokens else ""
        )
        print(
            f"{item.get('id', '?')!s:>8}  {item.get('status', ''):<13}  "
            f"{item.get('queue_mode', ''):<17}  {item.get('priority', 0)!s:>4}  "
            f"{item.get('classification', ''):<10}  "
            f"{_format_lease_age(item.get('heartbeat_age_seconds')):>8}  "
            f"{item.get('current_result_count', 0)!s:>6}  "
            f"{item.get('batch_theme', ''):<21}  "
            f"{item.get('agent_name', ''):<17}{lease_cell}  "
            f"{item.get('file_path', '')}"
        )
    leased = [item for item in items if str(item.get("lease_token") or "")]
    if leased and not show_tokens:
        # The lease token is the capability that spends the lease, and losing it
        # strands live work: heartbeat, record and done all refuse without it,
        # and adoption refuses a lease that is still alive. The table used to
        # drop it with nothing naming where to read it, which sent a lane to
        # query the database directly. Say it once, here, where the row is.
        print(
            f"\n{len(leased)} listed row(s) carry an active lease whose token "
            "this table omits. Add --show-tokens (or --json) to print it, or "
            f"read one row with `code-dispatch progress {leased[0].get('id', '?')}`."
        )
    unclaimable = [
        item for item in items if str(item.get("repo_role") or "analysis") != "analysis"
    ]
    if unclaimable:
        # The listing keeps these rows so their ids stay recoverable; this line
        # is what stops a page of them reading as claimable work.
        print(
            f"\n{len(unclaimable)} listed row(s) belong to a reference repository "
            "and are never claimed by `fetch`. Re-ingest with --role analysis to "
            "review that repository."
        )
    if result.get("has_more"):
        print(f"\nMore rows: re-run with --offset {offset + len(items)}")
    print(
        "Add --ids-only (or --json) to write this page as an ids file for "
        "`code-dispatch fetch --ids-file`."
    )


_ADOPT_LEASE_OPTIONS = {
    "--from-agent": "expected_agent",
    "--from-lease": "expected_lease_token",
    "--reason": "reason",
    "--stale-minutes": "stale_minutes",
}


def _parse_adopt_lease_options(tokens: list[str]) -> dict[str, object]:
    """Parse the swap identity and the window the caller asserts death over.

    Every field is required except the window, which defaults to the same ten
    minutes `reset-stale` defaults to — the two verbs act on one definition of
    an abandoned lease and must not drift apart on its default either.
    """
    options = _parse_verb_options(
        tokens,
        verb="adopt-lease",
        fields=_ADOPT_LEASE_OPTIONS,
        int_options={
            "stale_minutes": _IntOption(
                minimum=_MIN_ADOPTION_STALE_MINUTES,
                maximum=_MAX_ADOPTION_STALE_MINUTES,
            )
        },
    )
    missing = [
        flag
        for flag, field in _ADOPT_LEASE_OPTIONS.items()
        if field != "stale_minutes" and field not in options
    ]
    if missing:
        print(
            "ERROR: code-dispatch adopt-lease requires "
            f"{', '.join(sorted(missing))}; --from-agent and --from-lease are the "
            "exact identity `code-dispatch list` showed for the lease you are "
            "replacing, and --reason records why it is presumed dead",
            file=sys.stderr,
        )
        raise SystemExit(1)
    options.setdefault("stale_minutes", _DEFAULT_ADOPTION_STALE_MINUTES)
    return options


def _write_adopt_lease_snapshot(
    cfg, agent_name: str, payload: dict[str, object], result: object
) -> Path:
    """Record an adoption response, whatever shape it came back in."""
    identity = result if isinstance(result, dict) else {}
    return write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-adopt-lease",
        label=agent_name,
        payload=result,
        metadata={
            "command": "code-dispatch adopt-lease",
            "item_id": payload["item_id"],
            "previous_agent_name": identity.get("previous_agent_name", ""),
            "previous_lease_token": identity.get("previous_lease_token", ""),
        },
    )


def _adopt_lease(
    cfg, item_id: str, agent_name: str, options: dict[str, object]
) -> None:
    """Take over an abandoned lease without discarding what it already wrote."""
    payload: dict[str, object] = {
        "item_id": _validate_single_id(item_id),
        "agent_name": agent_name,
        **options,
    }
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post("code/analysis-queue/adopt-lease", payload)

    # The swap has COMMITTED and the response carries a brand-new lease token
    # that exists nowhere else. Adoption is the lease-recovery verb, so losing
    # its token is the worst place for this: whatever came back is recorded
    # before it is validated, and a refusal can never be the reason the
    # operator never learns the token the backend just issued.
    if not isinstance(result, dict) or not isinstance(result.get("item"), dict):
        _write_adopt_lease_snapshot(cfg, agent_name, payload, result)
        print("Backend returned a non-object lease adoption response", file=sys.stderr)
        raise SystemExit(1)
    item = result["item"]
    lease_token = str(item.get("lease_token") or "")
    queue_item_id = item.get("id")
    if type(queue_item_id) is not int or queue_item_id < 1 or not lease_token:
        _write_adopt_lease_snapshot(cfg, agent_name, payload, result)
        print("Invalid code-analysis claim identity returned by backend", file=sys.stderr)
        raise SystemExit(1)
    # Both scratch identities are pure derivations of an id and a token, so the
    # enriched record is complete before any directory is created — and the
    # dead lease's directory is where the adopter reads whatever intermediate
    # state its predecessor left behind.
    scratch_relative = _dispatch_scratch_relative(
        queue_item_id=queue_item_id, lease_token=lease_token
    )
    item["scratch_dir"] = scratch_relative.as_posix()
    previous_scratch = _dispatch_scratch_relative(
        queue_item_id=queue_item_id,
        lease_token=str(result.get("previous_lease_token") or ""),
    )
    result["previous_scratch_dir"] = previous_scratch.as_posix()
    # Snapshot the enriched record, so the audit trail holds the same scratch
    # identities the adopting agent was handed.
    snapshot = _write_adopt_lease_snapshot(cfg, agent_name, payload, result)
    _prepare_dispatch_scratch_dir(
        cfg.engagement_dir, queue_item_id=queue_item_id, lease_token=lease_token
    )
    # Diagnostics on stderr, the claim record on stdout — same split `fetch`
    # uses, so the adopted item pipes straight into whatever reads a claim.
    print(
        f"Adopted queue item {queue_item_id} from "
        f"{result.get('previous_agent_name', '?')} "
        f"(lease {result.get('previous_lease_token', '?')}, last alive "
        f"{result.get('previous_lease_activity_at') or 'never'}) — "
        f"preserved {result.get('preserved_result_count', 0)} recorded receipt(s)",
        file=sys.stderr,
    )
    print(f"New lease: {agent_name} / {lease_token}", file=sys.stderr)
    print(f"Prior lease scratch dir: {previous_scratch.as_posix()}", file=sys.stderr)
    print(f"Saved audit snapshot: {snapshot.name}", file=sys.stderr)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def _progress(cfg, item_id: str, *, as_json: bool) -> None:
    """Report what one claimed attempt already carries and still owes."""
    item_id_value = _validate_single_id(item_id)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.get(f"code/analysis-queue/{item_id_value}/progress")

    if not isinstance(result, dict):
        print("Backend returned a non-object queue progress response", file=sys.stderr)
        raise SystemExit(1)
    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return

    print(
        f"=== Queue item {result.get('item_id', '?')} "
        f"({result.get('status', '?')}) {result.get('file_path', '?')} ==="
    )
    print(
        f"  lease: {result.get('agent_name') or '-'} / "
        f"{result.get('lease_token') or '-'} | last alive "
        f"{result.get('lease_activity_at') or 'never'} "
        f"({_format_lease_age(result.get('heartbeat_age_seconds'))} ago)"
    )
    for adopted in result.get("adopted_leases") or []:
        if isinstance(adopted, dict):
            print(
                f"  adopted from: {adopted.get('agent_name', '?')} / "
                f"{adopted.get('lease_token', '?')}"
            )
    print(f"  receipts recorded: {result.get('receipt_count', 0)}")
    for receipt in result.get("receipts") or []:
        if not isinstance(receipt, dict):
            continue
        print(
            f"    #{receipt.get('id', '?')} {receipt.get('disposition', '?')} "
            f"{receipt.get('receipt_kind', '?')} "
            f"evidence={'yes' if receipt.get('evidence_present') else 'no'} "
            f"callables={receipt.get('callable_count', 0)} "
            f"spans={receipt.get('reviewed_span_count', 0)} "
            f"families={', '.join(receipt.get('cwe_families') or []) or '-'} "
            f"by {receipt.get('agent_name', '?')}"
        )
    # The full applicable set, not only the remainder, derived from the file's
    # classification slot types, context tags and language — never from the queue
    # item's own `slot_types`. On critical and high files `done` records every
    # family the closeout omits at effort 0 (a measured coverage gap); on every
    # other tier it is the list to cover, and `not yet recorded` stays empty.
    tier = str(result.get("classification") or "")
    applicable_label = (
        "cwe families owed an entry at closeout"
        if tier in {"critical", "high"}
        else f"cwe families to cover (guidance; a {tier or 'unclassified'} closeout owes no entry per family)"
    )
    print(
        f"  {applicable_label}: "
        f"{', '.join(result.get('applicable_vuln_classes') or []) or 'none'}"
    )
    print(
        "  cwe families recorded: "
        f"{', '.join(result.get('recorded_cwe_families') or []) or '-'}"
    )
    print(
        "  cwe families not yet recorded (done records each at effort 0, a coverage gap): "
        f"{', '.join(result.get('missing_cwe_families') or []) or 'none'}"
    )
    path_hints = result.get("path_suggested_vuln_classes") or []
    if path_hints:
        print(
            "  path hints to consider (advisory, never owed): "
            + ", ".join(path_hints)
        )
    unread_hints = result.get("unread_code_suggested_vuln_classes") or []
    if unread_hints:
        print(
            "  code families a streaming-fallback index could not rule out "
            "(advisory, never owed): " + ", ".join(unread_hints)
        )
    optional = result.get("optional_vuln_classes") or []
    if optional:
        print(
            "  server-only families the client-bundle tag makes optional (score one "
            "only if the file does more than run in the browser): " + ", ".join(optional)
        )
    integrity = result.get("coverage_integrity")
    if isinstance(integrity, dict):
        blockers = integrity.get("authoritative_blockers") or []
        advisories = integrity.get("advisories") or []
        # Bookkeeping only: the receipts agree with what the closeout claims.
        # Review depth is not something this check can see.
        print(
            f"  receipt consistency: "
            f"{'ok' if integrity.get('receipts_consistent') else 'BLOCKED'} "
            "(bookkeeping, not depth; "
            f"{len(blockers)} blocker(s), {len(advisories)} advisory(ies))"
        )
        for warning in [*blockers, *advisories]:
            print(f"    - {warning}")
    # Readiness accounting, apart from bookkeeping: a done item whose receipts
    # agree can still leave its file unaccounted (a killed or variant finding
    # anchor), which only this line says.
    if "accounted" in result:
        if result.get("accounted"):
            print("  file accounted for readiness: yes")
        else:
            print(
                "  file accounted for readiness: NO — "
                f"{result.get('unaccounted_reason') or 'no reason given'}"
            )


def _dispatch_scratch_relative(*, queue_item_id: int, lease_token: str) -> Path:
    """The engagement-relative scratch path a queue item + lease token owns.

    Pure, so a lease that is no longer held still resolves to the directory it
    wrote into — which is how an adopting agent reaches its predecessor's
    intermediate state instead of starting the file again.
    """
    lease_key = hashlib.sha256(lease_token.encode("utf-8")).hexdigest()[:16]
    return Path(
        "tools",
        "analysis-state",
        "code-dispatch-scratch",
        str(queue_item_id),
        f"lease-{lease_key}",
    )


def _prepare_dispatch_scratch_dir(
    engagement_dir: str | Path,
    *,
    queue_item_id: int,
    lease_token: str,
) -> Path:
    relative = _dispatch_scratch_relative(
        queue_item_id=queue_item_id, lease_token=lease_token
    )
    root = Path(engagement_dir).resolve()
    current = root
    try:
        for component in relative.parts:
            current /= component
            try:
                current.mkdir(mode=0o700)
            except FileExistsError:
                pass
            metadata = current.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                raise ValueError
            current.resolve().relative_to(root)
        current.chmod(0o700)
    except (OSError, ValueError):
        print("Unsafe code-analysis scratch path", file=sys.stderr)
        raise SystemExit(1) from None
    return relative


# The claim filters that are also queue-listing query fields, in the canonical
# order `_LIST_FILTER_OPTIONS` builds them, so the diagnostic read below asks
# the same scope owner the claim asked. `status` is deliberately absent: the
# question the diagnostic answers is what lies under the scope REGARDLESS of
# whether it is claimable.
_FETCH_SCOPE_QUERY_FIELDS = (
    "repo_id",
    "classification",
    "batch_theme",
    "queue_mode",
    "path_prefix",
    "path_glob",
)


def _queue_scope_query(filters: dict[str, object] | None, *, limit: int) -> str:
    pairs: list[tuple[str, object]] = []
    for field in _FETCH_SCOPE_QUERY_FIELDS:
        value = (filters or {}).get(field)
        if value in (None, ""):
            continue
        for item in value if isinstance(value, list) else [value]:
            pairs.append((field, item))
    pairs.append(("limit", limit))
    return "code/analysis-queue?" + urlencode(pairs)


def _explain_empty_claim(
    client, filters: dict[str, object] | None, *, agent_name: str
) -> None:
    """Say which kind of empty a claim that returned nothing actually was.

    "No rows matched" and "every matching row is already held or finished" are
    different operator problems with different next verbs, and the claim itself
    cannot tell them apart: `fetch_queue_items` answers with a bare array by
    documented contract. One read-only listing over the SAME scope, minus the
    status filter, separates them — and because it is the same scope owner, the
    diagnostic cannot disagree with the claim query that produced it.
    """
    scope_text = _scope_text(filters)
    try:
        page = client.get(_queue_scope_query(filters, limit=_QUEUE_LISTING_PAGE_SIZE))
    except AssessError as exc:
        print(
            "No current pending code-analysis queue items matched the claim filters "
            f"({scope_text}), and the scope could not be read back to say why: "
            f"{exc}. Inspect `vigil assess code-dispatch list` and "
            "`code-dispatch stats`.",
            file=sys.stderr,
        )
        return
    if not isinstance(page, dict) or type(page.get("total")) is not int:
        print(
            "No current pending code-analysis queue items matched the claim filters "
            f"({scope_text}); the backend returned a non-object analysis-queue "
            "listing for the same scope. Inspect `vigil assess code-dispatch list` "
            "and `code-dispatch stats`.",
            file=sys.stderr,
        )
        return
    total = page["total"]
    if total == 0:
        print(
            "No current-generation queue row lies under this scope "
            f"({scope_text}), so there was nothing for {agent_name} to claim. "
            "Check the path against `vigil assess code-coverage --by-path`, then "
            "`code-dispatch queue` the admitted files this lane owns.",
            file=sys.stderr,
        )
        return
    items = [item for item in (page.get("items") or []) if isinstance(item, dict)]
    status_counts: dict[str, int] = {}
    for item in items:
        status_counts[str(item.get("status") or "unknown")] = (
            status_counts.get(str(item.get("status") or "unknown"), 0) + 1
        )
    breakdown = ", ".join(f"{name}={status_counts[name]}" for name in sorted(status_counts))
    sampled = (
        f" (statuses counted over the first {len(items)} of them)"
        if page.get("has_more")
        else ""
    )
    print(
        f"{total} row(s) match this scope ({scope_text}) but none is claimable "
        f"now{sampled}: {breakdown or 'no rows returned'}.",
        file=sys.stderr,
    )
    for item in items:
        if str(item.get("status") or "") != "processing":
            continue
        print(
            f"  item {item.get('id', '?')} {item.get('file_path', '?')} held by "
            f"{item.get('agent_name') or '-'}, silent for "
            f"{_format_lease_age(item.get('heartbeat_age_seconds'))}",
            file=sys.stderr,
        )
    print(
        "Recover an abandoned lease with `code-dispatch adopt-lease` (keeps its "
        "receipts) or `code-dispatch reset-stale <minutes>` (discards them); a "
        "terminal row needs `code-dispatch reanalyze` to be reviewed again. "
        "`adopt-lease` pins the identity it swaps, so read the exact "
        "agent/lease pair first with `code-dispatch list --show-tokens` or "
        "`code-dispatch progress <item-id>`.",
        file=sys.stderr,
    )


class _QueueRowLookup(NamedTuple):
    """Queue rows located by id, and whether the walk could prove absence.

    An id missing from an EXHAUSTIVE walk is genuinely not in the
    current-generation listing. An id missing from a walk that stopped at its
    page bound, or on a page the backend malformed, was simply never reached —
    and "this row is gone" sends an operator somewhere "we stopped looking"
    does not. Both callers render those as different answers, so the walk's
    extent travels with its rows instead of being inferred from their absence.
    """

    rows: dict[int, dict]
    exhaustive: bool
    pages_read: int
    rows_scanned: int

    def unreached_detail(self) -> str:
        """Why this walk cannot stand as proof that an id is absent."""
        if not self.pages_read:
            return "the current-generation analysis-queue listing was not read"
        return (
            "the current-generation analysis-queue listing's first "
            f"{self.pages_read} page(s) ({self.rows_scanned} row(s)) did not "
            "reach it and the walk stopped before the end of the listing"
        )


# A lookup that never ran: no rows, and nothing proven about any id. The
# default for `_resolve_queue_file_ids`'s optional lookup argument, so a caller
# that resolves without one cannot report an absence it never checked.
_QUEUE_ROWS_NOT_READ = _QueueRowLookup({}, False, 0, 0)


def _queue_rows_by_item_id(
    client, item_ids: set[int], *, read_to_end: bool = False
) -> _QueueRowLookup:
    """Locate specific queue rows by id through the one listing that owns them.

    The listing carries no id filter, so this pages it and stops as soon as
    every requested id is accounted for. Diagnostics use a bounded walk;
    reanalysis selection reads to the end so any current row remains selectable.

    Deliberately NOT `current_only=true`. The listing is already
    current-generation — the backend's `list_queue_items` applies
    `queue.repo_generation = repos.active_generation` and
    `queue.source_superseded_at IS NULL` unconditionally — and it keeps every
    attempt in that generation, including an older active row and a row in a
    repository demoted to `reference`, precisely "so its row IDs stay
    recoverable". `current_only` narrows the page to each file's LATEST attempt
    in its status lane (the rows `analysis-queue/stats` counts), which is
    exactly the set of rows BOTH callers exist to explain: an id the claim
    refused for being superseded, leased or reference-owned would come back as
    no row at all.
    """
    found: dict[int, dict] = {}
    offset = 0
    pages_read = 0
    rows_scanned = 0
    previous_page_ids: tuple[int, ...] | None = None
    while read_to_end or pages_read < _MAX_QUEUE_LOOKUP_PAGES:
        page = client.get(
            f"code/analysis-queue?limit={_QUEUE_LOOKUP_PAGE_SIZE}&offset={offset}"
        )
        if not isinstance(page, dict):
            return _QueueRowLookup(found, False, pages_read, rows_scanned)
        pages_read += 1
        if page.get("offset", offset) != offset:
            return _QueueRowLookup(found, False, pages_read, rows_scanned)
        items = [item for item in (page.get("items") or []) if isinstance(item, dict)]
        page_ids = tuple(item["id"] for item in items if type(item.get("id")) is int)
        if page_ids and page_ids == previous_page_ids:
            return _QueueRowLookup(found, False, pages_read, rows_scanned)
        previous_page_ids = page_ids
        rows_scanned += len(items)
        for item in items:
            row_id = item.get("id")
            if type(row_id) is int and row_id in item_ids:
                found[row_id] = item
        if len(found) == len(item_ids) or not page.get("has_more"):
            return _QueueRowLookup(found, True, pages_read, rows_scanned)
        if not items:
            # `has_more` over an empty page cannot advance `offset`, so the
            # next request would repeat this one: the listing is not
            # advancing, and the rest of it stays unread.
            return _QueueRowLookup(found, False, pages_read, rows_scanned)
        offset += len(items)
    return _QueueRowLookup(found, False, pages_read, rows_scanned)


def _warn_if_claim_is_partial(
    client, result: list, item_ids: list[int], *, agent_name: str
) -> None:
    """Name every requested id this claim did not get, with its current status.

    `--ids-file` is how a lane claims an exact file set, and the backend drops
    any id that is no longer claimable without saying so. A 1,560-of-1,574
    claim printed nothing at all, so fourteen files were held by no lane and
    never reviewed. Same shape as `_warn_if_page_is_partial`: the short result
    is on stdout with nothing in it to reveal that it is short.
    """
    claimed = {
        item["id"]
        for item in result
        if isinstance(item, dict) and type(item.get("id")) is int
    }
    unclaimed = [item_id for item_id in item_ids if item_id not in claimed]
    if not unclaimed:
        return
    reported = unclaimed[:_MAX_REPORTED_UNCLAIMED_IDS]
    # "we looked and the row is gone", "we could not look" and "we stopped
    # looking before we got there" are three different answers, so neither a
    # failed lookup nor an unexhausted one is rendered as a missing row.
    lookup_failure = ""
    try:
        lookup = _queue_rows_by_item_id(client, set(reported))
    except AssessError as exc:
        lookup = _QUEUE_ROWS_NOT_READ
        lookup_failure = str(exc)
    print(
        f"code-dispatch fetch: {agent_name} claimed {len(claimed)} of the "
        f"{len(item_ids)} requested id(s); {len(unclaimed)} were not claimable "
        "and are held by no lane. A row is dropped silently when it is not "
        "pending, is already leased, was superseded, belongs to a reference "
        "repository, or is bound to an inactive generation.",
        file=sys.stderr,
    )
    if lookup_failure:
        print(
            f"  (the queue could not be read back to report each id's status: "
            f"{lookup_failure})",
            file=sys.stderr,
        )
    for item_id in reported:
        row = lookup.rows.get(item_id)
        if row is None:
            if lookup_failure:
                unknown = "status unread"
            elif lookup.exhaustive:
                unknown = "no current-generation queue row found"
            else:
                unknown = f"not reached — {lookup.unreached_detail()}"
            print(
                f"  {item_id}: {unknown}; check "
                f"`code-dispatch progress {item_id}`",
                file=sys.stderr,
            )
            continue
        holder = str(row.get("agent_name") or "")
        held = f" held by {holder}" if holder else ""
        print(
            f"  {item_id} ({row.get('status', '?')}{held}): "
            f"{row.get('file_path', '?')}, silent for "
            f"{_format_lease_age(row.get('heartbeat_age_seconds'))}",
            file=sys.stderr,
        )
    if len(unclaimed) > len(reported):
        print(
            f"  ... {len(unclaimed) - len(reported)} further unclaimed id(s): "
            f"{', '.join(str(item_id) for item_id in unclaimed[len(reported):])}",
            file=sys.stderr,
        )
    print(
        "Account for every id before this lane reports its wave complete: "
        "re-claim the recoverable rows, `adopt-lease` or `reset-stale` an "
        "abandoned one, and `reanalyze` a terminal one.",
        file=sys.stderr,
    )


def _normalize_claim_response(result: object) -> tuple[object, str | None]:
    """Shape a claim exactly as the snapshot and stdout publish it.

    Pure by construction. `_dispatch_scratch_relative` derives each item's
    scratch path from its own id and lease token without touching the
    filesystem, so the whole response can be shaped — and therefore made
    durable — before anything that is allowed to fail. A malformed identity is
    RETURNED rather than raised for the same reason: the leases are already
    committed backend-side, so the record has to land before the refusal.
    """
    if not isinstance(result, list):
        return result, None
    normalized: list[object] = []
    problem: str | None = None
    for raw_item in result:
        if not isinstance(raw_item, dict):
            normalized.append(raw_item)
            continue
        item = dict(raw_item)
        assigned_agent = item.pop("assigned_agent", None)
        if "agent_name" not in item and assigned_agent is not None:
            item["agent_name"] = assigned_agent
        queue_item_id = item.get("id")
        lease_token = item.get("lease_token")
        if (
            type(queue_item_id) is not int
            or queue_item_id < 1
            or not isinstance(lease_token, str)
            or not lease_token
        ):
            problem = "Invalid code-analysis claim identity returned by backend"
        else:
            item["scratch_dir"] = _dispatch_scratch_relative(
                queue_item_id=queue_item_id, lease_token=lease_token
            ).as_posix()
        normalized.append(item)
    return normalized, problem


def _create_claim_scratch_dirs(engagement_dir: str | Path, claim: object) -> None:
    """Create the directory each published scratch path names."""
    if not isinstance(claim, list):
        return
    for item in claim:
        if not isinstance(item, dict) or not isinstance(item.get("scratch_dir"), str):
            continue
        _prepare_dispatch_scratch_dir(
            engagement_dir,
            queue_item_id=int(item["id"]),
            lease_token=str(item["lease_token"]),
        )


def _fetch(cfg, limit: int, agent_name: str, filters: dict[str, object] | None = None) -> None:
    payload: dict[str, object] = {
        'limit': limit,
        'agent_name': agent_name,
        **(filters or {}),
    }
    requested_ids = (filters or {}).get("item_ids")
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post('code/analysis-queue/fetch', payload)
        # This POST has COMMITTED: every item in `result` is a live backend
        # lease whose token exists nowhere else yet. So the claim is recorded
        # before anything that may fail — a malformed identity, a refused
        # scratch path, or a BrokenPipeError on the first diagnostic write
        # when the operator pipes this command through `head`. With the
        # snapshot last, a closed consumer left live leases with no local
        # record at all: no token to heartbeat, close or release with, and
        # recovery only through a direct database read.
        result, identity_problem = _normalize_claim_response(result)
        snapshot = write_json_snapshot(
            cfg.engagement_dir,
            category="code-queue-fetch",
            label=agent_name,
            payload=result,
            metadata={
                "command": "code-dispatch fetch",
                "agent_name": agent_name,
                "limit": limit,
                "filters": filters or {},
            },
        )
        if identity_problem is not None:
            print(identity_problem, file=sys.stderr)
            raise SystemExit(1)
        _create_claim_scratch_dirs(cfg.engagement_dir, result)
        # An explicit id set gets the per-id report whether the claim came back
        # short or empty: naming each id's current status answers both "why did
        # I get nothing" and "which fourteen did I not get" at once. These are
        # the writes a closed consumer breaks, so they run only once the record
        # and the working directories are on disk.
        if isinstance(result, list) and isinstance(requested_ids, list):
            _warn_if_claim_is_partial(
                client,
                result,
                [value for value in requested_ids if type(value) is int],
                agent_name=agent_name,
            )
        elif result == []:
            _explain_empty_claim(client, filters, agent_name=agent_name)

    print(f"Saved audit snapshot: {snapshot.name}", file=sys.stderr)
    if isinstance(result, list) and result:
        # One background keepalive per lane renews every lease this claim
        # granted and stops on each lease's own answer, or with its owner.
        print(
            "Keep these leases alive while the lane works (one background process; "
            "it stops when each item closes, when the lane's shell exits, or when "
            "the dispatch ends): vigil assess code-dispatch heartbeat --keepalive "
            f"--claims-file {shlex.quote(str(snapshot))} --owner-pid $PPID &",
            file=sys.stderr,
        )
    print(json.dumps(result, indent=2, ensure_ascii=False))


def _done_invocation_problems(
    disposition: str, notes: str, skip_reason: str
) -> list[str]:
    """Closeout rules decidable from the invocation alone.

    These mirror `complete_queue_items`'s first refusals, which the backend
    still owns and still applies. Checking them here is not a second rule: it
    is the difference between learning that `clean` needs notes from `--help`
    and learning it from a refused write that already cost a coverage-file
    parse and a round trip. `--help` called `notes` optional, so there was
    nowhere else to learn it.
    """
    problems: list[str] = []
    if disposition == "clean" and not notes.strip():
        problems.append(
            "notes are required when disposition='clean'; pass them as the "
            "trailing <notes> positional after the coverage file"
        )
    if disposition == "skipped":
        stripped_reason = skip_reason.strip()
        if not stripped_reason:
            problems.append(
                "--skip-reason is required when disposition='skipped', one of: "
                + ", ".join(CODE_SKIP_REASONS)
            )
        elif stripped_reason not in CODE_SKIP_REASONS:
            problems.append(
                f"--skip-reason {stripped_reason!r} is not a standard skip "
                "reason; expected one of: " + ", ".join(CODE_SKIP_REASONS)
            )
    return problems


def _load_cwe_coverage(source: str) -> list:
    """The CWE coverage array from a file path, inline JSON, or ``-`` (stdin).

    A lane has the array in hand after counting its families, so inline JSON and
    a pipe are the same input as a file. The ``{"cwe_coverage": [...]}`` wrapper
    the request payload uses is unwrapped, and the unwrap is named on stderr.
    """
    text = source.strip()
    if text == "-":
        raw, origin = sys.stdin.read(), "stdin"
    elif text.startswith(("[", "{")):
        raw, origin = text, "inline JSON"
    else:
        source = resolve_input_path(source)
        path = Path(source)
        if not path.is_file():
            print(
                f"CWE coverage JSON file not found: {source} (pass a file path, inline "
                "JSON, or - to read stdin)",
                file=sys.stderr,
            )
            sys.exit(1)
        raw, origin = path.read_text(encoding="utf-8"), source
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(
            f"CWE coverage in {origin} is not valid JSON: {exc.msg} at line "
            f"{exc.lineno} column {exc.colno}",
            file=sys.stderr,
        )
        sys.exit(1)
    if isinstance(data, dict) and set(data) == {"cwe_coverage"}:
        data = data["cwe_coverage"]
        print(
            f"code-dispatch done: read the cwe_coverage array out of its wrapper object in {origin}.",
            file=sys.stderr,
        )
    if not isinstance(data, list):
        print(
            "CWE coverage payload must be a JSON array (or {\"cwe_coverage\": [...]}) "
            "like [{\"family\":\"ssrf\",\"effort\":80}]",
            file=sys.stderr,
        )
        sys.exit(1)
    return data


def _done(
    cfg,
    id_list: str,
    agent_name: str,
    lease_token: str,
    disposition: str,
    cwe_file: str,
    notes: str = "",
    *,
    dry_run: bool = False,
    skip_reason: str = "",
) -> None:
    ids = [_validate_single_id(id_list)]
    normalized_disposition = disposition.strip().lower()
    if normalized_disposition not in _DONE_DISPOSITIONS:
        route = _LEASE_CLOSING_VERBS.get(normalized_disposition.replace("_", "-"))
        print(
            f"ERROR: invalid disposition {disposition!r}; expected one of: {', '.join(_DONE_DISPOSITIONS)}"
            + (
                f". {route[1]} closes with its own verb: vigil assess code-dispatch "
                f"{route[0]} {ids[0]} {agent_name} {lease_token} {route[2]}"
                if route
                else ""
            ),
            file=sys.stderr,
        )
        sys.exit(1)

    # Before the coverage file is opened: an invocation the backend will refuse
    # on its shape costs nothing to catch here. A dry run still renders the
    # payload, then names them beside it and exits 1 without a request.
    invocation_problems = _done_invocation_problems(
        normalized_disposition, notes, skip_reason
    )
    if invocation_problems and not dry_run:
        for problem in invocation_problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        sys.exit(1)

    cwe_data = _load_cwe_coverage(cwe_file)
    if not cwe_data and normalized_disposition != 'skipped':
        print('CWE coverage must contain at least one entry for analyzed work', file=sys.stderr)
        sys.exit(1)
    for idx, entry in enumerate(cwe_data):
        if not isinstance(entry, dict):
            print(f"CWE coverage entry {idx} must be a JSON object", file=sys.stderr)
            sys.exit(1)
        family = str(entry.get("family", "")).strip()
        if not family:
            print(
                f"CWE coverage entry {idx} is missing family; expected entries like "
                "{\"family\":\"ssrf\",\"effort\":80}",
                file=sys.stderr,
            )
            sys.exit(1)
        try:
            float(entry.get("effort", 0))
        except (TypeError, ValueError):
            print(f"CWE coverage entry {idx} has a non-numeric effort", file=sys.stderr)
            sys.exit(1)

    payload: dict = {
        'item_ids': ids,
        'agent_name': agent_name,
        'lease_token': lease_token,
        'disposition': normalized_disposition,
    }
    if notes:
        payload['notes'] = notes
    payload['cwe_coverage'] = cwe_data
    if skip_reason:
        payload['skip_reason'] = skip_reason
    if dry_run:
        print("Dry run only; no queue state was changed.")
        print(json.dumps({"endpoint": "code/analysis-queue/done", "payload": payload}, indent=2, ensure_ascii=False))
        if invocation_problems:
            # The backend refuses the same shape, so there is nothing to send.
            for problem in invocation_problems:
                print(f"WOULD BE REFUSED: {problem}")
            sys.exit(1)
        # The backend runs every check the close runs and writes nothing; its
        # refusal raises here exactly as the real close's would.
        with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
            preview = client.post('code/analysis-queue/done', {**payload, 'dry_run': True})
        print(
            "Every check `done` runs passed against the attempt as it stands "
            "(lease, receipts, evidence, coverage); nothing was written."
        )
        print(json.dumps(preview, indent=2, ensure_ascii=False))
        return
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post('code/analysis-queue/done', payload)

    snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-done",
        label=normalized_disposition,
        payload=result,
        metadata={"command": "code-dispatch done", "item_ids": ids, "disposition": normalized_disposition},
    )
    updated = result.get('updated', 0) if isinstance(result, dict) else result
    if isinstance(result, dict) and result.get("already_applied"):
        print(f"Already applied ({normalized_disposition}): {result.get('total', len(ids))} item(s)")
    else:
        print(f"Marked done ({normalized_disposition}): {updated} item(s)")
    print(f"Saved audit snapshot: {snapshot.name}")
    if isinstance(result, dict) and result:
        print(json.dumps(result, indent=2, ensure_ascii=False))


def _heartbeat(cfg, item_id: str, agent_name: str, lease_token: str) -> None:
    item_id_value = _validate_single_id(item_id)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post('code/analysis-queue/heartbeat', {
            'item_id': item_id_value, 'agent_name': agent_name, 'lease_token': lease_token,
        })
    print(json.dumps(result, indent=2, ensure_ascii=False))


_DEFAULT_KEEPALIVE_SECONDS = 240
_MIN_KEEPALIVE_SECONDS = 30
# Below the backend's 10-minute stale-lease window, so one missed beat never
# lets the lease be reset.
_MAX_KEEPALIVE_SECONDS = 599
_MAX_TRANSIENT_HEARTBEAT_FAILURES = 3


_DEFAULT_KEEPALIVE_LIFETIME_SECONDS = 4 * 60 * 60
_MIN_KEEPALIVE_LIFETIME_SECONDS = 60
_MAX_KEEPALIVE_LIFETIME_SECONDS = 24 * 60 * 60


class _KeepaliveOptions(NamedTuple):
    every: int
    owner_pid: int | None
    max_lifetime: int


def _parse_keepalive_options(tokens: list[str]) -> _KeepaliveOptions | None:
    """``--keepalive [--every S] [--owner-pid PID] [--max-lifetime S]``, or None for one beat."""
    keepalive = False
    values: dict[str, int] = {}
    bounds = {
        "--every": (
            _MIN_KEEPALIVE_SECONDS, _MAX_KEEPALIVE_SECONDS,
            "seconds (the lease goes stale after 10 minutes without a heartbeat)",
        ),
        "--owner-pid": (1, 2**31 - 1, "(a live process id)"),
        "--max-lifetime": (
            _MIN_KEEPALIVE_LIFETIME_SECONDS, _MAX_KEEPALIVE_LIFETIME_SECONDS, "seconds",
        ),
    }
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--keepalive" and not keepalive:
            keepalive = True
            index += 1
        elif token in bounds and token not in values and index + 1 < len(tokens):
            value = tokens[index + 1]
            low, high, unit = bounds[token]
            if re.fullmatch(r"[0-9]+", value) is None or not (low <= int(value) <= high):
                print(
                    f"ERROR: {token} requires an integer between {low} and {high} {unit}",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            values[token] = int(value)
            index += 2
        else:
            print(f"Unknown, repeated or incomplete code-dispatch heartbeat option: {token}", file=sys.stderr)
            raise SystemExit(1)
    if values and not keepalive:
        print(
            f"ERROR: {', '.join(values)} only applies with --keepalive", file=sys.stderr
        )
        raise SystemExit(1)
    if not keepalive:
        return None
    return _KeepaliveOptions(
        every=values.get("--every", _DEFAULT_KEEPALIVE_SECONDS),
        owner_pid=values.get("--owner-pid"),
        max_lifetime=values.get("--max-lifetime", _DEFAULT_KEEPALIVE_LIFETIME_SECONDS),
    )


class _KeepaliveOwner(NamedTuple):
    pid: int
    identity: float
    label: str


# The processes between a shell command and this interpreter: the `vigil`
# helper execs `uv`, which runs Python, and a backgrounded command may sit
# under `nohup` or `env`. A shell is the command's own, and exits with it.
_KEEPALIVE_LAUNCHER_NAMES = frozenset(
    {"uv", "uvx", "vigil", "nohup", "env", "timeout", "gtimeout", "setsid", "stdbuf", "nice"}
)
_KEEPALIVE_SHELL_NAMES = frozenset({"sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh"})


def _process_label(process: psutil.Process) -> str:
    import psutil

    try:
        return process.name()
    except (psutil.Error, OSError):
        return "unknown"


def _keepalive_owner(explicit_pid: int | None) -> _KeepaliveOwner | None:
    """The process whose exit ends this keepalive.

    ``--owner-pid`` names it; pass the client that runs the lane (``$PPID`` in
    the shell command that starts the keepalive). Without it, the owner is the
    first ancestor above the launcher processes and the command's own shells,
    which is the client when that shell is still running; a backgrounded
    command whose shell already exited has no derivable owner.
    """
    import psutil

    if explicit_pid is not None:
        try:
            process = psutil.Process(explicit_pid)
            return _KeepaliveOwner(explicit_pid, process.create_time(), _process_label(process))
        except (psutil.Error, OSError):
            print(
                f"ERROR: --owner-pid {explicit_pid} is not a running process",
                file=sys.stderr,
            )
            raise SystemExit(1) from None
    try:
        ancestors = psutil.Process().parents()
    except (psutil.Error, OSError):
        return None
    names = [
        _process_label(process).lower().lstrip("-").rsplit("/", 1)[-1]
        for process in ancestors
    ]
    index = 0
    while index < len(ancestors) and (
        names[index] in _KEEPALIVE_LAUNCHER_NAMES or names[index].startswith("python")
    ):
        index += 1
    while index < len(ancestors) and names[index] in _KEEPALIVE_SHELL_NAMES:
        index += 1
    if index >= len(ancestors) or ancestors[index].pid <= 1:
        return None
    process = ancestors[index]
    try:
        return _KeepaliveOwner(process.pid, process.create_time(), _process_label(process))
    except (psutil.Error, OSError):
        return None


def _owner_alive(owner: _KeepaliveOwner) -> bool:
    """Whether the owner still runs: the same pid with the same start time."""
    import psutil

    try:
        process = psutil.Process(owner.pid)
        return (
            process.create_time() == owner.identity
            and process.status() != psutil.STATUS_ZOMBIE
        )
    except (psutil.Error, OSError):
        return False


class _KeepaliveSignal(Exception):
    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


def _raise_keepalive_signal(signum, _frame) -> None:
    raise _KeepaliveSignal(signum)


def _heartbeat_refusal_detail(exc: AssessError) -> str:
    _, _, body = str(exc).partition("\n")
    try:
        detail = json.loads(body).get("detail")
    except (json.JSONDecodeError, AttributeError):
        detail = None
    return detail if isinstance(detail, str) and detail else str(exc)


def _keepalive_outcome(
    cfg, item_id: int, agent_name: str, lease_token: str, refusal: AssessError
) -> int:
    """Classify a refused heartbeat from the item's own progress read: 0 or 1."""
    detail = _heartbeat_refusal_detail(refusal)
    try:
        with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
            progress = client.get(f"code/analysis-queue/{item_id}/progress")
    except AssessError as exc:
        print(
            f"code-dispatch heartbeat --keepalive: queue item {item_id} refused the "
            f"heartbeat ({detail}) and its progress could not be read ({exc}); stopping.",
            file=sys.stderr,
        )
        return 1
    if not isinstance(progress, dict):
        progress = {}
    row_status = str(progress.get("status") or "unknown")
    ours = (
        progress.get("agent_name") == agent_name and progress.get("lease_token") == lease_token
    )
    if ours and row_status != "processing":
        print(
            f"code-dispatch heartbeat --keepalive: queue item {item_id} closed under this "
            f"lease (status {row_status}); heartbeats stopped.",
            file=sys.stderr,
        )
        return 0
    if ours:
        print(
            f"code-dispatch heartbeat --keepalive: queue item {item_id} refused the "
            f"heartbeat under this lease: {detail}; stopping.",
            file=sys.stderr,
        )
        return 1
    holder = progress.get("agent_name") or "no agent"
    print(
        f"code-dispatch heartbeat --keepalive: this lease no longer holds queue item "
        f"{item_id}: it is {row_status}, held by {holder} ({detail}). Its results and "
        "closeout will be refused; stopping.",
        file=sys.stderr,
    )
    return 1


def _claim_leases(path_value: str) -> list[tuple[int, str, str]]:
    """Every lease a fetch claim names: ``(queue_item_id, agent_name, lease_token)``.

    The file is `code-dispatch fetch` stdout or its audit snapshot (one JSON
    array of claimed items). Every entry that lacks an identity is named at once,
    before any heartbeat is sent.
    """
    path = Path(path_value)
    if not path.is_file():
        print(f"Claims file not found: {path_value}", file=sys.stderr)
        raise SystemExit(1)
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        print(f"Claims file {path_value} is not a readable JSON array: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    if not isinstance(rows, list) or not rows:
        print(
            f"Claims file {path_value} must hold the non-empty JSON array "
            "`code-dispatch fetch` prints",
            file=sys.stderr,
        )
        raise SystemExit(1)
    leases: list[tuple[int, str, str]] = []
    problems: list[str] = []
    seen: set[int] = set()
    for position, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            problems.append(f"entry {position} is not a claimed item object")
            continue
        item_id = row.get("queue_item_id", row.get("id"))
        missing = [
            name
            for name, value in (
                ("queue_item_id", item_id),
                ("agent_name", row.get("agent_name")),
                ("lease_token", row.get("lease_token")),
            )
            if not (type(value) is int and value > 0 if name == "queue_item_id"
                    else isinstance(value, str) and value)
        ]
        if missing:
            problems.append(f"entry {position} lacks {', '.join(missing)}")
            continue
        if item_id in seen:
            problems.append(f"entry {position} repeats queue item {item_id}")
            continue
        seen.add(item_id)
        leases.append((int(item_id), str(row["agent_name"]), str(row["lease_token"])))
    if problems:
        print(
            f"Claims file {path_value} cannot name every lease: " + "; ".join(problems),
            file=sys.stderr,
        )
        raise SystemExit(1)
    return leases


# The live value of the backend's dispatch status vocabulary
# (`api/assessment_operator.py:_DISPATCH_STATUS`).
_DISPATCH_LIVE_STATUS = "in-progress"


def _dispatch_status(client, agent_name: str) -> str | None:
    """The dispatch row's status, '' when no dispatch has that agent_id, None if unread."""
    try:
        row = client.get(f"dispatches/{agent_name}")
    except AssessError as exc:
        return "" if str(exc).startswith("HTTP 404") else None
    return str(row.get("status") or "") if isinstance(row, dict) else None


def _keepalive_watch_ended(
    client,
    *,
    owner: _KeepaliveOwner | None,
    dispatches: set[str],
    deadline: float,
    max_lifetime: int,
) -> str:
    """Why this keepalive's owner is gone, or '' while every watch still holds."""
    if time.monotonic() >= deadline:
        return f"it reached its maximum lifetime of {max_lifetime}s"
    if owner is not None and not _owner_alive(owner):
        return f"its owner pid {owner.pid} ({owner.label}) ended"
    for agent_name in sorted(dispatches):
        status = _dispatch_status(client, agent_name)
        if status and vocabulary_key(status) != vocabulary_key(_DISPATCH_LIVE_STATUS):
            return f"dispatch {agent_name} is {status}"
    return ""


def _keepalive(cfg, leases: list[tuple[int, str, str]], options: _KeepaliveOptions) -> None:
    """Heartbeat each lease every ``options.every`` seconds until it, or its owner, ends.

    One process renews a whole lane. Each lease's own stop condition is the
    backend's answer about that lease: a closed item ends it with 0, a lease
    that was reset, adopted or reclaimed ends it with 1, and so does a refusal
    the item's progress cannot explain or three transport/5xx failures in a row.
    The loop runs while any lease is live and exits 0 only when every item closed
    under its lease.

    The keepalive also ends with its owner, so a lane that dies never holds its
    leases past the stale window: when the owner process exits, when the dispatch
    the leases were fetched under is no longer in progress, or at the maximum
    lifetime, it stops (exit 1) and the leases go stale for `reset-stale` or
    `adopt-lease`. SIGINT and SIGTERM stop the loop without touching a lease.
    """
    every = options.every
    live = list(leases)
    failures = {item_id: 0 for item_id, _agent, _token in leases}
    outcomes: dict[int, int] = {}
    owner = _keepalive_owner(options.owner_pid)
    deadline = time.monotonic() + options.max_lifetime
    previous_term = signal.signal(signal.SIGTERM, _raise_keepalive_signal)
    if len(leases) == 1:
        item_id, agent_name, _token = leases[0]
        print(
            f"code-dispatch heartbeat --keepalive: renewing queue item {item_id} for "
            f"{agent_name} every {every}s until the item closes or the lease moves.",
            file=sys.stderr,
        )
    else:
        print(
            f"code-dispatch heartbeat --keepalive: renewing {len(leases)} leases (queue "
            f"items {', '.join(str(item_id) for item_id, _a, _t in leases)}) every {every}s "
            "until each item closes or its lease moves.",
            file=sys.stderr,
        )
    dispatches: set[str] = set()
    watched: list[str] = []
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        for agent_name in sorted({agent for _item, agent, _token in leases}):
            status = _dispatch_status(client, agent_name)
            if status == "":
                watched.append(f"no dispatch {agent_name} to watch")
                continue
            dispatches.add(agent_name)
            watched.append(
                f"dispatch {agent_name} ({status or 'status unread'}) while it is "
                f"{_DISPATCH_LIVE_STATUS}"
            )
    watched.insert(
        0,
        f"owner pid {owner.pid} ({owner.label})"
        if owner is not None
        else "no owner process (none derivable; pass --owner-pid $PPID from the "
        "lane's shell to bind one)",
    )
    print(
        f"code-dispatch heartbeat --keepalive: watching {'; '.join(watched)}; runs at "
        f"most {options.max_lifetime}s.",
        file=sys.stderr,
    )

    def _end(lease: tuple[int, str, str], outcome: int) -> None:
        outcomes[lease[0]] = outcome
        live.remove(lease)

    try:
        while live:
            with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
                ended = _keepalive_watch_ended(
                    client, owner=owner, dispatches=dispatches, deadline=deadline,
                    max_lifetime=options.max_lifetime,
                )
                if ended:
                    held = ", ".join(str(item_id) for item_id, _a, _t in live)
                    print(
                        f"code-dispatch heartbeat --keepalive: stopping because {ended}. "
                        f"The leases on queue items {held} are no longer renewed and go "
                        "stale after 10 minutes, for `code-dispatch reset-stale` or "
                        "`adopt-lease`.",
                        file=sys.stderr,
                    )
                    raise SystemExit(1)
                for lease in list(live):
                    item_id, agent_name, lease_token = lease
                    try:
                        result = client.post('code/analysis-queue/heartbeat', {
                            'item_id': item_id, 'agent_name': agent_name,
                            'lease_token': lease_token,
                        })
                    except AssessError as exc:
                        transient = (
                            isinstance(exc, AssessTransportError)
                            or str(exc).startswith("HTTP 5")
                        )
                        if not transient:
                            if str(exc).startswith("HTTP 409"):
                                _end(lease, _keepalive_outcome(
                                    cfg, item_id, agent_name, lease_token, exc
                                ))
                            else:
                                print(
                                    f"code-dispatch heartbeat --keepalive: queue item "
                                    f"{item_id} refused the heartbeat: "
                                    f"{_heartbeat_refusal_detail(exc)}; stopping.",
                                    file=sys.stderr,
                                )
                                _end(lease, 1)
                            continue
                        failures[item_id] += 1
                        if failures[item_id] >= _MAX_TRANSIENT_HEARTBEAT_FAILURES:
                            print(
                                f"code-dispatch heartbeat --keepalive: {failures[item_id]} "
                                f"consecutive heartbeat failures for queue item {item_id} "
                                f"(last: {exc}); stopping. Check the backend, then "
                                f"`code-dispatch progress {item_id}` for the lease's state.",
                                file=sys.stderr,
                            )
                            _end(lease, 1)
                            continue
                        print(
                            f"WARN code-dispatch heartbeat --keepalive: heartbeat for queue "
                            f"item {item_id} failed ({exc}); retrying in {every}s",
                            file=sys.stderr,
                        )
                        continue
                    failures[item_id] = 0
                    beat_at = (
                        result.get("last_heartbeat_at") if isinstance(result, dict) else None
                    )
                    print(
                        f"code-dispatch heartbeat --keepalive: queue item {item_id} alive "
                        f"at {beat_at or 'an unreported time'}",
                        file=sys.stderr,
                    )
            if live:
                time.sleep(every)
    except (KeyboardInterrupt, _KeepaliveSignal) as exc:
        signum = exc.signum if isinstance(exc, _KeepaliveSignal) else signal.SIGINT
        held = ", ".join(f"queue item {item_id} by {agent}" for item_id, agent, _t in live)
        print(
            f"code-dispatch heartbeat --keepalive: stopped by {signal.Signals(signum).name}; "
            f"the lease stays held ({held}) until the item closes or the lease goes stale.",
            file=sys.stderr,
        )
        raise SystemExit(128 + int(signum)) from None
    finally:
        signal.signal(signal.SIGTERM, previous_term)
    lost = [item_id for item_id, outcome in outcomes.items() if outcome != 0]
    if len(leases) > 1:
        closed = [item_id for item_id, outcome in outcomes.items() if outcome == 0]
        print(
            "code-dispatch heartbeat --keepalive: every lease ended; closed under this "
            f"lane: {', '.join(map(str, closed)) or 'none'}; lost or refused: "
            f"{', '.join(map(str, lost)) or 'none'}.",
            file=sys.stderr,
        )
    raise SystemExit(1 if lost else 0)


def _report_queue_write(result: object, snapshot: Path, count_line: str) -> None:
    """Report one analysis-queue write: count line, audit snapshot, response body.

    The count line stays the verb's own: each names a different transition and
    reads a different response key.
    """
    print(count_line)
    print(f"Saved audit snapshot: {snapshot.name}")
    if isinstance(result, dict) and result:
        print(json.dumps(result, indent=2, ensure_ascii=False))


def _error(cfg, id_list: str, agent_name: str, lease_token: str, notes: str = "") -> None:
    ids = [_validate_single_id(id_list)]
    payload: dict = {'item_ids': ids, 'agent_name': agent_name, 'lease_token': lease_token}
    if notes:
        payload['notes'] = notes
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post('code/analysis-queue/error', payload)

    snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-error",
        label="items",
        payload=result,
        metadata={"command": "code-dispatch error", "item_ids": ids},
    )
    updated = result.get('updated', 0) if isinstance(result, dict) else result
    _report_queue_write(result, snapshot, f"Marked error: {updated} item(s)")


def _needs_context(
    cfg, id_list: str, agent_name: str, lease_token: str, expansion_file: str | None
) -> None:
    ids = [_validate_single_id(id_list)]

    payload: dict = {'item_ids': ids, 'agent_name': agent_name, 'lease_token': lease_token}
    if expansion_file:
        expansion_file = resolve_input_path(expansion_file, cfg.engagement_dir)
        ep = Path(expansion_file)
        if not ep.is_file():
            print(f"Expansion JSON file not found: {expansion_file}", file=sys.stderr)
            sys.exit(1)
        expansion = json.loads(ep.read_text(encoding="utf-8"))
        payload['expansion_request'] = expansion

    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post('code/analysis-queue/needs-context', payload)

    snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-needs-context",
        label="items",
        payload={"request": payload, "response": result},
        source_path=expansion_file,
        metadata={"command": "code-dispatch needs-context", "item_ids": ids},
    )
    _report_queue_write(result, snapshot, f"Marked needs-context: {id_list}")


def _scope_text(scope: dict[str, object] | None) -> str:
    """Render a lane scope the same way every diagnostic in this verb does."""
    return ", ".join(
        f"{key}={','.join(map(str, value)) if isinstance(value, list) else value}"
        for key, value in sorted((scope or {}).items())
    ) or "none"


def _reset_stale(cfg, minutes: int, scope: dict[str, object] | None = None) -> None:
    payload: dict[str, object] = {'minutes': minutes, **(scope or {})}
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post('code/analysis-queue/reset-stale', payload)

    snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-reset-stale",
        label=f"{minutes}m",
        payload=result,
        metadata={
            "command": "code-dispatch reset-stale",
            "minutes": minutes,
            "scope": scope or {},
        },
    )
    reset_count = result.get('reset', 0) if isinstance(result, dict) else 0
    _report_queue_write(
        result,
        snapshot,
        f"Reset {reset_count} stale item(s) (stuck > {minutes} min; "
        f"scope: {_scope_text(scope)})",
    )


def _release(
    cfg, item_id: str, agent_name: str, lease_token: str, reason: str
) -> None:
    """Hand a leased row back to unleased `pending` without a verdict.

    The terminal verbs all record what the reviewer concluded. A lane that
    cannot review the file it holds has no true conclusion to record, and
    inventing one ('clean', 'skipped', 'needs-context') puts a false verdict
    into coverage. This returns ownership and records only the reason.
    """
    payload: dict[str, object] = {
        "item_id": _validate_single_id(item_id),
        "agent_name": agent_name,
        "lease_token": lease_token,
        "reason": reason,
    }
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post("code/analysis-queue/release", payload)

    # The release has COMMITTED — the row is unleased and its receipts are
    # superseded — so the response is recorded before it is validated. A
    # refusal here would otherwise discard the only local evidence of a
    # state change the backend already made.
    snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-release",
        label=agent_name,
        payload=result,
        metadata={
            "command": "code-dispatch release",
            "item_id": payload["item_id"],
            "agent_name": agent_name,
            "reason": reason,
        },
    )
    if not isinstance(result, dict):
        print("Backend returned a non-object lease release response", file=sys.stderr)
        raise SystemExit(1)
    print(
        f"Released queue item {payload['item_id']} "
        f"({result.get('file_path', '?')}) from "
        f"{result.get('previous_agent_name', agent_name)} / "
        f"{result.get('previous_lease_token', lease_token)} back to unleased "
        f"pending; discarded {result.get('discarded_result_count', 0)} receipt(s)."
    )
    print(
        "No verdict was recorded for this file: it is owed exactly as if it had "
        "never been claimed, and this release earned no coverage credit."
    )
    print(f"Saved audit snapshot: {snapshot.name}")
    print(json.dumps(result, indent=2, ensure_ascii=False))


def _retry_error(cfg, id_list: str, reason: str = "") -> None:
    """C5.1: recover status='error' queue items back to 'pending' by id.

    Unlike `reset-stale` (time-windowed, 'processing' only), this is
    id-scoped and requires every id to currently be 'error' — the backend
    409s if any id has already moved (e.g. re-fetched, completed) since the
    operator listed it.
    """
    ids = _validate_id_list(id_list)
    payload: dict = {'item_ids': ids}
    if reason:
        payload['reason'] = reason
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post('code/analysis-queue/retry-error', payload)

    snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-retry-error",
        label="items",
        payload=result,
        metadata={"command": "code-dispatch retry-error", "item_ids": ids, "reason": reason},
    )
    retried = result.get('retried', 0) if isinstance(result, dict) else 0
    _report_queue_write(result, snapshot, f"Retried (error -> pending): {retried} item(s)")


def _withdraw(cfg, ids: list[int], reason: str) -> None:
    """Take back unclaimed directed attempts; any refused id fails the command."""
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post("code/analysis-queue/withdraw", {"item_ids": ids, "reason": reason})
    snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-withdraw",
        label="items",
        payload=result,
        metadata={"command": "code-dispatch withdraw", "item_ids": ids, "reason": reason},
    )
    withdrawn = result.get("withdrawn", []) if isinstance(result, dict) else []
    refused = result.get("refused", []) if isinstance(result, dict) else []
    print(f"Withdrew {len(withdrawn)} of {len(ids)} queue item(s)")
    for row in withdrawn:
        returned = ", ".join(str(tid) for tid in row.get("returned_trigger_ids") or []) or "none"
        print(
            f"  {row.get('queue_item_id')}: {row.get('file_path')} is "
            f"{row.get('file_analysis_status')} again under queue item "
            f"{row.get('predecessor_queue_item_id')} ({row.get('predecessor_status')}"
            + (f" {row['predecessor_disposition']}" if row.get("predecessor_disposition") else "")
            + f"); trigger(s) returned to pending: {returned}"
        )
    print(f"Saved audit snapshot: {snapshot.name}")
    for row in refused:
        print(f"  refused: {row.get('reason')}", file=sys.stderr)
    if refused or not isinstance(result, dict):
        print(
            f"code-dispatch withdraw: {len(refused)} queue item(s) refused; the others "
            "were withdrawn. `code-dispatch list --queue-mode trigger --status pending` "
            "lists the directed attempts still withdrawable.",
            file=sys.stderr,
        )
        sys.exit(1)


def _retry_needs_context(cfg, id_list: str, reason: str) -> None:
    """Recover status='needs_context' queue items back to 'pending' by id.

    The response snapshot is the same record `retry-error` writes, for the same
    reason: both verbs commit new current attempts, so an operator
    reconstructing a wave from `tools/analysis-state` would otherwise find a
    hole exactly where one of the two verbs' writes went. The *request* is not
    snapshotted — unlike the submit verbs, which carry an operator-authored
    items file that a partially applied batch could lose — because this
    invocation is two argv values and mints nothing.
    """
    ids = _validate_id_list(id_list)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post('code/analysis-queue/retry-needs-context', {
            'item_ids': ids, 'reason': reason,
        })

    snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-retry-needs-context",
        label="items",
        payload=result,
        metadata={
            "command": "code-dispatch retry-needs-context",
            "item_ids": ids,
            "reason": reason,
        },
    )
    retried = result.get('retried', 0) if isinstance(result, dict) else 0
    _report_queue_write(result, snapshot, f"Retried (needs_context -> pending): {retried} item(s)")


def _compile_queue_lookup(
    selectors: list[dict],
) -> tuple[set[str], set[tuple[int, str]], list[dict]]:
    """Index exact selectors once while retaining glob matching semantics."""

    unscoped_paths: set[str] = set()
    repo_paths: set[tuple[int, str]] = set()
    glob_selectors: list[dict] = []
    for selector in selectors:
        requested = str(selector.get("file_path", "")).strip()
        if any(character in requested for character in "*?["):
            glob_selectors.append(selector)
            continue
        repo_id = selector.get("repo_id")
        if repo_id in (None, ""):
            unscoped_paths.add(requested)
        elif type(repo_id) is int:
            repo_paths.add((repo_id, requested))
    return unscoped_paths, repo_paths, glob_selectors


def _compiled_queue_lookup_matches(
    row: dict,
    lookup: tuple[set[str], set[tuple[int, str]], list[dict]],
) -> bool:
    unscoped_paths, repo_paths, glob_selectors = lookup
    candidate = str(row.get("file_path", ""))
    if candidate in unscoped_paths:
        return True
    row_repo_id = row.get("repo_id")
    if type(row_repo_id) is int and (row_repo_id, candidate) in repo_paths:
        return True
    for selector in glob_selectors:
        requested = str(selector.get("file_path", "")).strip()
        repo_id = selector.get("repo_id")
        if repo_id not in (None, "") and row.get("repo_id") != repo_id:
            continue
        if fnmatch(candidate, requested):
            return True
    return False


class CodeFileListingChanged(Exception):
    """The ``code/files`` total moved while the listing was being paged.

    Distinct from the ``ValueError`` ``parse_code_file_page`` raises for a
    malformed envelope: `code-size-summary` reports which of the two happened.
    """


def page_code_files(
    client,
    *,
    page_size: int,
    context: str,
    repo_id: int | None = None,
    consume: Callable[[list[dict]], None],
) -> None:
    """Walk the bounded ``code/files`` listing, handing each page to `consume`.

    One walk for the three verbs that read this listing: the limit/offset
    composition, `parse_code_file_page` as the sole validator, and the pinned
    total that detects a listing which changed underneath them. What a page
    MEANS, and what a failed walk tells the operator, stays at the call site.
    """
    offset = 0
    expected_total: int | None = None
    while True:
        endpoint = f"code/files?limit={page_size}&offset={offset}"
        if repo_id is not None:
            endpoint += f"&repo_id={int(repo_id)}"
        items, total, has_more = parse_code_file_page(
            client.get(endpoint), expected_offset=offset, context=context
        )
        if expected_total is None:
            expected_total = total
        elif total != expected_total:
            raise CodeFileListingChanged(context)
        consume(items)
        if not has_more:
            return
        offset += len(items)


def _fetch_code_files(cfg, selectors: list[dict]) -> list[dict]:
    lookup = _compile_queue_lookup(selectors)
    matched_by_id: dict[int, dict] = {}

    def _keep_matches(items: list[dict]) -> None:
        for row in items:
            if not _compiled_queue_lookup_matches(row, lookup):
                continue
            file_id = row.get("id")
            if type(file_id) is not int or file_id <= 0:
                raise ValueError("code/files row carries an invalid id")
            matched_by_id[file_id] = row
            if len(matched_by_id) > _MAX_QUEUE_LOOKUP_MATCHES:
                print(
                    "Queue path lookup exceeds the bounded match cap of "
                    f"{_MAX_QUEUE_LOOKUP_MATCHES}; split broad globs into smaller "
                    "path or repository selections",
                    file=sys.stderr,
                )
                sys.exit(1)

    try:
        with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
            page_code_files(
                client,
                page_size=_CODE_FILE_LOOKUP_PAGE_SIZE,
                context="code queue file lookup response",
                consume=_keep_matches,
            )
    except (ValueError, CodeFileListingChanged):
        print("Could not fetch code files for queue normalization", file=sys.stderr)
        sys.exit(1)
    return list(matched_by_id.values())


def _normalize_string_list(value) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        result: list[str] = []
        for item in value:
            if item in (None, ""):
                continue
            if isinstance(item, str):
                result.append(item)
            else:
                result.append(json.dumps(item, ensure_ascii=False, sort_keys=True))
        return result
    if isinstance(value, str):
        return [value]
    return [json.dumps(value, ensure_ascii=False, sort_keys=True)]


# Every key that selects one file for a queue attempt. `queue_item_id` is the id
# `list`, `fetch` and the dispatch prompts all hand the operator, so it must be
# usable as a selector without a translation step the operator has to invent.
_QUEUE_LEAF_SELECTORS = ("file_id", "file_path", "queue_item_id")


def _flatten_queue_specs(item, inherited: dict | None = None) -> list[dict]:
    if not isinstance(item, dict):
        print(
            "Queue items must be JSON objects, not bare values: name one file per "
            f"item with {' or '.join(_QUEUE_LEAF_SELECTORS)} (plus optional "
            "repo_id, priority, batch_theme, slot_types, guidance_hypotheses), or "
            "wrap a list in items/batches/files/file_paths. Example: "
            '[{"queue_item_id": 41, "batch_theme": "reread"}]',
            file=sys.stderr,
        )
        sys.exit(1)

    inherited_fields = dict(inherited or {})
    for key in ('priority', 'batch_theme', 'slot_types', 'guidance_hypotheses', 'repo_id'):
        if key in item and item[key] not in (None, ""):
            inherited_fields[key] = item[key]

    for collection_key in ('items', 'batches'):
        if collection_key in item:
            collection = item.get(collection_key)
            if not isinstance(collection, list):
                print(f"Queue field '{collection_key}' must be a JSON array", file=sys.stderr)
                sys.exit(1)
            flattened: list[dict] = []
            for child in collection:
                flattened.extend(_flatten_queue_specs(child, inherited_fields))
            return flattened

    if 'files' in item:
        collection = item.get('files')
        if not isinstance(collection, list):
            print("Queue field 'files' must be a JSON array", file=sys.stderr)
            sys.exit(1)
        flattened = []
        for child in collection:
            if isinstance(child, str):
                child_item = {'file_path': child}
            elif isinstance(child, dict):
                child_item = child
            else:
                print("Queue 'files' entries must be strings or JSON objects", file=sys.stderr)
                sys.exit(1)
            flattened.extend(_flatten_queue_specs(child_item, inherited_fields))
        return flattened

    if 'file_paths' in item:
        collection = item.get('file_paths')
        if not isinstance(collection, list):
            print("Queue field 'file_paths' must be a JSON array", file=sys.stderr)
            sys.exit(1)
        flattened = []
        for file_path in collection:
            flattened.extend(_flatten_queue_specs({'file_path': file_path}, inherited_fields))
        return flattened

    if 'path' in item and 'file_path' not in item:
        item = dict(item)
        item['file_path'] = item.pop('path')
    if 'glob' in item and 'file_path' not in item:
        item = dict(item)
        item['file_path'] = item.pop('glob')

    if any(key in item for key in _QUEUE_LEAF_SELECTORS):
        leaf = dict(inherited_fields)
        leaf.update(item)
        return [leaf]

    print(
        "Queue item is missing "
        f"{'/'.join(_QUEUE_LEAF_SELECTORS)} or a supported batch wrapper",
        file=sys.stderr,
    )
    sys.exit(1)


def _file_ids_for_path(
    file_path: str, repo_id: int | None, code_files: list[dict], *, noun: str
) -> list[int]:
    """The code-file ids one path selector names, or the refusal it earns.

    A queue item and a classification item resolve a path by the same rule — a
    glob matches every row it fits, an exact path must name exactly one, and an
    explicit repo_id narrows the matches first — so the rule lives here once and
    only the noun in the two refusals is the caller's.
    """
    has_glob = any(ch in file_path for ch in "*?[")
    matches: list[dict] = []
    for row in code_files:
        candidate = str(row.get('file_path', ''))
        if has_glob:
            if fnmatch(candidate, file_path):
                matches.append(row)
        elif candidate == file_path:
            matches.append(row)

    if repo_id is not None:
        matches = [row for row in matches if int(row.get('repo_id', -1)) == repo_id]

    if not matches:
        print(f"No code file found for {noun} path: {file_path}", file=sys.stderr)
        sys.exit(1)

    if not has_glob and len(matches) > 1:
        print(
            f"Ambiguous {noun} path {file_path!r}; include file_id or repo_id to disambiguate",
            file=sys.stderr,
        )
        sys.exit(1)

    return [int(row['id']) for row in matches]


def _resolve_queue_file_ids(
    item: dict, code_files: list[dict], queue_rows: _QueueRowLookup | None = None
) -> list[int]:
    queue_item_id = item.get('queue_item_id')
    if queue_item_id not in (None, ""):
        # One selector per item, exactly as `_requeue_item` demands: a queue
        # item id already names the file, so a second selector beside it is an
        # unresolvable instruction rather than extra confirmation.
        conflicting = [
            key
            for key in ("file_id", "file_path")
            if item.get(key) not in (None, "")
        ]
        if conflicting:
            print(
                f"ERROR: queue item names both queue_item_id and "
                f"{', '.join(conflicting)}; supply exactly one selector",
                file=sys.stderr,
            )
            sys.exit(1)
        if type(queue_item_id) is not int or queue_item_id <= 0:
            print(f"Invalid queue queue_item_id: {queue_item_id!r}", file=sys.stderr)
            sys.exit(1)
        lookup = _QUEUE_ROWS_NOT_READ if queue_rows is None else queue_rows
        row = lookup.rows.get(queue_item_id)
        if row is None:
            if lookup.exhaustive:
                print(
                    f"No current-generation queue row found for queue_item_id "
                    f"{queue_item_id}; re-read it with `code-dispatch list` "
                    f"or `code-dispatch progress {queue_item_id}`",
                    file=sys.stderr,
                )
            else:
                # The walk stopped short, so this id was never checked. Saying
                # the row is gone would send the operator to re-queue a file
                # whose attempt may be alive.
                print(
                    f"Could not reach queue_item_id {queue_item_id}: "
                    f"{lookup.unreached_detail()}, which is not proof the row "
                    f"is gone; read it directly with `code-dispatch progress "
                    f"{queue_item_id}`, or narrow the listing with "
                    "`code-dispatch list --repo-id <id> --path-prefix <path>` "
                    "and re-run with the id it shows",
                    file=sys.stderr,
                )
            sys.exit(1)
        resolved_file_id = row.get("file_id")
        if type(resolved_file_id) is not int or resolved_file_id <= 0:
            print(
                f"Queue row {queue_item_id} carries an invalid file_id",
                file=sys.stderr,
            )
            sys.exit(1)
        return [resolved_file_id]

    file_id = item.get('file_id')
    if file_id not in (None, ""):
        if type(file_id) is not int or file_id <= 0:
            print(f"Invalid queue file_id: {file_id!r}", file=sys.stderr)
            sys.exit(1)
        return [file_id]

    file_path = str(item.get('file_path', '')).strip()
    if not file_path:
        print(
            "Queue item must include "
            f"{' or '.join(_QUEUE_LEAF_SELECTORS)}",
            file=sys.stderr,
        )
        sys.exit(1)

    repo_id = item.get('repo_id')
    if repo_id not in (None, ""):
        if type(repo_id) is not int or repo_id <= 0:
            print(f"Invalid queue repo_id: {repo_id!r}", file=sys.stderr)
            sys.exit(1)
    else:
        repo_id = None

    return _file_ids_for_path(file_path, repo_id, code_files, noun="queue")


def _normalize_queue_items(cfg, raw_items: list[dict], *, mode: str = "initial") -> list[dict]:
    flattened: list[dict] = []
    for item in raw_items:
        flattened.extend(_flatten_queue_specs(item))
        if len(flattened) > _MAX_QUEUE_NORMALIZED_ITEMS:
            print(
                "Queue input exceeds the bounded item cap of "
                f"{_MAX_QUEUE_NORMALIZED_ITEMS}; split it into smaller submissions",
                file=sys.stderr,
            )
            sys.exit(1)

    # `queue_item_id` names an attempt that already exists, so it selects a file
    # for a DEEPER pass and never for an initial one — an initial submission
    # against it could only conflict with the row the id came from.
    if mode != "reanalysis":
        misplaced = [
            entry["queue_item_id"]
            for entry in flattened
            if entry.get("queue_item_id") not in (None, "")
        ]
        if misplaced:
            print(
                "Queue item selects by queue_item_id "
                f"({', '.join(str(value) for value in misplaced)}), which names an "
                "attempt that already exists. Use `code-dispatch reanalyze "
                "<queue-items-json-file> <reason>` for a deeper pass, or select by "
                "file_id/file_path for initial queueing.",
                file=sys.stderr,
            )
            sys.exit(1)

    # A queue_item_id resolves through the queue listing (whose rows carry
    # file_id); a path resolves through the code/files inventory. Each lookup
    # runs once for the whole submission, never per item.
    requested_queue_item_ids = {
        entry["queue_item_id"]
        for entry in flattened
        if type(entry.get("queue_item_id")) is int and entry["queue_item_id"] > 0
    }
    queue_rows = _QUEUE_ROWS_NOT_READ
    if requested_queue_item_ids:
        with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
            queue_rows = _queue_rows_by_item_id(
                client, requested_queue_item_ids, read_to_end=True
            )
    lookup_selectors = [
        entry
        for entry in flattened
        if entry.get("file_id") in (None, "")
        and entry.get("queue_item_id") in (None, "")
    ]
    code_files = _fetch_code_files(cfg, lookup_selectors) if lookup_selectors else []

    normalized: list[dict] = []
    seen: set[str] = set()
    for entry in flattened:
        if entry.get('context_id') not in (None, ""):
            print(
                "Queue item includes obsolete field `context_id`. "
                "The hunt queue is file-level only and carries file_id plus metadata such as "
                "batch_theme, slot_types, guidance_hypotheses, and structural-index context.",
                file=sys.stderr,
            )
            sys.exit(1)

        file_ids = _resolve_queue_file_ids(entry, code_files, queue_rows)
        # Omitted, the backend fills it from the file's stored analysis_priority
        # and refuses only a supplied value that disagrees.
        priority = entry.get('priority')
        if priority == "":
            priority = None
        if priority is not None and type(priority) is not int:
            print("Queue priority must be an integer", file=sys.stderr)
            sys.exit(1)
        if priority is not None and not 0 <= priority <= 100:
            print("Queue priority must be between 0 and 100", file=sys.stderr)
            sys.exit(1)
        for file_id in file_ids:
            normalized_item: dict = {
                'file_id': file_id,
                'batch_theme': str(entry.get('batch_theme', '')),
                'slot_types': _normalize_string_list(entry.get('slot_types')),
                'guidance_hypotheses': _normalize_string_list(entry.get('guidance_hypotheses')),
            }
            if priority is not None:
                normalized_item['priority'] = priority
            supersedes = entry.get("supersedes")
            if supersedes is not None:
                if type(supersedes) is not int or supersedes <= 0:
                    print("Queue supersedes must be a positive integer row ID", file=sys.stderr)
                    sys.exit(1)
                normalized_item["supersedes"] = supersedes

            dedupe_key = json.dumps(normalized_item, sort_keys=True, ensure_ascii=False)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            normalized.append(normalized_item)
            if len(normalized) > _MAX_QUEUE_NORMALIZED_ITEMS:
                print(
                    "Expanded queue selection exceeds the bounded item cap of "
                    f"{_MAX_QUEUE_NORMALIZED_ITEMS}; split globs or metadata variants "
                    "into smaller submissions",
                    file=sys.stderr,
                )
                sys.exit(1)

    return normalized


def _queue(
    cfg,
    queue_items_file: str,
    *,
    mode: str = "initial",
    reason: str = "",
) -> None:
    """Queue analysis items into the backend analysis queue.

    Items may include batch_theme, slot_types, and guidance_hypotheses fields
    alongside the existing format; these are normalized (a supplied priority
    validated, an omitted one left to the backend, string lists flattened)
    before posting.
    """
    queue_items_file = resolve_input_path(queue_items_file, cfg.engagement_dir)
    fp = Path(queue_items_file)
    if not fp.is_file():
        print(f"Queue items JSON file not found: {queue_items_file}", file=sys.stderr)
        sys.exit(1)

    try:
        raw_items = read_bounded_regular_file(
            fp,
            max_bytes=_MAX_QUEUE_INPUT_BYTES,
            label="queue input",
        )
    except (OSError, ValueError) as exc:
        print(
            "Queue items file exceeds the bounded input cap or cannot be read "
            f"safely: {exc}",
            file=sys.stderr,
        )
        sys.exit(1)
    items = json.loads(raw_items)
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list):
        print("Queue items file must contain a JSON array or object", file=sys.stderr)
        sys.exit(1)

    normalized_items = _normalize_queue_items(cfg, items, mode=mode)
    if not normalized_items:
        print("Queue input does not contain any queue items", file=sys.stderr)
        sys.exit(1)

    normalized_mode = str(mode).strip().lower()
    normalized_reason = str(reason).strip()
    if normalized_mode not in {"initial", "reanalysis"}:
        print("Queue mode must be initial or reanalysis", file=sys.stderr)
        sys.exit(1)
    if normalized_mode == "reanalysis" and not normalized_reason:
        print("Reanalysis reason is required", file=sys.stderr)
        sys.exit(1)
    if normalized_mode == "initial" and any(
        item.get("supersedes") is not None for item in normalized_items
    ):
        print("Initial queue items must not set supersedes", file=sys.stderr)
        sys.exit(1)

    command_name = (
        "code-dispatch reanalyze"
        if normalized_mode == "reanalysis"
        else "code-dispatch queue"
    )
    submit_queue_items(
        cfg,
        raw_items=items,
        normalized_items=normalized_items,
        mode=normalized_mode,
        reason=normalized_reason,
        label=fp.stem,
        command_name=command_name,
        source_path=str(fp),
    )


def submit_queue_items(
    cfg,
    *,
    raw_items: list,
    normalized_items: list[dict],
    mode: str,
    reason: str,
    label: str,
    command_name: str,
    source_path: str = "",
) -> None:
    """The one audited write path into the backend analysis queue.

    Every caller that creates queue rows goes through here so the submit /
    response snapshot pair, the batching, the outcome vocabulary and the
    non-zero exit on a conflict have exactly one implementation — the backend
    still owns the canonical-attempt and live-lease rules it enforces.
    """
    request_payload: dict[str, object] = {"mode": mode, "items": normalized_items}
    if mode == "reanalysis":
        request_payload["reason"] = reason

    submit_snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-submit",
        label=label,
        payload={
            "input": raw_items,
            "normalized": normalized_items,
            "mode": mode,
            "reason": reason,
        },
        source_path=source_path,
        metadata={
            "command": command_name,
            "mode": mode,
            "count": len(normalized_items),
        },
    )
    totals = {
        "inserted": 0,
        "updated": 0,
        "already_active": 0,
        "conflicts": 0,
        "reanalysis": 0,
    }
    reported_outcomes: list[dict] = []
    response_snapshots: list[Path] = []
    batch_count = (
        len(normalized_items) + _QUEUE_SUBMISSION_BATCH_SIZE - 1
    ) // _QUEUE_SUBMISSION_BATCH_SIZE
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        for batch_index, start in enumerate(
            range(0, len(normalized_items), _QUEUE_SUBMISSION_BATCH_SIZE),
            start=1,
        ):
            batch = normalized_items[start : start + _QUEUE_SUBMISSION_BATCH_SIZE]
            batch_payload = dict(request_payload)
            batch_payload["items"] = batch
            # A batch that fits the default budget is sent unchanged; only a
            # batch whose per-item work exceeds it needs a wider one.
            batch_timeout = _QUEUE_SUBMISSION_SECONDS_PER_ITEM * len(batch)
            result = client.post(
                "code/analysis-queue",
                batch_payload,
                **(
                    {"read_timeout": batch_timeout}
                    if batch_timeout > DEFAULT_READ_TIMEOUT_SECONDS
                    else {}
                ),
            )
            response = result if isinstance(result, dict) else {}
            for key in totals:
                totals[key] += int(response.get(key, len(batch) if key == "inserted" else 0))
            outcomes = response.get("outcomes", [])
            if isinstance(outcomes, list) and len(reported_outcomes) < _MAX_QUEUE_REPORTED_OUTCOMES:
                remaining = _MAX_QUEUE_REPORTED_OUTCOMES - len(reported_outcomes)
                reported_outcomes.extend(
                    outcome for outcome in outcomes[:remaining] if isinstance(outcome, dict)
                )
            batch_label = (
                label if batch_count == 1 else f"{label}-batch-{batch_index:04d}"
            )
            response_snapshots.append(
                write_json_snapshot(
                    cfg.engagement_dir,
                    category="code-queue-response",
                    label=batch_label,
                    payload=result,
                    source_path=str(submit_snapshot),
                    metadata={
                        "command": command_name,
                        "mode": mode,
                        "count": len(batch),
                        "batch": batch_index,
                        "batches": batch_count,
                    },
                )
            )
    inserted_count = totals["inserted"]
    updated_count = totals["updated"]
    already_active_count = totals["already_active"]
    conflict_count = totals["conflicts"]
    reanalysis_count = totals["reanalysis"]
    print(
        "Queue outcomes: "
        f"inserted={inserted_count}, updated={updated_count}, "
        f"already-active={already_active_count}, conflicts={conflict_count}, "
        f"reanalysis={reanalysis_count}"
    )
    if reanalysis_count:
        _report_suspended_predecessors(reported_outcomes, reanalysis_count)
    snapshot_names = ", ".join(path.name for path in response_snapshots)
    print(f"Audit snapshots: {submit_snapshot.name}, {snapshot_names}")
    print(
        json.dumps(
            {
                "batches_completed": len(response_snapshots),
                "batches_total": batch_count,
                "outcomes": reported_outcomes,
                "outcomes_truncated": sum(totals.values()) > len(reported_outcomes),
                **totals,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    if conflict_count:
        print(
            f"Queue submission reported {conflict_count} conflict(s)",
            file=sys.stderr,
        )
        sys.exit(1)


# Where the per-item outcome names the attempt this one supersedes. The request
# field is `supersedes`, so that is the name read first; the stored column name
# is accepted too, because the response is the backend's to shape.
_PREDECESSOR_OUTCOME_FIELDS = (
    "supersedes",
    "reanalysis_of_queue_item_id",
    "predecessor_queue_item_id",
)


def _report_suspended_predecessors(
    outcomes: list[dict], reanalysis_count: int
) -> None:
    """State, per file, that the predecessor's verdict no longer counts.

    Exactly one attempt per file is canonical, so the moment a reanalysis row
    is inserted the predecessor's `done` receipts stop satisfying coverage —
    the file reads as unanalyzed again, the gate can regress, and if the
    re-review never closes it stays that way. That is the intended invariant,
    not a defect; what was missing is anyone saying so at the moment it
    happens, rather than leaving an unexplained coverage drop to be discovered
    later in `code-coverage`.
    """
    reanalyzed = [
        outcome
        for outcome in outcomes
        if isinstance(outcome, dict) and outcome.get("outcome") == "reanalysis"
    ]
    print(
        f"\n{reanalysis_count} file(s) now carry a new attempt. Each "
        "predecessor's verdict and coverage credit are SUSPENDED until the new "
        "attempt reaches a terminal disposition: the file counts as unanalyzed "
        "until then, and a re-review that never closes leaves it that way. "
        "Close every new attempt, or `code-dispatch list --stale-minutes N` "
        "and recover it. Each new row's `reanalysis_of_queue_item_id` in "
        "`code-dispatch list` names the predecessor it suspended."
    )
    for outcome in reanalyzed:
        predecessor = next(
            (
                outcome[field]
                for field in _PREDECESSOR_OUTCOME_FIELDS
                if type(outcome.get(field)) is int
            ),
            None,
        )
        subject = outcome.get("file_path") or f"file {outcome.get('file_id', '?')}"
        predecessor_text = (
            f"queue item {predecessor}" if predecessor is not None else "its predecessor"
        )
        print(
            f"  {subject}: {predecessor_text} suspended; new attempt "
            f"{outcome.get('queue_item_id', '?')}"
        )
    if reanalysis_count > len(reanalyzed):
        print(
            f"  ... {reanalysis_count - len(reanalyzed)} further suspended "
            "predecessor(s); the per-item outcomes are in the response snapshots"
        )


# One strict selector per input. `list-triggers` rows carry `id` AND
# `target_file_path`, so trigger_id wins over the path it already implies;
# file_id and trigger_id name different rows and are never both accepted.
_TRIGGER_ID_FIELDS = ("trigger_id", "id")
_TRIGGER_PATH_FIELDS = ("file_path", "target_file_path")
_TRIGGER_PAYLOAD_FIELDS = ("priority", "batch_theme", "slot_types", "guidance_hypotheses")
# Durable trigger-row columns. The backend rehydrates these onto the queue row
# from its own tables, so echoing them back as free context only duplicates
# state — `vuln_class` and `reason` are the specialist's words and stay.
_TRIGGER_ROW_FIELDS = frozenset({
    "id",
    "trigger_id",
    "engagement_id",
    "repo_id",
    "repo_generation",
    "source_queue_item_id",
    "source_file_id",
    "source_file_path",
    "target_file_id",
    "target_file_path",
    "resolved_target_file_path",
    "resolved_queue_item_id",
    "status",
    "resolution_note",
    "source_manifest_digest",
    "source_superseded_at",
    "source_supersession_reason",
    "replacement_repo_generation",
    "created_at",
    "updated_at",
})


_REQUEUE_RESPONSE_COUNTS = (
    "input_trigger_count",
    "target_count",
    "inserted",
    "already_queued",
    "already_completed",
    "blocked",
    "reopened_terminal_files",
)


def _require_positive_int(value: object, label: str) -> int:
    if type(value) is not int or value <= 0:
        print(f"ERROR: {label} must be a positive integer", file=sys.stderr)
        raise SystemExit(1)
    return value


def _requeue_item(trigger: object, index: int) -> dict:
    """Normalize one trigger input into the backend's strict requeue item."""
    if not isinstance(trigger, dict):
        print(
            f"ERROR: trigger {index} must be a JSON object naming one target; "
            "a bare id is not a selector",
            file=sys.stderr,
        )
        raise SystemExit(1)

    item: dict = {}
    file_id = trigger.get("file_id")
    trigger_id = next(
        (trigger[field] for field in _TRIGGER_ID_FIELDS if trigger.get(field) is not None),
        None,
    )
    if file_id is not None and trigger_id is not None:
        print(
            f"ERROR: trigger {index} names both file_id and trigger_id; supply "
            "exactly one selector",
            file=sys.stderr,
        )
        raise SystemExit(1)
    if file_id is not None:
        item["file_id"] = _require_positive_int(file_id, f"trigger {index} file_id")
    elif trigger_id is not None:
        item["trigger_id"] = _require_positive_int(
            trigger_id, f"trigger {index} trigger_id"
        )
    else:
        file_path = next(
            (
                str(trigger[field]).strip()
                for field in _TRIGGER_PATH_FIELDS
                if str(trigger.get(field) or "").strip()
            ),
            "",
        )
        if not file_path:
            print(
                f"ERROR: trigger {index} needs file_id, trigger_id/id, or "
                "file_path/target_file_path",
                file=sys.stderr,
            )
            raise SystemExit(1)
        item["file_path"] = file_path
        if trigger.get("repo_id") is not None:
            item["repo_id"] = _require_positive_int(
                trigger["repo_id"], f"trigger {index} repo_id"
            )

    if trigger.get("reason"):
        item["reason"] = str(trigger["reason"])
    for field in _TRIGGER_PAYLOAD_FIELDS:
        if trigger.get(field) is not None:
            item[field] = trigger[field]
    context = {
        key: value
        for key, value in trigger.items()
        if key not in _TRIGGER_ROW_FIELDS
        and key not in _TRIGGER_PAYLOAD_FIELDS
        and key not in {"file_id", "file_path", "reason"}
    }
    context["source"] = "cross_file_trigger"
    item["trigger_context"] = context
    return item


def _requeue_triggers(cfg, triggers_file: str) -> None:
    """Requeue cross-file triggers as new analysis queue items.

    Accepts a bare array or an object holding `cross_file_triggers`/`triggers`/
    `items`, so both an analysis result's trigger array and `list-triggers`
    output are consumable unchanged. Every input is reduced to exactly one
    selector before the write, and the response's per-target outcomes decide the
    exit status: a batch that left any target blocked or any selector
    unresolved is not a success.
    """
    triggers_file = resolve_input_path(triggers_file, cfg.engagement_dir)
    fp = Path(triggers_file)
    if not fp.is_file():
        print(f"Triggers JSON file not found: {triggers_file}", file=sys.stderr)
        sys.exit(1)

    raw = json.loads(fp.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        triggers = raw.get(
            "cross_file_triggers", raw.get("triggers", raw.get("items", []))
        )
    elif isinstance(raw, list):
        triggers = raw
    else:
        print("Triggers file must contain a JSON array or object", file=sys.stderr)
        sys.exit(1)

    if not isinstance(triggers, list) or not triggers:
        print("Triggers file does not contain any triggers to requeue", file=sys.stderr)
        sys.exit(1)

    items = [_requeue_item(trigger, index) for index, trigger in enumerate(triggers)]

    submit_snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-requeue-triggers",
        label=fp.stem,
        payload=items,
        source_path=str(fp),
        metadata={"command": "code-dispatch requeue-triggers", "count": len(items)},
    )
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post('code/analysis-queue/requeue', {'items': items})

    response_snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-queue-requeue-response",
        label=fp.stem,
        payload=result,
        source_path=str(submit_snapshot),
        metadata={"command": "code-dispatch requeue-triggers", "count": len(items)},
    )
    if not isinstance(result, dict):
        print("Backend returned a non-object requeue response", file=sys.stderr)
        sys.exit(1)

    counts: dict[str, int] = {}
    for field in _REQUEUE_RESPONSE_COUNTS:
        value = result.get(field)
        if type(value) is not int:
            # Exit status depends on these, so an absent count must fail closed
            # rather than read as zero blocked targets.
            print(f"Requeue response is missing the {field} count", file=sys.stderr)
            sys.exit(1)
        counts[field] = value
    blocked = counts["blocked"]
    not_found = result.get("not_found") or []
    ambiguous = result.get("ambiguous") or []
    print(
        f"Requeued {counts['input_trigger_count']} trigger input(s) across "
        f"{counts['target_count']} target(s): "
        f"inserted={counts['inserted']}, "
        f"already-queued={counts['already_queued']}, "
        f"already-completed={counts['already_completed']}, "
        f"blocked={blocked}"
    )
    reopened = counts["reopened_terminal_files"]
    if reopened:
        print(f"  reopened {reopened} terminal file(s) with a new trigger attempt")
    resolved_ids = result.get("resolved_trigger_ids") or []
    if resolved_ids:
        print(
            f"  resolved trigger(s) {', '.join(str(tid) for tid in resolved_ids)}: "
            "the target's current review was claimed after each was raised and "
            "carried it or scored its vuln_class; no new attempt was queued for them"
        )
    print(f"Audit snapshots: {submit_snapshot.name}, {response_snapshot.name}")
    print(json.dumps(result, indent=2, ensure_ascii=False))

    outcomes = result.get("outcomes")
    if isinstance(outcomes, list):
        for outcome in outcomes:
            if isinstance(outcome, dict) and outcome.get("outcome") == "blocked":
                print(
                    f"  blocked: {outcome.get('file_path', '?')} "
                    f"(file_id={outcome.get('file_id', '?')}) — "
                    f"{outcome.get('detail', 'no reason reported')}",
                    file=sys.stderr,
                )
    for label in not_found:
        print(f"  not found: {label}", file=sys.stderr)
    for label in ambiguous:
        print(f"  ambiguous without repo_id: {label}", file=sys.stderr)
    _name_depth_floor_alternative(triggers, triggers_file, result.get("outcomes"))
    if blocked or not_found or ambiguous:
        print(
            f"code-dispatch requeue-triggers: {blocked} blocked target(s), "
            f"{len(not_found)} unresolved and {len(ambiguous)} ambiguous "
            "selector(s). Unblocked targets were committed; re-check each "
            "reported selector against `code-dispatch list-triggers` and "
            "`code-dispatch list` before retrying.",
            file=sys.stderr,
        )
        sys.exit(1)


TRIGGER_ORIGINS = ("depth_floor", "cross_file")
# `GET code/triggers` page size: the backend's maximum (`TRIGGER_PAGE_MAX`).
_TRIGGER_PAGE_SIZE = 1000


class _TriggerSelection(NamedTuple):
    """The CLI-side narrowing of one `list-triggers` read.

    Values of one repeatable flag are alternatives; every given flag must match.
    ``repo_id`` is the only one the backend filters on.
    """

    origin: str | None = None
    vuln_classes: tuple[str, ...] = ()
    path_prefixes: tuple[str, ...] = ()
    repo_id: int | None = None
    summary: bool = False
    # The printed slice of the selected rows: ``limit`` None prints the default
    # page (`TRIGGER_PRINT_PAGE`), ``print_all`` every row.
    limit: int | None = None
    offset: int = 0
    print_all: bool = False
    include_superseded: bool = False



def _parse_list_triggers_options(tokens: list[str]) -> tuple[str, _TriggerSelection]:
    """`[status] [--origin O] [--vuln-class F]... [--path-prefix P]... [--repo-id N] [--summary]`."""
    status_filter = "pending"
    index = 0
    if tokens and not tokens[0].startswith("--"):
        status_filter = tokens[0]
        index = 1
    origin: str | None = None
    vuln_classes: list[str] = []
    path_scopes: dict[str, list[str]] = {}
    repo_id: int | None = None
    summary = False
    flags: set[str] = set()
    numbers: dict[str, int] = {}
    while index < len(tokens):
        token = tokens[index]
        if token in {"--summary", "--all", "--include-superseded"}:
            if token in flags:
                print(f"ERROR: {token} was specified more than once", file=sys.stderr)
                raise SystemExit(1)
            flags.add(token)
            summary = summary or token == "--summary"
            index += 1
            continue
        if token in {"--limit", "--offset"} and index + 1 < len(tokens):
            value = tokens[index + 1]
            index += 2
            minimum = 1 if token == "--limit" else 0
            if token in numbers:
                print(f"ERROR: {token} was specified more than once", file=sys.stderr)
                raise SystemExit(1)
            if re.fullmatch(r"[0-9]+", value) is None or int(value) < minimum:
                print(f"ERROR: {token} requires an integer >= {minimum}", file=sys.stderr)
                raise SystemExit(1)
            numbers[token] = int(value)
            continue
        if token not in {"--origin", "--vuln-class", "--path-prefix", "--repo-id"} or index + 1 >= len(tokens):
            print(f"Unknown or incomplete code-dispatch list-triggers option: {token}", file=sys.stderr)
            raise SystemExit(1)
        value = tokens[index + 1]
        index += 2
        if token == "--path-prefix":
            _add_path_scope_value(path_scopes, token, value)
        elif not value.strip():
            print(f"ERROR: {token} requires a value", file=sys.stderr)
            raise SystemExit(1)
        elif token == "--vuln-class":
            if value not in vuln_classes:
                vuln_classes.append(value)
        elif token == "--origin":
            if origin is not None:
                print("ERROR: --origin was specified more than once", file=sys.stderr)
                raise SystemExit(1)
            if value not in TRIGGER_ORIGINS:
                print(f"ERROR: --origin must be one of: {', '.join(TRIGGER_ORIGINS)}", file=sys.stderr)
                raise SystemExit(1)
            origin = value
        else:
            if repo_id is not None:
                print("ERROR: --repo-id was specified more than once", file=sys.stderr)
                raise SystemExit(1)
            if re.fullmatch(r"[0-9]+", value) is None or int(value) < 1:
                print("ERROR: --repo-id requires an integer >= 1", file=sys.stderr)
                raise SystemExit(1)
            repo_id = int(value)
    if "--all" in flags and "--limit" in numbers:
        print("ERROR: --all and --limit are alternatives; pass one", file=sys.stderr)
        raise SystemExit(1)
    return status_filter, _TriggerSelection(
        origin=origin,
        vuln_classes=tuple(vuln_classes),
        path_prefixes=tuple(path_scopes.get("path_prefix", ())),
        repo_id=repo_id,
        summary=summary,
        limit=numbers.get("--limit"),
        offset=numbers.get("--offset", 0),
        print_all="--all" in flags,
        include_superseded="--include-superseded" in flags,
    )


def _trigger_target_path(row: dict) -> str:
    return str(row.get("resolved_target_file_path") or row.get("target_file_path") or "")


def _under_path_prefix(path: str, prefixes: tuple[str, ...]) -> bool:
    """Whole-segment, case-sensitive: the backend's `--path-prefix` predicate."""
    for prefix in prefixes:
        value = prefix.rstrip("/")
        if path == value or path.startswith(f"{value}/"):
            return True
    return False


def _trigger_selected(row: object, selection: _TriggerSelection) -> bool:
    if not isinstance(row, dict):
        return False
    if selection.origin is not None and row.get("origin") != selection.origin:
        return False
    if selection.vuln_classes and row.get("vuln_class") not in selection.vuln_classes:
        return False
    return not selection.path_prefixes or _under_path_prefix(
        _trigger_target_path(row), selection.path_prefixes
    )


def _trigger_summary(status_filter: str, rows: list[dict]) -> dict:
    by_origin: dict[str, int] = {}
    cells: dict[tuple[str, str, str], int] = {}
    for row in rows:
        origin = str(row.get("origin") or "")
        by_origin[origin] = by_origin.get(origin, 0) + 1
        key = (origin, str(row.get("vuln_class") or ""), str(row.get("status") or ""))
        cells[key] = cells.get(key, 0) + 1
    return {
        "status": status_filter,
        "rows": len(rows),
        "distinct_target_files": len({
            (row.get("repo_id"), _trigger_target_path(row)) for row in rows
        }),
        "by_origin": dict(sorted(by_origin.items())),
        "counts": [
            {"origin": origin, "vuln_class": vuln_class, "status": row_status, "count": count}
            for (origin, vuln_class, row_status), count in sorted(
                cells.items(), key=lambda item: (-item[1], item[0])
            )
        ],
    }


def _name_depth_floor_alternative(triggers: list, triggers_file: str, outcomes: object) -> None:
    """Name the way back to a one-command settle for requeued depth_floor targets.

    A depth_floor trigger asks for more effort on a family the file was closed
    below; when that family cannot occur in the file, a reasoned resolution
    settles it without a re-review. The requeue has just bound those triggers
    as `queued`, where `resolve-triggers` cannot reach them, so the settle goes
    through `withdraw` of the directed attempts this batch inserted.
    """
    depth_floor = [
        trigger for trigger in triggers
        if isinstance(trigger, dict) and trigger.get("origin") == "depth_floor"
    ]
    if not depth_floor:
        return
    files = {_trigger_target_path(trigger) or str(trigger.get("file_path") or "") for trigger in depth_floor}
    inserted = sorted(
        int(outcome["queue_item_id"])
        for outcome in (outcomes if isinstance(outcomes, list) else [])
        if isinstance(outcome, dict)
        and outcome.get("outcome") == "inserted"
        and outcome.get("file_path") in files
        and type(outcome.get("queue_item_id")) is int
    )
    message = (
        f"code-dispatch requeue-triggers: {len(depth_floor)} depth_floor trigger(s) on "
        f"{len(files)} file(s) went to re-review and are now queued, which "
        "`resolve-triggers` does not touch. "
    )
    if inserted:
        message += (
            "Where a family cannot occur in its file, take the directed attempt back first: "
            f"`vigil assess code-dispatch withdraw {','.join(str(i) for i in inserted)} "
            "--reason \"<why>\"` returns its triggers to pending (a claimed attempt is "
            "refused), then `vigil assess code-dispatch resolve-triggers "
            f"{triggers_file} not_applicable \"<why the family cannot occur in this file>\"`, "
            "or `reviewed_at_sufficient_depth \"<how the recorded effort understates the "
            "read>\"`. Before the next requeue, select only the rows that need a pass with "
            "`code-dispatch list-triggers --origin depth_floor --vuln-class <family> "
            "--path-prefix <path>`."
        )
    else:
        message += (
            "They joined an attempt already under way and settle when it closes. Before the "
            "next requeue, settle the rows that need no pass with `code-dispatch "
            "resolve-triggers <file> not_applicable \"<why>\"` while they are pending; "
            "`code-dispatch list-triggers --origin depth_floor --vuln-class <family> "
            "--path-prefix <path>` selects them."
        )
    print(message, file=sys.stderr)


def _list_triggers(cfg, status_filter: str, selection: _TriggerSelection | None = None) -> None:
    """Print the selected trigger rows (or their counts) and a count line on stderr.

    Without ``--summary`` stdout is the JSON row array, which `requeue-triggers`
    and `resolve-triggers` take unchanged.
    """
    selection = selection or _TriggerSelection()
    query = [f"status={status_filter}"] if status_filter else []
    if selection.repo_id is not None:
        query.append(f"repo_id={selection.repo_id}")
    if selection.origin is not None:
        query.append(f"origin={selection.origin}")
    if selection.include_superseded:
        query.append("include_superseded=true")
    result: list = []
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        # The backend pages the list; every page is read so no selected row is missed.
        while True:
            page = client.get(
                "code/triggers?"
                + "&".join([*query, f"limit={_TRIGGER_PAGE_SIZE}", f"offset={len(result)}"])
            )
            items = page.get("items") if isinstance(page, dict) else None
            if not isinstance(items, list):
                print("Backend returned a trigger page without an items array", file=sys.stderr)
                raise SystemExit(1)
            result.extend(items)
            if not page.get("has_more") or not items:
                break
    rows = [row for row in result if _trigger_selected(row, selection)]
    summary = _trigger_summary(status_filter, rows)
    limit = (
        len(rows) if selection.print_all
        else selection.limit if selection.limit is not None
        else TRIGGER_PRINT_PAGE
    )
    printed = rows[selection.offset:selection.offset + limit]
    if selection.summary:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(json.dumps(printed, indent=2, ensure_ascii=False))
    counted = f"{len(rows)} of {len(result)}" if len(rows) != len(result) else str(len(rows))
    origins = "".join(f", {origin}={count}" for origin, count in summary["by_origin"].items())
    page_note = ""
    if not selection.summary and len(printed) != len(rows):
        end = selection.offset + len(printed)
        page_note = (
            f"; printed rows {selection.offset + 1 if printed else 0}-{end} of {len(rows)}"
            f" ({len(rows) - len(printed)} not printed)"
            + (
                f": the next page is --offset {end} --limit {limit}, every row --all"
                if end < len(rows)
                else ""
            )
        )
    print(
        f"code-dispatch list-triggers: {counted} rows (status {status_filter or 'any'}{origins})"
        + (", counted only" if selection.summary else "")
        + page_note
        + "; narrow with --origin/--vuln-class/--path-prefix, --summary for counts only",
        file=sys.stderr,
    )


def _resolve_triggers(
    cfg, triggers_file: str, resolution_status: str | None, note: str, *, amend: bool = False
) -> None:
    """Resolve pending triggers, or with *amend* append to closed triggers' notes."""
    triggers_file = resolve_input_path(triggers_file, cfg.engagement_dir)
    fp = Path(triggers_file)
    if not fp.is_file():
        print(f"Triggers JSON file not found: {triggers_file}", file=sys.stderr)
        sys.exit(1)

    raw = json.loads(fp.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw_items = raw.get("items", raw.get("triggers", raw.get("cross_file_triggers", [])))
    elif isinstance(raw, list):
        raw_items = raw
    else:
        print("Triggers file must contain a JSON array or object", file=sys.stderr)
        sys.exit(1)

    if not isinstance(raw_items, list) or not raw_items:
        print("No triggers to resolve.", file=sys.stderr)
        sys.exit(1)

    items: list[dict] = []
    for idx, trigger in enumerate(raw_items):
        if not isinstance(trigger, dict):
            print(f"Trigger item {idx} must be a JSON object", file=sys.stderr)
            sys.exit(1)
        item: dict = {}
        for source_key, target_key in (
            ("trigger_id", "trigger_id"),
            ("id", "id"),
            ("file_path", "file_path"),
            ("target_file_path", "target_file_path"),
            ("repo_id", "repo_id"),
            ("vuln_class", "vuln_class"),
        ):
            if source_key in trigger and trigger[source_key] not in (None, ""):
                item[target_key] = trigger[source_key]
        if amend and not any(key in item for key in ("trigger_id", "id")):
            print(
                f"Trigger item {idx} needs trigger_id/id: --amend corrects one named "
                "trigger's note, so it never matches by file_path",
                file=sys.stderr,
            )
            sys.exit(1)
        if not any(key in item for key in ("trigger_id", "id", "file_path", "target_file_path")):
            print(
                f"Trigger item {idx} needs trigger_id/id or file_path/target_file_path",
                file=sys.stderr,
            )
            sys.exit(1)
        items.append(item)

    if amend:
        items = [
            {key: item[key] for key in ("trigger_id", "id") if key in item} for item in items
        ]
        payload: dict = {"items": items, "resolution_note": note, "amend": True}
    else:
        payload = {
            "items": items,
            "resolution_status": resolution_status,
            "resolution_note": note,
        }
    command = "code-dispatch resolve-triggers" + (" --amend" if amend else "")
    submit_snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-trigger-resolve",
        label=fp.stem,
        payload=payload,
        source_path=str(fp),
        metadata={"command": command, "count": len(items)},
    )
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = client.post("code/triggers/resolve", payload)

    response_snapshot = write_json_snapshot(
        cfg.engagement_dir,
        category="code-trigger-resolve-response",
        label=fp.stem,
        payload=result,
        source_path=str(submit_snapshot),
        metadata={"command": command, "count": len(items)},
    )
    not_resolved = result.get("not_resolved", []) if isinstance(result, dict) else []
    if not isinstance(not_resolved, list):
        not_resolved = [not_resolved]
    if amend:
        amended = result.get("amended", []) if isinstance(result, dict) else []
        amended_count = len(amended) if isinstance(amended, list) else 0
        print(f"Amended {amended_count} of {len(items)} trigger note(s)")
        print(f"Audit snapshots: {submit_snapshot.name}, {response_snapshot.name}")
        if isinstance(result, dict) and result:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        for label in not_resolved:
            print(f"  not amended: {label}", file=sys.stderr)
        if amended_count == 0 or not_resolved:
            print(
                f"code-dispatch resolve-triggers --amend: amended {amended_count} of "
                f"{len(items)} item(s); {len(not_resolved)} not amended. --amend takes "
                "the trigger_id of a closed trigger (resolved or an accepted-gap "
                "status) in the current generation; a pending trigger is resolved "
                "without --amend.",
                file=sys.stderr,
            )
            sys.exit(1)
        return
    resolved_count = result.get("resolved", 0) if isinstance(result, dict) else 0
    print(f"Resolved {resolved_count} of {len(items)} trigger(s)")
    print(f"Audit snapshots: {submit_snapshot.name}, {response_snapshot.name}")
    if isinstance(result, dict) and result:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    # `resolve` is a one-way pending -> terminal transition, so a request that
    # wrote nothing is not a no-op the caller can shrug off: it means the item
    # shapes never addressed a pending trigger. Exit loudly rather than 0.
    if not_resolved:
        for label in not_resolved:
            print(f"  unresolved: {label}", file=sys.stderr)
    if resolved_count == 0 or not_resolved:
        print(
            f"code-dispatch resolve-triggers: resolved {resolved_count} of "
            f"{len(items)} item(s); {len(not_resolved)} unresolved. Re-check each "
            "item's trigger_id/file_path against `code-dispatch list-triggers` — a "
            "trigger that already left `pending` can no longer be resolved; correct a "
            "closed trigger's note with `code-dispatch resolve-triggers --amend "
            "<triggers-json-file> <note>`.",
            file=sys.stderr,
        )
        if isinstance(result, dict) and result.get("detail"):
            print(f"code-dispatch resolve-triggers: {result['detail']}", file=sys.stderr)
        sys.exit(1)
