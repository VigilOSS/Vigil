"""vigil assess block-technique / list-blocked-techniques — do-today attempt ledger.

Records a technique that is walled off on a specific target (an account/line/
device/credential/access wall, a WAF, a policy stop) so the operator and the
next engagement see "this was tried and blocked here" instead of rediscovering
the wall per-dispatch. Wires the previously CLI-less
``assessment_blocked_techniques`` backend table (POST/GET /blocked-techniques).

This is a POINTER, not a finding: a blocked technique stays out of the report,
and — unlike a finding — it has NO slug, so it can never be the SUBJECT of a
``finding link`` call (that resolver is findings-only and hard-404s a non-slug).
Record the unblock relationship on the FINDING side instead: when a finding/chain
later satisfies the wall, link it with
``vigil assess finding link <unblocking-finding-slug> --link-kind unblocks
--target-kind blocked_technique --target-ref <technique_key>`` so the unblock
path is first-class (the finding points AT the blocked-technique key this verb
emits/derives). The link only records the relationship; nothing reads it to
close the wall. Then re-record the row under its ``--technique-key`` with
``--retry-state settled``, which is what takes it off the open walls.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
from urllib.parse import urlencode

from assess.lib.audit_enums import TECHNIQUE_ENUM, normalize_technique
from assess.lib.client import AssessmentClient, require_write_result
from assess.lib.code_record_input import fail
from assess.lib.config import load_config
from assess.lib.contracts import render_contract_epilog
from assess.lib.json_inputs import parse_optional_inline_json


RETRY_STATES: tuple[str, ...] = (
    "pending",
    "no_retry",
    "retryable",
    "blocked",
    "blocked_on_dependency",
    "needs_authorization",
    "settled",
)

# Mirrors the backend's app/retry_state.py: ``settled`` means the technique was
# spent and its question answered, so the row is not an open wall. Every other
# state, no_retry included, is a wall that still stands.
SETTLED_RETRY_STATES: frozenset[str] = frozenset({"settled"})


def is_open_wall(retry_state: object) -> bool:
    return str(retry_state or "") not in SETTLED_RETRY_STATES


# Spellings callers reach for that difflib would rank under a sibling flag
# (``--technique-id`` is nearer ``--technique-key`` than ``--technique``).
_FLAG_ALIASES: dict[str, str] = {
    "--technique-id": "--technique",
    "--status": "--retry-state",
    "--state": "--retry-state",
}


class _BlockTechniqueParser(argparse.ArgumentParser):
    """Answer a misspelled long option at ``block-technique``'s own scope.

    argparse reports an unknown flag only after the required arguments are
    satisfied, and then from the ROOT parser with the whole-tree usage. The check
    runs before delegating, so the flag the caller meant is named even while
    required arguments are still missing.
    """

    def parse_known_args(self, args=None, namespace=None):  # noqa: D102 - argparse override
        from assess.cli import _ROOT_FLAGS_WITH_VALUE
        from assess.commands.record_intel import _unknown_long_options

        tokens = list(args or [])
        unknown = [
            name for name in _unknown_long_options(self, tokens)
            if name not in _ROOT_FLAGS_WITH_VALUE
        ]
        if unknown:
            options = sorted(opt for opt in self._option_string_actions if opt.startswith("--"))
            named = []
            for name in unknown:
                near = _FLAG_ALIASES.get(name) or next(
                    iter(difflib.get_close_matches(name, options, n=1, cutoff=0.6)), ""
                )
                named.append(f"{name} (did you mean {near}?)" if near else name)
            print(
                f"block-technique: unrecognized option(s): {', '.join(named)}\n"
                "See: vigil assess contract block-technique (or block-technique --help)",
                file=sys.stderr,
            )
            self.exit(2)
        return super().parse_known_args(args, namespace)


def register(subparsers) -> None:
    # argparse binds the parser class at `add_subparsers(parser_class=...)` time,
    # so this leaf opts into its own class through a temporary factory swap (the
    # mechanism `intel record` uses).
    saved_parser_class = subparsers._parser_class
    subparsers._parser_class = _BlockTechniqueParser
    try:
        block = subparsers.add_parser(
            "block-technique",
            help="Record a technique blocked on a target (account/device/credential/policy wall, WAF).",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=render_contract_epilog("block-technique"),
        )
    finally:
        subparsers._parser_class = saved_parser_class
    block.add_argument(
        "--technique",
        required=True,
        help="Vuln-class technique tag; one of TECHNIQUE_ENUM: " + ", ".join(TECHNIQUE_ENUM),
    )
    block.add_argument(
        "--target-kind",
        dest="target_kind",
        required=True,
        help="What the block is scoped to, e.g. finding | surface | host | request_variant | endpoint.",
    )
    block.add_argument(
        "--target-ref",
        dest="target_ref",
        required=True,
        help="Reference to the blocked target (finding slug, host, URL, surface id, …).",
    )
    block.add_argument(
        "--reason",
        required=True,
        help="Why the technique is blocked here (the wall: needs an account in group X, WAF, device binding, …).",
    )
    block.add_argument(
        "--technique-key",
        dest="technique_key",
        default="",
        help=(
            "Stable upsert key (UNIQUE per engagement). Omit to derive "
            "'<technique>:<target_kind>:<target_ref>' so re-recording the same "
            "block updates the row instead of duplicating it. One technique on "
            "one target has one row: a write under another key is refused (409) "
            "naming the existing row's key; pass that key to update it."
        ),
    )
    block.add_argument(
        "--retry-state",
        dest="retry_state",
        default="pending",
        choices=RETRY_STATES,
        help=(
            "Reviewed state: pending | no_retry | retryable | blocked | "
            "blocked_on_dependency | needs_authorization | settled. Default: pending. "
            "settled = the technique was spent and its question answered (not an "
            "open wall); every other state is a standing wall. Change an existing "
            "row's state by re-recording it under its --technique-key; settled "
            "reopens the same way."
        ),
    )
    block.add_argument("--evidence-ref", dest="evidence_ref", default="", help="Optional engagement-relative evidence path.")
    block.add_argument(
        "--notes",
        default="",
        help=(
            "Short free-text cue (also surfaced in the resume brief). The DURABLE "
            "home for unblock requirements is the RELATED finding's "
            "details.unblock_requirements {kind, description, requested_from}, not "
            "this note — keep --notes to a one-line pointer."
        ),
    )
    block.add_argument("--source-name", dest="source_name", default="operator", help="Recording actor (stored in provenance).")
    block.add_argument("--provenance-inline", dest="provenance_inline", help="Inline JSON object merged into provenance.")
    block.add_argument(
        "--revalidation-context-inline",
        dest="revalidation_context_inline",
        help=(
            "JSON object describing this review (for example actor, basis, and "
            "dependencies checked); appended to retry-state history."
        ),
    )
    block.set_defaults(func=run_block)

    listing = subparsers.add_parser(
        "list-blocked-techniques",
        help="List recorded blocked techniques: open walls first, settled rows apart.",
    )
    listing.add_argument("--json", dest="as_json", action="store_true", help="Emit raw JSON rows.")
    listing.add_argument(
        "--history",
        action="store_true",
        help="List append-only retry-state and revalidation history.",
    )
    listing.add_argument(
        "--technique-key",
        default="",
        help="With --history, limit audit rows to one stable technique key.",
    )
    listing.add_argument(
        "--limit",
        type=int,
        choices=range(1, 501),
        default=100,
        metavar="1..500",
        help="Maximum history rows (default: 100).",
    )
    listing.set_defaults(func=run_list)


_KEY_SANITIZE_RE = re.compile(r"[^a-z0-9]+")

# The backend caps ``BlockedTechniqueRecordRequest.technique_key`` at 256 chars
# while ``target_ref`` accepts up to 1024, so a full endpoint URL as target_ref
# would otherwise derive an over-long key and 422 the POST.
_MAX_TECHNIQUE_KEY_LEN = 256


def _derive_technique_key(technique: str, target_kind: str, target_ref: str) -> str:
    """Stable, deterministic upsert key from the three identity fields.

    Lower-cased and non-alphanumeric-collapsed so re-recording the same block
    (same technique on the same target) upserts instead of duplicating. Kept
    human-legible (``ssrf:host:api-example-com``) for `list-blocked-techniques`.

    A ``target_ref`` up to 1024 chars (e.g. a full endpoint URL) can push the
    key past the backend's 256-char ``technique_key`` limit and 422 the POST;
    see the bounding below.
    """
    parts = [technique, target_kind, target_ref]
    slugged = [
        _KEY_SANITIZE_RE.sub("-", str(part).strip().lower()).strip("-")
        for part in parts
    ]
    key = ":".join(part for part in slugged if part)
    if len(key) <= _MAX_TECHNIQUE_KEY_LEN:
        return key
    # Bound it: a 12-hex-char digest of the FULL key keeps distinct long refs
    # distinct (identical refs still collide → still upsert), appended to a
    # truncated readable prefix so the total never exceeds the 256-char cap.
    digest = hashlib.sha1(key.encode("utf-8"), usedforsecurity=False).hexdigest()[:12]
    suffix = f"-{digest}"
    prefix = key[: _MAX_TECHNIQUE_KEY_LEN - len(suffix)].rstrip("-")
    return f"{prefix}{suffix}"


def run_block(args) -> None:
    technique = normalize_technique(args.technique)
    if TECHNIQUE_ENUM and technique not in TECHNIQUE_ENUM:
        fail(
            "block-technique",
            f"--technique {args.technique!r} is not a valid technique. "
            f"Use one of: {', '.join(TECHNIQUE_ENUM)}",
        )

    target_kind = str(args.target_kind).strip()
    target_ref = str(args.target_ref).strip()
    reason = str(args.reason).strip()
    if not target_kind or not target_ref or not reason:
        print(
            "block-technique requires non-empty --target-kind, --target-ref, and --reason",
            file=sys.stderr,
        )
        sys.exit(1)

    technique_key = str(args.technique_key).strip() or _derive_technique_key(
        technique, target_kind, target_ref
    )

    try:
        provenance = parse_optional_inline_json(
            getattr(args, "provenance_inline", None),
            default={},
            description="provenance JSON",
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
    if not isinstance(provenance, dict):
        print("provenance JSON must be an object", file=sys.stderr)
        sys.exit(1)
    provenance.setdefault("source_name", args.source_name)
    try:
        revalidation_context = parse_optional_inline_json(
            getattr(args, "revalidation_context_inline", None),
            default={},
            description="revalidation context JSON",
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
    if not isinstance(revalidation_context, dict):
        print("revalidation context JSON must be an object", file=sys.stderr)
        sys.exit(1)

    payload = {
        "technique_key": technique_key,
        "technique": technique,
        "target_kind": target_kind,
        "target_ref": target_ref,
        "reason": reason,
        "retry_state": str(args.retry_state).strip() or "pending",
        "evidence_ref": args.evidence_ref or "",
        "notes": args.notes or "",
        "provenance": provenance,
        "revalidation_context": revalidation_context,
    }

    cfg = load_config(args.engagement_dir)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        result = require_write_result(
            client.post("blocked-techniques", payload),
            operation="block technique",
            expected={
                "technique_key": technique_key,
                "technique": technique,
                "target_kind": target_kind,
                "target_ref": target_ref,
                "retry_state": payload["retry_state"],
            },
            positive_ids=("id",),
        )
    print(json.dumps(result, indent=2, ensure_ascii=False))


def run_list(args) -> None:
    cfg = load_config(args.engagement_dir)
    history = bool(getattr(args, "history", False))
    endpoint = "blocked-techniques"
    if history:
        params = {"limit": int(getattr(args, "limit", 100))}
        technique_key = str(getattr(args, "technique_key", "") or "").strip()
        if technique_key:
            params["technique_key"] = technique_key
        endpoint += "/history?" + urlencode(params)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        rows = client.get(endpoint)
    if not isinstance(rows, list):
        rows = []
    if getattr(args, "as_json", False):
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return
    if not rows:
        print("# Blocked Techniques\n\n- none")
        return
    if history:
        lines = ["# Blocked Technique History", ""]
        for row in rows:
            lines.append(
                f"- #{row.get('id')} {row.get('technique_key') or '-'} "
                f"[{row.get('event_kind') or '-'}] "
                f"{row.get('from_retry_state') or '-'} -> "
                f"{row.get('to_retry_state') or '-'}"
            )
            _append_reason(lines, row, full_read="list-blocked-techniques --history --json")
        print("\n".join(lines))
        return
    open_rows = [row for row in rows if is_open_wall(row.get("retry_state"))]
    settled_rows = [row for row in rows if not is_open_wall(row.get("retry_state"))]
    lines = ["# Blocked Techniques", ""]
    if not open_rows:
        lines.append("- none open")
    for row in open_rows:
        _append_row(lines, row)
    if settled_rows:
        lines.extend(
            [
                "",
                f"## Settled ({len(settled_rows)}): question answered, not an open wall. "
                "Reopen one by re-recording its --technique-key with another --retry-state.",
                "",
            ]
        )
        for row in settled_rows:
            _append_row(lines, row)
    lines.extend(_shared_target_lines(rows))
    print("\n".join(lines))


def _append_row(lines: list[str], row: dict) -> None:
    target = f"{row.get('target_kind') or '-'}:{row.get('target_ref') or '-'}"
    lines.append(
        f"- #{row.get('id')} {row.get('technique') or '-'} "
        f"[{row.get('retry_state') or '-'}] {target} "
        f"(key={row.get('technique_key') or '-'})"
    )
    _append_reason(lines, row)


_REASON_RENDER_LIMIT = 200


def _append_reason(
    lines: list[str], row: dict, *, full_read: str = "list-blocked-techniques --json"
) -> None:
    reason = str(row.get("reason") or "").replace("\n", " ").strip()
    if not reason:
        return
    line = f"  - reason: {reason[:_REASON_RENDER_LIMIT]}"
    hidden = len(reason) - _REASON_RENDER_LIMIT
    if hidden > 0:
        line += f" … [{hidden} more characters; full reason: `vigil assess {full_read}`]"
    lines.append(line)


def _shared_target_lines(rows: list) -> list[str]:
    """Flag one technique on one target recorded under more than one key.

    The backend refuses a new row for a technique and target that already has
    one, but rows written before that check can still share a target, and their
    retry states can disagree.
    """
    groups: dict[tuple[str, str, str], list[dict]] = {}
    for row in rows:
        target = (
            str(row.get("technique") or "").strip().upper(),
            str(row.get("target_kind") or "").strip().lower(),
            str(row.get("target_ref") or "").strip().lower(),
        )
        groups.setdefault(target, []).append(row)
    shared = [group for group in groups.values() if len(group) > 1]
    if not shared:
        return []
    lines = [
        "",
        f"## {len(shared)} technique and target pair(s) recorded under more than one "
        "technique_key (their retry states can disagree)",
        "",
    ]
    for group in shared:
        first = group[0]
        keyed = ", ".join(
            f"#{row.get('id')} {row.get('technique_key') or '-'} [{row.get('retry_state') or '-'}]"
            for row in group
        )
        lines.append(
            f"- {first.get('technique') or '-'} on {first.get('target_kind') or '-'} "
            f"{first.get('target_ref') or '-'}: {keyed}"
        )
    lines.append(
        "Reconcile by re-recording each stale row under its own key: "
        "`vigil assess block-technique --technique-key <key> --technique <technique> "
        "--target-kind <kind> --target-ref <ref> --reason \"...\" --retry-state <state>`."
    )
    return lines
