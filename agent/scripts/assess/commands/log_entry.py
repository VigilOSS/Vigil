"""vigil assess log — append an activity entry to the backend.

Replaces the old ``log.md`` append path. POSTs to
``/engagements/{key}/activity-entries`` and emits an ``activity.recorded``
event. CLI shape is preserved for back-compat with existing agents:

    vigil assess log <agent> <title> <action> <result>

An optional positional ``eng_dir`` is still accepted in the first slot —
older callers used that calling convention before ``--engagement-dir``
resolution was centralized. When five positional args are given, the first
is treated as the engagement dir; with four, it's the agent name. Without
the positional, the root ``--engagement-dir`` flag selects the engagement.

Callers passing text they do not control put ``--`` before the positionals,
so a value such as ``-n`` or ``--help`` stays a value:

    vigil assess --engagement-dir <dir> log --actor-kind hook -- <agent> <title> <action> <result>

A field longer than its backend column keeps its head in the column and its full
text in ``body_markdown``; stderr says which fields were cut and how to read them.

``--identity-digest`` (or ``VIGIL_ACTIVITY_IDENTITY_DIGEST``) names the call the
entry records; the backend records one row per digest, so a retried or replayed
write never duplicates. ``log --replay`` re-records the rows a logging hook could
not confirm, read from the engagement's activity spool (``SPOOL_NAME``): each
spool line is ``{recorded_at, error, identity_digest, payload}``, where
``payload`` is either an activity-entry body or the logging hook's own input.
Spooled payloads are target-derived text (ADR 0018), so the replay and every
other spool reader print counts and paths only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from assess.lib.client import AssessError, AssessmentClient, require_write_result
from assess.lib.code_record_input import fail
from assess.lib.config import input_path, load_config
from assess.lib.json_inputs import parse_json_argument, parse_optional_inline_json


_USAGE = (
    "vigil assess log [--actor-kind KIND] [--occurred-at INSTANT] [--metadata-inline JSON | "
    "--metadata-file PATH] [--identity-digest SHA256] -- <agent> <title> <action> <result>\n"
    "       vigil assess log --replay"
)


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "log",
        help="POST an activity log entry to the backend (replaces log.md append)",
        usage=_USAGE,
    )
    # Four positionals record one entry; a fifth in front is the legacy
    # engagement-dir slot (`vigil assess log <eng_dir> <agent> <title> <action>
    # <result>`). `--replay` takes none. _EntryPositionals assigns them by count.
    p.add_argument(
        "entry",
        nargs="*",
        action=_EntryPositionals,
        metavar="[eng_dir] agent title action result",
        help="The entry: <agent> <title> <action> <result>, optionally preceded by the engagement dir",
    )
    p.set_defaults(eng_dir=None, agent=None, title=None, action=None, result=None)
    p.add_argument(
        "--actor-kind",
        default=argparse.SUPPRESS,
        choices=["operator", "agent", "hook", "system"],
        help=(
            "Actor kind — defaults to 'agent' since vigil assess log is "
            "specialist-driven. Also accepted before the subcommand as "
            "`vigil assess --actor-kind operator log ...`."
        ),
    )
    p.add_argument(
        "--occurred-at",
        help=(
            "When the logged action happened: an ISO-8601 instant with a UTC offset, not in the future, "
            "at most 64 characters (a queued logger passes the call's finish time). Defaults to when the "
            "backend records the row; any other value is reported on stderr with its reason and the row "
            "is recorded with that default."
        ),
    )
    p.add_argument("--metadata-inline", help="Inline JSON object stored on activity_entries.metadata")
    p.add_argument("--metadata-file", type=input_path, help="Path to a JSON object stored on activity_entries.metadata")
    p.add_argument(
        "--identity-digest",
        type=_identity_digest_arg,
        default=None,
        help=(
            "SHA-256 hex digest naming the call this entry records (stored as metadata.identity_digest; "
            "defaults to $VIGIL_ACTIVITY_IDENTITY_DIGEST). The backend keeps one row per digest, so a "
            "retried or replayed write is recorded once."
        ),
    )
    p.add_argument(
        "--replay",
        action="store_true",
        help=(
            f"Re-record the activity rows a logging hook could not confirm, from <engagement>/{SPOOL_NAME}; "
            "rows still unrecorded stay in the spool and the command exits 1."
        ),
    )
    p.set_defaults(func=run)


class _EntryPositionals(argparse.Action):
    """Assign the entry positionals by count: four, or five with the legacy engagement dir."""

    def __call__(self, parser, namespace, values, option_string=None) -> None:
        values = list(values or [])
        if not values:
            return
        if len(values) not in (4, 5):
            parser.error(
                f"expected 4 entry positionals (5 with the legacy engagement dir), got {len(values)}"
            )
        if len(values) == 4:
            values = [None, *values]
        for name, value in zip(("eng_dir", "agent", "title", "action", "result"), values):
            setattr(namespace, name, value)


SPOOL_NAME = ".vigil-activity-unrecorded.jsonl"
_IDENTITY_DIGEST_ENV = "VIGIL_ACTIVITY_IDENTITY_DIGEST"
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def _identity_digest_arg(value: str) -> str:
    if not _DIGEST_RE.fullmatch(value):
        raise argparse.ArgumentTypeError("must be a SHA-256 digest: 64 lowercase hex characters")
    return value


# MIRRORS app.api.intel_schemas.ActivityEntryRecordRequest.occurred_at (max_length).
# post-tool-log.sh forwards a longer value too, up to an argv-size bound, so this
# check is the one that judges it.
_OCCURRED_AT_MAX_LENGTH = 64


def _instant_problem(value: str) -> str | None:
    """Why ``value`` cannot date the row, or None when it can.

    The activity feed orders rows by this instant, so a future one would stay above
    every row recorded after it. The backend refuses a value longer than its field or
    one whose UTC reading falls outside the calendar, which would lose the row.
    """
    if len(value) > _OCCURRED_AT_MAX_LENGTH:
        return f"longer than {_OCCURRED_AT_MAX_LENGTH} characters"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return "not an ISO-8601 instant"
    if parsed.tzinfo is None:
        return "has no UTC offset"
    try:
        instant = parsed.astimezone(timezone.utc)
    except OverflowError:
        return "outside the UTC calendar"
    if instant > datetime.now(timezone.utc):
        return "in the future"
    return None


def _trim(text: str) -> str:
    text = text.replace("\r", " ").replace("\n", " ")
    return re.sub(r"\s+", " ", text).strip()


# Column budgets, slightly under the backend pydantic caps (ActivityEntryRecordRequest:
# title <= 512, action/result <= 4096, body_markdown <= 65536) so prose a few
# characters over never trips the 422 path.
_FIELD_BUDGETS = (("title", 480), ("action", 3800), ("result", 3800))
_BODY_MARKDOWN_MAX = 65536


def _fit_fields(fields: dict[str, str]) -> tuple[dict[str, str], str, list[str], str]:
    """Fit each field to its column; an overlong field's full text goes to body_markdown.

    Returns the column values, the body (empty when nothing was cut), one notice
    per cut field, and what the body itself could not hold (empty when it held
    everything). The column keeps the field's head so the row still reads at a
    glance; the body keeps every character up to its own backend cap.
    """
    columns: dict[str, str] = {}
    sections: list[str] = []
    notices: list[str] = []
    for name, budget in _FIELD_BUDGETS:
        text = _trim(fields[name])
        if len(text) <= budget:
            columns[name] = text
            continue
        columns[name] = text[: budget - 1] + "\u2026"
        original = fields[name]
        sections.append(f"## {name} (full text, {len(original)} characters)\n\n{original}")
        notices.append(f"{name} is {len(original)} characters; its column keeps the first {budget - 1}")
    body = "\n\n".join(sections)
    lost = ""
    if len(body) > _BODY_MARKDOWN_MAX:
        lost = (
            f"the full text is {len(body)} characters, body_markdown holds the first "
            f"{_BODY_MARKDOWN_MAX}, and the last {len(body) - _BODY_MARKDOWN_MAX} were not recorded"
        )
        body = body[:_BODY_MARKDOWN_MAX]
    return columns, body, notices, lost


def run(args) -> None:
    agent = getattr(args, "agent", None)
    if getattr(args, "replay", False):
        if agent is not None:
            print(
                "vigil assess log --replay takes no entry positionals; it replays "
                f"<engagement>/{SPOOL_NAME} for the engagement --engagement-dir selects.",
                file=sys.stderr,
            )
            raise SystemExit(2)
        _replay(getattr(args, "engagement_dir", None))
        return
    if agent is None:
        print(f"vigil assess log: an entry needs <agent> <title> <action> <result>.\nusage: {_USAGE}",
              file=sys.stderr)
        raise SystemExit(2)
    legacy_eng_dir, title, action, result = args.eng_dir, args.title, args.action, args.result
    # The legacy positional names the engagement for this one entry; otherwise the
    # root `--engagement-dir` flag does, as for every other verb.
    eng_dir = legacy_eng_dir if legacy_eng_dir is not None else getattr(args, "engagement_dir", None)

    metadata_inline = getattr(args, "metadata_inline", None)
    metadata_file = getattr(args, "metadata_file", None)
    if metadata_inline and metadata_file:
        print("pass only one of --metadata-inline or --metadata-file", file=sys.stderr)
        sys.exit(1)
    try:
        if metadata_file:
            metadata, _ = parse_json_argument(
                metadata_file,
                inline=False,
                description="activity metadata JSON",
            )
        else:
            metadata = parse_optional_inline_json(
                metadata_inline,
                default=None,
                description="activity metadata JSON",
            )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
    if metadata is not None and not isinstance(metadata, dict):
        print("activity metadata JSON must be an object", file=sys.stderr)
        sys.exit(1)
    identity_digest = getattr(args, "identity_digest", None) or os.environ.get(_IDENTITY_DIGEST_ENV, "")
    if identity_digest:
        if not _DIGEST_RE.fullmatch(identity_digest):
            print(
                f"vigil assess log: ${_IDENTITY_DIGEST_ENV} must be a SHA-256 digest "
                "(64 lowercase hex characters), like --identity-digest",
                file=sys.stderr,
            )
            sys.exit(2)
        metadata = {**(metadata or {}), "identity_digest": identity_digest}

    cfg = load_config(eng_dir)

    columns, body, cut_notices, lost = _fit_fields({"title": title, "action": action, "result": result})
    payload: dict[str, Any] = {
        "actor_kind": getattr(args, "actor_kind", None) or "agent",
        "actor_name": agent,
        **columns,
    }
    if body:
        payload["body_markdown"] = body
    requested_at = getattr(args, "occurred_at", None)
    if requested_at is not None:
        # The row is never lost to its date: an unusable one leaves it to the backend.
        problem = _instant_problem(requested_at)
        if problem is not None:
            print(f"vigil assess log: ignoring --occurred-at {requested_at!r}: {problem}; "
                  "the backend dates the row when it records it", file=sys.stderr)
        else:
            payload["occurred_at"] = requested_at
    if metadata is not None:
        payload["metadata"] = metadata

    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        try:
            record = require_write_result(
                client.post_engagement("activity-entries", payload),
                operation="record activity entry",
                expected={
                    "actor_kind": payload["actor_kind"],
                    "actor_name": payload["actor_name"],
                    "title": payload["title"],
                },
                positive_ids=("id",),
            )
        except Exception as exc:
            # activity.py is async-friendly but the CLI must never lose the
            # operator's log entry. Print the error and exit non-zero; an
            # unreadable acknowledgement may already be durable, so its
            # diagnostic directs callers to inspect instead of retrying.
            fail("vigil assess log", f"failed to record activity entry: {exc}")

    # The receipt: the row id is the only handle a caller has to cite or read
    # back this entry (`vigil assess fetch activity/audit:<id>`).
    print(json.dumps({
        "id": record["id"],
        "actor_kind": record["actor_kind"],
        "actor_name": record["actor_name"],
    }, ensure_ascii=False), flush=True)
    for notice in cut_notices:
        print(
            f"vigil assess log: {notice}; body_markdown holds the full text "
            f"(read it with `vigil assess fetch activity/audit:{record['id']}`)",
            file=sys.stderr,
        )
    if lost:
        print(
            f"vigil assess log: {lost}; put text this long in an artifact "
            "(`vigil assess artifact register`) and log its path instead",
            file=sys.stderr,
        )

    # Emit event (fire-and-forget).
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as event_client:
        event_client.post_event(
            {
                "event_type": "activity.recorded",
                "phase": os.environ.get("ORCHESTRATOR_PHASE", "unknown"),
                "task_name": "activity-entry",
                "agent_name": agent,
                "summary": payload["title"],
            }
        )


# --- the unrecorded-activity spool --------------------------------------------------
#
# A logging hook that cannot confirm its write appends one line to
# <engagement>/SPOOL_NAME: {recorded_at, error, identity_digest, payload}. The
# writers live in the client hooks; this module reads and replays the spool.

# The keys of an activity-entry body (app.api.intel_schemas.ActivityEntryRecordRequest).
_ENTRY_FIELDS = frozenset({
    "occurred_at", "actor_kind", "actor_name", "title", "action", "result",
    "artifact_ref", "body_markdown", "metadata",
})
_LOGGING_HOOK = Path(__file__).resolve().parents[2] / "hooks" / "post-tool-log.sh"
_HOOK_TIMEOUT_SECONDS = 60
_RECORDED_AT_MAX = 64


def _row_identity(row: dict[str, Any]) -> str:
    """The row's identity digest, or a digest of its payload when it carries none."""
    digest = row.get("identity_digest")
    if isinstance(digest, str) and _DIGEST_RE.fullmatch(digest):
        return digest
    canonical = json.dumps(row.get("payload"), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _parse_spool_line(line: str) -> dict[str, Any] | None:
    try:
        row = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(row, dict) or not isinstance(row.get("payload"), dict):
        return None
    return row


def spool_summary(engagement_dir: str | Path) -> dict[str, Any] | None:
    """Count the calls the spool holds unrecorded, or None when there is no spool.

    ``rows`` counts distinct call identities plus unreadable lines; ``since`` is
    the earliest ``recorded_at``. Payloads are never returned (ADR 0018).
    """
    path = Path(engagement_dir) / SPOOL_NAME
    if not path.is_file() or path.is_symlink():
        return None
    identities: set[str] = set()
    unreadable = 0
    since = ""
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = _parse_spool_line(line)
            if row is None:
                unreadable += 1
                continue
            identities.add(_row_identity(row))
            recorded_at = row.get("recorded_at")
            if (
                isinstance(recorded_at, str)
                and len(recorded_at) <= _RECORDED_AT_MAX
                and _instant_problem(recorded_at.replace("Z", "+00:00")) is None
                and (not since or recorded_at < since)
            ):
                since = recorded_at
    rows = len(identities) + unreadable
    if not rows:
        return None
    return {"path": str(path), "rows": rows, "since": since}


def _is_recorded(client: AssessmentClient, digest: str) -> bool:
    page = client.get_engagement(
        "activity-entries", query=urlencode({"identity_digest": digest, "limit": 1})
    )
    total = page.get("total") if isinstance(page, dict) else None
    if not isinstance(total, int) or isinstance(total, bool):
        raise AssessError("activity-entries identity lookup returned no total")
    return total > 0


def _run_logging_hook(eng_dir: str, payload: dict[str, Any], identity_digest: str) -> None:
    """Re-run the logging hook on its own input; it shapes and posts the entry.

    The hook is the one owner of how a tool call becomes an activity row, so a
    spooled hook payload is replayed through it rather than re-shaped here. The
    digest reaches `vigil assess log` through the environment.
    """
    env = {**os.environ, "ENGAGEMENT_DIR": eng_dir, _IDENTITY_DIGEST_ENV: identity_digest}
    client_name = payload.get("client_name")
    if isinstance(client_name, str) and client_name:
        env["VIGIL_CLIENT_NAME"] = client_name
    subprocess.run(
        ["bash", str(_LOGGING_HOOK)],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=_HOOK_TIMEOUT_SECONDS,
        check=False,
    )


def _replay_row(
    client: AssessmentClient, eng_dir: str, row: dict[str, Any], digest: str
) -> tuple[str, str]:
    """Record one spooled row: (recorded | already_recorded | kept, why it was kept)."""
    if _is_recorded(client, digest):
        return "already_recorded", ""
    payload = row["payload"]
    if isinstance(payload.get("tool_name"), str):
        # The hook keeps a claim per native call and skips a claimed call. The
        # backend just proved this call unrecorded, so a claim left behind by a
        # write that timed out is stale.
        claim = Path(eng_dir) / f".hook_tool_use_{digest}"
        if claim.is_file() and not claim.is_symlink():
            claim.unlink()
        _run_logging_hook(eng_dir, payload, digest)
        if _is_recorded(client, digest):
            return "recorded", ""
        return "kept", "not recorded by the re-run logging hook"
    if not payload.keys() <= _ENTRY_FIELDS:
        return "kept", "payload is neither an activity entry nor a logging-hook input"
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    body = {**payload, "metadata": {**metadata, "identity_digest": digest}}
    require_write_result(
        client.post_engagement("activity-entries", body),
        operation="replay activity entry",
        positive_ids=("id",),
    )
    return "recorded", ""


def _append_lines(path: Path, lines: list[str]) -> None:
    if not lines:
        return
    if path.is_symlink():
        raise OSError(f"refusing to write through the symlinked spool {path}")
    present: set[str] = set()
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            row = _parse_spool_line(line)
            present.add(_row_identity(row) if row is not None else line)
    fresh = []
    for line in lines:
        row = _parse_spool_line(line)
        key = _row_identity(row) if row is not None else line
        if key not in present:
            present.add(key)
            fresh.append(line)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write("".join(f"{line}\n" for line in fresh))


def _replay(engagement_dir_flag: str | None) -> None:
    """Replay the engagement's spool; keep what is still unrecorded and exit 1 if any is."""
    cfg = load_config(engagement_dir_flag)
    eng_dir = str(cfg.engagement_dir)
    spool = Path(eng_dir) / SPOOL_NAME
    counts = {"rows": 0, "recorded": 0, "already_recorded": 0, "kept": 0, "unreadable": 0}
    if spool.is_symlink():
        fail("vigil assess log --replay", f"refusing to read the symlinked spool {spool}")
    # Take the spool away from the writers first: a hook that fails during the
    # replay starts a fresh spool, and a work file a crashed replay left behind is
    # picked up again.
    work_files = sorted(spool.parent.glob(f"{SPOOL_NAME}.replay-*"))
    if spool.is_file():
        claimed = spool.with_name(f"{SPOOL_NAME}.replay-{os.getpid()}")
        os.replace(spool, claimed)
        work_files.append(claimed)
    if not work_files:
        print(json.dumps({"spool": str(spool), **counts}))
        print(f"vigil assess log --replay: no spool at {spool}; nothing to replay", file=sys.stderr)
        return

    kept: list[str] = []
    seen: set[str] = set()
    failures: dict[str, int] = {}
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        for work in work_files:
            lines = work.read_text(encoding="utf-8", errors="replace").splitlines()
            for line in lines:
                if not line.strip():
                    continue
                counts["rows"] += 1
                row = _parse_spool_line(line)
                if row is None:
                    counts["unreadable"] += 1
                    counts["kept"] += 1
                    kept.append(line)
                    continue
                digest = _row_identity(row)
                if digest in seen:
                    counts["already_recorded"] += 1
                    continue
                seen.add(digest)
                try:
                    outcome, reason = _replay_row(client, eng_dir, row, digest)
                except (AssessError, OSError, subprocess.SubprocessError) as exc:
                    # The exception text can quote the payload back, so only its
                    # type is reported (ADR 0018).
                    outcome, reason = "kept", f"failed with {type(exc).__name__}"
                if reason:
                    failures[reason] = failures.get(reason, 0) + 1
                counts[outcome] += 1
                if outcome == "kept":
                    kept.append(json.dumps({**row, "identity_digest": digest}, ensure_ascii=False))
            # Lines a writer appended to the work file while this replay read it.
            late = work.read_text(encoding="utf-8", errors="replace").splitlines()[len(lines):]
            for line in late:
                if line.strip():
                    counts["rows"] += 1
                    counts["kept"] += 1
                    kept.append(line)
            _append_lines(spool, kept)
            kept = []
            work.unlink()

    print(json.dumps({"spool": str(spool), **counts}))
    label = "vigil assess log --replay"
    print(
        f"{label}: {counts['rows']} spooled row(s): {counts['recorded']} recorded, "
        f"{counts['already_recorded']} already recorded, {counts['kept']} still unrecorded",
        file=sys.stderr,
    )
    if counts["kept"]:
        reasons = []
        if counts["unreadable"]:
            reasons.append(f"{counts['unreadable']} unreadable line(s) kept verbatim")
        reasons += [f"{count} {reason}" for reason, count in sorted(failures.items())]
        detail = f" ({'; '.join(reasons)})" if reasons else ""
        fail(
            label,
            f"{counts['kept']} row(s) are still unrecorded and stay in {spool}{detail}. "
            "Check the backend with `vigil orchestrator status`, then re-run `vigil assess log --replay`; "
            "it is idempotent, so a row recorded meanwhile is not recorded twice.",
        )
