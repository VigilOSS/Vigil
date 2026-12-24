"""vigil assess auth — list the engagement's stored session identities.

Surfaces EVERY stored identity for the engagement (optionally filtered to a
host) so the LLM can pick one for cross-account IDOR/BOLA testing. The store is
append-only + multi-identity (2026-07 redesign): logout-then-login on one host
holds both sessions simultaneously, and this verb is how a specialist enumerates
them before ``vigil assess kali <tool> --identity <name>`` replays as a chosen session.

Subverbs (subparser-with-subverbs pattern, mirrors ``http`` / ``artifact``):
  auth list          GET /credentials[?host=&include_dead=] — one row per identity

The table view carries metadata (auth_context, state, liveness_verdict, age,
last_probed_at, expires_at) plus the cookie NAME set + hosts and a notes preview,
so one row stays scannable (a cut column says how many names it omitted); a
footer says the liveness column is the verdict the last probe persisted, not a
check made now;
``--json`` emits the ``/credentials`` response verbatim, full notes and live
values included. Probe-dead identities are hidden unless ``--include-dead``; the
listing counts what it hid (text footer, or stderr with ``--json``).

Read-only. Per-session liveness is verified/persisted by
``vigil assess auth status --probe --identity <name>``, not here.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from urllib.parse import quote, urlencode

from assess.lib.client import AssessError, AssessmentClient
from assess.lib.config import load_config
from assess.lib.contracts import render_contract_epilog


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "auth",
        help="List the engagement's stored session identities (multi-identity store).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=render_contract_epilog("auth"),
    )
    action_sub = p.add_subparsers(dest="auth_action")
    action_sub.required = True

    # auth-status folded in as `auth status` (2026-07 CLI consolidation).
    from assess.commands import auth_status
    auth_status.register_status(action_sub)

    sp_list = action_sub.add_parser(
        "list",
        help=(
            "List every stored identity (metadata + cookie names/hosts). The liveness "
            "column is the verdict the last probe persisted (at last_probed), not a "
            "check made now; re-probe with `auth status --probe`."
        ),
    )
    sp_list.add_argument(
        "--host",
        default="",
        help=(
            "Only identities usable at this host (matches a host_cookies bucket, "
            "subdomain-aware). Omit to list every stored identity."
        ),
    )
    sp_list.add_argument(
        "--include-dead",
        dest="include_dead",
        action="store_true",
        help=(
            "Also show probe-proven-dead sessions (state=dead), hidden by default. "
            "`stale` sessions are always shown — re-probe them with `auth status`."
        ),
    )
    sp_list.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit the raw /credentials response as JSON (LLM ingestion form; live cookie/header/token values included).",
    )
    sp_list.set_defaults(func=_run_list)


def _client(args) -> AssessmentClient:
    cfg = load_config(args.engagement_dir)
    return AssessmentClient(cfg.base_url, cfg.engagement_key)


def _build_query(args, *, include_dead: bool | None = None) -> str:
    """Assemble the /credentials query string from the list flags.

    Mirrors the backend GET /credentials signature (host, include_dead) exactly;
    only non-empty/opted-in filters are emitted. ``include_dead`` overrides the
    flag for the read that counts the dead rows a default listing hides."""
    params: list[tuple[str, str]] = []
    host = getattr(args, "host", "") or ""
    if host:
        params.append(("host", host))
    if include_dead is None:
        include_dead = bool(getattr(args, "include_dead", False))
    if include_dead:
        params.append(("include_dead", "true"))
    return urlencode(params, quote_via=quote)


def _credentials_endpoint(query: str) -> str:
    return "credentials" if not query else f"credentials?{query}"


def _humanize_age(last_seen_at: str | None) -> str:
    """Render ``now - last_seen_at`` as a compact human age (``3h``, ``2d``, ...).

    Returns ``-`` when there is no timestamp or it cannot be parsed — never
    raises, so a malformed row still lists."""
    if not last_seen_at or not isinstance(last_seen_at, str):
        return "-"
    raw = last_seen_at.strip().replace("Z", "+00:00")
    try:
        seen = datetime.fromisoformat(raw)
    except ValueError:
        return "-"
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=timezone.utc)
    delta = (datetime.now(timezone.utc) - seen).total_seconds()
    if delta < 0:
        return "0s"
    if delta < 60:
        return f"{int(delta)}s"
    if delta < 3600:
        return f"{int(delta // 60)}m"
    if delta < 86400:
        return f"{int(delta // 3600)}h"
    return f"{int(delta // 86400)}d"


def _capped_column(ordered: list[str], cap: int) -> str:
    """Join at most ``cap`` names; a longer list says how many it cut and where
    the full list is, so a scannable row never hides that names are missing."""
    shown = ",".join(ordered[:cap])
    if len(ordered) > cap:
        shown += f"…(+{len(ordered) - cap} more; full list: --json)"
    return shown


def _cookie_names(material: dict) -> str:
    """Union of cookie NAMES across the flat view + every host bucket.

    One table row has to stay scannable, so this column carries the names that
    let the LLM tell sessions apart; ``--json`` is where the values live."""
    names: set[str] = set()
    flat = material.get("cookies")
    if isinstance(flat, dict):
        names.update(str(k) for k in flat)
    for bucket in material.get("host_cookies") or []:
        if isinstance(bucket, dict) and isinstance(bucket.get("cookies"), dict):
            names.update(str(k) for k in bucket["cookies"])
    if not names:
        return "-"
    return _capped_column(sorted(names), 6)


def _cookie_hosts(material: dict) -> str:
    hosts = [
        str(b.get("host"))
        for b in (material.get("host_cookies") or [])
        if isinstance(b, dict) and b.get("host")
    ]
    if not hosts:
        return "-"
    return _capped_column(sorted(set(hosts)), 4)


_NOTES_PREVIEW_CHARS = 60
_LINE_BREAK = re.compile(r"\r\n|[\n\r\t\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


def _notes_preview(notes: object) -> str:
    """First line of the identity's notes, at most 60 characters.

    One row per identity keeps the table scannable, so a longer or multi-line
    note is cut and says how much it omitted and where the full text is."""
    text = str(notes or "")
    if not text:
        return "-"
    first = _LINE_BREAK.split(text, 1)[0][:_NOTES_PREVIEW_CHARS]
    omitted = len(text) - len(first)
    if not omitted:
        return first
    return f"{first}…(+{omitted} chars; full notes: --json)"


def _identities(listing: object) -> dict:
    identities = listing.get("identities") if isinstance(listing, dict) else None
    return identities if isinstance(identities, dict) else {}


def _hidden_dead_note(hidden_dead: int | str | None, host: str) -> str:
    """Say what the default listing hid: a count of probe-dead identities (or why
    the count is unknown) and the exact flag that lists them. Empty when the
    listing hid nothing (or already included the dead rows)."""
    if hidden_dead is None or hidden_dead == 0:
        return ""
    flag = "vigil assess auth list --include-dead" + (f" --host {host}" if host else "")
    if isinstance(hidden_dead, str):
        return (
            "probe-dead identities are hidden by default and their count could not "
            f"be read ({hidden_dead}); list them with `{flag}`"
        )
    noun = "identity" if hidden_dead == 1 else "identities"
    return f"{hidden_dead} probe-dead {noun} hidden; list them with `{flag}`"


_LIVENESS_NOTE = (
    "(liveness is the verdict the last probe persisted at last_probed, or `expired` "
    "once expires_at passes; nothing was probed now. Re-probe one identity with "
    "`vigil assess auth status --probe --identity <name> --probe-url <url>`)"
)


def _render_identities(listing: dict, *, hidden_note: str = "") -> str:
    identities = _identities(listing)
    if not identities:
        if hidden_note:
            return f"(no live identities stored; {hidden_note})"
        return "(no identities stored)"
    active = str(listing.get("active_identity") or "")
    header = [
        "identity",
        "auth_context",
        "state",
        "liveness",
        "age",
        "last_probed",
        "expires_at",
        "cookies",
        "hosts",
        "notes",
    ]
    lines = ["\t".join(header)]
    for name, material in identities.items():
        material = material if isinstance(material, dict) else {}
        label = f"{name}*" if name == active else str(name)
        lines.append(
            "\t".join(
                [
                    label,
                    str(material.get("auth_context") or "-"),
                    str(material.get("state") or "-"),
                    str(material.get("liveness_verdict") or "-"),
                    _humanize_age(material.get("last_seen_at")),
                    str(material.get("last_probed_at") or "-"),
                    str(material.get("expires_at") or "-"),
                    _cookie_names(material),
                    _cookie_hosts(material),
                    _notes_preview(material.get("notes")),
                ]
            )
        )
    if hidden_note:
        lines.append(f"({hidden_note})")
    lines.append(_LIVENESS_NOTE)
    return "\n".join(lines)


def _count_hidden_dead(client: AssessmentClient, args, listing: dict) -> int | str:
    """How many identities the default listing hid as probe-dead.

    The backend owns the hide rule, so this re-reads the same filter with
    ``include_dead`` and counts the names the default read left out. A failed
    count is returned as its error text: the caller still says rows may be
    hidden rather than implying there are none."""
    try:
        with_dead = client.get_engagement(
            _credentials_endpoint(_build_query(args, include_dead=True))
        )
    except AssessError as exc:
        return str(exc) or exc.__class__.__name__
    shown = _identities(listing)
    return sum(1 for name in _identities(with_dead) if name not in shown)


def _run_list(args) -> None:
    include_dead = bool(getattr(args, "include_dead", False))
    hidden_dead: int | str | None = None
    client = _client(args)
    try:
        listing = client.get_engagement(_credentials_endpoint(_build_query(args)))
        if not isinstance(listing, dict):
            listing = {"identities": {}, "active_identity": ""}
        if not include_dead:
            hidden_dead = _count_hidden_dead(client, args, listing)
    finally:
        client.close()
    hidden_note = _hidden_dead_note(hidden_dead, str(getattr(args, "host", "") or ""))
    if getattr(args, "as_json", False):
        # --json is the backend response verbatim, so what it hid goes to stderr.
        print(json.dumps(listing, indent=2, ensure_ascii=False))
        if hidden_note:
            print(f"auth list: {hidden_note}", file=sys.stderr)
    else:
        print(_render_identities(listing, hidden_note=hidden_note))
