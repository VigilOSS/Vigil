"""vigil assess export reply — export a reply on a submitted finding.

Exports ONE outgoing reply (a Bugcrowd comment / HackerOne activity reply / direct
vendor follow-up) to ``reply-<N>.md``. Drafts are disposable renders of the finding's
editable ``details.replies`` thread. A sent reply is never rendered again: this command
downloads the immutable final outbound bytes captured by ``record-reply --sent`` and
verifies their length and SHA-256 before writing them. Legacy sent rows created before
byte capture report unavailable rather than reconstructing history from authored text.

Like ``export submission``, this command never rewrites operator data. Credentials,
tokens, PII, and other captured evidence remain verbatim in draft renders and immutable
sent-byte downloads.

An editable reply is NOT a submission: there is no Title / VRT / CVSS / Summary. Its layout is

    <reply body — leads with the new proof, answers the specific ask>   ← the ONLY
                                                                          pasteable block
    <optional NEW-evidence proof prose, authored with exact values>

    ---

    ## THREAD HISTORY — NOT FOR SUBMISSION (reference only — never paste below this line)
    **Answering (this reply):** <in_response_to, verbatim>
    **New-evidence attachment:** <engagement-relative artifact path (internal reference)>
    **Prior replies (most recent first):** <every prior reply, body inlined and fenced>
    **Parent finding proof ...:** <the finding's structured proof + linked runs to author NEW
                                    evidence FROM with exact values>
    **Hygiene warnings ...:** <FLAGGED internal-identifier leaks to strip before sending>

The single ``---`` is the never-paste line (the reply analog of export-submission's
second ``---``): everything below it is reference the operator never pastes.

INVARIANTS (mirrored from export-submission): this is a read-only export — it NEVER
PATCHes the finding and NEVER writes ``submission_status`` (the durable write path is
the dedicated ``record-reply`` verb). For draft/final-unsent renders, internal identifiers
(this finding's slug, engagement
UUIDs, absolute engagement paths, cases.db references) are FLAGGED non-destructively via
the shared hygiene gate, never rewritten, so the reply-format checklist / blind-triage
gate strips them deliberately before an external send — and a FINAL (non-``--draft``)
render REFUSES while any flag remains, so the only way to ship a flagged reply is a
deliberate diagnostic ``--draft``.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from assess.lib.client import (
    AssessError,
    AssessmentClient,
    require_artifact_write_response,
)
from assess.lib.config import load_config
from assess.lib.finding_render import (
    _fence_for,
    collect_internal_ids,
    detail_value,
    engagement_relative,
    hygiene_warnings,
    internal_reference_advisories,
    nonempty,
    poc_lines,
)
from assess.lib.reply_versions import reply_seq, reply_versions
from assess.lib.reply_render import outbound_reply_lines
# ``export-reply`` reuses export-submission's finding-links → command-run resolution
# so the reply's THREAD HISTORY surfaces the same explicitly-linked, non-retired
# reproducing runs the submission does (author NEW evidence from them) — one helper, so
# a retired link cannot be dropped from the submission and survive in the reply. No
# cycle: export_submission does not import export_reply.
from assess.commands.export_submission import _linked_command_runs

_PLATFORMS = ("bugcrowd", "hackerone", "direct")
# When the finding has no prior reply and no recorded submission platform, fall back
# here rather than hard-failing — a company-facing reply is the safe default.
_DEFAULT_PLATFORM = "direct"


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "reply",
        help=(
            "Export one reply-N.md for a reply to the program on an already-submitted "
            "finding. Drafts render with never-paste THREAD HISTORY; sent replies "
            "download and verify their frozen bytes. Never PATCHes the finding."
        ),
    )
    p.add_argument("slug", help="Finding slug the reply is on (e.g. VA-047)")
    p.add_argument(
        "--platform",
        choices=_PLATFORMS,
        default="",
        help=(
            "Reply channel: bugcrowd (comment) | hackerone (activity reply) | direct "
            "(reply email). Default: the latest reply's platform, else the finding's "
            "submission platform, else 'direct'."
        ),
    )
    p.add_argument(
        "--in-response-to",
        dest="in_response_to",
        default="",
        help="Verbatim triager ask this reply answers (required to scaffold a NEW reply).",
    )
    p.add_argument(
        "--reply-to",
        dest="reply_to",
        type=int,
        default=None,
        help="Optional threading pointer: the prior reply seq this one answers.",
    )
    p.add_argument(
        "--seq",
        dest="seq",
        type=int,
        default=None,
        help=(
            "Reply seq to export (default: next = max(seq)+1). Existing drafts are "
            "rendered; existing sent replies are downloaded from frozen byte evidence."
        ),
    )
    p.add_argument(
        "--draft",
        action="store_true",
        help="Always write; mark an unauthored body with [NEEDS: reply body] instead of gating.",
    )
    p.add_argument(
        "--output",
        dest="output_dir",
        default="",
        help="Override the output directory (default: $ENGAGEMENT_DIR/submissions/<slug>/replies/).",
    )
    p.add_argument("--overwrite", action="store_true", help="Overwrite an existing reply-<N>.md.")
    p.add_argument("--json", dest="as_json", action="store_true", help="Emit a machine-readable summary to stdout.")
    p.set_defaults(func=run)


def _resolve_platform(explicit: str, replies: list[dict], finding: dict) -> str:
    if explicit:
        return explicit
    if replies:
        latest = max(replies, key=reply_seq)
        platform = nonempty(latest.get("platform"))
        if platform in _PLATFORMS:
            return platform
    submission_platform = nonempty(detail_value(finding, "submission_platform", ""))
    if submission_platform in _PLATFORMS:
        return submission_platform
    return _DEFAULT_PLATFORM


def _prior_replies(replies: list[dict], current_seq: int) -> list[dict]:
    """Replies chronologically before ``current_seq``, most recent first."""
    prior = [entry for entry in replies if reply_seq(entry) < current_seq]
    return sorted(prior, key=reply_seq, reverse=True)


def _prior_reply_line(entry: dict) -> str:
    """The ``- Reply N (<stamp>) — answered "<ask>"`` header for one prior reply."""
    seq = reply_seq(entry)
    sent_status = nonempty(entry.get("sent_status")) or "draft"
    sent_at = nonempty(entry.get("sent_at"))
    stamp = f"sent {sent_at}" if sent_status == "sent" and sent_at else sent_status
    ask = nonempty(entry.get("in_response_to"))
    line = f"- Reply {seq} ({stamp})"
    if ask:
        line += f' — answered "{ask}"'
    return line


def _pasteable_lines(entry: dict, draft: bool) -> list[str]:
    """The copy-paste block: the reply body, then any AUTHORED new-evidence prose.

    ``new_evidence_ref`` is deliberately NOT here — it renders below the never-paste
    separator instead (:func:`_thread_history_lines`). Every engagement-relative
    evidence path carries an internal identifier: a dispatch id
    (``scans/va-jolt-0725c/…``) or the finding's own slug (``submissions/EX-006/…``).
    Emitting it above the separator put an internal identifier into the exact block
    the operator is told to paste to the program, for ANY value of the field. It is
    also useless to the triager — the file they receive is the one the operator
    attaches in the platform form, not a path into our engagement tree. Same
    reasoning, same conclusion as ``export submission``'s deliberate omission of a
    ``POC:`` line from its paste header.
    """
    return outbound_reply_lines(entry, draft=draft)


def _thread_history_lines(
    entry: dict,
    prior_entries: list[dict],
    finding: dict,
    linked_runs: list[dict],
    hygiene: list[str],
    advisories: list[str],
) -> list[str]:
    """The never-paste THREAD HISTORY below the single ``---``.

    Carries the ask this reply answers, the internal pointer to this reply's NEW
    evidence artifact, the FULL prior thread (every reply's body, fenced), the parent
    finding's structured proof + linked runs to author NEW evidence FROM with exact
    values, the FLAGGED hygiene warnings, and the non-blocking advisories.
    """
    lines = [
        "---",
        "",
        "## THREAD HISTORY — NOT FOR SUBMISSION (reference only — never paste anything below this line)",
        "",
    ]

    in_response_to = nonempty(entry.get("in_response_to"))
    if in_response_to:
        lines += [f"**Answering (this reply):** {in_response_to}", ""]

    new_evidence_ref = nonempty(entry.get("new_evidence_ref"))
    if new_evidence_ref:
        # INTERNAL reference, never pasted: the path names our engagement layout
        # (dispatch id / finding slug) and means nothing to a triager. It lives here
        # so the operator can find the file to ATTACH in the platform form.
        lines += [
            "**New-evidence attachment** (internal reference — attach this FILE in the "
            f"platform form; never paste the path): {new_evidence_ref}",
            "",
        ]

    if prior_entries:
        lines += ["**Prior replies (most recent first):**", ""]
        for prior in prior_entries:
            lines.append(_prior_reply_line(prior))
            prior_body = nonempty(prior.get("body"))
            if prior_body:
                # EVERY prior body is inlined, and each is fenced. Dropping the
                # older bodies would withhold the thread's own history from the
                # section whose whole job is supplying it. Fencing (rather than
                # indenting the first line only) keeps a multi-line body — or one
                # whose lines start with `-`, `#` or `>` — from breaking out of
                # this list and re-parsing as new markdown structure.
                fence = _fence_for(prior_body)
                lines.append(f"{fence}\n{prior_body}\n{fence}")
        lines.append("")

    proof = poc_lines(finding)
    evidence_ref = nonempty(detail_value(finding, "evidence_ref", ""))
    if evidence_ref:
        proof += [f"- **Evidence reference:** {evidence_ref}", ""]
    lines += [
        "**Parent finding proof to author NEW evidence FROM with exact values:**",
        "",
    ]
    lines += proof or ["(no structured proof recorded on the parent finding)", ""]

    if linked_runs:
        lines += ["**Linked command runs** (author NEW evidence from these):", ""]
        for row in linked_runs:
            command = nonempty(row.get("command"))
            intent = nonempty(row.get("intent"))
            rc = row.get("return_code")
            rc_str = "" if rc is None else f" (rc={rc})"
            header = f"- **Run{rc_str}**" + (f" — {intent}" if intent else "") + ":"
            if not command:
                # Listed even with no command string, exactly as export-submission
                # lists it: the operator linked this run deliberately, so hiding
                # the row hides a link they made.
                lines += [f"{header} (no command recorded on this run)", ""]
                continue
            fence = _fence_for(command)
            lines += [header, f"{fence}\n{command}\n{fence}", ""]

    if hygiene:
        lines += ["**Hygiene warnings** (strip every one before sending):", ""]
        lines += [f"- {warning}" for warning in hygiene]
        lines.append("")

    if advisories:
        lines += ["**Advisories** (non-blocking — your call):", ""]
        lines += [f"- {advisory}" for advisory in advisories]
        lines.append("")

    return lines


def _render_markdown(
    entry: dict,
    prior_entries: list[dict],
    finding: dict,
    linked_runs: list[dict],
    draft: bool,
    hygiene: list[str],
    advisories: list[str],
) -> str:
    lines = _pasteable_lines(entry, draft)
    lines += _thread_history_lines(
        entry, prior_entries, finding, linked_runs, hygiene, advisories
    )
    text = "\n".join(lines).rstrip()
    return text + "\n"


def _build_summary(
    slug: str,
    platform: str,
    seq: int,
    entry: dict,
    draft: bool,
    reply_rel: str,
    prior_entries: list[dict],
    artifact_registered: bool,
    hygiene: list[str],
    advisories: list[str],
) -> dict:
    return {
        "slug": slug,
        "platform": platform,
        "seq": seq,
        "mode": "draft" if draft else "final",
        "path": reply_rel,
        "in_response_to": nonempty(entry.get("in_response_to")),
        "reply_to_seq": entry.get("reply_to_seq"),
        "has_body": bool(nonempty(entry.get("body"))),
        "prior_replies": len(prior_entries),
        "artifact_registered": artifact_registered,
        "hygiene_warnings": hygiene,
        "advisories": advisories,
    }


def _register_reply_artifact(
    client: AssessmentClient,
    *,
    reply_rel: str | None,
    slug: str,
) -> bool:
    if reply_rel is None:
        print(
            "WARN export-reply: output is outside the engagement dir; "
            "skipping artifact registration.",
            file=sys.stderr,
        )
        return False
    try:
        require_artifact_write_response(
            client.post(
                "artifacts",
                {
                    "path": reply_rel,
                    "kind": "reply",
                    "media_type": "text/markdown",
                    "producer_agent_id": None,
                    "producer_agent_role": None,
                    "producer_command_run_id": None,
                    "related_finding_slug": slug,
                },
            ),
            artifact_path=reply_rel,
            operation="register reply artifact",
        )
    except AssessError as exc:
        print(f"WARN export-reply: artifact registration failed: {exc}", file=sys.stderr)
        return False
    return True


def _read_verified_sent_reply(
    client: AssessmentClient,
    *,
    slug: str,
    seq: int,
) -> tuple[dict, bytes]:
    endpoint = f"submissions/{slug}/replies/{seq}/sent"
    metadata = client.get(endpoint)
    if not isinstance(metadata, dict):
        raise AssessError(
            f"export-reply: malformed sent-reply metadata for {slug} seq {seq}"
        )
    availability = metadata.get("availability")
    if availability == "legacy_unavailable":
        raise AssessError(
            f"export-reply: legacy sent reply bytes are unavailable for {slug} seq {seq}; "
            "Vigil will not reconstruct them from mutable authored content"
        )
    if availability != "captured":
        raise AssessError(
            f"export-reply: sent-reply metadata for {slug} seq {seq} has invalid "
            f"availability {availability!r}"
        )

    returned_seq = metadata.get("reply_sequence")
    size_bytes = metadata.get("size_bytes")
    sha256 = metadata.get("sha256")
    renderer_identity = metadata.get("renderer_identity")
    renderer_version = metadata.get("renderer_version")
    if (
        type(returned_seq) is not int
        or returned_seq != seq
        or type(size_bytes) is not int
        or size_bytes < 1
        or not isinstance(sha256, str)
        or len(sha256) != 64
        or not isinstance(renderer_identity, str)
        or not renderer_identity.strip()
        or not isinstance(renderer_version, str)
        or not renderer_version.strip()
    ):
        raise AssessError(
            f"export-reply: malformed sent-reply integrity metadata for {slug} seq {seq}"
        )

    data = client.get_bytes(f"{endpoint}/download")
    if len(data) != size_bytes or hashlib.sha256(data).hexdigest() != sha256:
        raise AssessError(
            f"export-reply: downloaded sent reply failed size/digest verification "
            f"for {slug} seq {seq}; no file was written"
        )
    return metadata, data


def run(args) -> None:
    slug = args.slug
    draft = bool(args.draft)

    cfg = load_config(args.engagement_dir)
    engagement_dir = cfg.engagement_dir

    if args.output_dir:
        out_dir = Path(args.output_dir)
        if not out_dir.is_absolute():
            out_dir = Path(engagement_dir) / out_dir
    else:
        out_dir = Path(engagement_dir) / "submissions" / slug / "replies"

    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        finding = client.get(f"findings/{slug}")
        if not isinstance(finding, dict):
            raise AssessError(f"export-reply: unexpected response fetching finding {slug!r}")

        replies = reply_versions(finding, operation="export-reply")
        max_seq = max((reply_seq(entry) for entry in replies), default=0)
        seq = args.seq if args.seq is not None else max_seq + 1
        platform = _resolve_platform(nonempty(args.platform), replies, finding)

        existing = next((entry for entry in replies if reply_seq(entry) == seq), None)
        if existing is not None:
            entry = dict(existing)
            if entry.get("sent_status") != "sent":
                # Editable drafts render from current authored fields. Flags may
                # refine the ask/threading, and an explicit platform may refine the
                # channel. Sent replies take the immutable download path below and
                # never consume these rendering overrides.
                if nonempty(args.platform):
                    entry["platform"] = args.platform
                if nonempty(args.in_response_to):
                    entry["in_response_to"] = args.in_response_to
                if args.reply_to is not None:
                    entry["reply_to_seq"] = args.reply_to
        else:
            # Scaffold a NEW reply from flags (before record-reply persists it).
            if not nonempty(args.in_response_to):
                raise AssessError(
                    "export-reply: --in-response-to \"<triager ask>\" is required to scaffold a "
                    f"new reply (seq {seq}) — it names the question this reply answers."
                )
            entry = {
                "seq": seq,
                "platform": platform,
                "in_response_to": args.in_response_to,
                "reply_to_seq": args.reply_to,
                "body": "",
                "new_evidence": "",
                "new_evidence_ref": "",
                "sent_status": "draft",
            }

        reply_md = out_dir / f"reply-{seq}.md"
        reply_rel = engagement_relative(reply_md, engagement_dir)

        if entry.get("sent_status") == "sent":
            # A sent export is an evidence read, not a render. The authored finding
            # entry may have changed or the renderer may have evolved since send;
            # neither is allowed to alter the bytes represented as externally sent.
            if reply_md.exists() and not args.overwrite:
                raise AssessError(
                    f"export-reply: {reply_rel or reply_md} already exists; "
                    "pass --overwrite to replace it."
                )
            metadata, outbound_bytes = _read_verified_sent_reply(
                client, slug=slug, seq=seq
            )
            out_dir.mkdir(parents=True, exist_ok=True)
            reply_md.write_bytes(outbound_bytes)
            artifact_registered = _register_reply_artifact(
                client, reply_rel=reply_rel, slug=slug
            )
            display_path = reply_rel or str(reply_md)
            summary = {
                "slug": slug,
                "platform": nonempty(entry.get("platform")) or platform,
                "seq": seq,
                "mode": "sent",
                "path": display_path,
                "availability": "captured",
                "size_bytes": metadata["size_bytes"],
                "sha256": metadata["sha256"],
                "renderer_identity": metadata["renderer_identity"],
                "renderer_version": metadata["renderer_version"],
                "artifact_registered": artifact_registered,
            }
            if args.as_json:
                print(json.dumps(summary, indent=2, ensure_ascii=False))
            else:
                print(
                    f"Wrote verified sent {summary['platform']} reply (seq {seq}) "
                    f"for {slug} to {display_path}"
                )
            return

        # Final mode: refuse to render a reply that has not been authored yet (mirror
        # export-submission's completeness gate). Draft mode always writes, marking the
        # unauthored body with [NEEDS: reply body].
        missing: list[str] = []
        if not nonempty(entry.get("body")):
            missing.append("reply body")
        if not nonempty(entry.get("in_response_to")):
            missing.append("in-response-to (the ask this reply answers)")
        if not draft and missing:
            raise AssessError(
                f"export-reply: cannot render a FINAL reply (seq {seq}) for {slug!r} — "
                f"missing: {', '.join(missing)}. Author it with `record-reply` (or re-run "
                "with --draft to scaffold a work-in-progress with [NEEDS: ...] markers)."
            )

        linked_runs = _linked_command_runs(client, slug)
        internal_ids = collect_internal_ids(finding, linked_runs)
        prior_entries = _prior_replies(replies, seq)

        # FAITHFUL render — no content rewriting. Render once WITHOUT the hygiene
        # sub-block to scan the real content, then re-render with the resulting
        # warnings woven into THREAD HISTORY: the warning strings themselves quote the
        # leaked value (a UUID, a `cases.db` literal), so scanning a render that
        # already contains them would flag that warning text as a fresh leak. Hygiene
        # scans only the PASTEABLE body — above the single `---` (separator_ordinal=1).
        scan_markdown = _render_markdown(
            entry, prior_entries, finding, linked_runs, draft, [], []
        )
        hygiene = hygiene_warnings(
            scan_markdown, slug, internal_ids, engagement_dir, separator_ordinal=1
        )
        # Run ids and engagement paths the reply checklist bans, scanned on the same
        # pasteable body: advisories, never a gate, because either can collide with
        # target data (the same rule `export submission` applies).
        declared_runs = detail_value(finding, "repro_runs", [])
        advisories = internal_reference_advisories(
            scan_markdown,
            run_ids=[
                *(row.get("id") for row in linked_runs),
                *(declared_runs if isinstance(declared_runs, list) else []),
            ],
            engagement_dir=engagement_dir,
            separator_ordinal=1,
            checklist="reply-format.md",
        )
        # FAIL CLOSED on a FINAL reply, exactly as `export submission` does. A reply
        # is sent to the program verbatim, so an internal identifier left in the
        # pasteable body is the same leak in either verb; flagging it only on stderr
        # made export-reply the softer of two doors onto the same external send.
        # --draft stays the diagnostic render: it always writes and reports.
        if not draft and hygiene:
            raise AssessError(
                f"export-reply: cannot render a FINAL reply (seq {seq}) for {slug!r} "
                f"while hygiene warnings remain: {'; '.join(hygiene)}. Fix the reply "
                "content (record-reply) or re-run with --draft for a diagnostic render."
            )

        # Checked only after every final-mode gate so a blocked render never leaves a
        # partial output or buries its actionable diagnostics behind this one.
        if reply_md.exists() and not args.overwrite:
            raise AssessError(
                f"export-reply: {engagement_relative(reply_md, engagement_dir) or reply_md} "
                "already exists; pass --overwrite to replace it."
            )

        markdown = _render_markdown(
            entry,
            prior_entries,
            finding,
            linked_runs,
            draft,
            hygiene,
            advisories,
        )

        out_dir.mkdir(parents=True, exist_ok=True)
        reply_md.write_text(markdown, encoding="utf-8")

        # Register the reply as a finding-linked artifact. NEVER include
        # submission_status: export-reply is a pure render and must never touch the
        # finding's submission state (that is record-reply's explicit opt-in only).
        artifact_registered = _register_reply_artifact(
            client, reply_rel=reply_rel, slug=slug
        )

    for warning in hygiene:
        print(f"WARN export-reply: {warning}", file=sys.stderr)
    # ADVISORY, not WARN: a final render never fails on these.
    for advisory in advisories:
        print(f"ADVISORY export-reply: {advisory}", file=sys.stderr)

    display_path = reply_rel or str(reply_md)
    if args.as_json:
        print(
            json.dumps(
                _build_summary(
                    slug, platform, seq, entry, draft, display_path,
                    prior_entries, artifact_registered, hygiene, advisories,
                ),
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        mode = "draft" if draft else "final"
        print(f"Wrote {mode} {platform} reply (seq {seq}) for {slug} to {display_path}")
        if missing:
            print("  NEEDS: " + ", ".join(missing))
