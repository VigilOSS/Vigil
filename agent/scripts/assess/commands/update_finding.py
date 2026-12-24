"""vigil assess finding update — finding-specific PATCH helper."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from assess.lib.client import (
    AssessmentClient,
    require_finding_write_response,
    verdict_effect_line,
)
from assess.lib.code_record_input import fail
from assess.lib.config import input_path, load_config
from assess.lib.contract_registry import FINDING_CHANGE_EFFECTS
from assess.lib.contracts import FINDING_SEVERITIES, SUBMISSION_STATUSES, render_contract_epilog
from assess.lib.evidence_ref import warn_evidence_ref, warn_evidence_ref_directory
from assess.lib.json_inputs import parse_json_argument, parse_optional_inline_json
from assess.lib.schema_validation import collect_patch_validation_errors, load_schema
from assess.lib.vocabulary import word_folder
from assess.lib.write_envelope import print_write_envelope_notes

_EVIDENCE_TYPES = ("network-confirmed", "code-inferred", "theoretical", "informational")

# The same contract `finding record` validates against. Recording a finding and
# patching one must agree on what a detail key is called and what type it holds:
# when only the create path checked, a mistyped or misspelled key patched in
# cleanly, persisted, and then read as absent — surfacing much later as a missing
# field on an export gate, pointing at content the author could see they wrote.
_FINDING_SCHEMA = load_schema("finding-record.schema.json")


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "update",
        help="PATCH findings with explicit flags or one finding with a payload file",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=render_contract_epilog("finding update"),
    )
    p.add_argument(
        "finding_slug",
        nargs="+",
        help="One or more canonical finding slugs. Batch updates use explicit flags and a "
             "resilient per-slug loop; --payload-file accepts exactly one slug.",
    )
    p.add_argument(
        "--inline",
        dest="legacy_inline_payload",
        help=argparse.SUPPRESS,
    )
    p.add_argument(
        "--payload-file",
        type=input_path,
        dest="payload_file",
        help=(
            "Path to a JSON patch for one finding. --agent-id, --reason, --reason-code, "
            "--source-name and --expected-row-version fill the matching key when the file "
            "leaves it out (a different value in both places is refused); content flags "
            "cannot be combined with the file. Without expected_row_version the current "
            "row_version is read just before the PATCH only when every change keeps the "
            "verdict; notes_mode 'replace'/'rotate', details_mode 'replace', and any "
            "claim-review or invalidating field (summary, severity, evidence_ref, most "
            "details keys) need the token you read the finding at. notes without "
            "notes_mode append. The optional rationale key "
            "is reason_text. Each filled value is named on stderr. See "
            "`vigil assess contract finding update`."
        ),
    )
    p.add_argument("--title")
    p.add_argument(
        "--severity",
        type=str.lower,
        choices=FINDING_SEVERITIES,
        help=(
            "New severity band (case-insensitive): " + ", ".join(FINDING_SEVERITIES)
            + ". Severity is an invalidating field, so a changed band resets a "
            "verdict; re-band a verified finding with `finding verify --new-severity`."
        ),
    )
    p.add_argument("--workflow-status", "--status", dest="workflow_status")
    p.add_argument(
        "--submission-status",
        dest="submission_status",
        default=None,
        choices=SUBMISSION_STATUSES,
        help=(
            "External bug-bounty/program submission state. ORTHOGONAL to "
            "--workflow-status (report-inclusion): setting one never changes the "
            "other. Allowed: " + ", ".join(SUBMISSION_STATUSES) + " (default 'none')."
        ),
    )
    p.add_argument(
        "--submission-platform",
        help="External program/platform name stored with the submission lifecycle.",
    )
    p.add_argument(
        "--submission-ref",
        help="External program report/reference identifier.",
    )
    p.add_argument(
        "--submission-url",
        help="External program report URL.",
    )
    p.add_argument("--defect-family")
    p.add_argument("--root-cause-key")
    p.add_argument("--auth-context")
    p.add_argument("--canonical-location")
    p.add_argument("--summary")
    p.add_argument(
        "--evidence-ref",
        help=(
            "ONE engagement-owned artifact path (e.g. scans/idor.txt). A URL, a "
            "composite (a;b), or prose WARNs — it cannot be indexed as proof."
        ),
    )
    p.add_argument("--notes")
    p.add_argument("--source-name")
    p.add_argument(
        "--agent-id",
        dest="dispatch_agent_id",
        help=(
            "Registered editing dispatch, recorded on the finding transition so "
            "independent reviews can exclude editors; preserves the original "
            "finding author."
        ),
    )
    p.add_argument("--reason-code")
    p.add_argument("--reason", dest="reason_text")
    p.add_argument("--artifact-ref")
    p.add_argument(
        "--expected-row-version",
        type=int,
        help="Reject the patch if the finding changed since this row_version was read.",
    )
    p.add_argument(
        "--details-inline",
        help=(
            "Inline JSON object MERGED into details. Empty values (null/\"\"/[]/{}) are "
            "rejected: the merge drops them, so the patch would report success while "
            "changing nothing. Clear a key with --details-replace instead."
        ),
    )
    p.add_argument("--provenance-inline", help="Inline JSON object for provenance")
    notes_modes = p.add_mutually_exclusive_group()
    notes_modes.add_argument(
        "--notes-replace",
        dest="notes_replace",
        action="store_true",
        help="Overwrite the notes field instead of appending. Use to scrub stale or "
             "contradicted internal text (notes is append-only by default). Pair with --notes.",
    )
    notes_modes.add_argument(
        "--notes-rotate",
        dest="notes_rotate",
        action="store_true",
        help=(
            "Replace working notes while preserving the prior bytes in the audit "
            "ledger. Pair with --notes and --expected-row-version."
        ),
    )
    p.add_argument(
        "--details-replace",
        dest="details_replace",
        action="store_true",
        help="Overwrite the whole details object instead of merging into it. Use to "
             "remove stale or cross-contaminated detail keys (details is merge-only by "
             "default, so a merge can shadow but never delete keys). Pair with "
             "--details-inline.",
    )
    p.add_argument(
        "--evidence-type",
        dest="evidence_type",
        default=None,
        type=word_folder(_EVIDENCE_TYPES),
        choices=_EVIDENCE_TYPES,
        help=(
            "C44: classify confirmation mode. network-confirmed = captured "
            "HTTP request/response; code-inferred = pattern present in source, "
            "no runtime proof; theoretical = chain-dependent; informational = "
            "observation without proven attack path. Nullable — existing rows "
            "stay NULL until an operator labels them."
        ),
    )
    p.set_defaults(func=run)


def _looks_like_payload(token: str) -> bool:
    """True when a positional token looks like a JSON payload rather than a slug."""
    t = (token or "").strip()
    return bool(t) and (t.startswith(("{", "[")) or t.endswith(".json") or Path(t).is_file())


_CONTENT_FLAGS = (
    ("title", "--title"),
    ("severity", "--severity"),
    ("workflow_status", "--workflow-status"),
    ("submission_status", "--submission-status"),
    ("submission_platform", "--submission-platform"),
    ("submission_ref", "--submission-ref"),
    ("submission_url", "--submission-url"),
    ("defect_family", "--defect-family"),
    ("root_cause_key", "--root-cause-key"),
    ("auth_context", "--auth-context"),
    ("canonical_location", "--canonical-location"),
    ("summary", "--summary"),
    ("evidence_ref", "--evidence-ref"),
    ("notes", "--notes"),
    ("source_name", "--source-name"),
    ("dispatch_agent_id", "--agent-id"),
    ("reason_code", "--reason-code"),
    ("reason_text", "--reason"),
    ("artifact_ref", "--artifact-ref"),
    ("expected_row_version", "--expected-row-version"),
    ("details_inline", "--details-inline"),
    ("provenance_inline", "--provenance-inline"),
    ("notes_replace", "--notes-replace"),
    ("notes_rotate", "--notes-rotate"),
    ("details_replace", "--details-replace"),
    ("evidence_type", "--evidence-type"),
)

# Flags that say who is writing, why, and which row version the write was read
# at. They are not finding content, so with --payload-file each one fills the
# matching payload key when the file leaves it out; only the same key with two
# different values is a conflict.
_PAYLOAD_CONTROL_FLAGS = (
    ("dispatch_agent_id", "--agent-id"),
    ("expected_row_version", "--expected-row-version"),
    ("reason_text", "--reason"),
    ("reason_code", "--reason-code"),
    ("source_name", "--source-name"),
)

# Modes that overwrite what another writer may have moved since the author read
# the finding: a token fetched now would make the compare-and-swap vacuous, so
# these keep requiring the row version the author read.
_TOKEN_REQUIRED_MODES = (("notes_mode", {"replace", "rotate"}), ("details_mode", {"replace"}))

# Top-level patch keys whose change can put a verdict under claim review or
# invalidate it, and the detail keys whose change keeps it, both derived from the
# finding change-effect table (`details.*` is claim review). A payload file that
# touches a claim key is a read-modify-write of the claim the verdict rests on,
# so like the overwrite modes above it needs the row version the author read.
_CLAIM_PATCH_KEYS = frozenset(
    axis.split(".", 1)[0]
    for axis, effect in FINDING_CHANGE_EFFECTS
    if effect != "keep" and not axis.startswith(("details.", "cvss."))
)
_KEEP_DETAIL_KEYS = frozenset(
    axis.removeprefix("details.")
    for axis, effect in FINDING_CHANGE_EFFECTS
    if effect == "keep" and axis.startswith("details.") and axis != "details.*"
)


def _payload_claim_fields(payload: dict) -> list[str]:
    """Payload fields whose change the verdict does not simply keep."""
    fields = sorted(key for key in payload if key in _CLAIM_PATCH_KEYS)
    details = payload.get("details")
    if isinstance(details, dict):
        fields += sorted(
            f"details.{key}" for key in details if key not in _KEEP_DETAIL_KEYS
        )
    return fields


_PATCH_CONTROL_FIELDS = frozenset(
    {
        "expected_row_version",
        "notes_mode",
        "details_mode",
        "reason_code",
        "reason_text",
        "artifact_ref",
        "dispatch_agent_id",
    }
)


# Keys a patch may carry alongside a notes append without the write becoming a
# read-modify-write of something the author read first. `notes`/`notes_mode` are
# the append itself; `source_name` names the WRITER, not finding content — the
# patch route pins the stored column to "" ("discovery attribution is immutable
# on patch") and uses the value only as the transition actor; the rest are the
# concurrency / mode / transition-metadata controls already enumerated by
# `_PATCH_CONTROL_FIELDS`.
_APPEND_ONLY_PATCH_KEYS = (
    frozenset({"notes", "notes_mode", "source_name"}) | _PATCH_CONTROL_FIELDS
)


def _is_append_only_notes_patch(payload: dict[str, object]) -> bool:
    """Whether this patch's only mutation is an append to ``notes``.

    ``expected_row_version`` exists so a read-modify-write cannot silently
    revert a writer who moved the field in between. An append is not that write:
    the concatenation runs server-side inside the same ``BEGIN IMMEDIATE``
    transaction that reads the stored notes, checks the compare-and-swap and
    writes the row, so two appends serialize and neither is lost. The backend
    says the same thing by requiring the token for ``notes_mode``
    'replace'/'rotate' and ``details_mode`` 'replace' only.

    Every OTHER field in a patch IS blind-overwritten from what the author read
    into the document, so one non-append key needs a token: a payload file must
    carry the one the author read when it touches a claim-review or invalidating
    field or uses an overwrite mode (``_require_payload_token``); otherwise the
    helper reads the current row version just before the PATCH.
    """
    if payload.get("notes_mode") != "append":
        return False
    notes = payload.get("notes")
    if not isinstance(notes, str) or not notes:
        return False
    if payload.get("details_mode") == "replace":
        return False
    return all(key in _APPEND_ONLY_PATCH_KEYS for key in payload)


def _has_patch_content(payload: dict[str, object]) -> bool:
    """Return whether a payload contains a field that can mutate a finding."""
    notes = payload.get("notes")
    if notes is not None and (notes != "" or payload.get("notes_mode") == "replace"):
        return True
    details = payload.get("details")
    if details is not None and (details != {} or payload.get("details_mode") == "replace"):
        return True
    provenance = payload.get("provenance")
    if provenance not in (None, {}):
        return True
    return any(
        key not in _PATCH_CONTROL_FIELDS
        and key not in {"notes", "details", "provenance"}
        and value not in ("", None)
        for key, value in payload.items()
    )


# Exactly the values the backend details merge discards. Kept as a literal mirror
# of `state_manager/_common.py::_merge_object_text`, which does
# `current.update({k: v for k, v in incoming.items() if v not in (None, "", [], {})})`.
_MERGE_DROPPED_VALUES: tuple = (None, "", [], {})


def _silently_dropped_detail_keys(details: object) -> list[str]:
    """Top-level ``details`` keys the merge would DROP, in payload order.

    The details merge is a shallow ``dict.update()`` over the non-empty items only,
    so a key whose value is ``null`` / ``""`` / ``[]`` / ``{}`` never lands. The
    PATCH still succeeds — HTTP 200, a bumped ``row_version``, a fresh
    ``updated_at`` — while the content it reported writing is unchanged. A write
    that reports success and changes nothing is worse than a refusal: a rendered
    submission kept a dead ``**Run:** bash poc.sh`` line long after the operator had
    been told it was cleared.

    Enforced HERE rather than in the merge on purpose. The merge's empty-drop is
    deliberately relied on by ``merge_findings`` (findings.py), and changing it is
    invisible to the backend suite — a naive-merge experiment passed all 2867 tests
    — so a provenance regression there would sail through CI. The CLI is the layer
    where the no-op can be made impossible to hit without touching either.
    """
    if not isinstance(details, dict):
        return []
    return [key for key, value in details.items() if value in _MERGE_DROPPED_VALUES]


def _provided_content_flags(args, *, exclude: tuple[str, ...] = ()) -> list[str]:
    provided = []
    for attr, flag in _CONTENT_FLAGS:
        if attr in exclude:
            continue
        value = getattr(args, attr, None)
        if value is not None and value is not False:
            provided.append(flag)
    return provided


def _fill_payload_controls(payload: dict, args) -> dict:
    """Take each control flag the payload file leaves out; refuse a contradiction."""
    filled: list[str] = []
    for key, flag in _PAYLOAD_CONTROL_FLAGS:
        value = getattr(args, key, None)
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            fail("finding update", f"{flag} must not be empty")
        current = payload.get(key)
        # A blank string in the file is an unset control, not a competing value.
        if current is None or (isinstance(current, str) and not current.strip()):
            payload[key] = value
            filled.append(key)
        elif current != value:
            fail(
                "finding update",
                f"{flag} {value!r} contradicts the payload file's {key} "
                f"{current!r}; drop one of them.",
            )
    if filled:
        print(
            f"finding update: --payload-file: took {', '.join(filled)} from flags "
            "(the file did not set them).",
            file=sys.stderr,
        )
    return payload


def _require_payload_token(payload: dict) -> None:
    """The payload-file row-version rules; an absent token is read later."""
    row_version = payload.get("expected_row_version")
    if row_version is not None:
        if not isinstance(row_version, int) or isinstance(row_version, bool) or row_version < 1:
            fail(
                "finding update",
                "expected_row_version must be a positive integer; refresh it from "
                "the successful response before the next update, or leave it out to "
                "have the current row_version read just before the PATCH.",
            )
        return
    for key, modes in _TOKEN_REQUIRED_MODES:
        if payload.get(key) in modes:
            fail(
                "finding update",
                f"{key} '{payload[key]}' overwrites what another writer may have "
                "changed, so it needs the row_version you read the finding at: set "
                "expected_row_version in the file or pass --expected-row-version "
                "(`vigil assess finding get <slug>` shows it).",
            )
    claim_fields = _payload_claim_fields(payload)
    if claim_fields:
        fail(
            "finding update",
            f"the payload file changes {', '.join(claim_fields)}, which the verdict "
            "rests on (claim review or invalidation), and a row_version read now "
            "would let it overwrite another writer's change to the claim. Set "
            "expected_row_version in the file to the row_version you read the "
            "finding at, or pass --expected-row-version (`vigil assess finding get "
            "<slug>` shows it).",
        )


def run(args) -> None:
    legacy_inline = getattr(args, "legacy_inline_payload", None)
    # Direct callers from before the parser rename can still construct this
    # attribute; keep the retirement fail-closed at the command boundary.
    if legacy_inline is None:
        legacy_inline = getattr(args, "inline_payload", None)
    if legacy_inline is not None:
        fail(
            "finding update",
            "--inline was removed; use explicit patch flags for small changes "
            "or --payload-file <path> for a structured single-finding patch.",
        )

    finding_slug = getattr(args, "finding_slug", [])
    slugs = finding_slug if isinstance(finding_slug, list) else [finding_slug]
    # The trailing positional payload arg was removed (it collided with a variadic
    # slug list). Catch a legacy JSON blob passed positionally.
    for token in slugs:
        if _looks_like_payload(str(token)):
            print(
                f"'{str(token).strip()}' looks like a JSON payload, not a finding slug. The "
                "positional payload arg was removed — use --payload-file <path>, and list only "
                "finding slugs positionally.",
                file=sys.stderr,
            )
            sys.exit(1)

    payload_file = getattr(args, "payload_file", None)
    if payload_file is not None:
        if not str(payload_file).strip():
            fail("finding update", "--payload-file must not be empty")
        provided_flags = _provided_content_flags(
            args, exclude=tuple(key for key, _flag in _PAYLOAD_CONTROL_FLAGS)
        )
        if provided_flags:
            fail(
                "finding update",
                "--payload-file cannot be combined with request-content flags "
                f"({', '.join(provided_flags)}); put the complete patch in the file or use "
                "explicit patch flags.",
            )
        if len(slugs) != 1:
            fail(
                "finding update",
                "--payload-file requires exactly one finding slug; use explicit "
                "flags for batch updates.",
            )

    # --notes-replace overwrites the notes column; without --notes it would write
    # an empty string over the existing notes (silent data loss). Reject that.
    # (Runs first, before touching finding_slug, so a guard-only invocation exits here.)
    if getattr(args, "notes_replace", False) and args.notes is None:
        fail(
            "finding update",
            "--notes-replace requires --notes <text> (it overwrites the "
              "notes column; running it without --notes would wipe existing notes).",
        )
    raw_payload = payload_file
    # --details-replace overwrites the whole details object; without
    # --details-inline it would null the column. Payload files carry their own
    # details_mode and cannot be combined with this flag.
    if getattr(args, "details_replace", False) and args.details_inline is None and raw_payload is None:
        fail(
            "finding update",
            "--details-replace requires --details-inline <json> (it overwrites "
              "the details object; running it without details would wipe existing details).",
        )
    if (
        getattr(args, "notes_replace", False)
        or getattr(args, "notes_rotate", False)
        or getattr(args, "details_replace", False)
    ) and getattr(args, "expected_row_version", None) is None:
        fail(
            "finding update",
            "--notes-replace, --notes-rotate, and --details-replace require "
            "--expected-row-version so a concurrent writer cannot be erased.",
        )
    if raw_payload is not None:
        if not Path(raw_payload).is_file():
            print(f"finding patch payload file not found: {raw_payload}", file=sys.stderr)
            sys.exit(1)
        try:
            payload, _ = parse_json_argument(
                raw_payload,
                inline=False,
                description="finding patch payload",
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            sys.exit(1)
        if isinstance(payload, dict):
            payload = _fill_payload_controls(payload, args)
    else:
        try:
            details = parse_optional_inline_json(
                args.details_inline,
                default=None,
                description="details JSON",
            )
            provenance = parse_optional_inline_json(
                args.provenance_inline,
                default=None,
                description="provenance JSON",
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            sys.exit(1)
        if details is not None and not isinstance(details, dict):
            print("details JSON must be an object", file=sys.stderr)
            sys.exit(1)
        if provenance is not None and not isinstance(provenance, dict):
            print("provenance JSON must be an object", file=sys.stderr)
            sys.exit(1)
        payload = {
            "title": args.title,
            "severity": args.severity,
            "workflow_status": args.workflow_status,
            # getattr fallback so callers that build args via SimpleNamespace
            # (test fixtures) don't AttributeError, mirroring evidence_type.
            "submission_status": getattr(args, "submission_status", None),
            "submission_platform": getattr(args, "submission_platform", None),
            "submission_ref": getattr(args, "submission_ref", None),
            "submission_url": getattr(args, "submission_url", None),
            "defect_family": args.defect_family,
            "root_cause_key": args.root_cause_key,
            "auth_context": args.auth_context,
            "canonical_location": args.canonical_location,
            "summary": args.summary,
            "evidence_ref": args.evidence_ref,
            "notes": args.notes,
            "notes_mode": (
                "rotate"
                if getattr(args, "notes_rotate", False)
                else "replace"
                if getattr(args, "notes_replace", False)
                else "append" if args.notes is not None else None
            ),
            "source_name": args.source_name,
            "dispatch_agent_id": getattr(args, "dispatch_agent_id", None),
            "details": details,
            "details_mode": "replace" if getattr(args, "details_replace", False) else None,
            "provenance": provenance,
            # getattr fallback so callers that build args via SimpleNamespace
            # (test fixtures pre-dating C44) don't AttributeError.
            "evidence_type": getattr(args, "evidence_type", None),
            "reason_code": args.reason_code,
            "reason_text": args.reason_text,
            "artifact_ref": args.artifact_ref,
            "expected_row_version": getattr(args, "expected_row_version", None),
        }
        payload = {key: value for key, value in payload.items() if value is not None}
    if not isinstance(payload, dict):
        print("finding patch payload must be a JSON object", file=sys.stderr)
        sys.exit(1)
    if not _has_patch_content(payload):
        print(
            "finding update requires at least one field that updates the finding; "
            "concurrency, mode, and transition-metadata controls do not update a finding "
            "by themselves, and empty merge values are no-ops.",
            file=sys.stderr,
        )
        sys.exit(1)

    # Fail LOUD on a details key the merge would silently discard. Only merge mode
    # is affected: --details-replace overwrites the object wholesale, which is the
    # supported (and verified) way to clear a key, so an empty value there is a real
    # instruction and passes through untouched.
    if payload.get("details_mode") != "replace":
        dropped = _silently_dropped_detail_keys(payload.get("details"))
        if dropped:
            keys = ", ".join(repr(key) for key in dropped)
            fail(
                "finding update",
                f"details {keys} would be silently discarded — the "
                "details merge drops null/\"\"/[]/{} values, so this patch would report "
                "success (HTTP 200, bumped row_version) while changing nothing. To CLEAR "
                "a details key, send the complete object with --details-replace "
                "--expected-row-version <n>. To SET one, give it a non-empty value.",
            )

    # Validate `details` AND `provenance` against the record contract (see
    # `_FINDING_SCHEMA` above), in PATCH mode so a partial update is not required
    # to carry every field. The top-level patch shape is already strict
    # server-side (`FindingPatchRequest` forbids extras), but both of these are
    # opaque `dict[str, Any]` there, so nothing checked them — this gets a
    # did-you-mean at author time.
    #
    # `provenance` used to be skipped here because the two doors disagreed about
    # its vocabulary: the record schema admitted four keys while the skills
    # instructed `reported_by` and the operator views read `artifact_ref` /
    # `captured_at` / `evidence_quote`, so enforcing the schema would have
    # rejected writes the prompts ask for. `FindingProvenance` now carries one
    # closed vocabulary covering all of them, so the maintenance door can hold
    # to the same contract the create door does.
    schema_errors: list[str] = []
    for field, path in (("details", "details"), ("provenance", "provenance")):
        value = payload.get(field)
        field_schema = _FINDING_SCHEMA["properties"].get(field)
        if isinstance(value, dict) and isinstance(field_schema, dict):
            schema_errors += collect_patch_validation_errors(
                value, field_schema, path=path
            )
    # The schema cannot say "allowed on create, reserved on patch", and
    # `code_snapshot` is exactly that: re-binding a finding to a different source
    # snapshot is the claim that the new bytes were reviewed, so it belongs to a
    # fresh verification. Say that here instead of letting a payload the client
    # just called valid come back a 422 naming no route.
    if isinstance(payload.get("provenance"), dict) and "code_snapshot" in payload["provenance"]:
        schema_errors.append(
            "provenance.code_snapshot is reserved and cannot be changed by a generic "
            "finding update; rebind it with `vigil assess finding verify <slug> "
            "--provenance-inline '{\"code_snapshot\": {...}}'`, which is the write that "
            "asserts you reviewed the new bytes"
        )
    if schema_errors:
        print("finding update: payload failed schema validation:", file=sys.stderr)
        for error in schema_errors:
            print(f"  - {error}", file=sys.stderr)
        print(
            "Run `vigil assess contract finding update` for the allowed details keys.",
            file=sys.stderr,
        )
        sys.exit(1)

    if payload_file:
        if payload.get("notes") is not None and payload.get("notes_mode") is None:
            payload["notes_mode"] = "append"
            print(
                "finding update: --payload-file: notes has no notes_mode; appending "
                "(set notes_mode 'replace' or 'rotate' to overwrite).",
                file=sys.stderr,
            )
        if "notes" in payload and payload.get("notes_mode") not in {"append", "replace", "rotate"}:
            fail(
                "finding update",
                "notes_mode must be 'append' (deliberate checkpoint, the default), "
                "'replace' (cumulative working document), or 'rotate' (ledger-preserved "
                f"reset); got {payload.get('notes_mode')!r}.",
            )
        _require_payload_token(payload)

    if len(slugs) > 1 and payload.get("expected_row_version") is not None:
        fail(
            "finding update",
            "one --expected-row-version cannot safely guard "
            "multiple findings; omit it and the command will fetch each slug's "
            "current row_version immediately before its PATCH.",
        )

    # Set the explicit-flag mode so the backend overwrites rather than merges.
    if getattr(args, "details_replace", False):
        if payload.get("details") is None:
            fail(
                "finding update",
                "--details-replace requires a 'details' object in the payload "
                  "(it overwrites the details object; without details it would wipe existing details).",
            )
        payload["details_mode"] = "replace"

    cfg = load_config(args.engagement_dir)

    # Shape-check evidence_ref through the SAME classification `finding record`
    # applies, so a composite / prose / dangling ref cannot enter unremarked through
    # the update door. WARN only: blocking an update mid-hunt risks losing work, and
    # check-phase-readiness --phase report is the terminal backstop for unindexable
    # proof.
    # getattr fallbacks so callers that build a config via SimpleNamespace (test
    # fixtures) don't AttributeError — the same defensive pattern the flag payload
    # above uses. A missing dir only costs the on-disk existence check.
    warn_evidence_ref(
        str(payload.get("evidence_ref") or ""),
        verb="finding update",
        engagement_dir=str(getattr(cfg, "engagement_dir", "") or ""),
        engagement_key=str(getattr(cfg, "engagement_key", "") or ""),
    )
    warn_evidence_ref_directory(
        str(payload.get("evidence_ref") or ""),
        verb="finding update",
        engagement_dir=str(getattr(cfg, "engagement_dir", "") or ""),
        engagement_key=str(getattr(cfg, "engagement_key", "") or ""),
    )

    results: list = []
    failed = 0
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        for slug in slugs:
            try:
                patch_payload = dict(payload)
                if (patch_payload.get("expected_row_version") is None
                        and not _is_append_only_notes_patch(patch_payload)):
                    current = client.get(f"findings/{slug}")
                    row_version = (
                        current.get("row_version")
                        if isinstance(current, dict)
                        else None
                    )
                    if (
                        not isinstance(row_version, int)
                        or isinstance(row_version, bool)
                        or row_version < 1
                    ):
                        raise RuntimeError(
                            "backend did not return a positive row_version"
                        )
                    patch_payload["expected_row_version"] = row_version
                    if payload_file:
                        print(
                            f"finding update: {slug}: the payload file sets no "
                            f"expected_row_version; using the current row_version "
                            f"{row_version} read just now.",
                            file=sys.stderr,
                        )
                result = require_finding_write_response(
                    client.patch(f"findings/{slug}", patch_payload),
                    finding_slug=slug,
                    operation="finding update",
                )
                results.append(result)
                if result.get("unchanged") is True:
                    print(
                        f"finding update: {slug}: no change — every supplied value already "
                        "matches the stored finding, so the row was not written and "
                        f"row_version stays {result['finding'].get('row_version')}.",
                        file=sys.stderr,
                    )
                print_write_envelope_notes(f"finding update: {slug}", result)
                effect = verdict_effect_line("finding update", slug, result)
                if effect:
                    print(effect, file=sys.stderr)
            except Exception as exc:  # noqa: BLE001 - one bad slug must not drop the rest
                failed += 1
                print(f"finding update: {slug} failed: {exc}", file=sys.stderr)

    if len(slugs) == 1 and results:
        print(json.dumps(results[0], indent=2, ensure_ascii=False))
    else:
        for result in results:
            print(json.dumps(result, ensure_ascii=False))
        print(
            f"[finding update] updated {len(results)} finding(s); {failed} failed.",
            file=sys.stderr,
        )
    if failed:
        sys.exit(1)
