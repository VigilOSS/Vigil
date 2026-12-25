"""vigil assess finding verify — dedicated verifier flow for canonical findings."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from assess.lib.client import (
    AssessError,
    AssessmentClient,
    require_artifact_write_response,
    require_finding_write_response,
)
from assess.lib.code_record_input import fail
from assess.lib.code_snapshot_binding import fill_binding
from assess.lib.config import input_path, load_config
from assess.lib.contract_registry import DECISION_CHECK_FIELDS
from assess.lib.contracts import (
    FINDING_SEVERITIES,
    VERIFICATION_TRANSITION_STATUSES,
    render_contract_epilog,
)
from assess.lib.evidence_ref import warn_evidence_ref, warn_evidence_ref_directory
from assess.lib.exploit_targets import is_source_bound
from assess.lib.json_inputs import parse_json_argument, parse_optional_inline_json
from assess.lib.next_test import load_next_test_file, next_test_problems
from assess.lib.schema_validation import collect_patch_validation_errors, load_schema
from assess.lib.vocabulary import word_folder
from assess.lib.write_envelope import print_write_envelope_notes


_FINDING_SCHEMA = load_schema("finding-record.schema.json")


# Any case or separator names one transition status, as the backend folds it.
_fold_status = word_folder(VERIFICATION_TRANSITION_STATUSES)


def fold_payload_status(payload: dict) -> dict:
    """``payload`` with its ``verification_status`` folded to the canonical word,
    so every local check below reads the spelling the backend will store."""
    if isinstance(payload.get("verification_status"), str):
        payload["verification_status"] = _fold_status(payload["verification_status"])
    return payload


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "verify",
        help="Verify findings with explicit flags or a final transition payload file",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=render_contract_epilog("finding verify"),
    )
    p.add_argument(
        "finding_slug",
        nargs="+",
        help="One or more canonical finding slugs to verify. Batch: every listed slug receives the "
             "SAME verification status/payload/flags (resilient loop with a per-slug failure tally).",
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
            "Path to a final JSON verification-transition payload. --agent-id "
            "(provenance.agent_id), --reason, --reason-code and --source-name fill the "
            "matching key when the file leaves it out (a different value in both places "
            "is refused), and --code-repo-id selects the repository a file: finding's "
            "code_snapshot is derived from, as with flags; other verification flags "
            "cannot be combined with the file. Each filled value is named on stderr."
        ),
    )
    p.add_argument(
        "--status",
        dest="verification_status",
        type=_fold_status,
        choices=VERIFICATION_TRANSITION_STATUSES,
        help=(
            "Verification status when building the payload from flags (any case or "
            "separator: Blocked, pending-runtime-proof). 'blocked' needs a block_reason "
            "(--details-inline '{\"block_reason\": \"...\"}', or already on the finding); "
            "without one, --reason is stored as it. A blocked finding stays out of the report."
        ),
    )
    p.add_argument(
        "--reason",
        dest="reason_text",
        help=(
            "Verification rationale. Required for disputed, --operator-authority, and "
            "moving a terminal verdict to an open status; otherwise the backend records "
            "the structured check's statement when it is omitted and names it on stderr."
        ),
    )
    p.add_argument("--reason-code", help="Optional machine-readable reason code")
    p.add_argument(
        "--new-severity",
        type=str.lower,
        choices=FINDING_SEVERITIES,
        help=(
            "Required for downgraded verification, and accepted with any terminal "
            "status (confirmed | downgraded | false_positive) to re-band the finding "
            "in the same attested write. `finding update --severity` invalidates the "
            "verdict; this does not."
        ),
    )
    p.add_argument("--evidence-ref", help="Optional evidence reference")
    p.add_argument("--artifact-ref", help="Optional artifact reference")
    p.add_argument(
        "--narrative",
        default="",
        help=(
            "Optional path to a verification/debate narrative (e.g. an "
            "Ideator-vs-Tracer debate doc). Registered as a "
            "kind=verification-narrative artifact linked to this finding. An "
            "artifact carries one finding link: with several slugs it is linked to "
            "the first one verified, and stderr names the rest."
        ),
    )
    p.add_argument("--notes", help="Optional verification notes")
    p.add_argument("--source-name", help="Optional source/agent name")
    p.add_argument("--details-inline", help="Inline JSON object merged into the details payload")
    p.add_argument(
        "--agent-id",
        dest="agent_id",
        default=None,
        help="Dispatch agent_id of the agent PERFORMING this verification (e.g. VERIFY-1), "
             "copied verbatim from your Runtime Identity block. Stored as the "
             "provenance.agent_id of this write, which is the identity the backend resolves "
             "into the finding's code_snapshot_attestation: without it a code finding's "
             "stored binding attests to no dispatch at all and reads 'unattested'. It does "
             "NOT rebind the finding's immutable author.",
    )
    p.add_argument("--provenance-inline", help="Inline JSON object for provenance metadata")
    p.add_argument(
        "--code-repo-id",
        dest="code_repo_id",
        type=int,
        default=None,
        help="Analysis repository (the repo_id in your Code Source Identity block) to derive "
             "a file: finding's provenance.code_snapshot from. Needed only when the "
             "engagement holds several active analysis repositories. Reference repositories "
             "are never derived automatically; naming one here binds it with a warning that "
             "it carries no coverage obligation. An "
             "authored provenance.code_snapshot still wins and must name the same repository, "
             "and a stored binding naming a different repository is refused.",
    )
    p.add_argument(
        "--proof-receipt-id",
        dest="proof_receipt_ids",
        action="append",
        type=int,
        help=(
            "Proof-receipt id produced by the independent verifier (repeatable). Terminal "
            "statuses only (confirmed | downgraded | false_positive). A blocked or "
            "pending_runtime_proof verdict cites none: the receipts that measured it stay "
            "on the proof run linked to the finding (`proof-run start --for-finding`), which "
            "`finding get` counts under verification_audit.linked_proof_runs and "
            "`proof-receipt list --finding <slug>` lists."
        ),
    )
    p.add_argument(
        "--counter-check-file",
        type=input_path,
        help="JSON file containing the completed structured false-positive counter-check",
    )
    p.add_argument(
        "--confirm-check-file",
        type=input_path,
        help="JSON file containing the completed falsification check for confirmed/downgraded",
    )
    p.add_argument(
        "--next-test-file",
        type=input_path,
        help=(
            "JSON file with the runtime proof plan {hypothesis, confirm_if, falsify_if, "
            "route_hint, prerequisites}. Required with --status pending_runtime_proof and "
            "rejected with any other status; see `vigil assess contract finding verify`."
        ),
    )
    p.add_argument(
        "--severity-variance-file",
        type=input_path,
        help=(
            "JSON file with {\"reason\": \"...\"} saying why the severity departs from its "
            "CVSS band; the band, chosen severity, actor and decision receipt are derived "
            "from this verification (an authored one must agree with it)."
        ),
    )
    p.add_argument(
        "--operator-authority",
        dest="operator_authority",
        action="store_true",
        help=(
            "Record this terminal verdict on the OPERATOR's out-of-snapshot evidence "
            "instead of a proof receipt, for a fact that settles the finding but lies "
            "outside the sealed snapshot (a deployment config, a vendor statement). "
            "Requires --intel-id naming the intel row that holds it and --reason. The "
            "verdict is stamped provenance.operator_authority and renders as "
            "operator-authority everywhere, never as dispatch-verified."
        ),
    )
    p.add_argument(
        "--intel-id",
        dest="operator_authority_intel_id",
        type=int,
        default=None,
        help=(
            "Intel row id holding the out-of-snapshot evidence for "
            "--operator-authority. Must resolve in this engagement."
        ),
    )
    p.set_defaults(func=run)


# The terminal dispositions. Mirrors the backend
# ``proofs.TERMINAL_VERIFICATION_STATUSES``; these are the statuses that demand a
# decision receipt (or an operator-authority stamp in its place) and the ones a
# re-band may ride along with.
_TERMINAL_STATUSES = frozenset({"confirmed", "downgraded", "false_positive"})

# Mirrors of the backend request models (``FindingCounterCheckRequest``,
# ``FindingConfirmCheckRequest``, ``FindingSeverityVarianceRequest`` in
# ``app/api/assessment.py``), as (field, kind, text max length). Each model is
# ``extra="forbid"``, so the pre-check names every misspelled field instead of
# leaving it to a bare 422. The two checks take their field names from
# ``contract_registry.DECISION_CHECK_FIELDS``, which the contract text renders.
# Drift is pinned by test_finding_verify_decision_contract_mirror.py.
_TEXT, _BOOL, _ID, _ID_LIST, _BAND = "text", "bool", "id", "id_list", "band"
_SEVERITY_BANDS = ("info", "low", "medium", "high", "critical")

_CHECK_TEXT_MAX = 4096
_CHECK_FIELD_KINDS = {"completed": (_BOOL, None), "proof_receipt_ids": (_ID_LIST, None)}


def _check_roster(name: str) -> tuple[tuple[str, str, int | None], ...]:
    """A check's (field, kind, bound) roster over the contract's field names."""
    return tuple(
        (field, *_CHECK_FIELD_KINDS.get(field, (_TEXT, _CHECK_TEXT_MAX)))
        for field, _domain, _meaning in DECISION_CHECK_FIELDS[name]
    )


_DECISION_FIELDS: dict[str, tuple[tuple[str, str, int | None], ...]] = {
    "counter_check": _check_roster("counter_check"),
    "confirm_check": _check_roster("confirm_check"),
    "severity_variance": (
        ("normal_band", _BAND, None),
        ("chosen_severity", _BAND, None),
        ("actor", _TEXT, 128),
        ("reason", _TEXT, 4096),
        ("proof_receipt_id", _ID, None),
    ),
}

# Fields a decision document may omit because the backend derives them from the
# verification itself (ADR 0046): of a severity variance only the reason is authored.
_DERIVED_DECISION_FIELDS: dict[str, frozenset[str]] = {
    "severity_variance": frozenset(
        {"normal_band", "chosen_severity", "actor", "proof_receipt_id"}
    ),
}

_DECISION_FLAGS: dict[str, str] = {
    "counter_check": "--counter-check-file",
    "confirm_check": "--confirm-check-file",
    "severity_variance": "--severity-variance-file",
}

# A field that is real on ANOTHER decision model: the problem says where the
# value belongs instead of only that it is refused here.
_MISPLACED_DECISION_FIELDS: dict[tuple[str, str], str] = {
    ("confirm_check", "falsified_claim"): (
        "falsified_claim belongs on a counter check (--counter-check-file), which "
        "is what establishes false_positive. A sub-claim this CONFIRMED finding "
        "does not establish belongs in details.honest_bounds"
    ),
    ("counter_check", "attempted_falsification"): (
        "attempted_falsification belongs on a confirm check (--confirm-check-file); "
        "a counter check's own falsification is its falsified_claim"
    ),
}


def decision_problems(field_name: str, payload) -> list[str]:
    """Every way ``payload`` misses its decision contract; empty when it fits."""
    fields = _DECISION_FIELDS[field_name]
    if not isinstance(payload, dict):
        return [f"{field_name} must be a JSON object"]
    names = {name for name, _kind, _bound in fields}
    derived = _DERIVED_DECISION_FIELDS.get(field_name, frozenset())
    problems: list[str] = []
    for key in payload:
        if key in names:
            continue
        misplaced = _MISPLACED_DECISION_FIELDS.get((field_name, key))
        problems.append(
            f"{field_name}.{key} is not a {field_name} field"
            + (f" — {misplaced}" if misplaced else "")
        )
    for name, kind, bound in fields:
        if name in derived and payload.get(name) is None:
            continue
        if name not in payload:
            problems.append(f"{field_name}.{name} is required")
            continue
        value = payload[name]
        if kind == _TEXT:
            if not isinstance(value, str):
                problems.append(f"{field_name}.{name} must be a string")
            elif not value.strip():
                problems.append(f"{field_name}.{name} must not be blank")
            elif bound is not None and len(value) > bound:
                problems.append(f"{field_name}.{name} exceeds {bound} characters")
        elif kind == _BOOL:
            if not isinstance(value, bool):
                problems.append(f"{field_name}.{name} must be true or false")
        elif kind == _ID:
            if type(value) is not int or value < 1:
                problems.append(f"{field_name}.{name} must be a proof-receipt id (integer >= 1)")
        elif kind == _ID_LIST:
            if not isinstance(value, list) or not value:
                problems.append(
                    f"{field_name}.{name} must name at least one proof-receipt id"
                )
            elif any(type(item) is not int or item < 1 for item in value):
                problems.append(
                    f"{field_name}.{name} must contain only proof-receipt ids (integers >= 1)"
                )
        elif kind == _BAND and value not in _SEVERITY_BANDS:
            problems.append(
                f"{field_name}.{name} must be one of: {', '.join(_SEVERITY_BANDS)}"
            )
    return problems


def _require_decision_shapes(payload: dict) -> None:
    """Name every malformed decision field locally, before the first write."""
    for field_name, flag in _DECISION_FLAGS.items():
        value = payload.get(field_name)
        if value is None:
            continue
        problems = decision_problems(field_name, value)
        if problems:
            fail("finding verify", f"{flag}: {'; '.join(problems)}")


_KNOWN_STATUSES = frozenset(VERIFICATION_TRANSITION_STATUSES)

_CONTENT_FLAGS = (
    ("verification_status", "--status"),
    ("reason_text", "--reason"),
    ("reason_code", "--reason-code"),
    ("new_severity", "--new-severity"),
    ("evidence_ref", "--evidence-ref"),
    ("artifact_ref", "--artifact-ref"),
    ("notes", "--notes"),
    ("source_name", "--source-name"),
    ("details_inline", "--details-inline"),
    ("agent_id", "--agent-id"),
    ("provenance_inline", "--provenance-inline"),
    ("code_repo_id", "--code-repo-id"),
    ("proof_receipt_ids", "--proof-receipt-id"),
    ("counter_check_file", "--counter-check-file"),
    ("confirm_check_file", "--confirm-check-file"),
    ("severity_variance_file", "--severity-variance-file"),
    ("next_test_file", "--next-test-file"),
    ("operator_authority", "--operator-authority"),
    ("operator_authority_intel_id", "--intel-id"),
)


# Flags that say who is verifying and why, not what the verdict is. With
# --payload-file each fills the matching payload key when the file leaves it out;
# only the same key with two different values is a conflict. --code-repo-id is
# the derivation selector the flag path takes, so it is allowed beside the file
# too and never written into it.
_PAYLOAD_CONTROL_FLAGS = (
    ("agent_id", "--agent-id", ("provenance", "agent_id")),
    ("reason_text", "--reason", ("reason_text",)),
    ("reason_code", "--reason-code", ("reason_code",)),
    ("source_name", "--source-name", ("source_name",)),
)
_PAYLOAD_SELECTOR_FLAGS = ("code_repo_id",)


def _fill_payload_controls(payload: dict, args) -> dict:
    """Take each control flag the payload file leaves out; refuse a contradiction."""
    filled: list[str] = []
    for attr, flag, path in _PAYLOAD_CONTROL_FLAGS:
        value = getattr(args, attr, None)
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            fail("finding verify", f"{flag} must not be empty")
        holder = payload
        for part in path[:-1]:
            child = holder.get(part)
            if child is None:
                child = holder[part] = {}
            if not isinstance(child, dict):
                fail("finding verify", f"payload {part} must be a JSON object")
            holder = child
        key = path[-1]
        dotted = ".".join(path)
        current = holder.get(key)
        # A blank string in the file is an unset control, not a competing value.
        if current is None or (isinstance(current, str) and not current.strip()):
            holder[key] = value
            filled.append(dotted)
        elif current != value:
            fail(
                "finding verify",
                f"{flag} {value!r} contradicts the payload file's {dotted} "
                f"{current!r}; drop one of them.",
            )
    if filled:
        print(
            f"finding verify: --payload-file: took {', '.join(filled)} from flags "
            "(the file did not set them).",
            file=sys.stderr,
        )
    return payload


def _looks_like_payload(token: str) -> bool:
    """True when a positional token looks like a JSON payload rather than a slug."""
    t = (token or "").strip()
    return bool(t) and (t.startswith(("{", "[")) or t.endswith(".json") or Path(t).is_file())


def _stored_binding_repo_id(finding: dict) -> int | None:
    """The repository the finding's stored binding already names, if any."""
    provenance = finding.get("provenance")
    binding = provenance.get("code_snapshot") if isinstance(provenance, dict) else None
    repo_id = binding.get("repo_id") if isinstance(binding, dict) else None
    return int(repo_id) if type(repo_id) is int and repo_id >= 1 else None


def _request_for_slug(
    client, payload: dict, slug: str, *, repo_id: int | None = None
) -> dict:
    """Return this slug's request, deriving its code-snapshot binding when owed.

    A ``file:`` finding cannot be verified without ``provenance.code_snapshot``,
    and the binding is the reviewed repository's own current identity — so it is
    read from the repository rather than transcribed. What the verifier supplies
    is the identity half: ``--agent-id`` is the dispatch the backend resolves
    into the stored attestation. An authored ``--provenance-inline`` binding
    always wins, and a STALE stored binding is never derived — rebinding is the
    claim that the new bytes were read, so it stays deliberate. A
    ``--payload-file`` transition derives the same way, and the derived binding is
    named on stderr.
    """
    provenance = payload.get("provenance")
    if provenance is None:
        provenance = {}
    authored = provenance.get("code_snapshot") if isinstance(provenance, dict) else None
    if repo_id is not None and authored:
        authored_repo = authored.get("repo_id") if isinstance(authored, dict) else None
        if authored_repo != repo_id:
            # The contradiction `finding record` refuses; the authored binding
            # would otherwise win silently over the flag.
            raise AssessError(
                f"finding verify: --code-repo-id {repo_id} contradicts the authored "
                f"provenance.code_snapshot (repo_id {authored_repo!r}); drop one of them."
            )
    if not isinstance(provenance, dict) or authored:
        return payload
    try:
        finding = client.get(f"findings/{slug}")
    except AssessError:
        # The derivation is a convenience; the backend owns the gate. A read that
        # did not answer must not block a write it may have nothing to say about
        # — the POST below still refuses a file: finding with no binding.
        return payload
    if not isinstance(finding, dict) or not is_source_bound(
        str(finding.get("canonical_location", ""))
    ):
        return payload
    if str(finding.get("code_snapshot_status") or "") == "stale":
        # A STALE binding means the source moved under a finding that was already
        # reviewed against older bytes, and re-binding it is the one act that says
        # "I read the new ones". Deriving that silently would let an
        # administrative status change (disputed, blocked — neither needs a proof
        # receipt) clear the report-readiness stale blocker with nobody having
        # looked. Record-time and legacy-unbound derivation stay automatic;
        # a REBIND stays deliberate.
        unchanged = (
            " Its code_snapshot_stale_reason is cited_source_unchanged, so `vigil "
            f"assess finding rebind {slug}` can rebind it without a new verdict "
            "(`vigil assess contract finding rebind`)."
            if finding.get("code_snapshot_stale_reason") == "cited_source_unchanged"
            else ""
        )
        raise AssessError(
            f"finding verify: {slug} is bound to a superseded source snapshot. "
            "Re-read the current sealed bytes, then re-run with an explicit "
            "--provenance-inline '{\"code_snapshot\": {...}}' copied from Code "
            "Source Identity, with fresh proof receipts for a terminal status "
            "(confirmed, downgraded, false_positive). The binding is not derived here on purpose: "
            "rebinding is the claim that you reviewed the new bytes." + unchanged
        )
    stored_repo_id = _stored_binding_repo_id(finding)
    if repo_id is not None and stored_repo_id is not None and repo_id != stored_repo_id:
        # Rebinding to another repository is a deliberate act, never a derivation.
        raise AssessError(
            f"finding verify: --code-repo-id {repo_id} contradicts {slug}'s stored "
            f"binding (repo_id {stored_repo_id}); drop the flag, or rebind deliberately "
            "with an explicit --provenance-inline '{\"code_snapshot\": {...}}'."
        )
    request = dict(payload)
    request["provenance"] = dict(provenance)
    fill_binding(
        request["provenance"],
        client,
        repo_id=stored_repo_id if stored_repo_id is not None else repo_id,
        stored=stored_repo_id is not None,
        operation="finding verify",
    )
    binding = request["provenance"]["code_snapshot"]
    print(
        f"finding verify: {slug}: derived provenance.code_snapshot from repo "
        f"{binding.get('repo_id')} generation {binding.get('repo_generation')}.",
        file=sys.stderr,
    )
    return request


def _require_attesting_identity(request: dict, slug: str) -> None:
    """Refuse a terminal code verdict whose binding would attest nothing.

    A write that carries ``provenance.code_snapshot`` gets a fresh
    ``code_snapshot_attestation`` built from that write's own
    ``provenance.agent_id`` / ``provenance.command_run_id``. With neither, the
    stored attestation reads ``unattested`` and report readiness blocks the
    finding (``finding_code_snapshot_unattested``) after the verdict already
    landed. A terminal verdict is refused here instead; an open status is sent
    with a warning, since it reaches no report. An operator-authority verdict
    rests on the operator's evidence rather than a dispatch, so it is exempt.
    """
    provenance = request.get("provenance")
    if not isinstance(provenance, dict) or not provenance.get("code_snapshot"):
        return
    if request.get("operator_authority"):
        return
    if str(provenance.get("agent_id") or "").strip() or provenance.get("command_run_id") is not None:
        return
    status = request.get("verification_status")
    consequence = (
        "its code_snapshot attestation would name no dispatch or command run and read "
        "'unattested', which blocks the report (finding_code_snapshot_unattested)"
    )
    if status in _TERMINAL_STATUSES:
        raise AssessError(
            f"finding verify: REFUSED — {slug} is a code finding and this {status} verdict "
            f"carries no --agent-id, so {consequence}. Re-run with "
            "`--agent-id <your dispatch id>` from your Runtime Identity block (with "
            "--payload-file, the flag fills provenance.agent_id). An operator recording "
            "out-of-snapshot evidence uses --operator-authority --intel-id <id> instead."
        )
    print(
        f"finding verify: {slug}: WARN — no --agent-id, so {consequence} until a verdict "
        "from the reviewing dispatch replaces it. Pass `--agent-id <your dispatch id>`.",
        file=sys.stderr,
    )


def _require_next_test_pairing(payload: dict) -> None:
    """A runtime-proof park carries its plan; no other verdict may carry one."""
    parked = payload.get("verification_status") == "pending_runtime_proof"
    plan = payload.get("next_test")
    if parked and plan is None:
        fail(
            "finding verify",
            "pending_runtime_proof requires --next-test-file <plan.json> "
            "(a next_test object {hypothesis, confirm_if, falsify_if, route_hint, "
            "prerequisites}); run `vigil assess contract finding verify` for the shape",
        )
    if not parked and plan is not None:
        fail(
            "finding verify",
            "--next-test-file / next_test applies only to "
            f"--status pending_runtime_proof (got '{payload.get('verification_status')}')",
        )
    problems = next_test_problems(plan) if plan is not None else []
    if problems:
        fail("finding verify", f"{'; '.join(problems)}")


def _provided_content_flags(args, *, exclude: tuple[str, ...] = ()) -> list[str]:
    provided = []
    for attr, flag in _CONTENT_FLAGS:
        if attr in exclude:
            continue
        value = getattr(args, attr, None)
        if value is not None and value is not False:
            provided.append(flag)
    return provided


def run(args) -> None:
    legacy_inline = getattr(args, "legacy_inline_payload", None)
    if legacy_inline is None:
        legacy_inline = getattr(args, "inline_payload", None)
    if legacy_inline is not None:
        fail(
            "finding verify",
            "--inline was removed; use --status/--reason and related "
            "explicit flags, or --payload-file <path> for a final transition payload.",
        )

    slugs = args.finding_slug if isinstance(args.finding_slug, list) else [args.finding_slug]
    # The trailing positional payload arg was removed (it collided with a variadic
    # slug list). Catch a legacy JSON blob / status passed positionally and
    # point the caller at the flag form.
    example_slug = slugs[0] if slugs else "<slug>"
    for token in slugs:
        t = str(token).strip()
        if t in _KNOWN_STATUSES:
            print(
                f"'{t}' looks like a verification status, not a finding slug.\n"
                f"Use: vigil assess finding verify {example_slug} --status {t} --reason \"...\"",
                file=sys.stderr,
            )
            sys.exit(1)
        if _looks_like_payload(t):
            print(
                f"'{t}' looks like a JSON payload, not a finding slug. The positional payload arg "
                "was removed — use --payload-file <path>, and list only finding slugs "
                "positionally.",
                file=sys.stderr,
            )
            sys.exit(1)

    payload_file = getattr(args, "payload_file", None)
    if payload_file is not None:
        if not str(payload_file).strip():
            fail("finding verify", "--payload-file must not be empty")
        provided_flags = _provided_content_flags(
            args,
            exclude=(
                *(attr for attr, _flag, _path in _PAYLOAD_CONTROL_FLAGS),
                *_PAYLOAD_SELECTOR_FLAGS,
            ),
        )
        if provided_flags:
            fail(
                "finding verify",
                "--payload-file cannot be combined with request-content flags "
                f"({', '.join(provided_flags)}); put the complete transition in the file or use "
                "explicit verification flags. --narrative may be used with either form.",
            )
    raw_payload = payload_file
    if raw_payload is not None:
        if not Path(raw_payload).is_file():
            print(f"verification payload file not found: {raw_payload}", file=sys.stderr)
            sys.exit(1)
        try:
            payload, _ = parse_json_argument(
                raw_payload,
                inline=False,
                description="verification payload",
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            sys.exit(1)
        if isinstance(payload, dict):
            payload = _fill_payload_controls(payload, args)
    else:
        # --reason is optional here: the backend records the structured check's
        # statement when it is omitted, and refuses (naming reason_text) only where
        # no check states it — disputed, and a terminal verdict walked back.
        if not args.verification_status:
            print(
                "finding verify requires --payload-file or --status",
                file=sys.stderr,
            )
            sys.exit(1)
        try:
            details = parse_optional_inline_json(
                args.details_inline,
                default={},
                description="details JSON",
            )
            provenance = parse_optional_inline_json(
                args.provenance_inline,
                default={},
                description="provenance JSON",
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            sys.exit(1)
        if not isinstance(details, dict):
            print("details JSON must be an object", file=sys.stderr)
            sys.exit(1)
        if not isinstance(provenance, dict):
            print("provenance JSON must be an object", file=sys.stderr)
            sys.exit(1)
        verifier_agent_id = (getattr(args, "agent_id", None) or "").strip()
        if verifier_agent_id:
            provenance.setdefault("agent_id", verifier_agent_id)
        structured_decisions: dict[str, dict] = {}
        for field_name, path_value, description in (
            (
                "counter_check",
                getattr(args, "counter_check_file", None),
                "counter-check payload",
            ),
            (
                "confirm_check",
                getattr(args, "confirm_check_file", None),
                "confirm-check payload",
            ),
            (
                "severity_variance",
                getattr(args, "severity_variance_file", None),
                "severity-variance payload",
            ),
        ):
            if not path_value:
                continue
            if not Path(path_value).is_file():
                print(f"{description} file not found: {path_value}", file=sys.stderr)
                sys.exit(1)
            try:
                structured, _ = parse_json_argument(
                    path_value,
                    inline=False,
                    description=description,
                )
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                sys.exit(1)
            if not isinstance(structured, dict):
                print(f"{description} must be a JSON object", file=sys.stderr)
                sys.exit(1)
            structured_decisions[field_name] = structured
        next_test_file = getattr(args, "next_test_file", None)
        if next_test_file:
            try:
                structured_decisions["next_test"] = load_next_test_file(next_test_file)
            except ValueError as exc:
                fail("finding verify", f"--next-test-file: {exc}")
        payload = {
            "verification_status": args.verification_status,
            "reason_code": args.reason_code,
            "reason_text": args.reason_text,
            "new_severity": args.new_severity,
            "evidence_ref": args.evidence_ref,
            "artifact_ref": args.artifact_ref,
            "notes": args.notes,
            "source_name": args.source_name,
            "details": details,
            "provenance": provenance,
            "proof_receipt_ids": getattr(args, "proof_receipt_ids", None) or [],
            **structured_decisions,
        }
        if getattr(args, "operator_authority", False):
            # Sent only when claimed: the operator-authority door is the one that
            # waives the receipt requirement, so an unasked-for `false` must not
            # travel on every verification.
            payload["operator_authority"] = True
            payload["operator_authority_intel_id"] = getattr(
                args, "operator_authority_intel_id", None
            )
        payload = {key: value for key, value in payload.items() if value is not None}

    if not isinstance(payload, dict):
        print("verification payload must be a JSON object", file=sys.stderr)
        sys.exit(1)
    fold_payload_status(payload)
    details = payload.get("details")
    details_schema = _FINDING_SCHEMA["properties"].get("details")
    if details is not None and isinstance(details_schema, dict):
        schema_errors = collect_patch_validation_errors(
            details, details_schema, path="details"
        )
        if schema_errors:
            print("finding verify: payload failed schema validation:", file=sys.stderr)
            for error in schema_errors:
                print(f"  - {error}", file=sys.stderr)
            print(
                "Run `vigil assess contract finding verify` for the allowed details keys.",
                file=sys.stderr,
            )
            sys.exit(1)
    _require_next_test_pairing(payload)
    _require_decision_shapes(payload)
    verification_status = payload.get("verification_status")
    operator_authority = bool(payload.get("operator_authority"))
    if operator_authority:
        if payload.get("operator_authority_intel_id") is None:
            fail(
                "finding verify",
                "--operator-authority requires --intel-id <id> naming "
                "the intel row that holds the out-of-snapshot evidence; record it with "
                "`vigil assess intel record note <file.json>` first and cite the id it "
                "returns",
            )
        if verification_status not in _TERMINAL_STATUSES:
            fail(
                "finding verify",
                "--operator-authority records a terminal verdict "
                f"({' | '.join(sorted(_TERMINAL_STATUSES))}); got "
                f"'{verification_status}'",
            )
        if not str(payload.get("reason_text") or "").strip():
            fail(
                "finding verify",
                "--operator-authority requires --reason stating what "
                "the out-of-snapshot evidence settles",
            )
        carried = [
            flag
            for field_name, flag in (
                ("proof_receipt_ids", "--proof-receipt-id"),
                *_DECISION_FLAGS.items(),
            )
            if payload.get(field_name)
        ]
        if carried:
            fail(
                "finding verify",
                "--operator-authority records no proof receipts, so it "
                f"cannot be combined with {', '.join(carried)}; drop the operator "
                "authority and verify on the receipt, or record the verdict on the "
                "operator's evidence alone",
            )
    elif payload.get("operator_authority_intel_id") is not None:
        fail(
            "finding verify",
            "--intel-id names the evidence behind "
            "--operator-authority and means nothing without it; attach plain intel "
            "with `vigil assess finding link <slug> --intel <id>`",
        )
    if verification_status == "false_positive" and not operator_authority:
        counter_check = payload.get("counter_check")
        if not isinstance(counter_check, dict):
            print(
                "false_positive verification requires --counter-check-file with a "
                "completed structured counter-check",
                file=sys.stderr,
            )
            sys.exit(1)
        if counter_check.get("completed") is not True:
            print(
                "false_positive counter-check must be completed; use blocked or "
                "pending_runtime_proof when the check could not run",
                file=sys.stderr,
            )
            sys.exit(1)
    if (
        verification_status in {"confirmed", "downgraded"}
        and not operator_authority
        and not payload.get("proof_receipt_ids")
    ):
        print(
            "terminal verification requires at least one --proof-receipt-id",
            file=sys.stderr,
        )
        sys.exit(1)
    if verification_status in {"confirmed", "downgraded"} and not operator_authority:
        confirm_check = payload.get("confirm_check")
        if not isinstance(confirm_check, dict) or confirm_check.get("completed") is not True:
            print(
                "confirmed/downgraded verification requires --confirm-check-file "
                "with a completed structured falsification check",
                file=sys.stderr,
            )
            sys.exit(1)
    if verification_status == "downgraded" and not payload.get("new_severity"):
        print("downgraded verification requires new_severity", file=sys.stderr)
        sys.exit(1)
    if payload.get("new_severity") and verification_status not in _TERMINAL_STATUSES:
        # A terminal verdict re-bands in the same attested write; a non-terminal
        # status records no fresh attestation, so the band has to move through the
        # verb that owns the axis — which invalidates the verdict. Fail before the
        # POST (mirrors the backend rejection), and name EVERY slug in the batch:
        # naming only the first would re-band one finding and silently leave the
        # rest at the old severity.
        print(
            "new_severity applies only to a terminal --status "
            f"({', '.join(sorted(_TERMINAL_STATUSES))}); got "
            f"'{verification_status}'. Change the band with "
            f"`vigil assess finding update {' '.join(slugs) or '<slug>'} --severity "
            f"{payload['new_severity']}`, which invalidates the verdict",
            file=sys.stderr,
        )
        sys.exit(1)

    narrative_path = getattr(args, "narrative", "") or ""
    narrative_artifact_path = narrative_path
    producer_role = str(payload.get("source_name") or getattr(args, "source_name", "") or "")

    cfg = load_config(args.engagement_dir)

    # Shape-check evidence_ref through the classification `finding record` and
    # `finding update` apply. WARN only: the verdict still lands, and
    # check-phase-readiness --phase report is the terminal backstop.
    evidence_ref = str(payload.get("evidence_ref") or "")
    if evidence_ref:
        for warn in (warn_evidence_ref, warn_evidence_ref_directory):
            warn(
                evidence_ref,
                verb="finding verify",
                engagement_dir=str(getattr(cfg, "engagement_dir", "") or ""),
                engagement_key=str(getattr(cfg, "engagement_key", "") or ""),
            )

    # Validate the narrative artifact path before any POST so a typo fails fast
    # instead of silently registering a dangling artifact reference. The
    # artifact endpoint resolves a relative path under the engagement root, so
    # anchor it there too — a CWD-relative check would wrongly reject the
    # supported `--engagement-dir … --narrative notes/debate.md` workflow.
    if narrative_path:
        narrative_file = Path(narrative_path)
        if not narrative_file.is_absolute():
            narrative_file = Path(cfg.engagement_dir) / narrative_path
        if not narrative_file.exists():
            print(
                f"--narrative path does not exist: {narrative_path}",
                file=sys.stderr,
            )
            sys.exit(1)
        try:
            narrative_artifact_path = narrative_file.resolve().relative_to(
                Path(cfg.engagement_dir).resolve()
            ).as_posix()
        except ValueError:
            # The backend owns the authoritative containment refusal. Retain the
            # submitted path here so an impossible success still cannot validate
            # as an unrelated artifact.
            narrative_artifact_path = narrative_path

    results: list = []
    verification_failed = 0
    narrative_failed = 0
    # An artifact row carries one finding link, so a narrative shared by a batch
    # is linked to the first finding verified and named for the rest below.
    narrative_linked_slug = ""
    narrative_unlinked_slugs: list[str] = []
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        for slug in slugs:
            try:
                request = _request_for_slug(
                    client,
                    payload,
                    slug,
                    repo_id=getattr(args, "code_repo_id", None),
                )
                _require_attesting_identity(request, slug)
                result = require_finding_write_response(
                    client.post(f"findings/{slug}/verify", request),
                    finding_slug=slug,
                    operation="finding verify",
                )
            except Exception as exc:  # noqa: BLE001 - one bad slug must not drop the rest
                verification_failed += 1
                print(f"finding verify: {slug} failed: {exc}", file=sys.stderr)
                continue

            results.append(result)
            # A kill_reason, block_reason or variance field the backend filled in,
            # and each advisory, is named here rather than left in the JSON.
            print_write_envelope_notes(f"finding verify: {slug}", result)
            if narrative_path and narrative_linked_slug:
                narrative_unlinked_slugs.append(slug)
            elif narrative_path:
                try:
                    narrative_payload = {
                        "path": narrative_path,
                        "kind": "verification-narrative",
                        "related_finding_slug": slug,
                    }
                    if producer_role:
                        narrative_payload["producer_agent_role"] = producer_role
                    result["narrative_artifact"] = require_artifact_write_response(
                        client.post("artifacts", narrative_payload),
                        artifact_path=narrative_artifact_path,
                        operation=f"register verification narrative for {slug}",
                    )
                    narrative_linked_slug = slug
                except Exception as exc:  # noqa: BLE001 - verification already committed
                    narrative_failed += 1
                    print(
                        f"finding verify: {slug} verification committed; narrative "
                        f"registration failed: {exc}. Do not retry the verification; "
                        "inspect artifact state and reconcile the narrative registration "
                        "separately.",
                        file=sys.stderr,
                    )

    if narrative_unlinked_slugs:
        print(
            f"finding verify: narrative {narrative_artifact_path} is linked to "
            f"{narrative_linked_slug} only (an artifact carries one finding link); "
            f"{', '.join(narrative_unlinked_slugs)} reach it through `vigil assess artifact "
            "search --finding <slug>` only where its path or text names the slug. To link a "
            "narrative to each finding, verify each with its own --narrative.",
            file=sys.stderr,
        )
    if len(slugs) == 1 and results:
        print(json.dumps(results[0], indent=2, ensure_ascii=False))
    else:
        for result in results:
            print(json.dumps(result, ensure_ascii=False))
        if narrative_path:
            print(
                f"[finding verify] verified {len(results)} finding(s); "
                f"{verification_failed} verification failed; "
                f"{narrative_failed} narrative registration failed.",
                file=sys.stderr,
            )
        else:
            print(
                f"[finding verify] verified {len(results)} finding(s); "
                f"{verification_failed} failed.",
                file=sys.stderr,
            )
    if verification_failed or narrative_failed:
        sys.exit(1)
