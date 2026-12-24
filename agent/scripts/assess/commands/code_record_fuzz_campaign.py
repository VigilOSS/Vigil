"""vigil assess code-record fuzz-campaign — persist one terminal campaign receipt."""
from __future__ import annotations

import json

from assess.lib.client import AssessmentClient, require_write_result
from assess.lib.code_record_input import (
    bind_dispatch_from_agent_id,
    bounded_string,
    canonical_string_list,
    fail,
    nonnegative_integer,
    positive_integer,
    prose_string,
    read_strict_object,
    sha256,
)
from assess.lib.code_snapshot_binding import IDENTITY_FIELDS, fill_record_identity
from assess.lib.config import input_path, load_config


_LABEL = "fuzz-campaign"
_FIELDS = frozenset(
    {
        "dispatch_id",
        "repo_id",
        "repo_generation",
        "source_manifest_digest",
        "target_id",
        "covered_finding_slugs",
        "engine",
        "sanitizers",
        "run_budget_seconds",
        "executions",
        "outcome",
        "crash_count",
        "triage_summary",
        "evidence_ref",
        "rationale",
    }
)
_OUTCOMES = {
    "completed_no_crash",
    "completed_crashes_triaged",
    "build_failed",
    "campaign_failed",
}


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "fuzz-campaign",
        help="Record one generation- and dispatch-bound terminal fuzz campaign receipt",
        description="repo_id, repo_generation and source_manifest_digest may be omitted: the "
                    "CLI fills them from the repository's current snapshot (repo_id selects the "
                    "repository; without it the engagement's one analysis repository is used). "
                    "A supplied value must equal the current one.",
    )
    parser.add_argument("receipt_json", type=input_path, help="Path to one receipt JSON object, or '-'")
    parser.add_argument(
        "--agent-id",
        dest="agent_id",
        default=None,
        help="Your dispatch agent_id from Runtime Identity. The CLI resolves that dispatch's "
             "backend row id and sets the receipt's dispatch_id from it, so the receipt JSON "
             "may omit dispatch_id; one it does carry must name the same dispatch.",
    )
    parser.set_defaults(func=run)


def run(args) -> None:
    agent_id = str(getattr(args, "agent_id", None) or "").strip()
    optional = set(IDENTITY_FIELDS) | ({"dispatch_id"} if agent_id else set())
    payload = read_strict_object(
        args.receipt_json,
        label=_LABEL,
        required_fields=_FIELDS - optional,
        optional_fields=frozenset(optional | {"dispatch_id"}),
        missing_hint="; pass --agent-id <your agent_id> to bind the receipt to your dispatch",
    )
    for field in ("dispatch_id", "repo_id", "repo_generation", "run_budget_seconds"):
        if field in payload:
            positive_integer(_LABEL, payload, field)
    executions = nonnegative_integer(_LABEL, payload, "executions")
    crash_count = nonnegative_integer(_LABEL, payload, "crash_count")
    if "source_manifest_digest" in payload:
        sha256(_LABEL, payload, "source_manifest_digest")
    for field, maximum in (
        ("target_id", 256),
        ("engine", 128),
        ("evidence_ref", 4096),
    ):
        bounded_string(_LABEL, payload, field, maximum=maximum)
    for field in ("triage_summary", "rationale"):
        prose_string(_LABEL, payload, field, maximum=20000)
    canonical_string_list(
        _LABEL, payload, "covered_finding_slugs", maximum=1000
    )
    canonical_string_list(
        _LABEL, payload, "sanitizers", maximum=32, require_nonempty=True
    )
    outcome = bounded_string(_LABEL, payload, "outcome", maximum=64)
    if outcome not in _OUTCOMES:
        fail(_LABEL, f"unknown campaign outcome {outcome!r}; use one of {', '.join(sorted(_OUTCOMES))}")
    if outcome == "completed_no_crash" and crash_count != 0:
        fail(_LABEL, "completed_no_crash requires crash_count=0")
    if outcome == "completed_crashes_triaged" and crash_count < 1:
        fail(_LABEL, "completed_crashes_triaged requires crash_count>=1")
    if outcome in {"completed_no_crash", "completed_crashes_triaged"} and executions < 1:
        fail(_LABEL, "completed fuzz campaigns require at least one execution")
    config = load_config(args.engagement_dir)
    with AssessmentClient(config.base_url, config.engagement_key) as client:
        if agent_id:
            bind_dispatch_from_agent_id(
                client, payload, agent_id, label=_LABEL,
                operation="code-record fuzz-campaign",
            )
        fill_record_identity(payload, client, operation="code-record fuzz-campaign")
        result = client.post("code/fuzz/campaign-receipts", payload)
    if not isinstance(result, dict):
        fail(_LABEL, "backend response must be a JSON object")
    require_write_result(
        result,
        operation="record code fuzz campaign",
        expected={
            "dispatch_id": payload["dispatch_id"],
            "repo_id": payload["repo_id"],
            "repo_generation": payload["repo_generation"],
            "source_manifest_digest": payload["source_manifest_digest"],
            "target_id": payload["target_id"],
        },
        positive_ids=("id",),
    )
    print(json.dumps(result, indent=2, sort_keys=True))
