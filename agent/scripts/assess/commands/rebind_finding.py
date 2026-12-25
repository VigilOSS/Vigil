"""vigil assess finding rebind — move an unchanged citation to the active generation."""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import quote

from assess.lib.client import AssessmentClient, require_finding_write_response
from assess.lib.config import load_config
from assess.lib.contracts import render_contract_epilog


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "rebind",
        help=(
            "Rebind a stale code finding whose cited source is byte-identical "
            "(code_snapshot_stale_reason=cited_source_unchanged) to the active "
            "generation, without a new verdict"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=render_contract_epilog("finding rebind"),
    )
    parser.add_argument("finding_slug", help="Canonical finding slug")
    parser.add_argument(
        "--agent-id",
        required=True,
        help=(
            "The independent verifier dispatch performing the rebind (your Runtime "
            "Identity agent_id); never the finding's author"
        ),
    )
    parser.add_argument(
        "--proof-receipt-id",
        required=True,
        type=int,
        help=(
            "This dispatch's source_observation proof receipt over a source read of "
            "the cited file's bytes in the active generation"
        ),
    )
    parser.add_argument(
        "--reason",
        default=None,
        help="Optional rationale; without it the backend records what the rebind rests on",
    )
    parser.set_defaults(func=run)


def run(args) -> None:
    agent_id = str(args.agent_id).strip()
    if not agent_id:
        print("finding rebind: --agent-id must not be empty", file=sys.stderr)
        raise SystemExit(1)
    if args.proof_receipt_id < 1:
        print("finding rebind: --proof-receipt-id must be a positive integer", file=sys.stderr)
        raise SystemExit(1)
    payload: dict[str, object] = {
        "agent_id": agent_id,
        "proof_receipt_id": int(args.proof_receipt_id),
    }
    reason = str(args.reason or "").strip()
    if reason:
        payload["reason"] = reason
    cfg = load_config(args.engagement_dir)
    finding_slug = str(args.finding_slug)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        response = require_finding_write_response(
            client.post(f"findings/{quote(finding_slug, safe='')}/rebind", payload),
            finding_slug=finding_slug,
            operation="finding rebind",
        )
    binding = response["finding"].get("provenance", {}).get("code_snapshot", {})
    print(
        f"finding rebind: {finding_slug} bound to repo {binding.get('repo_id')} "
        f"generation {binding.get('repo_generation')}; verification_status "
        f"{response['finding'].get('verification_status')} unchanged.",
        file=sys.stderr,
    )
    print(json.dumps(response, indent=2, ensure_ascii=False))
