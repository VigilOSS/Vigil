"""vigil assess finding relocate — audited canonical-location relocation."""
from __future__ import annotations

import argparse
import json
import sys
from urllib.parse import quote

from assess.lib.client import (
    AssessError,
    AssessmentClient,
    require_finding_write_response,
    verdict_effect_line,
)
from assess.lib.code_snapshot_binding import fill_binding
from assess.lib.config import load_config
from assess.lib.contracts import render_contract_epilog
from assess.lib.exploit_targets import is_source_bound
from assess.lib.json_inputs import parse_optional_inline_json


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "relocate",
        help="Relocate a finding's canonical location with audited invalidation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=render_contract_epilog("finding relocate"),
    )
    parser.add_argument("finding_slug", help="Canonical finding slug")
    parser.add_argument(
        "--canonical-location",
        required=True,
        help="New canonical location, including file: source locations",
    )
    parser.add_argument(
        "--reason",
        dest="reason_text",
        required=True,
        help="Why the canonical defect location changed",
    )
    parser.add_argument(
        "--source-name",
        default="operator",
        help="Actor authoring the relocation (default: operator)",
    )
    parser.add_argument(
        "--expected-row-version",
        required=True,
        type=int,
        help="Reject the relocation if the finding changed after this row version",
    )
    parser.add_argument(
        "--agent-id",
        dest="dispatch_agent_id",
        default=None,
        help=(
            "Registered dispatch performing the relocation (e.g. VERIFY-1), copied from "
            "your Runtime Identity block. Recorded on the relocation transition; the "
            "finding's author (provenance.agent_id) is preserved."
        ),
    )
    parser.add_argument(
        "--provenance-inline",
        help=(
            "Optional JSON provenance object. Relocation into file: requires the "
            "current code_snapshot binding; when neither this object nor the finding "
            "carries one, it is derived from the analysis repository (named on stderr). "
            "An authored binding wins."
        ),
    )
    parser.add_argument(
        "--code-repo-id",
        dest="code_repo_id",
        type=int,
        default=None,
        help="Analysis repository (the repo_id in your Code Source Identity block) to derive "
             "the code_snapshot binding from when relocating into file:. Needed only when "
             "the engagement holds several active analysis repositories.",
    )
    parser.set_defaults(func=run)


def _fail(message: str) -> None:
    print(f"finding relocate: {message}", file=sys.stderr)
    raise SystemExit(1)


def _derive_binding(client, finding_slug: str, provenance: dict | None, repo_id: int | None) -> dict | None:
    """Fill the binding a relocation into ``file:`` owes, when nobody holds one.

    The binding is the repository's current identity, so it is read rather than
    transcribed, as ``finding record`` and ``finding verify`` do. A finding that
    already carries a stored binding (a move between two file locations) keeps
    it: the backend validates that one, and rebinding stays deliberate.
    """
    authored = (provenance or {}).get("code_snapshot")
    if authored:
        authored_repo = authored.get("repo_id") if isinstance(authored, dict) else None
        if repo_id is not None and authored_repo != repo_id:
            _fail(
                f"--code-repo-id {repo_id} contradicts the authored provenance.code_snapshot "
                f"(repo_id {authored_repo!r}); drop one of them."
            )
        return provenance
    current = client.get(f"findings/{quote(finding_slug, safe='')}")
    stored = current.get("provenance") if isinstance(current, dict) else None
    if isinstance(stored, dict) and stored.get("code_snapshot"):
        return provenance
    filled = dict(provenance or {})
    fill_binding(filled, client, repo_id=repo_id, operation="finding relocate")
    binding = filled["code_snapshot"]
    print(
        f"finding relocate: {finding_slug}: derived provenance.code_snapshot from repo "
        f"{binding.get('repo_id')} generation {binding.get('repo_generation')}.",
        file=sys.stderr,
    )
    return filled


def run(args) -> None:
    canonical_location = str(args.canonical_location).strip()
    reason_text = str(args.reason_text).strip()
    source_name = str(args.source_name).strip()
    if not canonical_location:
        _fail("--canonical-location must not be empty")
    if not reason_text:
        _fail("--reason must not be empty")
    if not source_name:
        _fail("--source-name must not be empty")
    if args.expected_row_version < 1:
        _fail("--expected-row-version must be a positive integer")

    try:
        provenance = parse_optional_inline_json(
            args.provenance_inline,
            default=None,
            description="provenance JSON",
        )
    except ValueError as exc:
        _fail(str(exc))
    if provenance is not None and not isinstance(provenance, dict):
        _fail("provenance JSON must be an object")

    payload: dict[str, object] = {
        "canonical_location": canonical_location,
        "reason_text": reason_text,
        "source_name": source_name,
        "expected_row_version": args.expected_row_version,
    }
    dispatch_agent_id = (getattr(args, "dispatch_agent_id", None) or "").strip()
    if dispatch_agent_id:
        payload["dispatch_agent_id"] = dispatch_agent_id

    cfg = load_config(args.engagement_dir)
    finding_slug = str(args.finding_slug)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        if is_source_bound(canonical_location):
            try:
                provenance = _derive_binding(
                    client, finding_slug, provenance, getattr(args, "code_repo_id", None)
                )
            except AssessError as exc:
                _fail(str(exc))
        if provenance is not None:
            payload["provenance"] = provenance
        response = require_finding_write_response(
            client.put(
                f"findings/{quote(finding_slug, safe='')}/canonical-location",
                payload,
            ),
            finding_slug=finding_slug,
            operation="finding relocate",
        )
    effect = verdict_effect_line("finding relocate", finding_slug, response)
    if effect:
        print(effect, file=sys.stderr)
    print(json.dumps(response, indent=2, ensure_ascii=False))
