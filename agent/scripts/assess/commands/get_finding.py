"""vigil assess finding get — fetch one complete finding row by slug."""
from __future__ import annotations

import json
import sys
from urllib.parse import quote

from assess.lib.client import AssessmentClient, AssessError
from assess.lib.config import load_config
from assess.lib.finding_render import warn_untrusted_data


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "get",
        help="Fetch one complete finding row by slug",
    )
    p.add_argument(
        "finding_slug",
        help="Canonical finding slug from `vigil assess finding list`",
    )
    p.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="No-op: `finding get` always emits JSON.",
    )
    p.set_defaults(func=run)


def run(args) -> None:
    cfg = load_config(args.engagement_dir)
    requested_slug = str(args.finding_slug)
    slug = quote(requested_slug, safe="")
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        row = client.get(f"findings/{slug}")
    if not isinstance(row, dict) or row.get("slug") != requested_slug:
        raise AssessError(
            f"finding get: backend response did not identify requested finding "
            f"{requested_slug}"
        )
    warn_untrusted_data()
    corroboration = _corroboration_line(requested_slug, row.get("corroboration"))
    if corroboration:
        print(corroboration, file=sys.stderr)
    gaps = _report_field_gap_line(row.get("verification_audit"))
    if gaps:
        print(gaps, file=sys.stderr)
    print(json.dumps(row, indent=2, ensure_ascii=False))


def _report_field_gap_line(audit: object) -> str | None:
    """The report fields the finding still lacks, said before a verdict makes them a blocker."""
    gaps = audit.get("report_field_gaps") if isinstance(audit, dict) else None
    if not isinstance(gaps, dict) or not gaps.get("missing") or not gaps.get("detail"):
        return None
    return f"finding get: {gaps['detail']}"


def _corroboration_line(slug: str, corroboration: object) -> str | None:
    """Name the lanes the backend counts as independent re-derivations, if any."""
    if not isinstance(corroboration, dict) or not corroboration.get("lane_count"):
        return None
    lanes = [
        str(lane.get("agent_id"))
        for lane in corroboration.get("dispatches") or []
        if isinstance(lane, dict) and lane.get("agent_id")
    ]
    named = f" ({', '.join(lanes)})" if lanes else ""
    return f"finding get: {slug} {corroboration.get('summary')}{named}"
