"""vigil assess host-verdict — record and list tested-clean web host verdicts (ADR 0049).

A real-application web host blocks the report edge until something records its
outcome. When the host was tested and yielded nothing, `record` stores that as a
``tested_clean`` verdict citing the probe runs that tested it. The backend checks
each probe run (in this engagement, targeting exactly this host, not blocked,
errored or WAF-challenged) and refuses the write naming each one that is not.
`list` shows the verdicts, each re-checked: a verdict whose probe runs no longer
back it says so and stops clearing its host.
"""
from __future__ import annotations

import json
from urllib.parse import quote

from assess.lib.client import AssessError, AssessmentClient, require_write_result
from assess.lib.config import load_config
from assess.lib.contracts import render_contract_epilog


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "host-verdict",
        help="Record or list tested-clean web host verdicts (the clean outcome of the host closeout).",
    )
    actions = parser.add_subparsers(dest="host_verdict_action", required=True)

    record = actions.add_parser(
        "record",
        help="Record that a host was tested and yielded nothing, citing its probe runs.",
        epilog=render_contract_epilog("host-verdict record"),
    )
    record.add_argument("--host", required=True, help="The bare host the report blocker names.")
    record.add_argument(
        "--probe-run-id",
        dest="probe_run_ids",
        type=int,
        action="append",
        required=True,
        help="A probe run that tested the host (repeat for each). Find them with "
        "`vigil assess fetch probe-runs?target_host=<host>`.",
    )
    record.add_argument("--reason", required=True, help="What was tested and why it is clean.")
    record.add_argument("--agent-id", dest="agent_id", required=True, help="Your dispatch agent_id (or operator).")
    record.set_defaults(func=run)

    listing = actions.add_parser("list", help="List host verdicts and whether each still clears its host.")
    listing.add_argument("--host", default="", help="Only this host's verdicts.")
    listing.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON.")
    listing.set_defaults(func=run)


def _print_table(rows: list[dict]) -> None:
    if not rows:
        print("No host verdicts recorded.")
        return
    for row in rows:
        probes = ", ".join(str(value) for value in row.get("probe_run_ids") or [])
        state = "clears" if row.get("clears") else "DOES NOT CLEAR"
        print(
            f"{row.get('id')} | {row.get('host')} | {state} | probe runs {probes} | "
            f"{row.get('agent_id')} | {row.get('created_at')}"
        )
        for problem in row.get("problems") or []:
            print(f"  ! {problem}")
    print(
        "This table leaves out each verdict's reason; "
        "`vigil assess host-verdict list --json` prints it."
    )


def run(args) -> None:
    cfg = load_config(args.engagement_dir)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        if args.host_verdict_action == "record":
            payload = {
                "host": args.host,
                "verdict": "tested_clean",
                "probe_run_ids": list(args.probe_run_ids),
                "reason": args.reason,
                "agent_id": args.agent_id,
            }
            result = client.post("host-verdicts", payload)
            if not isinstance(result, dict):
                raise AssessError("host-verdict record: malformed write response; run `vigil assess host-verdict list`")
            require_write_result(result, operation="host-verdict record", positive_ids=("id",))
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return
        endpoint = "host-verdicts"
        if args.host:
            endpoint += f"?host={quote(args.host, safe='')}"
        rows = client.get(endpoint)
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise AssessError(f"host-verdict list: {endpoint} did not return a JSON array of objects")
    if args.as_json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
    else:
        _print_table(rows)
