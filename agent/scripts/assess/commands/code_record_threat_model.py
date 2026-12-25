"""vigil assess code-record threat-model — POST a threat model for a code repository."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from assess.lib.client import AssessmentClient, require_write_result
from assess.lib.code_record_input import unwrap_request_envelope
from assess.lib.code_snapshot_binding import IDENTITY_FIELDS, fill_record_identity
from assess.lib.config import input_path, load_config


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "threat-model",
        help="Record a threat model for a code repository",
        description="The threat model is bound to the repository's current snapshot. "
                    "--repo-generation and --source-manifest-digest may be omitted: the CLI "
                    "fills them from the repository's current generation and manifest digest. "
                    "A supplied value must equal the current one. Give a threat model file, "
                    "or --carried-from G to re-record generation G's model for the current "
                    "generation (allowed only when every file that moved since G is classified "
                    "and none is critical).",
    )
    p.add_argument("repo_id", help="Repository ID")
    p.add_argument(
        "--repo-generation",
        type=int,
        default=None,
        help="Published repository generation the threat model describes; defaults to the "
             "repository's current generation, and a supplied value must equal it",
    )
    p.add_argument(
        "--source-manifest-digest",
        default=None,
        help="Sealed source manifest digest the threat model describes; defaults to the "
             "repository's current digest, and a supplied value must equal it",
    )
    p.add_argument(
        "threat_model_json", type=input_path, nargs="?", default=None,
        help="Path to JSON file containing the threat model (omit with --carried-from)",
    )
    p.add_argument(
        "--carried-from", type=int, default=None, metavar="G",
        help="Re-record generation G's threat model for the current generation, labelled "
             "carried_from_generation; refused while a file that moved since G is "
             "unclassified or critical "
             "(`vigil assess code-carry --repo-id <id> --dry-run` says whether it may)",
    )
    p.set_defaults(func=run)


def run(args) -> None:
    repo_generation = getattr(args, "repo_generation", None)
    source_manifest_digest = getattr(args, "source_manifest_digest", None)
    if repo_generation is not None and (
        not isinstance(repo_generation, int) or repo_generation < 1
    ):
        print("--repo-generation must be a positive integer", file=sys.stderr)
        sys.exit(1)
    if source_manifest_digest is not None and (
        len(source_manifest_digest) != 64
        or any(character not in "0123456789abcdef" for character in source_manifest_digest)
    ):
        print(
            "--source-manifest-digest must be a lowercase 64-character SHA-256 digest",
            file=sys.stderr,
        )
        sys.exit(1)

    carried_from = getattr(args, "carried_from", None)
    threat_model_json = getattr(args, "threat_model_json", None)
    if (threat_model_json is None) == (carried_from is None):
        print(
            "code-record threat-model takes a threat model JSON file or --carried-from G, "
            "not both" if carried_from is not None else
            "code-record threat-model needs a threat model JSON file, or --carried-from G "
            "to re-record generation G's model",
            file=sys.stderr,
        )
        sys.exit(2)
    if carried_from is not None and carried_from < 1:
        print("--carried-from must be a positive generation", file=sys.stderr)
        sys.exit(2)

    payload: dict = {"repo_id": int(args.repo_id)}
    flags = {"repo_id": "repo_id"}
    for field, value, flag in (
        ("repo_generation", repo_generation, "--repo-generation"),
        ("source_manifest_digest", source_manifest_digest, "--source-manifest-digest"),
    ):
        if value is not None:
            payload[field] = value
            flags[field] = flag

    if carried_from is not None:
        _record_carried(args, payload, carried_from)
        return

    json_path = Path(threat_model_json)
    if not json_path.is_file():
        print(f"Threat model JSON file not found: {threat_model_json}", file=sys.stderr)
        sys.exit(1)
    document = json.loads(json_path.read_text(encoding="utf-8"))

    cfg = load_config(args.engagement_dir)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        filled = fill_record_identity(payload, client, operation="code-record threat-model")
        threat_model = unwrap_request_envelope(
            "code-record threat-model",
            document,
            inner_key="threat_model",
            identity={
                field: (
                    payload[field],
                    f"repository {payload['repo_id']}'s current {field}"
                    if field in filled
                    else flags[field],
                )
                for field in IDENTITY_FIELDS
            },
        )
        if not isinstance(threat_model, dict):
            print("Threat model file must contain a JSON object", file=sys.stderr)
            sys.exit(1)
        payload["threat_model"] = threat_model
        result = client.post('code/threat-model', payload)
    require_write_result(
        result,
        operation="record code threat model",
        expected={
            "id": payload["repo_id"],
            "active_generation": payload["repo_generation"],
            "threat_model_generation": payload["repo_generation"],
            "source_manifest_digest": payload["source_manifest_digest"],
            "threat_model": threat_model,
        },
        positive_ids=("id",),
    )

    print(f"Threat model recorded for repo {args.repo_id} (id: {result['id']})")
    print(json.dumps(result, indent=2, ensure_ascii=False))


def _record_carried(args, payload: dict, carried_from: int) -> None:
    """Re-record generation *carried_from*'s model for the current generation.

    The backend keeps the stored model, advances its generation and labels it
    `threat_model_carried_from_generation`; it refuses (409, naming the files)
    while a file that changed, appeared or moved since then is unclassified, or
    when one that changed, appeared, moved or left is critical.
    """
    cfg = load_config(args.engagement_dir)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        fill_record_identity(payload, client, operation="code-record threat-model")
        payload["carried_from_generation"] = carried_from
        result = client.post("code/threat-model", payload)
    require_write_result(
        result,
        operation="carry code threat model",
        expected={
            "id": payload["repo_id"],
            "active_generation": payload["repo_generation"],
            "threat_model_generation": payload["repo_generation"],
            "threat_model_carried_from_generation": carried_from,
            "source_manifest_digest": payload["source_manifest_digest"],
        },
        positive_ids=("id",),
    )
    print(
        f"Threat model for repo {args.repo_id} generation {payload['repo_generation']} "
        f"carried from generation {carried_from} (id: {result['id']})"
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
