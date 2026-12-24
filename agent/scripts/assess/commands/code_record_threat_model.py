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
                    "A supplied value must equal the current one.",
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
    p.add_argument("threat_model_json", type=input_path, help="Path to JSON file containing the threat model")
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

    json_path = Path(args.threat_model_json)
    if not json_path.is_file():
        print(f"Threat model JSON file not found: {args.threat_model_json}", file=sys.stderr)
        sys.exit(1)
    document = json.loads(json_path.read_text(encoding="utf-8"))

    payload: dict = {"repo_id": int(args.repo_id)}
    flags = {"repo_id": "repo_id"}
    for field, value, flag in (
        ("repo_generation", repo_generation, "--repo-generation"),
        ("source_manifest_digest", source_manifest_digest, "--source-manifest-digest"),
    ):
        if value is not None:
            payload[field] = value
            flags[field] = flag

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
