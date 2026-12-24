"""vigil assess code-index show — one file's structural artifact, read through its verified binding.

The verb lives beside ``code_index`` rather than inside it because
``commands/code_index.py`` is a structural indexer input: its bytes are part of
the indexer digest, and a reader changing them would mark every published index
as built by a different indexer.
"""
from __future__ import annotations

import json
import os
import shlex
import sys
from pathlib import Path, PurePosixPath
from typing import Any

from assess.commands.code_index import _load_json, structural_manifest_location
from assess.commands.code_index_sync import _bound_artifact
from assess.commands.code_ingest import _SIZE_CAPPED_INCLUDE_MARKER
from assess.lib.client import AssessmentClient
from assess.lib.code_history import repo_relative_path
from assess.lib.code_snapshot import (
    engagement_sealed_source,
    sealed_source_identity,
    validate_snapshot,
)
from assess.lib.code_snapshot_binding import is_analysis_repository
from assess.lib.code_structural_identity import (
    STRUCTURAL_INDEX_PATH_VERSION,
    STRUCTURAL_INDEX_SCHEMA,
    parse_code_file_page,
)
from assess.lib.code_structural_metadata import (
    STRUCTURAL_RECORD_FIELDS,
    UNAVAILABLE_RECORD_FIELDS,
)
from assess.lib.config import load_config

# Every record array an artifact carries; `top_level_segments` is the file scope.
SHOW_FIELDS = (*STRUCTURAL_RECORD_FIELDS, "top_level_segments")
# Records per array the text view prints when no --field narrows it.
TEXT_RECORD_LIMIT = 50
# Same-basename candidates a refusal names for a path the snapshot does not hold.
NEAR_MATCH_LIMIT = 5
_STATUS_FIELDS = (
    "analysis_status",
    "analysis_mode",
    "degradation_reason",
    "artifact_truncated",
    "unavailable_dimensions",
    "truncated_dimensions",
)
_DIMENSION_BY_FIELD = {
    field: dimension
    for dimension, fields in UNAVAILABLE_RECORD_FIELDS.items()
    for field in fields
} | {"top_level_segments": "functions"}


class _Refusal(Exception):
    pass


def register_show(subparsers) -> None:
    parser = subparsers.add_parser(
        "show",
        help="Print one file's structural artifact, status first, after verifying its binding",
        description=(
            "Resolve the analysis repository, verify the published structural manifest "
            "against the backend's current record, join the file's path_to_index entry "
            "under the structural-index root, and print the artifact's analysis status "
            "before its record arrays."
        ),
    )
    parser.add_argument(
        "path",
        help="Repository-relative file path, or an absolute path inside the sealed source",
    )
    parser.add_argument(
        "--repo-id",
        type=int,
        default=None,
        help="Backend repository ID (default: the only active analysis repository)",
    )
    parser.add_argument(
        "--field",
        choices=SHOW_FIELDS,
        default=None,
        metavar="FIELD",
        help="Print only this record array, in full: " + ", ".join(SHOW_FIELDS),
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Print the verified result as JSON on stdout; notices go to stderr",
    )
    parser.set_defaults(func=run)


def _select_repo(client: AssessmentClient, repo_id: int | None) -> dict[str, Any]:
    if repo_id is not None:
        repo = client.get(f"code/repos/{repo_id}")
        if not isinstance(repo, dict):
            raise _Refusal(f"backend repo {repo_id} returned an invalid response")
        if int(repo.get("active_generation") or 0) < 1:
            raise _Refusal(f"--repo-id {repo_id} is not on a published generation")
        return repo
    repos = client.get("code/repos")
    if not isinstance(repos, list):
        raise _Refusal("backend repo listing returned an invalid response")
    analysis = [repo for repo in repos if is_analysis_repository(repo)]
    if not analysis:
        raise _Refusal(
            "this engagement has no active analysis repository; ingest and index the "
            "source first (`vigil assess code-ingest`, `vigil assess code-index build`, "
            "`vigil assess code-index sync`), or pass --repo-id for a reference repository"
        )
    if len(analysis) > 1:
        choices = ", ".join(
            f"--repo-id {repo.get('id')} ({repo.get('repo_key')})" for repo in analysis
        )
        raise _Refusal(
            f"{len(analysis)} active analysis repositories exist; pass one of: {choices}"
        )
    return analysis[0]


def _repair(repo: dict[str, Any], engagement_dir: str | Path) -> str:
    repo_id = repo.get("id")
    recorded = str(repo.get("repo_path") or "")
    local = engagement_sealed_source(engagement_dir, recorded) if recorded else None
    snapshot = str(local) if local is not None else (recorded or "<snapshot-dir>/source")
    return (
        f"vigil assess code-index build {shlex.quote(snapshot)} --repo-id {repo_id} "
        f"then vigil assess code-index sync --repo-id {repo_id} "
        "(rebinds the existing generation; neither advances it)"
    )


def _publication_problems(repo: dict[str, Any]) -> list[str]:
    generation = int(repo.get("active_generation") or 0)
    published = repo.get("structural_index_generation")
    if published is None:
        return [f"repo {repo.get('id')} has no published structural index for any generation"]
    problems: list[str] = []
    if int(published) != generation:
        problems.append(
            f"the published structural index is for generation {int(published)}; "
            f"the active generation is {generation}"
        )
    schema = str(repo.get("structural_index_schema") or "")
    if schema != STRUCTURAL_INDEX_SCHEMA:
        problems.append(
            f"the published structural index uses {schema or 'no recorded schema'}; "
            f"the current schema is {STRUCTURAL_INDEX_SCHEMA}"
        )
    if not repo.get("structural_index_manifest_path"):
        problems.append("the backend records no structural_index_manifest_path")
    return problems


def _locate_manifest(recorded: str, engagement_dir: str | Path) -> Path:
    """This engagement's copy of the published manifest, else the recorded path.

    `code-index sync` records the manifest's absolute path. The seven components
    under `structural-index/` are its identity, so a moved or cloned engagement
    holds the same manifest at that tail under its own analysis-state tree.
    """
    recorded_path = Path(recorded)
    candidates: list[Path] = []
    parts = recorded_path.parts
    if len(parts) > 8 and parts[-8] == "structural-index":
        candidates.append(
            Path(engagement_dir).resolve().joinpath(
                "tools", "analysis-state", "structural-index", *parts[-7:]
            )
        )
    candidates.append(recorded_path)
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise _Refusal(
        "the published structural manifest is missing: "
        + " and ".join(str(candidate) for candidate in candidates)
        + " name no file"
    )


def _check_manifest_identity(
    manifest: dict[str, Any], manifest_path: Path, repo: dict[str, Any]
) -> None:
    expected = {
        "schema": STRUCTURAL_INDEX_SCHEMA,
        "repo_id": int(repo.get("id") or 0),
        "repo_key": str(repo.get("repo_key") or ""),
        "repo_generation": int(repo.get("active_generation") or 0),
        "source_manifest_digest": str(repo.get("source_manifest_digest") or ""),
    }
    for field, value in expected.items():
        if manifest.get(field) != value:
            raise _Refusal(
                f"structural manifest {field} is {manifest.get(field)!r}; the backend's "
                f"current record says {value!r} ({manifest_path})"
            )
    identity_tail = (
        str(expected["repo_id"]),
        str(expected["repo_generation"]),
        STRUCTURAL_INDEX_PATH_VERSION,
        expected["source_manifest_digest"],
        str(manifest.get("indexer_digest") or ""),
        str(manifest.get("structural_input_digest") or ""),
        "manifest.json",
    )
    if manifest_path.parts[-7:] != identity_tail:
        raise _Refusal(f"structural manifest path differs from its identity: {manifest_path}")
    if not isinstance(manifest.get("files"), dict) or not isinstance(
        manifest.get("path_to_index"), dict
    ):
        raise _Refusal(f"structural manifest has no files/path_to_index bindings: {manifest_path}")


def _relative_path(raw: str, source: Path) -> str:
    if os.path.isabs(raw):
        try:
            raw = Path(raw).resolve().relative_to(source.resolve()).as_posix()
        except ValueError:
            raise _Refusal(
                f"{raw} is outside the sealed source {source}; pass a repository-relative "
                "path or an absolute path inside the sealed source"
            ) from None
    try:
        return repo_relative_path(raw)
    except ValueError as exc:
        raise _Refusal(str(exc)) from None


def _backend_row(client: AssessmentClient, repo_id: int, rel_path: str) -> dict[str, Any] | None:
    page = client.post("code/files/lookup", {"repo_id": repo_id, "file_paths": [rel_path]})
    try:
        items, _total, _has_more = parse_code_file_page(
            page, expected_offset=0, context=f"backend file lookup for repo {repo_id}"
        )
    except ValueError as exc:
        raise _Refusal(str(exc)) from None
    matches = [item for item in items if item.get("file_path") == rel_path]
    return matches[0] if len(matches) == 1 else None


def _exclusion_for(source: Path, rel_path: str) -> dict[str, Any] | None:
    try:
        snapshot = validate_snapshot(source.parent, deep=False)
    except (OSError, ValueError):
        return None
    for record in snapshot.get("excluded_entries") or []:
        path = str(record.get("path") or "") if isinstance(record, dict) else ""
        if path and (rel_path == path or rel_path.startswith(f"{path}/")):
            return record
    return None


def _not_indexed(
    rel_path: str,
    *,
    row: dict[str, Any] | None,
    repo: dict[str, Any],
    source: Path,
    indexed_paths: list[str],
    repair: str,
) -> _Refusal:
    repo_id, generation = repo.get("id"), repo.get("active_generation")
    if row is not None:
        return _Refusal(
            f"{rel_path} is admitted (backend file {row.get('id')}) but not indexed: the "
            f"published structural index for repo {repo_id} generation {generation} does "
            f"not list it. Repair: {repair}"
        )
    exclusion = _exclusion_for(source, rel_path)
    if exclusion is not None:
        excluded = str(exclusion["path"])
        reason = str(exclusion.get("reason") or "")
        if reason.startswith("exclude_path:"):
            readmit = f"the {reason.split(':', 1)[1]!r} --exclude-path removed"
        elif _SIZE_CAPPED_INCLUDE_MARKER in reason:
            # The include matched; only the size cap kept the file out.
            readmit = f"--max-included-skipped-bytes {exclusion.get('size')}"
        elif reason == "minified_or_bundle":
            readmit = "--include-minified"
        elif exclusion.get("kind") == "directory":
            readmit = f"--include-path '{excluded}/**'"
        else:
            readmit = f"--include-path '{rel_path}'"
        return _Refusal(
            f"{rel_path} is not admitted: code-ingest excluded {excluded} "
            f"({exclusion.get('kind')}) as {reason}, so it is neither in the sealed "
            f"snapshot nor in the index. To review it, re-ingest with {readmit} "
            "(a re-ingest advances the generation)."
        )
    basename = PurePosixPath(rel_path).name
    near = [path for path in indexed_paths if PurePosixPath(path).name == basename]
    message = (
        f"{rel_path} is not admitted: repo {repo_id} generation {generation} has no such "
        "file in its sealed snapshot or backend inventory. Paths are repository-relative, "
        "as path_to_index lists them."
    )
    if near:
        message += " Indexed paths with the same file name: " + ", ".join(
            near[:NEAR_MATCH_LIMIT]
        )
        if len(near) > NEAR_MATCH_LIMIT:
            message += (
                f" (+{len(near) - NEAR_MATCH_LIMIT} more; `vigil assess code-dispatch "
                f"list --repo-id {repo_id} --path-prefix <dir>` narrows by directory)"
            )
    return _Refusal(message)


def _artifact_status(indexed: dict[str, Any]) -> dict[str, Any]:
    return {field: indexed.get(field) for field in _STATUS_FIELDS}


def _published_status(row: dict[str, Any]) -> dict[str, Any]:
    """The status `code-index sync` published to the file row, for the fields it carries."""
    published: dict[str, Any] = {}
    for field in _STATUS_FIELDS:
        key = f"structural_{field}"
        if key in row:
            published[field] = row[key]
    if "degradation_reason" in published:
        published["degradation_reason"] = published["degradation_reason"] or None
    if "artifact_truncated" in published:
        published["artifact_truncated"] = bool(published["artifact_truncated"])
    return published


def _resolve(client: AssessmentClient, args, *, engagement_dir: str | Path) -> dict[str, Any]:
    repo = _select_repo(client, getattr(args, "repo_id", None))
    repo_id = int(repo.get("id") or 0)
    repair = _repair(repo, engagement_dir)
    problems = _publication_problems(repo)
    if problems:
        raise _Refusal(
            f"repo {repo_id} ({repo.get('repo_key')}) has no current structural index: "
            + "; ".join(problems)
            + f". Repair: {repair}"
        )
    manifest_path = _locate_manifest(str(repo["structural_index_manifest_path"]), engagement_dir)
    try:
        manifest = _load_json(manifest_path, label="structural manifest")
    except ValueError as exc:
        raise _Refusal(f"{exc}. Repair: {repair}") from None
    try:
        _check_manifest_identity(manifest, manifest_path, repo)
    except _Refusal as exc:
        raise _Refusal(f"{exc}. Repair: {repair}") from None
    structural_root = manifest_path.parents[6]
    source = structural_manifest_location(
        manifest, "source_path", structural_root=structural_root, manifest_path=manifest_path
    )
    if source is None or sealed_source_identity(source) != sealed_source_identity(
        repo.get("repo_path")
    ):
        raise _Refusal(
            f"structural manifest sealed source differs from the backend repository. "
            f"Repair: {repair}"
        )

    rel_path = _relative_path(str(args.path), source)
    row = _backend_row(client, repo_id, rel_path)
    path_to_index = manifest["path_to_index"]
    binding = manifest["files"].get(rel_path)
    if rel_path not in path_to_index or not isinstance(binding, dict):
        raise _not_indexed(
            rel_path, row=row, repo=repo, source=source,
            indexed_paths=sorted(path_to_index), repair=repair,
        )
    if path_to_index[rel_path] != binding.get("index_path"):
        raise _Refusal(
            f"path_to_index differs from the file binding for {rel_path}. Repair: {repair}"
        )
    if row is None or row.get("file_hash") != binding.get("source_sha256"):
        raise _Refusal(
            f"the backend file row for {rel_path} does not match the structural index "
            f"binding (missing row or different source hash). Repair: {repair}"
        )
    try:
        indexed = _bound_artifact(
            structural_root,
            manifest_path,
            binding,
            {
                "file_path": rel_path,
                "repo_id": repo_id,
                "repo_generation": manifest["repo_generation"],
                "source_manifest_digest": manifest["source_manifest_digest"],
                "structural_input_digest": manifest["structural_input_digest"],
                "source_sha256": binding.get("source_sha256"),
                "language": binding.get("language"),
            },
        )
    except ValueError as exc:
        raise _Refusal(f"{exc}. Repair: {repair}") from None

    artifact_status = _artifact_status(indexed)
    published = _published_status(row)
    differs = any(artifact_status[field] != value for field, value in published.items())
    status = artifact_status | published
    whole_file = (
        differs or status["analysis_status"] != "complete" or bool(status["artifact_truncated"])
    )
    return {
        "file_path": rel_path,
        "identity": {
            "repo_id": repo_id,
            "repo_key": manifest["repo_key"],
            "repo_generation": manifest["repo_generation"],
            "source_manifest_digest": manifest["source_manifest_digest"],
        },
        "manifest_path": str(manifest_path),
        "artifact_path": str((structural_root / str(binding["index_path"])).resolve()),
        "sealed_source_path": str(source.resolve() / rel_path),
        "status": status,
        "artifact_status": artifact_status if differs else None,
        "whole_file_read_required": whole_file,
        "_indexed": indexed,
    }


def _whole_file_notice(result: dict[str, Any]) -> str | None:
    if not result["whole_file_read_required"]:
        return None
    status = result["status"]
    reasons = [str(status["analysis_status"])]
    if status["artifact_truncated"]:
        reasons.append("truncated: " + ", ".join(status["truncated_dimensions"]))
    if status["unavailable_dimensions"]:
        reasons.append("unavailable: " + ", ".join(status["unavailable_dimensions"]))
    lines = [
        f"NOTICE: this artifact is {'; '.join(reasons)}. Its arrays are navigation only: an "
        "absent, empty or capped array is not evidence that a function, call, sink or "
        "vulnerability is absent. Read the whole sealed file directly: "
        f"{result['sealed_source_path']}"
    ]
    if result["artifact_status"] is not None:
        artifact = result["artifact_status"]
        lines.append(
            f"NOTICE: code-index sync published this file as {status['analysis_status']} "
            f"({status['degradation_reason'] or 'no reason'}), not as the artifact on disk "
            f"describes it ({artifact['analysis_status']}); the published status governs "
            "its coverage debt."
        )
    return "\n".join(lines)


def _field_label(field: str, status: dict[str, Any]) -> str:
    dimension = _DIMENSION_BY_FIELD.get(field)
    if dimension in (status.get("unavailable_dimensions") or []):
        return " [unavailable]"
    if dimension in (status.get("truncated_dimensions") or []):
        return " [truncated]"
    return ""


def _render_text(result: dict[str, Any], field: str | None) -> str:
    indexed, status, identity = result["_indexed"], result["status"], result["identity"]
    lines = [
        f"code-index show {result['file_path']}",
        f"repo_id: {identity['repo_id']} ({identity['repo_key']})  "
        f"repo_generation: {identity['repo_generation']}  "
        f"source_manifest_digest: {identity['source_manifest_digest']}",
        f"artifact: {result['artifact_path']}",
        f"sealed source: {result['sealed_source_path']}",
        f"analysis_status: {status['analysis_status']}",
        f"analysis_mode: {status['analysis_mode']}",
        f"degradation_reason: {status['degradation_reason'] or 'none'}",
        f"artifact_truncated: {'true' if status['artifact_truncated'] else 'false'}",
        "unavailable_dimensions: " + (", ".join(status["unavailable_dimensions"]) or "none"),
        "truncated_dimensions: " + (", ".join(status["truncated_dimensions"]) or "none"),
        "signal_counts: " + json.dumps(indexed.get("signal_counts"), sort_keys=True),
        f"total_functions: {indexed.get('total_functions')}  "
        f"total_lines: {indexed.get('total_lines')}",
    ]
    notice = _whole_file_notice(result)
    if notice:
        lines.append(notice)
    selector = (
        f"vigil assess code-index show {shlex.quote(result['file_path'])} "
        f"--repo-id {identity['repo_id']}"
    )
    omitted: list[str] = []
    for name in (field,) if field else SHOW_FIELDS:
        records = indexed.get(name)
        label = _field_label(name, status)
        if not isinstance(records, list):
            lines.extend(["", f"{name}: absent from this artifact{label}"])
            continue
        shown = records if field else records[:TEXT_RECORD_LIMIT]
        count = (
            f"{len(records)}" if len(shown) == len(records)
            else f"{len(records)}, showing {len(shown)}"
        )
        lines.extend(["", f"{name} ({count}){label}:"])
        lines.extend(f"  {json.dumps(record, sort_keys=True)}" for record in shown)
        if len(shown) < len(records):
            lines.append(
                f"  ... {len(records) - len(shown)} more {name} record(s) omitted; "
                f"`{selector} --field {name}` prints all {len(records)}"
            )
            omitted.append(name)
    if omitted:
        lines.extend([
            "",
            f"{len(omitted)} array(s) capped at {TEXT_RECORD_LIMIT} records "
            f"({', '.join(omitted)}); `--field <name>` prints one in full and `--json` "
            "prints the whole artifact.",
        ])
    return "\n".join(lines)


def run(args) -> None:
    cfg = load_config(getattr(args, "engagement_dir", None))
    try:
        with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
            result = _resolve(client, args, engagement_dir=cfg.engagement_dir)
    except _Refusal as exc:
        print(f"code-index show: {exc}", file=sys.stderr)
        sys.exit(1)

    field = getattr(args, "field", None)
    if not getattr(args, "as_json", False):
        print(_render_text(result, field))
        return
    indexed = result.pop("_indexed")
    scope = (field,) if field else SHOW_FIELDS
    result["absent_fields"] = [name for name in scope if not isinstance(indexed.get(name), list)]
    result["artifact"] = (
        {field: indexed[field]} if field and field in indexed else {} if field else indexed
    )
    notice = _whole_file_notice(result)
    if notice:
        print(notice, file=sys.stderr)
    print(json.dumps(result, indent=2, sort_keys=True))
