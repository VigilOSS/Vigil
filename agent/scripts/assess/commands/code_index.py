"""vigil assess code-index — generation-bound structural indexing."""
from __future__ import annotations

import argparse
import errno
import fcntl
import functools
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from time import monotonic
from typing import Any

from assess.lib.client import AssessmentClient
from assess.lib.code_snapshot import (
    MAX_JSON_ARTIFACT_BYTES,
    CapturedSourceFile,
    RootedSourceTree,
    SOURCE_MANIFEST_SCHEMAS,
    capture_regular_file,
    read_bounded_regular_file,
    sealed_source_file_path,
    require_engagement_sealed_source,
    sealed_source_identity,
    validate_repo_key,
    validate_snapshot,
)
from assess.lib.code_structural_identity import (
    STRUCTURAL_AGGREGATE_SCHEMA,
    STRUCTURAL_INDEX_PATH_VERSION,
    STRUCTURAL_INDEX_SCHEMA,
    bind_structural_inputs,
    fetch_backend_file_inventory,
    structural_indexer_digest,
    structural_input_digest,
)
from assess.lib.code_structural_metadata import (
    INVALID_ARTIFACT_REASON,
    invalid_artifact_notice,
    validated_callable_records,
    validated_structural_metadata,
)
from assess.lib.config import input_path, load_config, resolve_engagement_dir
from assess.lib.parser_boundary import (
    MAX_DEFAULT_PARSER_JOBS,
    ParserBoundaryCancelled,
    ParserWorkerPool,
    default_parser_jobs,
    index_file,
)
from assess.lib.treesitter_index import (
    SUPPORTED_LANGUAGES,
    PhpIncludeResolver,
    StreamingSecurityScanner,
    _fallback_from_bytes,
)

DEFAULT_MAX_TREE_SITTER_BYTES = 8 * 1024 * 1024
LEGACY_STRUCTURAL_AGGREGATE_SCHEMA = "structural-index-aggregate/v3"
LEGACY_STRUCTURAL_AGGREGATE_ARCHIVE = Path(
    "structural-index/history/aggregates/v3"
)
LEGACY_STRUCTURAL_AGGREGATE_FIELDS = frozenset({"schema", "updated_at", "repos"})
LEGACY_STRUCTURAL_REPO_FIELDS = frozenset(
    {
        "analysis_status_counts",
        "artifact_truncated_file_paths",
        "artifact_truncated_files",
        "degraded_file_paths",
        "degraded_files",
        "manifest_path",
        "repo_generation",
        "repo_id",
        "repo_key",
        "source_manifest_digest",
        "structural_input_digest",
    }
)
LEGACY_STRUCTURAL_STATUS_FIELDS = frozenset(
    {"complete", "degraded", "unsupported"}
)
LOWER_HEX_DIGITS = frozenset("0123456789abcdef")
MAX_SQLITE_INTEGER = (1 << 63) - 1
class _DuplicateJSONKeyError(ValueError):
    pass


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _DuplicateJSONKeyError(f"duplicate JSON object key: {key}")
        value[key] = item
    return value


def register(subparsers) -> None:
    from assess.commands import code_index_show, code_index_sync

    parser = subparsers.add_parser(
        "code-index",
        help="Tree-sitter structural index for a sealed repository snapshot: build | sync | show",
    )
    action_sub = parser.add_subparsers(dest="code_index_action")
    _register_build(action_sub)
    code_index_sync.register_sync(action_sub)
    code_index_show.register_show(action_sub)

    def _print_help(_args) -> None:
        parser.print_help()
        sys.exit(1)

    parser.set_defaults(func=_print_help)


def _register_build(subparsers) -> None:
    parser = subparsers.add_parser(
        "build",
        help="Build a structural index for a sealed code-ingest snapshot",
    )
    parser.add_argument("repo_path", type=input_path, metavar="snapshot", help="Sealed .../<digest>/source path")
    parser.add_argument(
        "--repo-id",
        type=int,
        default=None,
        help="Backend repository ID. If omitted, the snapshot path must match exactly one repo.",
    )
    parser.add_argument("--repo-key", default=None, help="Optional assertion for the snapshot repo_key")
    parser.add_argument("--repo-name", default=None, help="Optional human-readable name override")
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Output base (default: <engagement>/tools/analysis-state)",
    )
    parser.add_argument(
        "--file-list",
        type=input_path,
        default=None,
        help=(
            "Optional complete JSON inventory to order/assert snapshot files; "
            "every admitted snapshot file is required for the generation"
        ),
    )
    parser.add_argument(
        "--max-tree-sitter-bytes",
        type=int,
        default=DEFAULT_MAX_TREE_SITTER_BYTES,
        help=(
            "Maximum source bytes materialized for Tree-sitter per file "
            f"(default: {DEFAULT_MAX_TREE_SITTER_BYTES}); larger files receive an "
            "all-bytes streaming security fallback"
        ),
    )
    parser.add_argument(
        "--jobs",
        type=_parser_jobs,
        default=default_parser_jobs(),
        help=(
            "Files parsed at once, each in its own resource-limited parser process "
            "(default: the usable performance cores within any CPU quota, at most "
            f"{MAX_DEFAULT_PARSER_JOBS}); output is identical for every value"
        ),
    )
    parser.set_defaults(func=run)


def _parser_jobs(value: str) -> int:
    try:
        jobs = int(value)
    except ValueError:
        jobs = 0
    if jobs < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return jobs


def _file_id(repo_id: int, repo_generation: int, rel_path: str) -> str:
    value = f"{repo_id}:{repo_generation}:{rel_path}"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]


def _load_json_bytes(path: Path, *, label: str) -> tuple[dict[str, Any], bytes]:
    try:
        raw = read_bounded_regular_file(
            path,
            max_bytes=MAX_JSON_ARTIFACT_BYTES,
            label=label,
        )
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_object)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        _DuplicateJSONKeyError,
    ) as exc:
        raise ValueError(f"cannot read {label} {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(  # noqa: TRY004 - malformed artifacts are validation failures
            f"{label} must contain a JSON object: {path}"
        )
    return value, raw


def _load_json(path: Path, *, label: str) -> dict[str, Any]:
    value, _raw = _load_json_bytes(path, label=label)
    return value


def _load_snapshot(source_path: Path) -> dict[str, Any]:
    if source_path.name != "source":
        # Repair hints that send an operator here print a `<snapshot-path>`
        # placeholder, and the snapshot directory is the obvious (wrong) guess.
        # The index binds to the sealed source tree inside it, not the
        # snapshot directory itself.
        raise ValueError(
            "code-index input must be the sealed snapshot source directory — "
            f"pass {source_path}/source, not the snapshot directory itself"
        )
    digest = source_path.parent.name
    manifest = validate_snapshot(source_path.parent, expected_digest=digest)
    if manifest.get("schema") not in SOURCE_MANIFEST_SCHEMAS or len(digest) != 64:
        raise ValueError("source snapshot digest/path binding is invalid")
    files = manifest.get("files")
    if not isinstance(files, list):
        raise ValueError(  # noqa: TRY004 - malformed artifacts are validation failures
            "source snapshot manifest files must be an array"
        )
    paths = [str(item.get("file_path", "")) for item in files if isinstance(item, dict)]
    if len(paths) != len(files) or len(set(paths)) != len(paths) or not all(paths):
        raise ValueError("source snapshot manifest contains invalid or duplicate file paths")
    for rel_path in paths:
        sealed_source_file_path(source_path, rel_path)
    return manifest


def _resolve_backend_repo(client: AssessmentClient, repo_id: int | None, source_path: Path) -> dict:
    if repo_id is not None:
        repo = client.get(f"code/repos/{repo_id}")
        if not isinstance(repo, dict):
            raise ValueError(f"backend repo {repo_id} returned an invalid response")
        return repo
    repos = client.get("code/repos")
    if not isinstance(repos, list):
        raise ValueError(  # noqa: TRY004 - invalid backend data cannot bind an index
            "backend repo listing returned an invalid response"
        )
    exact = [
        repo
        for repo in repos
        if isinstance(repo, dict)
        and sealed_source_identity(repo.get("repo_path")) == sealed_source_identity(source_path)
    ]
    if len(exact) != 1:
        raise ValueError(
            "omitting --repo-id requires the sealed snapshot path to match exactly one backend repo"
        )
    return exact[0]


def _select_files(
    manifest: dict[str, Any],
    file_list_path: str | None,
    *,
    language_by_path: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    by_path = {str(item["file_path"]): dict(item) for item in manifest["files"]}
    if language_by_path is not None:
        if set(language_by_path) != set(by_path):
            raise ValueError("backend/source language inventories differ")
        for rel_path, entry in by_path.items():
            entry["language"] = language_by_path[rel_path]
    if not file_list_path:
        return list(by_path.values())
    try:
        selected = json.loads(
            read_bounded_regular_file(
                Path(file_list_path),
                max_bytes=MAX_JSON_ARTIFACT_BYTES,
                label="--file-list",
            ).decode("utf-8")
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read --file-list: {exc}") from exc
    if not isinstance(selected, list):
        raise ValueError(  # noqa: TRY004 - CLI document validation uses ValueError
            "--file-list must contain a JSON array"
        )
    output: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in selected:
        if not isinstance(item, dict) or not item.get("file_path"):
            raise ValueError("--file-list entries require file_path")
        rel_path = str(item["file_path"])
        if rel_path in seen or rel_path not in by_path:
            raise ValueError(f"--file-list path is duplicate or absent from snapshot: {rel_path}")
        seen.add(rel_path)
        entry = dict(by_path[rel_path])
        if item.get("language"):
            requested_language = str(item["language"])
            if requested_language != str(entry.get("language") or ""):
                raise ValueError("--file-list cannot override authoritative languages")
        output.append(entry)
    if seen != set(by_path):
        raise ValueError(
            "partial structural generations are not publishable; --file-list must name every file"
        )
    return output


def _set_read_only(path: Path) -> None:
    for root, dirs, files in os.walk(path, topdown=False, followlinks=False):
        for filename in files:
            os.chmod(Path(root) / filename, 0o444, follow_symlinks=False)
        for dirname in dirs:
            os.chmod(Path(root) / dirname, 0o555, follow_symlinks=False)
    os.chmod(path, 0o555, follow_symlinks=False)


def _remove_tree(path: Path) -> None:
    for root, dirs, files in os.walk(path, topdown=False, followlinks=False):
        for filename in files:
            try:
                os.chmod(Path(root) / filename, 0o600, follow_symlinks=False)
            except OSError:
                pass
        for dirname in dirs:
            try:
                os.chmod(Path(root) / dirname, 0o700, follow_symlinks=False)
            except OSError:
                pass
    try:
        os.chmod(path, 0o700, follow_symlinks=False)
    except OSError:
        pass
    shutil.rmtree(path, ignore_errors=True)


# The structural manifest's location fields. A build records each relative to the
# structural-index root, the root its per-file `index_path` bindings already use,
# so a moved or cloned engagement still resolves them.
STRUCTURAL_LOCATION_FIELDS = ("source_path", "source_snapshot_manifest_path", "manifest_path")


def structural_location_bindings(
    source_path: Path, manifest_path: Path, structural_root: Path
) -> dict[str, str]:
    """The relative location fields a build records for its sealed source and itself."""
    return {
        "source_path": os.path.relpath(source_path, structural_root),
        "source_snapshot_manifest_path": os.path.relpath(
            source_path.parent / "manifest.json", structural_root
        ),
        "manifest_path": manifest_path.relative_to(structural_root).as_posix(),
    }


def _recorded_structural_root(
    manifest: dict[str, Any], *, structural_root: Path, manifest_path: Path
) -> Path | None:
    """The root an absolute recorded `manifest_path` was written under, if it is this manifest.

    Earlier builds recorded every location field as an absolute path taken at the
    same moment. When the recorded `manifest_path` ends in this manifest's own
    identity path, the prefix before it is the structural root of that moment, and
    every other field keeps its offset from it after the engagement moves.
    """
    recorded = manifest.get("manifest_path")
    if not isinstance(recorded, str) or not os.path.isabs(recorded):
        return None
    try:
        tail = manifest_path.relative_to(structural_root).parts
    except ValueError:
        return None
    parts = Path(recorded).parts
    if not tail or len(parts) <= len(tail) or parts[-len(tail):] != tail:
        return None
    return Path(*parts[: -len(tail)])


def structural_manifest_location(
    manifest: dict[str, Any], field: str, *, structural_root: Path, manifest_path: Path
) -> Path | None:
    """Where one location field of the structural manifest at *manifest_path* points now.

    *structural_root* and *manifest_path* are the manifest's current, resolved
    locations. A relative field resolves against the structural root. An absolute
    field from an earlier build is rebased through `_recorded_structural_root`; one
    that cannot be rebased is returned as recorded, except `manifest_path` itself,
    which then names some other manifest and yields ``None``. The returned path is
    only a locator: callers still validate what it names against its identity.
    """
    raw = manifest.get(field)
    if not isinstance(raw, str) or not raw:
        return None
    if not os.path.isabs(raw):
        return Path(os.path.normpath(structural_root / raw))
    recorded_root = _recorded_structural_root(
        manifest, structural_root=structural_root, manifest_path=manifest_path
    )
    if recorded_root is not None:
        return Path(os.path.normpath(structural_root / os.path.relpath(raw, recorded_root)))
    return None if field == "manifest_path" else Path(raw)


def _validate_existing_generation(
    final_dir: Path,
    expected: dict[str, Any],
    structural_root: Path,
) -> dict[str, Any]:
    manifest_path = final_dir / "manifest.json"
    files_dir = final_dir / "files"
    for directory in (final_dir, files_dir):
        try:
            entry_stat = directory.lstat()
        except OSError as exc:
            raise ValueError(f"invalid existing structural index directory: {directory}") from exc
        if not stat.S_ISDIR(entry_stat.st_mode) or stat.S_IMODE(entry_stat.st_mode) != 0o555:
            raise ValueError(f"existing structural index directory drift: {directory}")
    try:
        manifest_stat = manifest_path.lstat()
    except OSError as exc:
        raise ValueError(f"invalid existing structural index manifest: {manifest_path}") from exc
    if not stat.S_ISREG(manifest_stat.st_mode) or stat.S_IMODE(manifest_stat.st_mode) != 0o444:
        raise ValueError(f"existing structural index manifest permission drift: {manifest_path}")
    try:
        existing = json.loads(
            read_bounded_regular_file(
                manifest_path,
                max_bytes=MAX_JSON_ARTIFACT_BYTES,
                label="existing structural index manifest",
            ).decode("utf-8"),
            object_pairs_hook=_unique_json_object,
        )
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        _DuplicateJSONKeyError,
    ) as exc:
        raise ValueError(f"invalid existing structural index manifest: {manifest_path}") from exc
    if not isinstance(existing, dict):
        raise ValueError(  # noqa: TRY004 - malformed artifacts are validation failures
            f"existing structural index manifest is not an object: {manifest_path}"
        )
    if set(existing) != set(expected):
        raise ValueError("existing generation-scoped index manifest fields conflict")

    stable_fields = (
        "schema",
        "repo_id",
        "repo_key",
        "repo_name",
        "repo_generation",
        "source_manifest_digest",
        "structural_input_digest",
        "indexer_digest",
        "snapshot_digest",
        "total_files",
        "indexed_files",
        "skipped_unsupported",
        "languages",
        "total_functions",
        "total_entry_points",
        "total_security_sinks",
        "total_exports",
        "degraded_files",
        "degraded_file_paths",
        "artifact_truncated_files",
        "artifact_truncated_file_paths",
        "analysis_status_counts",
        "files",
        "path_to_index",
    )
    if any(existing.get(field) != expected.get(field) for field in stable_fields) or any(
        structural_manifest_location(
            existing, field, structural_root=structural_root, manifest_path=manifest_path
        )
        != structural_manifest_location(
            expected, field, structural_root=structural_root, manifest_path=manifest_path
        )
        for field in STRUCTURAL_LOCATION_FIELDS
    ):
        raise ValueError("existing generation-scoped index conflicts with the requested build")

    expected_files = expected.get("files")
    if not isinstance(expected_files, dict):
        raise ValueError(  # noqa: TRY004 - malformed artifacts are validation failures
            "requested structural index has an invalid file inventory"
        )
    expected_artifacts: set[Path] = set()
    for rel_path, binding in expected_files.items():
        if not isinstance(binding, dict):
            raise ValueError(  # noqa: TRY004 - malformed artifacts are validation failures
                f"invalid existing structural index binding: {rel_path}"
            )
        index_rel = Path(str(binding.get("index_path") or ""))
        if index_rel.is_absolute() or ".." in index_rel.parts:
            raise ValueError(f"unsafe existing structural index path: {index_rel}")
        index_path = structural_root / index_rel
        if index_path.parent != files_dir:
            raise ValueError(f"misbound existing structural index path: {index_path}")
        try:
            artifact_stat = index_path.lstat()
        except OSError as exc:
            raise ValueError(f"invalid existing structural index artifact: {index_path}") from exc
        if not stat.S_ISREG(artifact_stat.st_mode) or stat.S_IMODE(artifact_stat.st_mode) != 0o444:
            raise ValueError(f"existing structural index artifact permission drift: {index_path}")
        try:
            captured = capture_regular_file(index_path, retain_spool=False)
        except OSError as exc:
            raise ValueError(f"invalid existing structural index artifact: {index_path}") from exc
        if captured.sha256 != binding.get("index_sha256"):
            raise ValueError(f"existing structural index artifact hash mismatch: {index_path}")
        expected_artifacts.add(index_path)
    actual_artifacts = set(files_dir.iterdir())
    if actual_artifacts != expected_artifacts:
        raise ValueError("existing structural index artifact path-set mismatch")
    return existing


def _artifact_bytes(indexed: dict[str, Any]) -> bytes:
    """Compact JSON, one top-level key or array record per line, with `call_sites` last."""

    def compact(value: Any) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    members = [
        f"{compact(key)}:[\n" + ",\n".join(map(compact, value)) + "\n]"
        if isinstance(value, list) and value
        else f"{compact(key)}:{compact(value)}"
        for key, value in sorted(indexed.items(), key=lambda kv: (kv[0] == "call_sites", kv[0]))
    ]
    return ("{\n" + ",\n".join(members) + "\n}\n").encode("utf-8")


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def _fsync_directory(path: Path) -> None:
    """Persist directory-entry changes where the host filesystem supports it."""
    try:
        directory_fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EINVAL, errno.ENOTSUP}:
            return
        raise
    try:
        try:
            os.fsync(directory_fd)
        except OSError as exc:
            if exc.errno not in {errno.EACCES, errno.EINVAL, errno.ENOTSUP}:
                raise
    finally:
        os.close(directory_fd)


def _fsync_directory_strict(path: Path) -> None:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if not nofollow or not directory or not nonblock:
        raise RuntimeError(
            "structural index durability requires O_NOFOLLOW, O_DIRECTORY, and O_NONBLOCK"
        )
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | nofollow
        | directory
        | nonblock
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"invalid structural index durability directory: {path}") from exc
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        if (
            not stat.S_ISDIR(opened.st_mode)
            or not stat.S_ISDIR(current.st_mode)
            or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
        ):
            raise ValueError(f"invalid structural index durability directory: {path}")
        os.fsync(fd)
        after = os.fstat(fd)
        current_after = path.lstat()
        if (
            not stat.S_ISDIR(current_after.st_mode)
            or (opened.st_dev, opened.st_ino) != (after.st_dev, after.st_ino)
            or (after.st_dev, after.st_ino)
            != (current_after.st_dev, current_after.st_ino)
        ):
            raise ValueError(f"structural index durability directory changed: {path}")
    finally:
        os.close(fd)


def _nearest_existing_directory(path: Path) -> Path:
    current = path
    while True:
        try:
            entry = current.lstat()
        except FileNotFoundError:
            parent = current.parent
            if parent == current:
                raise ValueError(f"structural index path has no existing ancestor: {path}")
            current = parent
            continue
        except OSError as exc:
            raise ValueError(f"invalid structural index directory: {current}") from exc
        if not stat.S_ISDIR(entry.st_mode):
            raise ValueError(f"invalid structural index directory: {current}")
        return current


def _ensure_safe_directory_chain(path: Path, anchor: Path) -> None:
    try:
        components = path.relative_to(anchor).parts
    except ValueError as exc:
        raise ValueError(f"structural index path escapes durable anchor: {path}") from exc
    current = anchor
    for component in components:
        child = current / component
        try:
            child.mkdir(mode=0o755)
        except FileExistsError:
            try:
                entry = child.lstat()
            except OSError as exc:
                raise ValueError(f"invalid structural index directory: {child}") from exc
            if not stat.S_ISDIR(entry.st_mode) or stat.S_IMODE(entry.st_mode) & 0o022:
                raise ValueError(f"invalid structural index directory: {child}")
        else:
            os.chmod(child, 0o755, follow_symlinks=False)
        current = child


def _fsync_directory_chain(path: Path, anchor: Path) -> None:
    try:
        path.relative_to(anchor)
    except ValueError as exc:
        raise ValueError(f"structural index path escapes durable anchor: {path}") from exc
    current = path
    while True:
        _fsync_directory_strict(current)
        if current == anchor:
            return
        current = current.parent


def _regular_file_identity(entry: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        entry.st_dev,
        entry.st_ino,
        entry.st_size,
        entry.st_mtime_ns,
        entry.st_ctime_ns,
    )


def _fsync_regular_file(path: Path) -> None:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if not nofollow or not nonblock:
        raise RuntimeError("structural index durability requires O_NOFOLLOW and O_NONBLOCK")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | nofollow | nonblock
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"invalid structural index durability file: {path}") from exc
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or _regular_file_identity(opened) != _regular_file_identity(current)
        ):
            raise ValueError(f"invalid structural index durability file: {path}")
        os.fsync(fd)
        after = os.fstat(fd)
        current_after = path.lstat()
        if (
            not stat.S_ISREG(current_after.st_mode)
            or _regular_file_identity(opened) != _regular_file_identity(after)
            or _regular_file_identity(after) != _regular_file_identity(current_after)
        ):
            raise ValueError(f"structural index durability file changed: {path}")
    finally:
        os.close(fd)


def _fsync_generation_tree(generation_dir: Path) -> None:
    files_dir = generation_dir / "files"
    manifest_path = generation_dir / "manifest.json"
    for directory in (generation_dir, files_dir):
        try:
            entry = directory.lstat()
        except OSError as exc:
            raise ValueError(f"invalid structural index durability directory: {directory}") from exc
        if not stat.S_ISDIR(entry.st_mode):
            raise ValueError(f"invalid structural index durability directory: {directory}")
    try:
        artifacts = sorted(files_dir.iterdir(), key=lambda candidate: candidate.name)
    except OSError as exc:
        raise ValueError(f"invalid structural index durability directory: {files_dir}") from exc
    for artifact in artifacts:
        _fsync_regular_file(artifact)
    _fsync_directory_strict(files_dir)
    _fsync_regular_file(manifest_path)
    _fsync_directory_strict(generation_dir)


def _open_structural_lock(path: Path) -> Any:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if not nofollow or not nonblock:
        raise RuntimeError("structural index locking requires O_NOFOLLOW and O_NONBLOCK")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | nofollow | nonblock
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise ValueError(f"invalid structural index lock file: {path}") from exc
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        if (
            not stat.S_ISREG(opened.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
            or opened.st_nlink != 1
            or opened.st_size != 0
            or opened.st_uid != os.geteuid()
            or stat.S_IMODE(opened.st_mode) & 0o022
        ):
            raise ValueError(f"invalid structural index lock file: {path}")
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        _fsync_directory(path.parent)
        return os.fdopen(fd, "r+b", buffering=0)
    except Exception:
        os.close(fd)
        raise


def _is_positive_int(value: object) -> bool:
    return type(value) is int and 0 < value <= MAX_SQLITE_INTEGER


def _is_nonnegative_int(value: object) -> bool:
    return type(value) is int and 0 <= value <= MAX_SQLITE_INTEGER


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and set(value) <= LOWER_HEX_DIGITS
    )


def _is_canonical_file_path(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    path = PurePosixPath(value)
    return (
        not path.is_absolute()
        and str(path) == value
        and all(component not in {"", ".", ".."} for component in path.parts)
    )


def _is_sorted_unique_file_paths(value: object) -> bool:
    return (
        isinstance(value, list)
        and all(_is_canonical_file_path(item) for item in value)
        and value == sorted(set(value))
    )


def _invalid_legacy_aggregate(reason: str) -> ValueError:
    return ValueError(f"invalid legacy structural index aggregate: {reason}")


def _validate_legacy_aggregate(aggregate: dict[str, Any]) -> None:
    if set(aggregate) != LEGACY_STRUCTURAL_AGGREGATE_FIELDS:
        raise _invalid_legacy_aggregate("unexpected top-level fields")
    updated_at = aggregate.get("updated_at")
    if not isinstance(updated_at, str):
        raise _invalid_legacy_aggregate("updated_at is not a UTC timestamp")
    try:
        parsed_updated_at = datetime.strptime(updated_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise _invalid_legacy_aggregate("updated_at is not a UTC timestamp") from exc
    if parsed_updated_at.strftime("%Y-%m-%dT%H:%M:%SZ") != updated_at:
        raise _invalid_legacy_aggregate("updated_at is not a canonical UTC timestamp")

    repos = aggregate.get("repos")
    if not isinstance(repos, dict) or not repos:
        raise _invalid_legacy_aggregate("repos must be a non-empty object")
    for map_key, summary in repos.items():
        if not isinstance(summary, dict) or set(summary) != LEGACY_STRUCTURAL_REPO_FIELDS:
            raise _invalid_legacy_aggregate(f"repo {map_key} has unexpected summary fields")
        repo_id = summary.get("repo_id")
        generation = summary.get("repo_generation")
        source_digest = summary.get("source_manifest_digest")
        input_digest = summary.get("structural_input_digest")
        if not _is_positive_int(repo_id) or map_key != str(repo_id):
            raise _invalid_legacy_aggregate(f"repo {map_key} has an invalid identity")
        repo_key = summary.get("repo_key")
        try:
            if not isinstance(repo_key, str) or validate_repo_key(repo_key) != repo_key:
                raise ValueError
        except (TypeError, ValueError) as exc:
            raise _invalid_legacy_aggregate(f"repo {map_key} has an invalid repo_key") from exc
        if not _is_positive_int(generation):
            raise _invalid_legacy_aggregate(f"repo {map_key} has an invalid generation")
        if not _is_sha256(source_digest) or not _is_sha256(input_digest):
            raise _invalid_legacy_aggregate(f"repo {map_key} has an invalid digest")
        expected_manifest_path = PurePosixPath(
            "structural-index",
            map_key,
            str(generation),
            "v4",
            str(source_digest),
            str(input_digest),
            "manifest.json",
        )
        if summary.get("manifest_path") != str(expected_manifest_path):
            raise _invalid_legacy_aggregate(f"repo {map_key} has a misbound manifest path")

        degraded_count = summary.get("degraded_files")
        degraded_paths = summary.get("degraded_file_paths")
        truncated_count = summary.get("artifact_truncated_files")
        truncated_paths = summary.get("artifact_truncated_file_paths")
        if (
            not _is_nonnegative_int(degraded_count)
            or not _is_sorted_unique_file_paths(degraded_paths)
            or degraded_count != len(degraded_paths)
        ):
            raise _invalid_legacy_aggregate(f"repo {map_key} has invalid degraded debt")
        if (
            not _is_nonnegative_int(truncated_count)
            or not _is_sorted_unique_file_paths(truncated_paths)
            or truncated_count != len(truncated_paths)
        ):
            raise _invalid_legacy_aggregate(f"repo {map_key} has invalid truncation debt")
        status_counts = summary.get("analysis_status_counts")
        if (
            not isinstance(status_counts, dict)
            or set(status_counts) != LEGACY_STRUCTURAL_STATUS_FIELDS
            or not all(_is_nonnegative_int(value) for value in status_counts.values())
            or status_counts["degraded"] != degraded_count
            or truncated_count > sum(status_counts.values())
        ):
            raise _invalid_legacy_aggregate(f"repo {map_key} has invalid status counts")


def _archive_directory(out_base: Path) -> Path:
    current = out_base
    for component in LEGACY_STRUCTURAL_AGGREGATE_ARCHIVE.parts:
        child = current / component
        try:
            child.mkdir(mode=0o755)
        except FileExistsError:
            try:
                existing = child.lstat()
            except OSError as exc:
                raise ValueError(f"invalid structural aggregate archive directory: {child}") from exc
            if (
                not stat.S_ISDIR(existing.st_mode)
                or child.is_symlink()
                or stat.S_IMODE(existing.st_mode) & 0o022
            ):
                raise ValueError(f"invalid structural aggregate archive directory: {child}")
        else:
            os.chmod(child, 0o755, follow_symlinks=False)
            _fsync_directory(child)
            _fsync_directory(current)
        current = child
    return current


def _validate_legacy_archive(path: Path, expected: bytes) -> None:
    try:
        archive_stat = path.lstat()
    except OSError as exc:
        raise ValueError(f"invalid archived structural index aggregate: {path}") from exc
    if not stat.S_ISREG(archive_stat.st_mode):
        raise ValueError(f"invalid archived structural index aggregate: {path}")
    if stat.S_IMODE(archive_stat.st_mode) != 0o444:
        raise ValueError(f"conflicting archived structural index aggregate: {path}")
    try:
        actual = read_bounded_regular_file(
            path,
            max_bytes=MAX_JSON_ARTIFACT_BYTES,
            label="archived structural index aggregate",
        )
    except OSError as exc:
        raise ValueError(f"invalid archived structural index aggregate: {path}") from exc
    if actual != expected:
        raise ValueError(f"conflicting archived structural index aggregate: {path}")


def _archive_legacy_aggregate(out_base: Path, raw: bytes) -> Path:
    archive_dir = _archive_directory(out_base)
    archive_path = archive_dir / f"{hashlib.sha256(raw).hexdigest()}.json"
    if archive_path.exists() or archive_path.is_symlink():
        _validate_legacy_archive(archive_path, raw)
        return archive_path

    fd, temporary_name = tempfile.mkstemp(prefix=f".{archive_path.name}.", dir=archive_dir)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fchmod(handle.fileno(), 0o444)
            os.fsync(handle.fileno())
        try:
            os.link(temporary, archive_path, follow_symlinks=False)
        except FileExistsError:
            _validate_legacy_archive(archive_path, raw)
        else:
            _fsync_directory(archive_dir)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    finally:
        temporary.unlink(missing_ok=True)
    return archive_path


def _publish_aggregate(out_base: Path, repo_id: int, manifest_path: Path, manifest: dict) -> Path:
    aggregate_path = out_base / "structural-index-manifest.json"
    lock_path = out_base / ".structural-index.lock"
    out_base.mkdir(parents=True, exist_ok=True)
    with _open_structural_lock(lock_path) as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if aggregate_path.exists() or aggregate_path.is_symlink():
            existing, aggregate_bytes = _load_json_bytes(
                aggregate_path,
                label="structural index aggregate",
            )
            schema = existing.get("schema")
            repos = existing.get("repos")
            if not isinstance(repos, dict):
                raise ValueError("structural index aggregate repos must contain an object")
            if schema == LEGACY_STRUCTURAL_AGGREGATE_SCHEMA:
                _validate_legacy_aggregate(existing)
                _archive_legacy_aggregate(out_base, aggregate_bytes)
                repos = {}
            elif schema != STRUCTURAL_AGGREGATE_SCHEMA:
                raise ValueError(
                    f"structural index aggregate must use {STRUCTURAL_AGGREGATE_SCHEMA}; "
                    f"build can archive only known {LEGACY_STRUCTURAL_AGGREGATE_SCHEMA} "
                    "aggregates; migrate this artifact explicitly"
                )
        else:
            repos = {}
        repos[str(repo_id)] = {
            "repo_id": repo_id,
            "repo_key": manifest["repo_key"],
            "repo_generation": manifest["repo_generation"],
            "source_manifest_digest": manifest["source_manifest_digest"],
            "structural_input_digest": manifest["structural_input_digest"],
            "manifest_path": str(manifest_path.relative_to(out_base)),
            "degraded_files": manifest["degraded_files"],
            "degraded_file_paths": manifest["degraded_file_paths"],
            "artifact_truncated_files": manifest["artifact_truncated_files"],
            "artifact_truncated_file_paths": manifest[
                "artifact_truncated_file_paths"
            ],
            "analysis_status_counts": manifest["analysis_status_counts"],
        }
        payload = {
            "schema": STRUCTURAL_AGGREGATE_SCHEMA,
            # This file sits at a stable, guessable, top-level path and shares a
            # stem with the per-repo manifest, so a consumer without a populated
            # structural_index_manifest_path finds it by name and reads it
            # against the per-repo schema — getting nulls for every field rather
            # than an error. It announces what it is instead of answering.
            "kind": "aggregate",
            "per_repo_manifest_hint": (
                "resolve repos[<repo_id>].manifest_path; path_to_index lives in "
                "the per-repo manifest, not here"
            ),
            "updated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "repos": repos,
        }
        _atomic_json(aggregate_path, payload)
        fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
    return aggregate_path


def _unsupported_index(rel_path: str, language: str, *, source_size: int) -> dict[str, Any]:
    return {
        "file_path": rel_path,
        "language": language,
        "structural_index_available": False,
        "analysis_status": "unsupported",
        "analysis_mode": "none",
        "degradation_reason": "unsupported_language",
        "source_size": source_size,
        "bytes_scanned": source_size,
        "unavailable_dimensions": [
            "call_sites",
            "classes",
            "dataflow",
            "entry_points",
            "exports",
            "functions",
            "imports",
            "security_sinks",
            "security_sources",
        ],
        "artifact_truncated": False,
        "truncated_dimensions": [],
        "signal_counts": {
            "entry_points": 0,
            "imports": 0,
            "security_sinks": 0,
            "security_sources": 0,
        },
        "total_functions": 0,
        "total_exports": 0,
        "total_lines": 0,
        "functions": [],
        "entry_points": [],
        "security_sinks": [],
        "security_sources": [],
        "call_sites": [],
        "imports": [],
        "import_targets": [],
        "exports": [],
        "classes": [],
    }


def _validate_analysis_artifact(
    indexed: dict[str, Any],
    *,
    rel_path: str,
    source_size: int,
    loc: int | None = None,
) -> None:
    validated_structural_metadata(indexed, rel_path=rel_path, source_size=source_size)
    validated_callable_records(indexed, rel_path=rel_path, loc=loc)


def _raise(exc: Exception) -> dict[str, Any]:
    raise exc


def _parse_captured(
    parsers: ParserWorkerPool,
    cancelled: threading.Event,
    rel_path: str,
    language: str,
    captured: CapturedSourceFile,
) -> dict[str, Any]:
    # The parser reads the file at its repository path: path-derived values,
    # such as an include glued onto a raised directory, never see directories
    # above the snapshot.
    with parsers.lease() as worker:
        return index_file(
            rel_path,
            language,
            source=captured.materialized,
            worker=worker,
            cancellation_requested=cancelled.is_set,
            result_validator=functools.partial(
                _validate_analysis_artifact,
                rel_path=rel_path,
                source_size=captured.size,
            ),
        )


def run(args) -> None:
    """Build atomically, reporting activity only at synchronous file boundaries.

    Activity goes to stderr about every 30 seconds when a file finishes. A
    single long-running file can exceed that interval without a new notice;
    indexed counts describe staged artifacts, not publication or coverage.
    """
    started_at = monotonic()
    print("code-index: validation: checking sealed source snapshot", file=sys.stderr, flush=True)
    source_path = Path(args.repo_path).resolve()
    if not source_path.is_dir():
        print(f"Sealed snapshot source not found: {source_path}", file=sys.stderr)
        sys.exit(1)
    try:
        source_manifest = _load_snapshot(source_path)
    except ValueError as exc:
        print(f"Cannot index source: {exc}", file=sys.stderr)
        sys.exit(1)

    print("code-index: binding: checking backend repository and file inventory", file=sys.stderr, flush=True)
    cfg = load_config(getattr(args, "engagement_dir", None))
    try:
        # The backend names the source by snapshot identity, which another
        # engagement's copy of the same bytes shares: index only this one's.
        require_engagement_sealed_source(cfg.engagement_dir, source_path)
    except ValueError as exc:
        print(f"Cannot bind structural index: {exc}", file=sys.stderr)
        sys.exit(1)
    try:
        with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
            backend_repo = _resolve_backend_repo(client, getattr(args, "repo_id", None), source_path)
            repo_id = int(backend_repo.get("id") or backend_repo.get("repo_id") or 0)
            if repo_id < 1:
                raise ValueError("backend repo has no valid ID")
            generation = int(backend_repo.get("active_generation") or 0)
            source_digest = str(backend_repo.get("source_manifest_digest") or "")
            repo_key = str(source_manifest.get("repo_key") or "")
            backend_repo_key = str(backend_repo.get("repo_key") or "")
            if generation < 1:
                raise ValueError("backend repo is not on a published generation")
            if sealed_source_identity(backend_repo.get("repo_path")) != sealed_source_identity(
                source_path
            ):
                raise ValueError("backend repo path differs from snapshot")
            if len(source_digest) != 64:
                raise ValueError("backend has no valid source manifest digest")
            if not repo_key or backend_repo_key != repo_key:
                raise ValueError("backend repo_key differs from snapshot")
            requested_key = getattr(args, "repo_key", None)
            if requested_key and requested_key != repo_key:
                raise ValueError("--repo-key differs from snapshot")
            backend_files = fetch_backend_file_inventory(client, repo_id)
    except ValueError as exc:
        print(f"Cannot bind structural index: {exc}", file=sys.stderr)
        sys.exit(1)

    snapshot_digest = str(source_manifest["snapshot_digest"])

    try:
        bound_inputs = bind_structural_inputs(
            source_manifest["files"],
            backend_files,
            repo_id=repo_id,
        )
        input_digest = structural_input_digest(
            bound_inputs,
            repo_id=repo_id,
            repo_generation=generation,
            source_manifest_digest=source_digest,
        )
    except ValueError as exc:
        print(f"Cannot bind structural index: {exc}", file=sys.stderr)
        sys.exit(1)

    if args.output_dir:
        out_base = Path(args.output_dir).resolve()
    else:
        try:
            engagement = resolve_engagement_dir(getattr(args, "engagement_dir", None))
        except SystemExit:
            print("Cannot resolve engagement directory for structural index output", file=sys.stderr)
            sys.exit(1)
        out_base = Path(engagement).resolve() / "tools" / "analysis-state"

    try:
        selected = _select_files(
            source_manifest,
            getattr(args, "file_list", None),
            language_by_path={
                rel_path: str(binding["language"])
                for rel_path, binding in bound_inputs.items()
            },
        )
    except ValueError as exc:
        print(f"Cannot select snapshot files: {exc}", file=sys.stderr)
        sys.exit(1)
    max_tree_sitter_bytes = int(
        getattr(args, "max_tree_sitter_bytes", DEFAULT_MAX_TREE_SITTER_BYTES)
    )
    if max_tree_sitter_bytes < 1:
        print("Cannot build structural index: --max-tree-sitter-bytes must be positive", file=sys.stderr)
        sys.exit(1)
    jobs = getattr(args, "jobs", None) or default_parser_jobs()
    if type(jobs) is not int or jobs < 1:
        print("Cannot build structural index: --jobs must be a positive integer", file=sys.stderr)
        sys.exit(1)

    indexer_digest = structural_indexer_digest()
    structural_root = out_base / "structural-index"
    generation_parent = structural_root / str(repo_id) / str(generation)
    identity_parent = (
        generation_parent / STRUCTURAL_INDEX_PATH_VERSION / source_digest / indexer_digest
    )
    try:
        durable_anchor = _nearest_existing_directory(out_base)
        _ensure_safe_directory_chain(identity_parent, durable_anchor)
    except (OSError, ValueError) as exc:
        print(f"Cannot prepare structural index output: {exc}", file=sys.stderr)
        sys.exit(1)
    final_dir = identity_parent / input_digest
    stage = Path(tempfile.mkdtemp(prefix=f".{input_digest}.stage-", dir=identity_parent))
    files_dir = stage / "files"
    files_dir.mkdir()

    lang_counts: dict[str, int] = {}
    totals = {
        "total_functions": 0,
        "total_entry_points": 0,
        "total_security_sinks": 0,
        "total_exports": 0,
    }
    files_manifest: dict[str, dict[str, Any]] = {}
    skipped_unsupported = 0
    degraded_file_paths: list[str] = []
    truncated_file_paths: list[str] = []
    analysis_status_counts = {"complete": 0, "degraded": 0, "unsupported": 0}
    errors: list[tuple[int, str]] = []
    degraded: list[tuple[int, str]] = []
    include_resolver = PhpIncludeResolver(
        {str(entry["file_path"]): str(entry["language"]) for entry in selected},
        excluded_paths=(
            str(record.get("path") or "")
            for record in source_manifest.get("excluded_entries", [])
            if isinstance(record, dict)
        ),
    )
    # Composer's autoloader under vendor/ is required everywhere and expected.
    reported_exclusions = {
        str(record["path"]): str(record["reason"])
        for record in source_manifest.get("excluded_entries", [])
        if isinstance(record, dict)
        and record.get("kind") == "directory"
        and str(record.get("reason") or "").startswith("skipped_dir:")
        and record.get("reason") != "skipped_dir:vendor"
    }
    excluded_includes: dict[str, int] = {}
    cancelled = threading.Event()
    processed = 0
    # The first failure by snapshot order, as a serial build would raise it.
    fatal: tuple[int, Exception] | None = None

    def capture_entry(
        source_tree: RootedSourceTree, entry: dict[str, Any], parsers: ParserWorkerPool,
    ) -> tuple[str, str, CapturedSourceFile | None, Callable[[], dict[str, Any]], bool, bool]:
        """Capture one file and return how to produce its artifact."""
        rel_path = str(entry["file_path"])
        try:
            language = str(entry["language"])
            sealed_source_file_path(source_path, rel_path)
            supported = language in SUPPORTED_LANGUAGES
            scanner = (
                StreamingSecurityScanner(rel_path, language)
                if supported and int(entry.get("size") or 0) > max_tree_sitter_bytes
                else None
            )
            captured = source_tree.capture(
                rel_path,
                retain_spool=False,
                materialize_limit=max_tree_sitter_bytes if supported else None,
                chunk_consumer=scanner.feed if scanner is not None else None,
            )
            if captured.sha256 != entry.get("source_sha256") or captured.size != entry.get("size"):
                raise ValueError(f"snapshot file no longer matches manifest: {rel_path}")
        except Exception as exc:  # noqa: BLE001 - recorded in snapshot order below
            return rel_path, "", None, functools.partial(_raise, exc), False, False
        if supported and captured.materialized is not None:
            parse = functools.partial(
                _parse_captured, parsers, cancelled, rel_path, language, captured,
            )
            return rel_path, language, captured, parse, False, True
        if supported and scanner is not None:
            finish = functools.partial(
                scanner.finish, degradation_reason="tree_sitter_resource_limit",
            )
            return rel_path, language, captured, finish, False, False

        def unsupported() -> dict[str, Any]:
            indexed = _unsupported_index(rel_path, language, source_size=captured.size)
            indexed["total_lines"] = captured.loc
            return indexed

        return rel_path, language, captured, unsupported, True, False

    def record(
        position: int,
        rel_path: str,
        language: str,
        captured: CapturedSourceFile | None,
        produce: Callable[[], dict[str, Any]],
        unsupported: bool,
    ) -> None:
        """Stage one artifact; any completion order publishes the same bytes."""
        nonlocal processed, last_activity_at, skipped_unsupported, fatal
        try:
            if unsupported:
                skipped_unsupported += 1
            indexed = produce()
            if captured is None:
                raise RuntimeError(f"source capture did not complete for {rel_path}")
            if indexed.get("language") != language:
                raise ValueError(f"structural parser language differs for {rel_path}")
            if language == "php":
                include_resolver.resolve(indexed, rel_path=rel_path)
            try:
                _validate_analysis_artifact(
                    indexed, rel_path=rel_path, source_size=captured.size, loc=captured.loc,
                )
            except ValueError as exc:
                if captured.materialized is None:
                    raise
                degraded.append((position, str(exc)))
                indexed = _fallback_from_bytes(
                    rel_path, language, captured.materialized,
                    degradation_reason=INVALID_ARTIFACT_REASON,
                )
                if language == "php":
                    include_resolver.resolve(indexed, rel_path=rel_path)
                _validate_analysis_artifact(
                    indexed, rel_path=rel_path, source_size=captured.size, loc=captured.loc,
                )
            for target in indexed.get("import_targets", []):
                entry = target.get("excluded_entry")
                if entry in reported_exclusions:
                    excluded_includes[entry] = excluded_includes.get(entry, 0) + 1
            signal_counts = indexed["signal_counts"]
            indexed["total_entry_points"] = int(signal_counts["entry_points"])
            indexed["total_security_sinks"] = int(signal_counts["security_sinks"])
            indexed.update(
                {
                    "file_path": rel_path,
                    "repo_id": repo_id,
                    "repo_generation": generation,
                    "source_manifest_digest": source_digest,
                    "structural_input_digest": input_digest,
                    "source_sha256": captured.sha256,
                }
            )
            filename = f"{_file_id(repo_id, generation, rel_path)}.json"
            path = files_dir / filename
            index_bytes = _artifact_bytes(indexed)
            path.write_bytes(index_bytes)
            files_manifest[rel_path] = {
                "index_path": str((final_dir / "files" / filename).relative_to(structural_root)),
                "source_sha256": captured.sha256,
                "language": language,
                "index_sha256": hashlib.sha256(index_bytes).hexdigest(),
                "analysis_status": indexed["analysis_status"],
                "analysis_mode": indexed["analysis_mode"],
                "artifact_truncated": indexed["artifact_truncated"],
            }
            lang_counts[language] = lang_counts.get(language, 0) + 1
            status = str(indexed["analysis_status"])
            analysis_status_counts[status] += 1
            if status == "degraded":
                degraded_file_paths.append(rel_path)
            if indexed["artifact_truncated"]:
                truncated_file_paths.append(rel_path)
            totals["total_functions"] += int(indexed.get("total_functions", 0))
            totals["total_entry_points"] += int(signal_counts["entry_points"])
            totals["total_security_sinks"] += int(signal_counts["security_sinks"])
            totals["total_exports"] += int(indexed["total_exports"])
        except ValueError as exc:
            errors.append((position, f"{rel_path}: {exc}"))
        except ParserBoundaryCancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - re-raised in snapshot order below
            if fatal is None or position < fatal[0]:
                fatal = (position, exc)
            return
        processed += 1
        now = monotonic()
        if now - last_activity_at >= 30:
            print(
                f"code-index: indexing activity: processed={processed}/{len(selected)} "
                f"indexed={len(files_manifest)} errors={len(errors)} "
                f"elapsed={int(now - started_at)}s (staged artifacts)",
                file=sys.stderr,
                flush=True,
            )
            last_activity_at = now

    try:
        print(
            f"code-index: indexing: processing {len(selected)} file(s) into staged artifacts "
            f"with {jobs} parser worker(s)",
            file=sys.stderr,
            flush=True,
        )
        last_activity_at = monotonic()
        with ParserWorkerPool(jobs) as parsers, RootedSourceTree(source_path) as source_tree:
            # One file parses at a time on the build thread for --jobs 1;
            # otherwise threads drive the workers and the build thread keeps
            # at most two files per worker in flight.
            executor = (
                ThreadPoolExecutor(max_workers=jobs, thread_name_prefix="code-index-parser")
                if jobs > 1
                else None
            )
            in_flight: dict[Future[dict[str, Any]], tuple[int, str, str, CapturedSourceFile | None]] = {}

            def drain(*, until: int) -> None:
                while len(in_flight) > until:
                    done, _ = wait(in_flight, return_when=FIRST_COMPLETED)
                    for future in sorted(done, key=lambda item: in_flight[item][0]):
                        position, rel_path, language, captured = in_flight.pop(future)
                        record(position, rel_path, language, captured, future.result, False)

            try:
                for position, entry in enumerate(selected):
                    if fatal is not None:
                        break
                    rel_path, language, captured, produce, unsupported, parses = capture_entry(
                        source_tree, entry, parsers,
                    )
                    if executor is None or not parses:
                        record(position, rel_path, language, captured, produce, unsupported)
                        continue
                    in_flight[executor.submit(produce)] = (position, rel_path, language, captured)
                    drain(until=2 * jobs - 1)
                drain(until=0)
            except BaseException:
                cancelled.set()
                raise
            finally:
                if executor is not None:
                    executor.shutdown(wait=True, cancel_futures=True)
            source_tree.verify_root_identity()
        if fatal is not None:
            raise fatal[1]
        if errors:
            raise ValueError(
                "invalid structural artifacts:\n"
                + "\n".join(message for _position, message in sorted(errors))
            )
        if degraded:
            # Marked a warning like `code-ingest` and `code-index sync` mark
            # theirs. A bare `code-index:` prefix put this line in the same
            # voice as the progress lines it sits between, so the one notice
            # that says signal was lost read like the ones that say work
            # happened.
            print(
                invalid_artifact_notice(
                    "code-index: WARNING",
                    [message for _position, message in sorted(degraded)],
                ),
                file=sys.stderr,
            )
        for entry, count in sorted(excluded_includes.items()):
            print(
                f"code-index: {count} PHP include(s) reach {entry}/, which code-ingest excluded "
                f"as {reported_exclusions[entry]}; re-ingest with --include-path '{entry}/**' "
                "to index it.",
                file=sys.stderr,
            )

        print(
            "code-index: publication: rechecking backend binding before publishing staged artifacts",
            file=sys.stderr,
            flush=True,
        )
        with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
            current_repo = _resolve_backend_repo(client, repo_id, source_path)
            current_files = fetch_backend_file_inventory(client, repo_id)
        current_repo_binding = (
            int(current_repo.get("id") or current_repo.get("repo_id") or 0),
            str(current_repo.get("repo_key") or ""),
            sealed_source_identity(current_repo.get("repo_path")),
            int(current_repo.get("active_generation") or 0),
            str(current_repo.get("source_manifest_digest") or ""),
        )
        initial_repo_binding = (
            repo_id,
            backend_repo_key,
            sealed_source_identity(source_path),
            generation,
            source_digest,
        )
        current_inputs = bind_structural_inputs(
            source_manifest["files"],
            current_files,
            repo_id=repo_id,
        )
        current_input_digest = structural_input_digest(
            current_inputs,
            repo_id=repo_id,
            repo_generation=int(current_repo.get("active_generation") or 0),
            source_manifest_digest=str(current_repo.get("source_manifest_digest") or ""),
        )
        if current_repo_binding != initial_repo_binding or current_input_digest != input_digest:
            raise ValueError("backend repo/files changed during structural indexing")

        repo_name = getattr(args, "repo_name", None) or source_manifest.get("repo_name") or repo_key
        manifest_path = final_dir / "manifest.json"
        manifest = {
            "schema": STRUCTURAL_INDEX_SCHEMA,
            "repo_id": repo_id,
            "repo_key": repo_key,
            "repo_name": repo_name,
            "repo_generation": generation,
            "source_manifest_digest": source_digest,
            "structural_input_digest": input_digest,
            "indexer_digest": indexer_digest,
            **structural_location_bindings(source_path, manifest_path, structural_root),
            "snapshot_digest": snapshot_digest,
            "indexed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "total_files": len(selected),
            "indexed_files": len(files_manifest),
            "skipped_unsupported": skipped_unsupported,
            "degraded_files": len(degraded_file_paths),
            "degraded_file_paths": sorted(degraded_file_paths),
            "artifact_truncated_files": len(truncated_file_paths),
            "artifact_truncated_file_paths": sorted(truncated_file_paths),
            "analysis_status_counts": analysis_status_counts,
            "languages": lang_counts,
            **totals,
            "files": files_manifest,
            "path_to_index": {
                path: binding["index_path"] for path, binding in files_manifest.items()
            },
        }
        (stage / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        _set_read_only(stage)
        os.chmod(stage, 0o700, follow_symlinks=False)
        if final_dir.exists():
            _remove_tree(stage)
            manifest = _validate_existing_generation(final_dir, manifest, structural_root)
            _fsync_generation_tree(final_dir)
        else:
            _fsync_generation_tree(stage)
            _fsync_directory_chain(identity_parent, durable_anchor)
            try:
                os.rename(stage, final_dir)
                os.chmod(final_dir, 0o555, follow_symlinks=False)
                manifest = _validate_existing_generation(final_dir, manifest, structural_root)
                _fsync_directory_strict(final_dir)
            except OSError:
                if not final_dir.exists():
                    raise
                _remove_tree(stage)
                manifest = _validate_existing_generation(final_dir, manifest, structural_root)
                _fsync_generation_tree(final_dir)
        _fsync_directory_chain(identity_parent, durable_anchor)
        aggregate = _publish_aggregate(out_base, repo_id, manifest_path, manifest)
    except (KeyboardInterrupt, ParserBoundaryCancelled):
        _remove_tree(stage)
        raise
    except Exception as exc:  # noqa: BLE001 - parser failures must abort atomic publication
        _remove_tree(stage)
        print(f"Structural index build failed: {exc}", file=sys.stderr)
        sys.exit(1)

    print("\n=== Structural Index Summary ===", file=sys.stderr)
    print(
        f"Repository: {repo_name} (repo_id={repo_id}, generation={generation})",
        file=sys.stderr,
    )
    print(f"Source digest: {source_digest}", file=sys.stderr)
    print(f"Indexed files: {len(files_manifest)}", file=sys.stderr)
    # Read off the published manifest, not the build's own counters: an
    # identical rebuild reuses the existing generation, and the summary
    # describes what is published rather than what this process measured.
    degraded_files = int(manifest["degraded_files"])
    truncated_files = int(manifest["artifact_truncated_files"])
    print(f"Degraded files: {degraded_files}", file=sys.stderr)
    print(f"Truncated artifacts: {truncated_files}", file=sys.stderr)
    print(f"Per-repo manifest: {manifest_path}", file=sys.stderr)
    print(f"Aggregate manifest: {aggregate}", file=sys.stderr)
    if degraded_files or truncated_files:
        # A degraded or truncated publication succeeds, so the exit status stays
        # 0 — a nonzero exit means nothing was published at all, and overloading
        # it would make a usable index indistinguishable from no index. The
        # screen therefore carries the loss: without this line the summary of a
        # partly-blind index was byte-identical to a fully successful one.
        print(
            f"\ncode-index: WARNING — this index is incomplete: {degraded_files} file(s) "
            f"published degraded and {truncated_files} published truncated. The dimensions "
            "they could not measure are declared unavailable or truncated, so they carry "
            "reduced structural signal and their coverage can fall to whole-file source "
            "review. They are named under degraded_file_paths and "
            f"artifact_truncated_file_paths in {manifest_path}.",
            file=sys.stderr,
        )
    print("\nRun 'code-index sync' to push structural metadata to the backend.", file=sys.stderr)
