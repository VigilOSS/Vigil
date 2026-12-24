#!/usr/bin/env python3
"""Vigil's fuzz runtime driver: the one execution seam of a code fuzz campaign.

``vigil assess fuzz <action>`` stages this file content-addressed under the
engagement and runs it inside the runtime container through ``kali exec``, so
every build, fuzz run, minimization and reproduction is audited. It guards the
integrity of what a campaign proves, not the host (the container already is the
host boundary):

* every path a campaign config names is an engagement-root-relative POSIX path,
  resolved with symlinks followed and proven contained with ``is_relative_to``;
* the config's ``source_identity`` must equal the current Code Source Identity
  the host verb resolved from the backend, and the build root must be the one
  bound to that generation (``tools/fuzz-state/builds/<repo_key>/<generation>-
  <digest-prefix>/``);
* builds read the runtime-visible sealed snapshot (or a generation-bound copy of
  it) and are invalidated when they change a sealed or copied product file;
* a run, minimization or reproduction executes only a binary a verified build
  of this generation produced, unchanged since (its SHA-256 is recorded);
* every tool runs as an argument array without a shell, executables are named
  absolutely (bare names resolve on the absolute ``PATH`` entries only, never the
  working directory), and every output stays beneath the engagement.

Exit status: 0 the action did what it was asked (a fuzz run that found crashes
included), 1 it ran and failed, 2 it was refused before running. stdout carries
exactly one JSON result line, also written as ``receipt.json`` in the run
directory; notes go to stderr. Stdlib only: it runs on the runtime image's
``python3``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

SCHEMA = "vigil-fuzz-driver-result/v1"
ACTIONS = (
    "check-toolchain",
    "build",
    "seed-check",
    "quick-run",
    "campaign",
    "minimize",
    "reproduce",
)
EXIT_OK, EXIT_FAILED, EXIT_REFUSED = 0, 1, 2

FUZZ_STATE = PurePosixPath("tools/fuzz-state")
BUILDS_ROOT = FUZZ_STATE / "builds"
WORKSPACES_ROOT = FUZZ_STATE / "build-workspaces"
RUNS_ROOT = FUZZ_STATE / "runs"
SNAPSHOTS_ROOT = PurePosixPath("tools/analysis-state/code-snapshots")
# The record a verified build leaves in its build root; runtime actions read it.
BUILD_RECORD_NAME = ".vigil-fuzz-build.json"

ENGINES = ("libfuzzer", "aflpp")
MIN_DIGEST_PREFIX = 12
# Seconds a fuzz engine gets past its own time budget to stop and print stats,
# and what the driver keeps back from its deadline to write the receipt.
ENGINE_WIND_DOWN_SECONDS = 10
RECEIPT_RESERVE_SECONDS = 5
DEFAULT_QUICK_SECONDS = 60
DEFAULT_MINIMIZE_SECONDS = 300
MAX_REPRODUCE_COUNT = 20
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_SANITIZER = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DRIVER_ENV_PREFIX = "VIGIL_FUZZ_"
_LISTED_PATHS = 20

_BASE_CFLAGS = "-g -O1 -fno-omit-frame-pointer"
PROFILES: dict[str, dict[str, Any]] = {
    "address-undefined": {
        "engine_binary": "binary_path",
        "sanitizers": ("address", "undefined"),
        "env": {
            "CC": "clang",
            "CXX": "clang++",
            "SANITIZER_FLAGS": "-fsanitize=address,undefined -fno-sanitize-recover=undefined",
        },
        "fuzzer_no_link": True,
    },
    "memory": {
        "engine_binary": "binary_path",
        "sanitizers": ("memory",),
        "env": {
            "CC": "clang",
            "CXX": "clang++",
            "SANITIZER_FLAGS": "-fsanitize=memory -fsanitize-memory-track-origins=2",
        },
        "fuzzer_no_link": True,
    },
    "afl": {
        "engine_binary": "afl_binary_path",
        "sanitizers": ("address", "undefined"),
        "env": {
            "CC": "afl-clang-fast",
            "CXX": "afl-clang-fast++",
            "AFL_USE_ASAN": "1",
            "AFL_USE_UBSAN": "1",
            "SANITIZER_FLAGS": "",
        },
        "fuzzer_no_link": False,
    },
    "afl-cmplog": {
        "engine_binary": "cmplog_binary_path",
        "sanitizers": (),
        "env": {
            "CC": "afl-clang-fast",
            "CXX": "afl-clang-fast++",
            "AFL_LLVM_CMPLOG": "1",
            "SANITIZER_FLAGS": "",
        },
        "fuzzer_no_link": False,
    },
}

# Engine options the driver owns: their values are paths or budgets it derives
# from the config and validates, so an authored flag must not override them.
_LIBFUZZER_OWNED = frozenset(
    {
        "-artifact_prefix", "-exact_artifact_path", "-max_total_time", "-runs",
        "-minimize_crash", "-dict", "-max_len", "-timeout", "-print_final_stats",
    }
)
_AFL_OWNED = frozenset({"-i", "-o", "-V", "-E", "-x", "-c", "-G", "--"})
_TOOLCHAIN_BASE = (
    "clang", "clang++", "llvm-symbolizer", "gcc", "g++", "make", "cmake", "ninja",
    "autoconf", "automake", "libtool", "bison", "re2c", "pkg-config", "nm", "objdump",
)
_TOOLCHAIN_AFL = ("afl-fuzz", "afl-clang-fast", "afl-clang-fast++", "afl-tmin", "afl-showmap")
_LIBFUZZER_ARTIFACT_KINDS = ("crash", "leak", "timeout", "oom", "slow-unit")


class Refused(Exception):
    """The action cannot run as configured; nothing was executed."""


class Failed(Exception):
    """The action ran and did not achieve what it was asked to."""


class Stopped(Failed):
    """A terminating signal reached the driver; its running tool was stopped first."""


# The tool process the driver is waiting on. Runs start in their own session so a
# timeout can stop the whole tool tree without stopping the driver; that same
# session is outside what `kali exec` and `kali job stop` signal (the driver's
# PID), so the driver forwards a terminating signal to it.
_ACTIVE: subprocess.Popen | None = None


# --------------------------------------------------------------------------- #
# Paths and containment
# --------------------------------------------------------------------------- #


def relative_path(raw: Any, *, label: str) -> PurePosixPath:
    """An engagement-root-relative POSIX path, checked before it is mapped.

    One trailing ``/`` (a directory spelling) is accepted; an absolute path, a
    backslash, an empty or ``.`` component, or any ``..`` is refused.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise Refused(f"{label} must be a non-empty engagement-relative path")
    text = raw[:-1] if raw.endswith("/") and len(raw) > 1 else raw
    if text.startswith("/"):
        raise Refused(
            f"{label} {raw!r} is absolute; name it relative to the engagement root "
            "(it maps to /engagements/<key>/<path> inside the runtime)"
        )
    if "\\" in text or "\x00" in text:
        raise Refused(f"{label} {raw!r} is not a POSIX path")
    parts = text.split("/")
    for part in parts:
        if part in ("", "."):
            raise Refused(f"{label} {raw!r} has an empty or '.' component")
        if part == "..":
            raise Refused(f"{label} {raw!r} contains '..'; name the path inside the engagement")
    return PurePosixPath(*parts)


def is_within(path: Path, boundary: Path) -> bool:
    return path == boundary or path.is_relative_to(boundary)


def resolve_within(
    root: Path,
    rel: PurePosixPath,
    boundary: Path,
    *,
    label: str,
    boundary_label: str,
) -> Path:
    """``root / rel`` with symlinks followed, refused unless it stays in ``boundary``."""
    resolved = root.joinpath(*rel.parts).resolve()
    if not is_within(resolved, boundary):
        raise Refused(
            f"{label} {rel.as_posix()} resolves to {resolved}, outside {boundary_label} "
            f"{boundary}; keep it (and every symlink on the way) beneath that root"
        )
    return resolved


def boundary(root: Path, rel: PurePosixPath) -> Path:
    """A fixed engagement subtree, resolved, refused when a symlink carries it out."""
    resolved = root.joinpath(*rel.parts).resolve()
    if not is_within(resolved, root):
        raise Refused(
            f"{rel.as_posix()} resolves to {resolved}, outside the engagement root {root}; "
            "it must be runtime-visible engagement state, not a link to a host-only path"
        )
    return resolved


def _engagement_relative(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _listed(items: list[str]) -> str:
    shown = ", ".join(items[:_LISTED_PATHS])
    if len(items) > _LISTED_PATHS:
        shown += f" (+{len(items) - _LISTED_PATHS} more; the receipt lists all)"
    return shown


# --------------------------------------------------------------------------- #
# Expected identity and campaign config
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Expected:
    """The current Code Source Identity the host verb resolved from the backend."""

    repo_id: int
    repo_key: str
    repo_generation: int
    source_manifest_digest: str
    snapshot: PurePosixPath
    snapshot_digest: str

    def as_identity(self) -> dict[str, Any]:
        return {
            "repo_id": self.repo_id,
            "repo_key": self.repo_key,
            "repo_generation": self.repo_generation,
            "source_manifest_digest": self.source_manifest_digest,
        }


@dataclass
class Campaign:
    root: Path
    config_rel: PurePosixPath
    config_path: Path
    config_sha256: str
    raw: dict[str, Any]
    campaign_id: str
    target_id: str
    engine: str
    sanitizers: list[str]
    identity: dict[str, Any]
    expected: Expected
    snapshot_source: Path
    snapshot_root: Path
    build_root_rel: PurePosixPath
    build_root: Path
    binaries: dict[str, Path] = field(default_factory=dict)
    # The config's own spelling of each binary: the build record's key, so a
    # binary that is a symlink inside the build root keeps one identity.
    binary_rels: dict[str, str] = field(default_factory=dict)
    seed_dir: Path | None = None
    corpus_dir: Path | None = None
    crash_dir: Path | None = None
    afl_out_dir: Path | None = None
    dictionary: Path | None = None
    run_budget: dict[str, int] = field(default_factory=dict)
    run_env: dict[str, str] = field(default_factory=dict)

    def rel(self, path: Path) -> str:
        return _engagement_relative(self.root, path)


def _int_field(container: dict[str, Any], name: str, *, label: str, required: bool) -> int | None:
    value = container.get(name)
    if value is None:
        if required:
            raise Refused(f"{label}.{name} is required (a positive integer)")
        return None
    if type(value) is not int or value < 1:
        raise Refused(f"{label}.{name} must be a positive integer, got {value!r}")
    return value


def _env_mapping(value: Any, *, label: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise Refused(f"{label} must be an object of NAME: value strings")
    env: dict[str, str] = {}
    for name, item in value.items():
        if not isinstance(name, str) or not _ENV_NAME.match(name):
            raise Refused(f"{label} has an invalid variable name {name!r}")
        if name == "PATH" or name.startswith(_DRIVER_ENV_PREFIX):
            raise Refused(
                f"{label} sets {name}, which the driver owns (PATH resolves executables; "
                f"{_DRIVER_ENV_PREFIX}* names the validated roots)"
            )
        if not isinstance(item, str):
            raise Refused(f"{label}.{name} must be a string")
        env[name] = item
    return env


def _check_build_root_binding(build_root: PurePosixPath, expected: Expected) -> None:
    """The build root must sit under this generation's ``builds/<repo_key>/<gen>-<prefix>/``."""
    parts = build_root.parts
    base = BUILDS_ROOT.parts
    want = f"{BUILDS_ROOT.as_posix()}/{expected.repo_key}/{expected.repo_generation}-<digest-prefix>/"
    if len(parts) < len(base) + 2 or parts[: len(base)] != base or parts[len(base)] != expected.repo_key:
        raise Refused(
            f"build_root {build_root.as_posix()} is not a generation-bound build root; "
            f"build under {want} (the source_manifest_digest prefix is at least "
            f"{MIN_DIGEST_PREFIX} characters)"
        )
    segment = parts[len(base) + 1]
    gen_prefix, digest = f"{expected.repo_generation}-", expected.source_manifest_digest
    prefix = segment[len(gen_prefix):] if segment.startswith(gen_prefix) else ""
    if len(prefix) < MIN_DIGEST_PREFIX or not digest.startswith(prefix):
        raise Refused(
            f"build_root segment {segment!r} does not name generation "
            f"{expected.repo_generation} with a {MIN_DIGEST_PREFIX}+ character prefix of "
            f"source_manifest_digest {digest}; binaries there were built from other source. "
            f"Rebuild under {BUILDS_ROOT.as_posix()}/{expected.repo_key}/"
            f"{expected.repo_generation}-{digest[:16]}/"
        )


def resolve_snapshot(root: Path, expected: Expected) -> tuple[Path, Path]:
    """The runtime-visible sealed source the host verb named, and its snapshot root."""
    rel = expected.snapshot
    snapshots = boundary(root, SNAPSHOTS_ROOT)
    want_tail = (expected.repo_key, expected.snapshot_digest, "source")
    if tuple(rel.parts[-3:]) != want_tail or tuple(rel.parts[:-3]) != SNAPSHOTS_ROOT.parts:
        raise Refused(
            f"snapshot {rel.as_posix()} is not this engagement's sealed source "
            f"{SNAPSHOTS_ROOT.as_posix()}/{'/'.join(want_tail)}"
        )
    source = resolve_within(
        root, rel, snapshots,
        label="snapshot", boundary_label="the engagement's sealed snapshots",
    )
    if not source.is_dir():
        raise Refused(
            f"sealed source {rel.as_posix()} is not visible inside the runtime; the operator "
            "must establish a runtime-visible sealed generation (re-run code-ingest) rather "
            "than build from a host-only path"
        )
    snapshot_root = source.parent
    manifest = _read_manifest(snapshot_root)
    recorded = str(manifest.get("snapshot_digest") or "")
    if recorded != expected.snapshot_digest or snapshot_root.name != expected.snapshot_digest:
        raise Refused(
            f"sealed manifest names snapshot {recorded or '(none)'}, not the current "
            f"generation's {expected.snapshot_digest}"
        )
    return source, snapshot_root


def _read_manifest(snapshot_root: Path) -> dict[str, Any]:
    path = snapshot_root / "manifest.json"
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Refused(f"sealed manifest {path} is unreadable: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise Refused(f"sealed manifest {path} has no file inventory")
    return manifest


def load_campaign(root: Path, config_raw: str, expected: Expected) -> Campaign:
    """Read and validate a campaign config against the expected identity."""
    config_rel = relative_path(config_raw, label="--config")
    fuzz_state = boundary(root, FUZZ_STATE)
    config_path = resolve_within(
        root, config_rel, fuzz_state, label="--config", boundary_label="tools/fuzz-state",
    )
    try:
        data = config_path.read_bytes()
    except OSError as exc:
        raise Refused(f"campaign config {config_rel.as_posix()} is unreadable: {exc}") from exc
    try:
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Refused(f"campaign config {config_rel.as_posix()} is not JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise Refused(f"campaign config {config_rel.as_posix()} must be a JSON object")

    for name in ("campaign_id", "target_id"):
        value = raw.get(name)
        if not isinstance(value, str) or not _SAFE_ID.match(value):
            raise Refused(f"{name} must be a short identifier ([A-Za-z0-9._-]), got {value!r}")
    engine = raw.get("engine")
    if engine not in ENGINES:
        raise Refused(f"engine must be one of {', '.join(ENGINES)}, got {engine!r}")
    sanitizers = raw.get("sanitizers")
    if (
        not isinstance(sanitizers, list)
        or not sanitizers
        or any(not isinstance(item, str) or not _SAFE_SANITIZER.match(item) for item in sanitizers)
        or len(set(sanitizers)) != len(sanitizers)
    ):
        raise Refused("sanitizers must be a non-empty list of distinct sanitizer names (address, undefined, memory, ...)")

    identity = raw.get("source_identity")
    if not isinstance(identity, dict):
        raise Refused(
            "source_identity is missing; copy repo_id, repo_key, repo_generation and "
            "source_manifest_digest from your Code Source Identity block"
        )
    want = expected.as_identity()
    stale = [
        f"{key}={identity.get(key)!r} (current {value!r})"
        for key, value in want.items()
        if identity.get(key) != value
    ]
    if stale:
        raise Refused(
            "source_identity does not match the current Code Source Identity: "
            + "; ".join(stale)
            + ". Rebuild against the current sealed generation and update the config."
        )

    snapshot_source, snapshot_root = resolve_snapshot(root, expected)
    if "snapshot_path" in raw:
        declared = relative_path(raw["snapshot_path"], label="snapshot_path")
        if declared != expected.snapshot:
            raise Refused(
                f"snapshot_path {declared.as_posix()} is not the current sealed source "
                f"{expected.snapshot.as_posix()}"
            )

    build_root_rel = relative_path(raw.get("build_root"), label="build_root")
    _check_build_root_binding(build_root_rel, expected)
    builds = boundary(root, BUILDS_ROOT)
    build_root = resolve_within(
        root, build_root_rel, builds, label="build_root", boundary_label="tools/fuzz-state/builds",
    )
    snapshots = boundary(root, SNAPSHOTS_ROOT)
    if is_within(build_root, snapshots):
        raise Refused(f"build_root resolves into the sealed snapshots ({build_root}); never build there")

    campaign = Campaign(
        root=root,
        config_rel=config_rel,
        config_path=config_path,
        config_sha256=hashlib.sha256(data).hexdigest(),
        raw=raw,
        campaign_id=raw["campaign_id"],
        target_id=raw["target_id"],
        engine=engine,
        sanitizers=list(sanitizers),
        identity={key: identity[key] for key in want},
        expected=expected,
        snapshot_source=snapshot_source,
        snapshot_root=snapshot_root,
        build_root_rel=build_root_rel,
        build_root=build_root,
    )
    for name in ("binary_path", "afl_binary_path", "cmplog_binary_path"):
        if raw.get(name) is None:
            continue
        rel = relative_path(raw[name], label=name)
        if not rel.is_relative_to(build_root_rel) or rel == build_root_rel:
            raise Refused(
                f"{name} {rel.as_posix()} is not beneath build_root {build_root_rel.as_posix()}; "
                "an executable runs only from the validated generation build root"
            )
        campaign.binaries[name] = resolve_within(
            root, rel, build_root, label=name, boundary_label="build_root",
        )
        campaign.binary_rels[name] = rel.as_posix()
    if engine == "libfuzzer" and "binary_path" not in campaign.binaries:
        raise Refused("a libfuzzer campaign needs binary_path (the sanitizer libFuzzer build)")
    if engine == "aflpp" and "afl_binary_path" not in campaign.binaries:
        raise Refused("an aflpp campaign needs afl_binary_path (the AFL++-instrumented build)")

    for name in ("seed_dir", "corpus_dir", "crash_dir", "afl_out_dir", "dictionary_path"):
        value = raw.get(name)
        if value is None:
            if name in ("seed_dir", "corpus_dir", "crash_dir"):
                raise Refused(f"{name} is required (an engagement-relative directory)")
            continue
        rel = relative_path(value, label=name)
        resolved = resolve_within(root, rel, root, label=name, boundary_label="the engagement root")
        if name in ("corpus_dir", "crash_dir", "afl_out_dir") and is_within(resolved, snapshots):
            raise Refused(f"{name} resolves into the sealed snapshots ({resolved}); write campaign state under tools/fuzz-state/")
        attribute = "dictionary" if name == "dictionary_path" else name
        setattr(campaign, attribute, resolved)
    if engine == "aflpp" and campaign.afl_out_dir is None:
        campaign.afl_out_dir = resolve_within(
            root,
            FUZZ_STATE / "harnesses" / campaign.target_id / "afl-out",
            root,
            label="afl_out_dir",
            boundary_label="the engagement root",
        )

    budget = raw.get("run_budget") or {}
    if not isinstance(budget, dict):
        raise Refused("run_budget must be an object")
    for name in ("max_total_time", "max_len", "quick_seconds", "minimize_seconds", "unit_timeout"):
        value = _int_field(budget, name, label="run_budget", required=False)
        if value is not None:
            campaign.run_budget[name] = value
    campaign.run_env = _env_mapping(raw.get("run_env"), label="run_env")
    return campaign


# --------------------------------------------------------------------------- #
# Process execution
# --------------------------------------------------------------------------- #


class Deadline:
    def __init__(self, seconds: int) -> None:
        self.seconds = seconds
        self.started = time.monotonic()

    def remaining(self) -> float:
        return self.seconds - (time.monotonic() - self.started) - RECEIPT_RESERVE_SECONDS

    def require(self, needed: float, *, what: str) -> None:
        if needed > self.remaining():
            raise Refused(
                f"{what} needs {int(needed)}s but this call allows {max(int(self.remaining()), 0)}s "
                f"(--timeout {self.seconds}s less {RECEIPT_RESERVE_SECONDS}s for the receipt)"
            )


def runtime_path_entries() -> list[str]:
    """The absolute ``PATH`` entries: an empty or relative one would search the working directory."""
    return [entry for entry in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(entry)]


def which(name: str) -> str | None:
    """Absolute path of a tool on the absolute PATH entries, symlinks kept.

    ``clang++`` is often a link to ``clang`` that picks its mode from argv[0],
    so the path is returned as found rather than resolved.
    """
    return shutil.which(name, path=os.pathsep.join(runtime_path_entries()))


@dataclass
class StepResult:
    label: str
    argv: list[str]
    cwd: str
    exit_code: int | None
    timed_out: bool
    duration_ms: int
    stdout_path: str
    stderr_path: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "argv": self.argv,
            "cwd": self.cwd,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "duration_ms": self.duration_ms,
            "stdout_path": self.stdout_path,
            "stderr_path": self.stderr_path,
        }


def run_process(
    argv: list[str],
    *,
    label: str,
    cwd: Path,
    env: dict[str, str],
    run_dir: Path,
    root: Path,
    deadline: Deadline,
) -> StepResult:
    """Run one argument array without a shell, its output in files under ``run_dir``."""
    budget = deadline.remaining()
    if budget <= 0:
        raise Failed(f"{label}: no time left before the call's deadline")
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", label)
    stdout_path = run_dir / f"{stem}.stdout"
    stderr_path = run_dir / f"{stem}.stderr"
    started = time.monotonic()
    timed_out = False
    global _ACTIVE
    with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
        process = subprocess.Popen(  # noqa: S603 - argv array, never a shell
            argv,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            shell=False,
            start_new_session=True,
        )
        _ACTIVE = process
        try:
            exit_code: int | None = process.wait(timeout=budget)
        except subprocess.TimeoutExpired:
            timed_out = True
            _stop_group(process)
            exit_code = process.returncode
        finally:
            _ACTIVE = None
    return StepResult(
        label=label,
        argv=list(argv),
        cwd=_engagement_relative(root, cwd),
        exit_code=exit_code,
        timed_out=timed_out,
        duration_ms=int((time.monotonic() - started) * 1000),
        stdout_path=_engagement_relative(root, stdout_path),
        stderr_path=_engagement_relative(root, stderr_path),
    )


def _stop_group(process: subprocess.Popen, grace: float = 5) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=grace)
            return
        except subprocess.TimeoutExpired:
            continue


def _on_terminating_signal(signum: int, _frame: Any) -> None:
    """Stop the running tool's whole process group, then unwind to write the receipt.

    The grace is short because the caller escalates to SIGKILL a few seconds
    after its SIGTERM, and SIGKILL would leave the tool running unreaped.
    """
    process = _ACTIVE
    if process is not None and process.poll() is None:
        _stop_group(process, grace=2)
    raise Stopped(f"stopped by {signal.Signals(signum).name} before the action finished; its tool was stopped too")


def _read_tail(path: Path, limit: int = 1024 * 1024) -> str:
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(size - limit, 0))
            return handle.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def _base_env(campaign: Campaign | None, root: Path) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(_DRIVER_ENV_PREFIX)
    }
    env["PATH"] = os.pathsep.join(runtime_path_entries())
    env[f"{_DRIVER_ENV_PREFIX}ENGAGEMENT_ROOT"] = str(root)
    if campaign is not None:
        env.update(campaign.run_env)
    return env


# --------------------------------------------------------------------------- #
# Sealed-source verification and the build record
# --------------------------------------------------------------------------- #


def verify_tree(tree: Path, manifest_files: list[dict[str, Any]], *, exact: bool) -> list[str]:
    """Problems with ``tree`` against the sealed manifest (path, size, SHA-256).

    ``exact`` also reports files the manifest does not list: a sealed snapshot
    has none, while a build workspace keeps its generated outputs beside them.
    """
    problems: list[str] = []
    expected: dict[str, dict[str, Any]] = {}
    for record in manifest_files:
        if isinstance(record, dict) and isinstance(record.get("file_path"), str):
            expected[record["file_path"]] = record
    for rel, record in sorted(expected.items()):
        path = tree.joinpath(*rel.split("/"))
        try:
            if path.is_symlink() or not path.is_file():
                problems.append(f"{rel}: missing or not a regular file")
                continue
            if path.stat().st_size != record.get("size") or sha256_file(path) != record.get("source_sha256"):
                problems.append(f"{rel}: content differs from the sealed manifest")
        except OSError as exc:
            problems.append(f"{rel}: unreadable ({exc})")
    if exact:
        for directory, dirnames, filenames in os.walk(tree):
            dirnames.sort()
            base = Path(directory)
            for name in sorted(filenames) + [d for d in dirnames if (base / d).is_symlink()]:
                rel = (base / name).relative_to(tree).as_posix()
                if rel not in expected:
                    problems.append(f"{rel}: not in the sealed manifest")
    return problems


def _manifest_files(campaign: Campaign) -> list[dict[str, Any]]:
    return list(_read_manifest(campaign.snapshot_root)["files"])


def workspace_source(campaign: Campaign) -> Path:
    tail = campaign.build_root_rel.parts[len(BUILDS_ROOT.parts):]
    rel = PurePosixPath(*WORKSPACES_ROOT.parts, *tail, "source")
    workspaces = boundary(campaign.root, WORKSPACES_ROOT)
    return resolve_within(
        campaign.root, rel, workspaces,
        label="build workspace", boundary_label="tools/fuzz-state/build-workspaces",
    )


def _fill_workspace(campaign: Campaign, workspace: Path, files: list[dict[str, Any]]) -> None:
    if workspace.is_symlink() or workspace.is_file():
        workspace.unlink()
    elif workspace.is_dir():
        shutil.rmtree(workspace)
    workspace.mkdir(parents=True)
    for record in files:
        rel = record["file_path"]
        source = campaign.snapshot_source.joinpath(*rel.split("/"))
        destination = workspace.joinpath(*rel.split("/"))
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination, follow_symlinks=False)
        destination.chmod(0o755 if record.get("executable") else 0o644)


def build_record_path(campaign: Campaign) -> Path:
    return campaign.build_root / BUILD_RECORD_NAME


def read_build_record(campaign: Campaign) -> dict[str, Any]:
    path = build_record_path(campaign)
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return record if isinstance(record, dict) else {}


def write_build_record(campaign: Campaign, record: dict[str, Any]) -> None:
    path = build_record_path(campaign)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
    temporary.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(temporary, path)


def require_verified_binary(campaign: Campaign, name: str) -> tuple[Path, str]:
    """A binary a verified build of this generation produced, unchanged since."""
    path = campaign.binaries.get(name)
    if path is None:
        raise Refused(f"the config names no {name}")
    shown = campaign.binary_rels[name]
    profiles = ", ".join(p for p, spec in PROFILES.items() if spec["engine_binary"] == name)
    rebuild = (
        f"run `vigil assess fuzz build --config {campaign.config_rel.as_posix()} "
        f"--profile {profiles.split(', ')[0]}` (profiles that build {name}: {profiles})"
    )
    resolved = path.resolve()
    if not is_within(resolved, campaign.build_root):
        raise Refused(f"{name} {shown} resolves to {resolved}, outside build_root; {rebuild}")
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise Refused(f"{name} {shown} does not exist or is not executable; {rebuild}")
    record = read_build_record(campaign)
    if not _record_is_current(campaign, record):
        raise Refused(
            f"{name} {shown} has no verified driver build for the current generation; {rebuild}"
        )
    entry = (record.get("binaries") or {}).get(shown)
    digest = sha256_file(resolved)
    if not isinstance(entry, dict) or entry.get("sha256") != digest:
        raise Refused(
            f"{name} {shown} is not the binary a verified driver build produced "
            f"(missing from the build record or changed since); {rebuild}"
        )
    return resolved, digest


def _record_is_current(campaign: Campaign, record: dict[str, Any]) -> bool:
    return (
        record.get("source_identity") == campaign.identity
        and record.get("snapshot_digest") == campaign.expected.snapshot_digest
    )


# --------------------------------------------------------------------------- #
# Sanitizer output
# --------------------------------------------------------------------------- #

_SUMMARY = re.compile(r"^SUMMARY: (?P<tool>[A-Za-z]+Sanitizer|libFuzzer): (?P<kind>\S+)(?: (?P<rest>.*))?$", re.M)
_FRAME0 = re.compile(r"^\s*#0 0x[0-9a-fA-F]+ in (?P<func>\S+)(?: (?P<loc>\S+))?", re.M)
_LIBFUZZER_ERROR = re.compile(r"^==\d+== ?ERROR: libFuzzer: (?P<kind>.+?)\s*$", re.M)
_LOCATIONLESS_LIBFUZZER_KINDS = frozenset({"timeout", "out-of-memory", "malloc"})
_LIBFUZZER_EXECS = re.compile(r"^stat::number_of_executed_units:\s*(\d+)", re.M)


def crash_signature(stderr_text: str, exit_code: int | None) -> dict[str, Any] | None:
    """Sanitizer, bug type and top frame of one crashing run, or None when it did not crash."""
    frame = _FRAME0.search(stderr_text)
    location = ""
    function = ""
    if frame:
        function = frame.group("func")
        loc = frame.group("loc") or ""
        # file:line:column -> file:line; the column is not part of the identity.
        location = re.sub(r"(:\d+):\d+$", r"\1", loc)
    summary = _SUMMARY.search(stderr_text)
    if summary:
        tool, kind = summary.group("tool"), summary.group("kind")
        rest = (summary.group("rest") or "").strip()
        where = location or function or re.sub(r":\d+(?= in |$)", "", rest)
        if tool == "libFuzzer" and kind in _LOCATIONLESS_LIBFUZZER_KINDS:
            # A hang or memory blow-up is caught wherever the program happens to
            # be, so its top frame is not part of what must repeat.
            where, function = "", ""
        return {"sanitizer": tool, "type": kind, "location": where, "function": function,
                "summary": summary.group(0)}
    error = _LIBFUZZER_ERROR.search(stderr_text)
    if error:
        return {"sanitizer": "libFuzzer", "type": error.group("kind"), "location": location,
                "function": function, "summary": error.group(0).strip()}
    if exit_code is not None and exit_code < 0:
        return {"sanitizer": "signal", "type": f"signal {-exit_code}", "location": location,
                "function": function, "summary": f"killed by signal {-exit_code}"}
    return None


def _signature_key(signature: dict[str, Any] | None) -> str:
    if not signature:
        return ""
    return f"{signature['sanitizer']}:{signature['type']}@{signature['location'] or signature['function']}"


# --------------------------------------------------------------------------- #
# Actions
# --------------------------------------------------------------------------- #


@dataclass
class Context:
    root: Path
    action: str
    args: argparse.Namespace
    deadline: Deadline
    run_dir: Path
    result: dict[str, Any]
    campaign: Campaign | None = None


def _expand(token: str, values: dict[str, str]) -> str:
    for placeholder, value in values.items():
        token = token.replace(placeholder, value)
    return token


def _profile_for(campaign: Campaign, requested: str | None) -> str:
    if requested:
        profile = requested
    elif campaign.engine == "aflpp" and "binary_path" not in campaign.binaries:
        profile = "afl"
    else:
        profile = "memory" if "memory" in campaign.sanitizers else "address-undefined"
    spec = PROFILES[profile]
    missing = [name for name in spec["sanitizers"] if name not in campaign.sanitizers]
    if missing:
        raise Refused(
            f"profile {profile} compiles {', '.join(spec['sanitizers'])} but the config's "
            f"sanitizers are {', '.join(campaign.sanitizers)}; pick the profile that matches "
            "the sanitizer set or correct the config"
        )
    if spec["engine_binary"] not in campaign.binaries:
        raise Refused(f"profile {profile} builds {spec['engine_binary']}, which the config does not name")
    return profile


def _build_steps(campaign: Campaign) -> tuple[list[dict[str, Any]], dict[str, str], bool]:
    build = campaign.raw.get("build")
    if not isinstance(build, dict):
        raise Refused(
            "the config has no build section; add build.steps (argument arrays run in order, "
            "with {source}, {build_root} and {engagement_root} placeholders)"
        )
    steps = build.get("steps")
    if not isinstance(steps, list) or not steps:
        raise Refused("build.steps must be a non-empty list of {argv, cwd?, env?} objects")
    parsed: list[dict[str, Any]] = []
    for index, step in enumerate(steps, 1):
        label = f"build.steps[{index}]"
        if not isinstance(step, dict):
            raise Refused(f"{label} must be an object")
        argv = step.get("argv")
        if not isinstance(argv, list) or not argv or any(not isinstance(t, str) or not t for t in argv):
            raise Refused(f"{label}.argv must be a non-empty array of strings (no shell string)")
        cwd = step.get("cwd")
        if cwd is not None and not isinstance(cwd, str):
            raise Refused(f"{label}.cwd must be a string")
        parsed.append({"argv": argv, "cwd": cwd, "env": _env_mapping(step.get("env"), label=f"{label}.env")})
    workspace = build.get("workspace", False)
    if not isinstance(workspace, bool):
        raise Refused("build.workspace must be true or false")
    return parsed, _env_mapping(build.get("env"), label="build.env"), workspace


def _step_cwd(raw: str | None, values: dict[str, str], campaign: Campaign, writable: list[Path], label: str) -> Path:
    if raw is None:
        return campaign.build_root
    expanded = _expand(raw, values)
    if expanded.startswith("/"):
        cwd = Path(expanded).resolve()
    else:
        cwd = campaign.root.joinpath(*relative_path(expanded, label=f"{label}.cwd").parts).resolve()
    if not any(is_within(cwd, root) for root in writable):
        raise Refused(
            f"{label}.cwd {raw!r} resolves to {cwd}, outside the build root"
            + (" and the build workspace" if len(writable) > 1 else "")
            + "; a build never runs in the sealed snapshot"
        )
    return cwd


def _executable_form(token: str, *, label: str) -> str:
    """argv[0] as it will run: a bare name resolved on PATH now, an absolute path kept.

    An absolute path may name what an earlier step builds, so its existence is
    checked when the step starts; a relative path with a ``/`` is refused.
    """
    if "/" in token and not token.startswith("/"):
        raise Refused(
            f"{label}: executable {token!r} is a relative path; name it with "
            "{source}, {build_root} or {engagement_root} (or an absolute path) so it never "
            "resolves against the working directory"
        )
    if "/" in token:
        return token
    found = which(token)
    if found is None:
        raise Refused(
            f"{label}: tool {token!r} is not on the runtime PATH; run "
            "`vigil assess fuzz check-toolchain` and provision it in the runtime"
        )
    return found


def action_build(ctx: Context) -> None:
    campaign = ctx.campaign
    assert campaign is not None
    profile = _profile_for(campaign, ctx.args.profile)
    spec = PROFILES[profile]
    steps, build_env, use_workspace = _build_steps(campaign)
    files = _manifest_files(campaign)
    ctx.result["profile"] = profile

    source = campaign.snapshot_source
    writable = [campaign.build_root]
    workspace = None
    if use_workspace:
        workspace = workspace_source(campaign)
        source = workspace
        writable.append(workspace.parent)
        ctx.result["workspace"] = campaign.rel(workspace)
    values = {
        "{source}": str(source),
        "{build_root}": str(campaign.build_root),
        "{engagement_root}": str(campaign.root),
    }
    # Every step is validated before the first one runs, so a refusal means
    # nothing executed and the build record is untouched.
    prepared = []
    for index, step in enumerate(steps, 1):
        label = f"build.steps[{index}]"
        argv = [_expand(token, values) for token in step["argv"]]
        argv[0] = _executable_form(argv[0], label=label)
        cwd = _step_cwd(step["cwd"], values, campaign, writable, label)
        prepared.append((index, label, argv, cwd, step["env"]))

    binary_name = spec["engine_binary"]
    binary = campaign.binaries[binary_name]
    binary_key = campaign.binary_rels[binary_name]
    record = read_build_record(campaign)
    binaries = dict(record.get("binaries") or {}) if _record_is_current(campaign, record) else {}
    # The binary this build makes loses its verified entry until the build passes,
    # so a failed or invalidated build can never be fuzzed.
    binaries.pop(binary_key, None)
    current = {
        "source_identity": campaign.identity,
        "snapshot_digest": campaign.expected.snapshot_digest,
        "binaries": binaries,
    }
    campaign.build_root.mkdir(parents=True, exist_ok=True)
    write_build_record(campaign, current)
    if workspace is not None:
        drift = verify_tree(workspace, files, exact=False) if workspace.is_dir() else ["(absent)"]
        if drift:
            _fill_workspace(campaign, workspace, files)
            ctx.result["workspace_recreated"] = True

    env = _base_env(campaign, campaign.root)
    profile_env = dict(spec["env"])
    cflags = f"{_BASE_CFLAGS} {profile_env.get('SANITIZER_FLAGS', '')}".strip()
    if spec["fuzzer_no_link"]:
        cflags += " -fsanitize=fuzzer-no-link"
    profile_env.update({"CFLAGS": cflags, "CXXFLAGS": cflags, "LIB_FUZZING_ENGINE": "-fsanitize=fuzzer"})
    env.update(profile_env)
    env.update(build_env)
    env.update(
        {
            f"{_DRIVER_ENV_PREFIX}SOURCE": str(source),
            f"{_DRIVER_ENV_PREFIX}BUILD_ROOT": str(campaign.build_root),
            f"{_DRIVER_ENV_PREFIX}PROFILE": profile,
        }
    )
    ctx.result["build_env"] = {**profile_env, **build_env}

    for index, label, argv, cwd, step_env in prepared:
        if not os.path.isfile(argv[0]) or not os.access(argv[0], os.X_OK):
            raise Failed(f"{label}: executable {argv[0]} does not exist or is not executable")
        cwd.mkdir(parents=True, exist_ok=True)
        result = run_process(
            argv, label=f"build-{index:02d}", cwd=cwd, env={**env, **step_env},
            run_dir=ctx.run_dir, root=campaign.root, deadline=ctx.deadline,
        )
        ctx.result["steps"].append(result.as_dict())
        if result.timed_out or result.exit_code != 0:
            raise Failed(
                f"{label} exited {result.exit_code}{' (timed out)' if result.timed_out else ''}; "
                f"see {result.stderr_path}. Fix the harness or build glue, never product code"
            )

    sealed_drift = verify_tree(campaign.snapshot_source, files, exact=True)
    if sealed_drift:
        ctx.result["sealed_source_drift"] = sealed_drift
        raise Failed(
            f"the build changed the sealed source ({len(sealed_drift)} path(s): "
            f"{_listed(sealed_drift)}); its outputs are not evidence. Run "
            "`vigil assess code-snapshot-repair` or re-ingest, and build out of tree"
        )
    if workspace is not None:
        workspace_drift = verify_tree(workspace, files, exact=False)
        if workspace_drift:
            ctx.result["workspace_drift"] = workspace_drift
            raise Failed(
                f"the build modified {len(workspace_drift)} product file(s) in the workspace "
                f"({_listed(workspace_drift)}); the build is invalid. The next build recreates "
                "the workspace from the sealed snapshot"
            )
    resolved = binary.resolve()
    if not is_within(resolved, campaign.build_root):
        raise Failed(f"{binary_name} {binary_key} resolves to {resolved}, outside the build root")
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise Failed(f"the build finished but {binary_name} {binary_key} is not an executable file")
    digest = sha256_file(resolved)
    binaries[binary_key] = {
        "sha256": digest,
        "profile": profile,
        "built_at": _utc_now(),
        "receipt": campaign.rel(ctx.run_dir / "receipt.json"),
        "driver_sha256": ctx.result["driver_sha256"],
    }
    write_build_record(campaign, current)
    ctx.result["binary"] = {"field": binary_name, "path": binary_key, "sha256": digest}
    ctx.result["outcome"] = "completed"


def _seed_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(
        entry for entry in directory.iterdir()
        if entry.is_file() and not entry.is_symlink() and not entry.name.startswith(".")
    )


def _libfuzzer_common(campaign: Campaign) -> list[str]:
    flags: list[str] = []
    if "max_len" in campaign.run_budget:
        flags.append(f"-max_len={campaign.run_budget['max_len']}")
    if "unit_timeout" in campaign.run_budget:
        flags.append(f"-timeout={campaign.run_budget['unit_timeout']}")
    return flags


def action_seed_check(ctx: Context) -> None:
    campaign = ctx.campaign
    assert campaign is not None and campaign.seed_dir is not None
    seeds = _seed_files(campaign.seed_dir)
    ctx.result["seed_count"] = len(seeds)
    if not seeds:
        raise Failed(f"seed_dir {campaign.rel(campaign.seed_dir)} has no seed files; add minimal valid inputs")
    if "binary_path" in campaign.binaries:
        binary, digest = require_verified_binary(campaign, "binary_path")
        argv = [str(binary), f"-artifact_prefix={ctx.run_dir}/", *_libfuzzer_common(campaign), *map(str, seeds)]
    else:
        binary, digest = require_verified_binary(campaign, "afl_binary_path")
        argv = [str(binary), *map(str, seeds)]
    ctx.result["binary"] = {"path": campaign.rel(binary), "sha256": digest}
    result = run_process(
        argv, label="seed-check", cwd=ctx.run_dir, env=_base_env(campaign, campaign.root),
        run_dir=ctx.run_dir, root=campaign.root, deadline=ctx.deadline,
    )
    ctx.result["steps"].append(result.as_dict())
    if result.timed_out or result.exit_code != 0:
        signature = crash_signature(_read_tail(campaign.root / result.stderr_path), result.exit_code)
        ctx.result["signature"] = signature
        raise Failed(
            f"a seed did not run cleanly (exit {result.exit_code}"
            f"{', ' + _signature_key(signature) if signature else ''}); a crash on valid input in "
            "product code is a finding to record now, otherwise fix the harness"
        )
    ctx.result["outcome"] = "completed"


def _engine_flags(campaign: Campaign, engine: str) -> list[str]:
    flags = (campaign.raw.get("engine_flags") or {})
    if not isinstance(flags, dict):
        raise Refused("engine_flags must be an object keyed by engine (libfuzzer, aflpp)")
    value = flags.get(engine)
    if value is None:
        return []
    if isinstance(value, str):
        try:
            tokens = shlex.split(value)
        except ValueError as exc:
            raise Refused(f"engine_flags.{engine} has invalid quoting: {exc}") from exc
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        tokens = list(value)
    else:
        raise Refused(f"engine_flags.{engine} must be a string or an array of strings")
    owned = _LIBFUZZER_OWNED if engine == "libfuzzer" else _AFL_OWNED
    for token in tokens:
        name = token.split("=", 1)[0]
        if name in owned:
            raise Refused(
                f"engine_flags.{engine} sets {name}, which the driver derives from the config "
                "(seed/corpus/crash dirs, dictionary_path, cmplog_binary_path, run_budget)"
            )
        if "/" in token:
            raise Refused(
                f"engine_flags.{engine} token {token!r} names a path; name paths through config "
                "fields so the driver can prove they stay in the engagement"
            )
    return tokens


def _snapshot_dir(directory: Path | None) -> dict[str, tuple[int, int, int]]:
    """Each file's (inode, size, mtime_ns): a run that rewrites a known artifact
    (libFuzzer names a crash by its input's hash) still reports it."""
    if directory is None or not directory.is_dir():
        return {}
    listing = {}
    for entry in directory.iterdir():
        if entry.is_file() and not entry.is_symlink():
            info = entry.stat()
            listing[entry.name] = (info.st_ino, info.st_size, info.st_mtime_ns)
    return listing


def _artifacts(
    campaign: Campaign, directory: Path, before: dict[str, tuple[int, int, int]], *, afl: bool
) -> list[dict[str, Any]]:
    found = []
    after = _snapshot_dir(directory)
    for name in sorted(name for name, identity in after.items() if before.get(name) != identity):
        if afl and name == "README.txt":
            continue
        path = directory / name
        kind = "crash"
        if not afl:
            kind = next((k for k in _LIBFUZZER_ARTIFACT_KINDS if name.startswith(f"{k}-")), "artifact")
        found.append({"path": campaign.rel(path), "kind": kind, "size": path.stat().st_size,
                      "sha256": sha256_file(path)})
    return found


def _run_engine(ctx: Context, seconds: int, *, label: str) -> None:
    campaign = ctx.campaign
    assert campaign is not None
    ctx.deadline.require(seconds + ENGINE_WIND_DOWN_SECONDS, what=f"a {seconds}s {label} (plus {ENGINE_WIND_DOWN_SECONDS}s wind-down)")
    ctx.result["budget_seconds"] = seconds
    use_afl = campaign.engine == "aflpp" and (label == "campaign" or "binary_path" not in campaign.binaries)
    flags = _engine_flags(campaign, "aflpp" if use_afl else "libfuzzer")
    binary, digest = require_verified_binary(campaign, "afl_binary_path" if use_afl else "binary_path")
    env = _base_env(campaign, campaign.root)
    # seed_dir is only read (it may be project inputs in the sealed snapshot), so it
    # is never created here; the engine writes corpus_dir and crash_dir.
    assert campaign.seed_dir is not None and campaign.corpus_dir is not None and campaign.crash_dir is not None
    if not campaign.seed_dir.is_dir():
        raise Failed(f"seed_dir {campaign.rel(campaign.seed_dir)} does not exist; add minimal valid inputs")
    campaign.corpus_dir.mkdir(parents=True, exist_ok=True)
    campaign.crash_dir.mkdir(parents=True, exist_ok=True)
    if use_afl:
        assert campaign.afl_out_dir is not None
        crashes_dir = campaign.afl_out_dir / "default" / "crashes"
        before = _snapshot_dir(crashes_dir)
        resume = (campaign.afl_out_dir / "default" / "fuzzer_stats").is_file()
        afl_fuzz = _executable_form("afl-fuzz", label="aflpp")
        argv = [afl_fuzz, "-i", "-" if resume else str(campaign.seed_dir), "-o", str(campaign.afl_out_dir),
                "-V", str(seconds)]
        if campaign.dictionary is not None:
            argv += ["-x", str(campaign.dictionary)]
        if "cmplog_binary_path" in campaign.binaries:
            cmplog, cmplog_digest = require_verified_binary(campaign, "cmplog_binary_path")
            argv += ["-c", str(cmplog)]
            ctx.result["cmplog_binary"] = {"path": campaign.rel(cmplog), "sha256": cmplog_digest}
        if "max_len" in campaign.run_budget:
            argv += ["-G", str(campaign.run_budget["max_len"])]
        argv += flags + ["--", str(binary), "@@"]
        for key, value in (("AFL_NO_UI", "1"), ("AFL_SKIP_CPUFREQ", "1"),
                           ("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")):
            env.setdefault(key, value)
        cwd = campaign.afl_out_dir.parent
        cwd.mkdir(parents=True, exist_ok=True)
    else:
        crashes_dir = campaign.crash_dir
        before = _snapshot_dir(crashes_dir)
        argv = [str(binary), f"-max_total_time={seconds}", "-print_final_stats=1",
                f"-artifact_prefix={campaign.crash_dir}/", *_libfuzzer_common(campaign)]
        if campaign.dictionary is not None:
            argv.append(f"-dict={campaign.dictionary}")
        argv += flags + [str(campaign.corpus_dir), str(campaign.seed_dir)]
        cwd = ctx.run_dir
    ctx.result["engine_used"] = "aflpp" if use_afl else "libfuzzer"
    ctx.result["binary"] = {"path": campaign.rel(binary), "sha256": digest}
    result = run_process(
        argv, label=label, cwd=cwd, env=env,
        run_dir=ctx.run_dir, root=campaign.root, deadline=ctx.deadline,
    )
    ctx.result["steps"].append(result.as_dict())
    crashes = _artifacts(campaign, crashes_dir, before, afl=use_afl)
    ctx.result["crashes"] = crashes
    ctx.result["crash_count"] = len(crashes)
    ctx.result["executions"] = _executions(campaign, result, afl=use_afl)
    if crashes:
        ctx.result["outcome"] = "crashed"
        return
    if result.timed_out:
        raise Failed(f"the {label} did not stop within the call's deadline and was killed; no crash artifact was written")
    if result.exit_code != 0:
        raise Failed(
            f"the fuzz engine exited {result.exit_code} without writing a crash artifact; "
            f"see {result.stderr_path}"
        )
    ctx.result["outcome"] = "completed"


def _executions(campaign: Campaign, result: StepResult, *, afl: bool) -> int | None:
    if afl:
        assert campaign.afl_out_dir is not None
        stats = campaign.afl_out_dir / "default" / "fuzzer_stats"
        try:
            for line in stats.read_text(encoding="utf-8", errors="replace").splitlines():
                key, _, value = line.partition(":")
                if key.strip() == "execs_done":
                    return int(value.strip())
        except (OSError, ValueError):
            return None
        return None
    matches = _LIBFUZZER_EXECS.findall(_read_tail(campaign.root / result.stderr_path))
    return int(matches[-1]) if matches else None


def action_quick_run(ctx: Context) -> None:
    assert ctx.campaign is not None
    _run_engine(ctx, ctx.campaign.run_budget.get("quick_seconds", DEFAULT_QUICK_SECONDS), label="quick-run")


def action_campaign(ctx: Context) -> None:
    campaign = ctx.campaign
    assert campaign is not None
    seconds = campaign.run_budget.get("max_total_time")
    if seconds is None:
        raise Refused("run_budget.max_total_time is required for a campaign (a bounded budget in seconds)")
    if seconds + ENGINE_WIND_DOWN_SECONDS > ctx.deadline.remaining():
        raise Refused(
            f"run_budget.max_total_time {seconds}s does not fit this call's --timeout "
            f"{ctx.deadline.seconds}s. Lower the budget, or hand the config to the operator for "
            f"`vigil assess fuzz campaign --config {campaign.config_rel.as_posix()} --job "
            f"--timeout {seconds + 300}` (an audited `kali job`)"
        )
    _run_engine(ctx, seconds, label="campaign")


def _crash_input(campaign: Campaign, raw: str) -> Path:
    rel = relative_path(raw, label="--crash")
    allowed = [d for d in (campaign.crash_dir, campaign.afl_out_dir) if d is not None]
    resolved = campaign.root.joinpath(*rel.parts).resolve()
    if not any(is_within(resolved, directory) for directory in allowed):
        raise Refused(
            f"--crash {rel.as_posix()} resolves to {resolved}, outside crash_dir"
            + (" and afl_out_dir" if campaign.afl_out_dir else "")
        )
    if not resolved.is_file():
        raise Refused(f"--crash {rel.as_posix()} is not a file")
    return resolved


def action_minimize(ctx: Context) -> None:
    campaign = ctx.campaign
    assert campaign is not None and campaign.crash_dir is not None
    crash = _crash_input(campaign, ctx.args.crash)
    seconds = campaign.run_budget.get("minimize_seconds", DEFAULT_MINIMIZE_SECONDS)
    ctx.deadline.require(seconds + ENGINE_WIND_DOWN_SECONDS, what=f"a {seconds}s minimization")
    campaign.crash_dir.mkdir(parents=True, exist_ok=True)
    output = campaign.crash_dir / f"{crash.name}.min"
    if output.exists():
        output.unlink()
    env = _base_env(campaign, campaign.root)
    if campaign.engine == "aflpp":
        binary, digest = require_verified_binary(campaign, "afl_binary_path")
        tmin = _executable_form("afl-tmin", label="aflpp")
        argv = [tmin, "-i", str(crash), "-o", str(output), "--", str(binary), "@@"]
    else:
        binary, digest = require_verified_binary(campaign, "binary_path")
        argv = [str(binary), "-minimize_crash=1", f"-max_total_time={seconds}",
                f"-exact_artifact_path={output}", *_libfuzzer_common(campaign), str(crash)]
    ctx.result["binary"] = {"path": campaign.rel(binary), "sha256": digest}
    ctx.result["crash"] = {"path": campaign.rel(crash), "size": crash.stat().st_size, "sha256": sha256_file(crash)}
    result = run_process(
        argv, label="minimize", cwd=ctx.run_dir, env=env,
        run_dir=ctx.run_dir, root=campaign.root, deadline=ctx.deadline,
    )
    ctx.result["steps"].append(result.as_dict())
    if not output.is_file() or output.stat().st_size == 0:
        raise Failed(
            f"minimization wrote no output (exit {result.exit_code}); the input may not "
            f"reproduce — run `reproduce` on {campaign.rel(crash)}"
        )
    ctx.result["minimized"] = {"path": campaign.rel(output), "size": output.stat().st_size,
                               "sha256": sha256_file(output)}
    ctx.result["outcome"] = "completed"


def action_reproduce(ctx: Context) -> None:
    campaign = ctx.campaign
    assert campaign is not None
    count = ctx.args.count
    if not 1 <= count <= MAX_REPRODUCE_COUNT:
        raise Refused(f"--count must be between 1 and {MAX_REPRODUCE_COUNT}")
    crash = _crash_input(campaign, ctx.args.crash)
    name = "binary_path" if "binary_path" in campaign.binaries else "afl_binary_path"
    binary, digest = require_verified_binary(campaign, name)
    ctx.result["binary"] = {"path": campaign.rel(binary), "sha256": digest}
    ctx.result["crash"] = {"path": campaign.rel(crash), "size": crash.stat().st_size, "sha256": sha256_file(crash)}
    env = _base_env(campaign, campaign.root)
    runs = []
    for index in range(1, count + 1):
        argv = [str(binary)]
        if name == "binary_path":
            argv += [f"-artifact_prefix={ctx.run_dir}/repro-{index}-", *_libfuzzer_common(campaign)]
        argv.append(str(crash))
        result = run_process(
            argv, label=f"reproduce-{index}", cwd=ctx.run_dir, env=env,
            run_dir=ctx.run_dir, root=campaign.root, deadline=ctx.deadline,
        )
        ctx.result["steps"].append(result.as_dict())
        signature = crash_signature(_read_tail(campaign.root / result.stderr_path), result.exit_code)
        if result.exit_code == 0:
            signature = None
        runs.append({"run": index, "exit_code": result.exit_code, "signature": signature,
                     "key": _signature_key(signature)})
    ctx.result["runs"] = runs
    keys = {run["key"] for run in runs}
    if "" in keys:
        clean = [run["run"] for run in runs if not run["key"]]
        raise Failed(
            f"run(s) {clean} of {count} produced no sanitizer or libFuzzer crash report; the "
            "input is not reproduced (UNREPRODUCIBLE unless a harness bug explains it)"
        )
    if len(keys) != 1:
        raise Failed(
            f"the {count} runs crashed at different locations or types ({', '.join(sorted(keys))}); "
            "the crash is not deterministic"
        )
    ctx.result["signature"] = runs[0]["signature"]
    ctx.result["outcome"] = "completed"


def _tool_version(path: str, ctx: Context) -> str:
    try:
        completed = subprocess.run(  # noqa: S603 - argv array, never a shell
            [path, "--version"], capture_output=True, timeout=10, shell=False,
            stdin=subprocess.DEVNULL, env=_base_env(None, ctx.root), cwd=str(ctx.run_dir),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"(version check failed: {exc.__class__.__name__})"
    text = (completed.stdout + completed.stderr)[:4096].decode("utf-8", errors="replace")
    return next((line.strip() for line in text.splitlines() if line.strip()), "")


def action_check_toolchain(ctx: Context) -> None:
    campaign = ctx.campaign
    names = list(_TOOLCHAIN_BASE) + list(_TOOLCHAIN_AFL)
    required: list[str] = []
    if campaign is not None:
        required = ["clang", "clang++"] if "binary_path" in campaign.binaries else []
        if campaign.engine == "aflpp":
            required += ["afl-fuzz", "afl-clang-fast", "afl-clang-fast++", "afl-tmin"]
        build = campaign.raw.get("build")
        for step in (build.get("steps") if isinstance(build, dict) else None) or []:
            argv = step.get("argv") if isinstance(step, dict) else None
            if isinstance(argv, list) and argv and isinstance(argv[0], str) and "/" not in argv[0] and "{" not in argv[0]:
                required.append(argv[0])
        required = list(dict.fromkeys(required))
        names += [name for name in required if name not in names]
    tools = {}
    for name in names:
        path = which(name)
        tools[name] = {"path": path, "version": _tool_version(path, ctx) if path else None}
    ctx.result["tools"] = tools
    ctx.result["required"] = required
    missing = [name for name in required if tools[name]["path"] is None]
    ctx.result["missing_required"] = missing
    if missing:
        raise Failed(
            f"required tool(s) missing from the runtime PATH: {', '.join(missing)}; provision them "
            "in the runtime image or a prepared writable volume, never in the sealed tree"
        )
    if campaign is None:
        ctx.result["note"] = "no --config given: this is an inventory, nothing is required"
    ctx.result["outcome"] = "completed"


_ACTION_FUNCS = {
    "check-toolchain": action_check_toolchain,
    "build": action_build,
    "seed-check": action_seed_check,
    "quick-run": action_quick_run,
    "campaign": action_campaign,
    "minimize": action_minimize,
    "reproduce": action_reproduce,
}


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="runtime_driver.py",
        description="Vigil fuzz runtime driver (run it through `vigil assess fuzz <action>`).",
    )
    parser.add_argument("--engagement-root", required=True)
    parser.add_argument("--driver-sha256", required=True)
    parser.add_argument("--deadline-seconds", type=int, required=True)
    parser.add_argument("--repo-id", type=int)
    parser.add_argument("--repo-key")
    parser.add_argument("--repo-generation", type=int)
    parser.add_argument("--source-manifest-digest")
    parser.add_argument("--snapshot")
    parser.add_argument("--snapshot-digest")
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("--config")
    parser.add_argument("--profile", choices=tuple(PROFILES))
    parser.add_argument("--crash")
    parser.add_argument("--count", type=int, default=3)
    return parser


def _expected(args: argparse.Namespace) -> Expected:
    names = ("repo_id", "repo_key", "repo_generation", "source_manifest_digest", "snapshot", "snapshot_digest")
    missing = [f"--{name.replace('_', '-')}" for name in names if getattr(args, name) in (None, "")]
    if missing:
        raise Refused(f"the expected Code Source Identity is incomplete: {', '.join(missing)}")
    for name in ("source_manifest_digest", "snapshot_digest"):
        if not _HEX64.match(getattr(args, name)):
            raise Refused(f"--{name.replace('_', '-')} must be a lowercase SHA-256")
    return Expected(
        repo_id=args.repo_id,
        repo_key=args.repo_key,
        repo_generation=args.repo_generation,
        source_manifest_digest=args.source_manifest_digest,
        snapshot=relative_path(args.snapshot, label="--snapshot"),
        snapshot_digest=args.snapshot_digest,
    )


def _make_run_dir(root: Path, scope: str, action: str) -> Path:
    runs = boundary(root, RUNS_ROOT)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = runs / scope / f"{stamp}-{action}-{secrets.token_hex(3)}"
    run_dir.mkdir(parents=True, exist_ok=False)
    if not is_within(run_dir.resolve(), root):
        raise Refused(f"the run directory {run_dir} resolves outside the engagement")
    return run_dir


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for terminating in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(terminating, _on_terminating_signal)
    started = _utc_now()
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "action": args.action,
        "outcome": "refused",
        "reason": None,
        "started_at": started,
        "driver_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "steps": [],
    }
    root = Path(args.engagement_root).resolve()
    run_dir: Path | None = None
    code = EXIT_REFUSED
    try:
        if result["driver_sha256"] != args.driver_sha256:
            raise Refused(
                f"this driver's bytes hash to {result['driver_sha256']}, not the staged digest "
                f"{args.driver_sha256}; run it only through `vigil assess fuzz`, which re-stages it"
            )
        if not root.is_dir():
            raise Refused(f"engagement root {root} is not a directory inside the runtime")
        if args.deadline_seconds < 1:
            raise Refused("--deadline-seconds must be positive")
        deadline = Deadline(args.deadline_seconds)
        campaign = None
        if args.action != "check-toolchain" or args.config:
            if not args.config:
                raise Refused(f"{args.action} needs --config <tools/fuzz-state/campaigns/<id>.json>")
            if args.action in ("minimize", "reproduce") and not args.crash:
                raise Refused(f"{args.action} needs --crash <path under crash_dir>")
            campaign = load_campaign(root, args.config, _expected(args))
            result.update(
                {
                    "campaign_id": campaign.campaign_id,
                    "target_id": campaign.target_id,
                    "config_path": campaign.config_rel.as_posix(),
                    "config_sha256": campaign.config_sha256,
                    "source_identity": campaign.identity,
                    "snapshot_digest": campaign.expected.snapshot_digest,
                    "engine": campaign.engine,
                    "sanitizers": campaign.sanitizers,
                }
            )
        run_dir = _make_run_dir(root, campaign.campaign_id if campaign else "toolchain", args.action)
        ctx = Context(root=root, action=args.action, args=args, deadline=deadline,
                      run_dir=run_dir, result=result, campaign=campaign)
        result["outcome"] = None
        _ACTION_FUNCS[args.action](ctx)
        if result["outcome"] not in ("completed", "crashed"):
            raise Failed(f"{args.action} returned without an outcome")
        code = EXIT_OK
    except Refused as exc:
        result["outcome"] = "refused"
        result["reason"] = str(exc)
        code = EXIT_REFUSED
    except Failed as exc:
        result["outcome"] = "failed"
        result["reason"] = str(exc)
        code = EXIT_FAILED
    except OSError as exc:
        result["outcome"] = "failed"
        result["reason"] = f"{exc.__class__.__name__}: {exc}"
        code = EXIT_FAILED
    result["finished_at"] = _utc_now()
    if run_dir is not None:
        receipt = run_dir / "receipt.json"
        result["receipt_path"] = _engagement_relative(root, receipt)
        try:
            receipt.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
        except OSError as exc:
            result["receipt_error"] = f"{exc.__class__.__name__}: {exc}"
            code = code or EXIT_FAILED
    if result["reason"]:
        print(f"fuzz {args.action} {result['outcome']}: {result['reason']}", file=sys.stderr)
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
