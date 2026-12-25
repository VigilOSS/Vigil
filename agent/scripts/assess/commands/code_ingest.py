"""vigil assess code-ingest — walk a repo, fingerprint files, POST to code analysis backend."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from assess.lib.client import (
    AssessmentClient,
    AssessError,
    AssessTransportError,
    DEFAULT_READ_TIMEOUT_SECONDS,
    require_write_result,
)
from assess.lib.code_languages import (
    CANONICAL_CODE_LANGUAGES,
    HEADER_DECIDED_EXTENSIONS,
    canonical_backend_language,
    detect_language,
)
from assess.lib.code_snapshot import (
    RootedSourceTree,
    SealedSnapshot,
    SnapshotBuilder,
    SourceSnapshotRaceError,
    capture_regular_file,
    validate_repo_key,
)
from assess.lib.config import input_path, load_config
from assess.lib.contracts import CODE_REPO_ROLES
from assess.lib.phases import CODE_CLASSIFY_PHASE, CODE_PHASES, code_phase_doc
from assess.lib.tracks import track_phases
from assess.lib.security_history import SECURITY_HISTORY_GIT_GREP
from assess.lib.trusted_exec import (
    git_layout,
    run_target_git,
    trusted_environment,
)
from assess.lib.trusted_exec import (
    resolve_trusted_tool as _resolve_trusted_tool,
)

_capture_regular_file = capture_regular_file


SKIP_DIRS = frozenset({
    '.git', '.svn', '.hg', '__pycache__', 'node_modules', '.tox',
    'venv', '.venv', '.env', 'dist', 'build', 'target',
    '.next', '.nuxt', '.expo', '.gradle', '.idea',
    '.vscode', '.vs', 'coverage', '.nyc_output',
})

SKIP_EXTENSIONS = frozenset({
    '.pyc', '.pyo', '.o', '.so', '.a', '.dylib', '.exe', '.dll', '.lib',
    '.jar', '.class', '.dex', '.war', '.ear',
    '.min.js', '.bundle.js', '.min.css', '.bundle.css', '.map',
    '.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.bmp', '.webp',
    '.pdf', '.doc', '.docx', '.xls', '.xlsx',
    '.woff', '.woff2', '.ttf', '.eot', '.otf',
    '.zip', '.tar', '.gz', '.bz2', '.xz', '.7z', '.rar',
    '.mp3', '.mp4', '.wav', '.avi', '.mov', '.mkv',
    '.sqlite', '.sqlite3', '.db',
    # A PHP source-display copy: the highlighted twin of a script, never the
    # executed bytes.
    '.phps',
})

# Composer, Bundler and Go write `vendor/`, and virtualenv writes `env/`, but
# both names also hold first-party code: a hand-copied library, a marketplace's
# `src/Vendor/`, an `env/production.php` of settings. Such a directory is
# skipped, in any casing, only when it holds what its tool writes there, named
# exactly: a case-folding filesystem would otherwise read a first-party
# `src/Vendor/Bundle/` as Bundler's `bundle/`. PascalCase `Build/`, `Coverage/`
# and `Target/` are ordinary .NET source directories, so SKIP_DIRS stays exact.
#
# A marker is a path shape, not only a child name, because the generated file
# that names the tool is the file a repository is most likely to have gitignored
# while committing the installed packages themselves. `_SkipPolicy._holds`
# defines the segment forms.
_TOOL_OUTPUT_DIR_MARKERS = {
    # Cheapest first within each tool: the markers naming one child answer the
    # question with one directory read, and a miss is what pays for the search.
    'vendor': (
        # Composer: its own directory, the generated autoloader, and the
        # manifest it installs with every package at `<vendor>/<package>/` —
        # which is what survives gitignoring the generated files.
        'composer', '**/autoload.php', '*/*/composer.json',
        # Bundler: the install path, the gem cache, and the older layout.
        'bundle', 'cache/*.gem', 'gems/*/*.gemspec',
        # Go: `go mod vendor` writes modules.txt and govendor vendor.json, and
        # every Go vendoring tool, modules or not, lays the tree out by import
        # path. The host alone is a weak signal — a hand-copied `jquery.ui/` is
        # dotted too — so Go source beneath it has to corroborate.
        '**/modules.txt', '**/vendor.json', '@host/**/*.go',
    ),
    'env': (
        # virtualenv and venv, on either platform, plus conda's package ledger.
        'bin/activate', 'Scripts/activate', 'conda-meta', '**/pyvenv.cfg',
        # The library root a virtualenv or conda environment keeps when its
        # `bin/` and `pyvenv.cfg` were not committed.
        'Lib/site-packages', 'lib/*/site-packages',
    ),
}
# A Go module path begins at the host that serves it, and that host set is open:
# `github.com`, `gopkg.in`, `google.golang.org`, `k8s.io` and `go.uber.org` are
# all real, so any exact list is one module short — `google.golang.org` is not a
# sub-name of `golang.org` and comparing them fails. The shape decides instead:
# a lowercase, dotted name ending in a letters-only label. A Composer, npm or
# hand-copied package directory is usually none of those, and the `*.go` segment
# that follows rules out the ones that are.
_GO_MODULE_HOST_RE = re.compile(r'^[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)*\.[a-z]{2,}$')
# How far a marker is looked for below the directory it would exclude. Composer,
# Bundler and Go each write one into every installed package, so the first few
# siblings answer the question for the whole tree; the caps bound the walk over a
# first-party directory, where every marker misses and the search runs in full.
_TOOL_OUTPUT_MARKER_DEPTH = 4
_TOOL_OUTPUT_MARKER_BREADTH = 32
_TOOL_OUTPUT_MARKER_DIRS = 512

# Bundler output named by content hash (`main.3f2a1b9c.chunk.js`). An unhashed
# `vendors.chunk.js` is as likely to be hand-written as generated, so the hash
# segment is required.
_HASHED_CHUNK_RE = re.compile(r'\.[0-9a-f]{8,32}\.chunk\.(?:js|css)$', re.IGNORECASE)
_BUNDLE_SUFFIXES = ('.min.js', '.bundle.js', '.min.css', '.bundle.css')

# Minified JavaScript and CSS shipped without a `.min.` name. The line shape
# decides: the average non-empty line is long, and either most lines are long
# or the short lines together are no more than a licence banner. A stylesheet
# with one embedded data-URI line keeps hundreds of short rule lines, so it
# stays source. These are admission policy, not parser resource limits, and
# live here so tuning a parser bound never moves a repository's generation.
_MINIFIED_CONTENT_SUFFIXES = ('.js', '.mjs', '.cjs', '.css')
MINIFIED_MIN_BYTES = 8 * 1024
MINIFIED_AVERAGE_LINE_BYTES = 200
MINIFIED_LONG_LINE_BYTES = 500
MINIFIED_MAX_SHORT_LINE_BYTES = 2 * 1024
_LINE_END = re.compile(rb"[\r\n]")

BUILD_ARTIFACT_DIRS = frozenset({'dist', 'build', '.next', '.nuxt'})

# Generated symbol/cross-reference indexes. They carry no extension, so the
# extension denylist never sees them, and a multi-megabyte ctags file admitted
# as source poisons every grep and every LOC-based percentage downstream.
SKIP_BASENAMES = frozenset({
    'tags', 'TAGS', 'cscope.out', 'cscope.in.out', 'cscope.po.out',
    'GPATH', 'GRTAGS', 'GTAGS', 'ID',
})

# Policy presets shape which build-output directories count as generated.
# `package` is for a shipped-bundle repo where dist/ IS the executed bytes;
# node_modules stays excluded either way because it is someone else's code.
POLICY_PRESETS = ('application', 'package')
_PACKAGE_PRESET_ADMITTED_DIRS = frozenset({'dist', 'build', '.next', '.nuxt'})

DEFAULT_MAX_INCLUDED_SKIPPED_BYTES = 2_000_000

# A collapsed admitted/total ratio is warned about, never refused: a
# legitimately doc-heavy monorepo hits the same ratio, and a hard refusal on
# the first Phase 0 command is worse than a loud one.
_COLLAPSED_ADMISSION_RATIO = 0.25
_COLLAPSED_ADMISSION_MIN_SKIPPED = 100
# The inverse: a `vendor`- or `env`-named directory this much of the admitted
# set. Held well above a handful of files so a marketplace's `src/Vendor/` or a
# repository's `env/production.php` does not earn a warning on every ingest.
_VENDOR_NAMED_ADMISSION_RATIO = 0.25
_VENDOR_NAMED_ADMISSION_MIN_FILES = 25


_GIT_LOG_TIMEOUT_SECONDS = 120
_GIT_STATUS_TIMEOUT_SECONDS = 30.0
_GIT_REV_LIST_TIMEOUT_SECONDS = 30
_GIT_LARGE_HISTORY_COMMIT_THRESHOLD = 50_000
_GIT_SECURITY_LOOKBACK = '3years'
_GIT_CHURN_LOOKBACK = '1year'
_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_BUILD_REFERENCE_SCAN_BYTES = 64 * 1024
_SCAN_PROGRESS_FILES = 1000
_REFRESH_SECONDS_PER_FILE = 0.02
_REFRESH_STAGE_SECONDS_PER_FILE = 0.1
_REFRESH_BYTES_PER_SECOND = 16 * 1024 * 1024
_REFRESH_COMMIT_POLL_SECONDS = 5.0


def _is_build_reference_file(path: str) -> bool:
    name = Path(path).name
    return name == "Dockerfile" or name.startswith("Dockerfile.") or name == "theme.properties"


def _excluded_build_reference_warnings(
    admitted_build_files: dict[str, bytes], excluded: list[dict[str, object]],
    admitted_paths: set[str],
) -> list[str]:
    excluded_dirs = {
        str(row["path"]).strip("/"): str(row["reason"])
        for row in excluded
        if row.get("kind") == "directory"
        and str(row.get("reason") or "").startswith("skipped_dir:")
    }
    warnings: set[str] = set()
    for file_path, raw in admitted_build_files.items():
        name = Path(file_path).name
        for line in raw.decode("utf-8", errors="replace").splitlines():
            stripped = line.strip()
            paths: list[str] = []
            if name.startswith("Dockerfile"):
                command, _, remainder = stripped.partition(" ")
                if command.upper() not in {"COPY", "ADD"}:
                    continue
                try:
                    parts = (
                        json.loads(remainder)
                        if remainder.startswith("[")
                        else shlex.split(remainder)
                    )
                except ValueError:
                    continue
                if not isinstance(parts, list) or not all(isinstance(part, str) for part in parts):
                    continue
                if any(part == "--from" or part.startswith("--from=") for part in parts):
                    continue
                paths = [part for part in parts[:-1] if not part.startswith("--")]
            elif name == "theme.properties":
                key, separator, value = stripped.partition("=")
                if separator and key.strip() in {"styles", "scripts"}:
                    paths = value.split()
            for path in paths:
                if name == "theme.properties" and (
                    path.startswith("/") or "://" in path or "$" in path
                    or ".." in PurePosixPath(path).parts
                ):
                    continue
                candidate = path.removeprefix("./").strip("/")
                if name == "theme.properties":
                    candidate = str(PurePosixPath(file_path).parent / candidate)
                excluded_match = False
                for excluded_path, reason in excluded_dirs.items():
                    if candidate == excluded_path or candidate.startswith(excluded_path + "/"):
                        warnings.add(f"{file_path} references excluded {candidate} ({reason})")
                        excluded_match = True
                if name == "theme.properties" and not excluded_match and candidate not in admitted_paths:
                    warnings.add(
                        f"{file_path} references missing relative asset {candidate} "
                        "(absent from sealed snapshot)"
                    )
    return sorted(warnings)


def _refresh_receipt_error(operation: str, fields: str) -> AssessError:
    return AssessError(
        f"{operation}: backend response did not identify the durable result "
        f"({fields}); the write may have committed, so inspect the canonical "
        "code repository state and do not retry automatically"
    )


def _require_refresh_start_receipt(response: object) -> tuple[int, str]:
    if not isinstance(response, dict):
        raise _refresh_receipt_error(
            "start code repository refresh", "response object"
        )
    repo_id = response.get("repo_id")
    refresh_token = response.get("refresh_token")
    invalid: list[str] = []
    if not isinstance(repo_id, int) or isinstance(repo_id, bool) or repo_id < 1:
        invalid.append("repo_id")
    if not isinstance(refresh_token, str) or not refresh_token.strip():
        invalid.append("refresh_token")
    if invalid:
        raise _refresh_receipt_error(
            "start code repository refresh", ", ".join(invalid)
        )
    return repo_id, refresh_token


def _require_refresh_commit_receipt(
    response: object, *, requested_repo_id: int
) -> tuple[int, str, str]:
    if not isinstance(response, dict):
        raise _refresh_receipt_error(
            "commit code repository refresh", "response object"
        )
    returned_repo_id = response.get("repo_id")
    repo_generation = response.get("repo_generation")
    source_manifest_digest = response.get("source_manifest_digest")
    retired = response.get("retired")
    repo_role = response.get("repo_role")
    invalid: list[str] = []
    if (
        not isinstance(returned_repo_id, int)
        or isinstance(returned_repo_id, bool)
        or returned_repo_id != requested_repo_id
    ):
        invalid.append("repo_id")
    if (
        not isinstance(repo_generation, int)
        or isinstance(repo_generation, bool)
        or repo_generation < 1
    ):
        invalid.append("repo_generation")
    if (
        not isinstance(source_manifest_digest, str)
        or _SHA256_PATTERN.fullmatch(source_manifest_digest) is None
    ):
        invalid.append("source_manifest_digest")
    if not isinstance(retired, int) or isinstance(retired, bool) or retired < 0:
        invalid.append("retired")
    # The role decides whether this ingest bought a coverage obligation, so the
    # receipt must prove which one was durably written rather than echoing what
    # the caller asked for.
    if repo_role not in CODE_REPO_ROLES:
        invalid.append("repo_role")
    if "deleted" in response:
        invalid.append("deleted is not a supported refresh-result field")
    if invalid:
        raise _refresh_receipt_error(
            "commit code repository refresh", ", ".join(invalid)
        )
    return repo_generation, source_manifest_digest, repo_role


def _confirm_refresh_commit(
    client: AssessmentClient,
    repo_id: int,
    refresh_token: str,
    snapshot: SealedSnapshot,
    *,
    requested_role: str | None,
    wait_seconds: float,
    error: AssessError,
) -> tuple[int, str, str]:
    """Recover the receipt of a refresh commit whose response never arrived.

    Promotion keeps running after the client stops reading. Only a commit clears
    this refresh's pending token, so a cleared token beside this sealed
    snapshot's identity proves that a refresh with an identical sealed snapshot
    landed, and the backend derives the manifest digest from that snapshot.
    """
    failure = str(error).splitlines()[0]
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            repo = client.get(f"code/repos/{repo_id}")
        except AssessError as exc:
            # A first ingest stays unpublished until its commit lands.
            if not isinstance(exc, AssessTransportError) and not str(exc).startswith("HTTP 404"):
                raise
            repo = {"pending_refresh_token": refresh_token}
        if repo.get("pending_refresh_token") != refresh_token:
            break
        if time.monotonic() >= deadline:
            raise AssessError(
                f"commit code repository refresh: {failure}; the refresh of repo_id "
                f"{repo_id} was still pending {wait_seconds:.0f}s later, so it has not "
                "landed. Re-run code-ingest; an unchanged source keeps its generation"
            )
        time.sleep(_REFRESH_COMMIT_POLL_SECONDS)
    if (
        repo.get("pending_refresh_token") != ""
        or repo.get("snapshot_digest") != snapshot.snapshot_digest
        or repo.get("snapshot_manifest_path") != str(snapshot.manifest_path)
        or repo.get("source_snapshot_quality") != "verified"
    ):
        raise AssessError(
            f"commit code repository refresh: {failure}; repo_id {repo_id} now holds "
            "another refresh or snapshot, so this ingest's commit did not land. "
            "Re-run code-ingest"
        )
    generation, digest, role = _require_refresh_commit_receipt(
        {
            "repo_id": repo.get("id"),
            "repo_generation": repo.get("active_generation"),
            "source_manifest_digest": repo.get("source_manifest_digest"),
            # The row keeps no retirement count, and nothing after the commit reads one.
            "retired": 0,
            "repo_role": repo.get("repo_role"),
        },
        requested_repo_id=repo_id,
    )
    if requested_role is not None and role != requested_role:
        raise AssessError(
            f"commit code repository refresh: {failure}; repo_id {repo_id} holds this "
            f"snapshot with role {role!r}, not the requested {requested_role!r}"
        )
    print(
        f"  refresh commit response lost ({failure}); the backend promoted this "
        f"snapshot as generation {generation}",
        file=sys.stderr,
    )
    return generation, digest, role


def _setup_ctags(
    repo_path: str | os.PathLike[str],
    output_dir: str | os.PathLike[str],
    selected_files: list[dict[str, str]],
    *,
    repo_generation: int,
    source_manifest_digest: str,
) -> dict[str, object]:
    """Generate a generation-bound ctags index outside the sealed source."""
    source_root = Path(repo_path).resolve()
    bound_output = Path(output_dir).resolve()
    config: dict[str, object] = {
        'available': False,
        'tags_path': '',
        'universal': False,
        'repo_generation': int(repo_generation),
        'source_manifest_digest': source_manifest_digest,
    }

    ctags_path = _resolve_trusted_tool('ctags', source_root=source_root)
    if not ctags_path:
        print("  ctags: not found", file=sys.stderr)
        return config

    try:
        bound_output.relative_to(source_root)
    except ValueError:
        pass
    else:
        raise ValueError("ctags output must be outside the sealed source tree")

    environment = trusted_environment(source_root=source_root)
    explicit_files: list[str] = []
    with RootedSourceTree(source_root) as source_tree:
        for binding in selected_files:
            rel_path = str(binding.get("file_path") or "")
            try:
                captured = source_tree.capture(rel_path, retain_spool=False)
            except (OSError, ValueError) as exc:
                raise ValueError(f"unsafe ctags source path: {rel_path!r}") from exc
            if captured.sha256 != binding.get("source_sha256"):
                raise ValueError(f"ctags source hash mismatch: {rel_path}")
            # Ctags -L splits on newline and strips trailing whitespace.
            if "\n" in rel_path or "\r" in rel_path or rel_path != rel_path.rstrip():
                print(
                    f"  ctags: unavailable (file list cannot represent source path {rel_path!r})",
                    file=sys.stderr,
                )
                return config
            explicit_files.append(f"./{rel_path}")
        source_tree.verify_root_identity()

    # Detect Universal vs BSD ctags
    try:
        version_result = subprocess.run(
            [ctags_path, '--options=NONE', '--version'],
            capture_output=True,
            text=True,
            timeout=5,
            env=environment,
            cwd=str(source_root),
            check=False,
        )
        is_universal = version_result.returncode == 0 and (
            'Universal' in version_result.stdout or 'Universal' in version_result.stderr
        )
    except (subprocess.TimeoutExpired, OSError):
        is_universal = False

    config['universal'] = is_universal
    if not is_universal:
        print(
            "  ctags: unavailable (only Universal Ctags with --options=NONE is trusted)",
            file=sys.stderr,
        )
        return config
    if not explicit_files:
        print("  ctags: no manifest-selected files", file=sys.stderr)
        return config
    bound_output.mkdir(parents=True, exist_ok=True)
    tags_path = bound_output / 'tags'
    temp_fd, temp_name = tempfile.mkstemp(prefix='.tags-', suffix='.tmp', dir=bound_output)
    os.close(temp_fd)
    temp_tags_path = Path(temp_name)

    try:
        result = subprocess.run(
            [
                ctags_path,
                '--options=NONE',
                '--fields=+S+K+n',
                '--extras=+q',
                '--output-format=e-ctags',
                '-f', str(temp_tags_path),
                '-L', '-',
            ],
            input=b''.join(os.fsencode(path) + b'\n' for path in explicit_files),
            capture_output=True,
            timeout=120,
            env=environment,
            cwd=str(source_root),
            check=False,
        )

        if result.returncode == 0 and temp_tags_path.is_file() and not temp_tags_path.is_symlink():
            os.chmod(temp_tags_path, 0o444)
            os.replace(temp_tags_path, tags_path)
            with tags_path.open('r', encoding='utf-8', errors='replace') as f:
                tag_count = sum(1 for line in f if not line.startswith('!'))
            config['available'] = True
            config['tags_path'] = str(tags_path)
            print(f"  ctags: {tag_count} tags generated (Universal)")
        else:
            print("  ctags: generation failed", file=sys.stderr)

    except (subprocess.TimeoutExpired, OSError) as e:
        print(f"  ctags: error: {e}", file=sys.stderr)
    finally:
        try:
            temp_tags_path.unlink()
        except FileNotFoundError:
            pass

    return config


# `code-ingest` has one positional and it is a path, so a verb-shaped argument
# resolves against the working directory and fails as a missing repository. The
# listing it was reaching for is a `fetch` route, which nothing in this command's
# help previously named.
CODE_REPO_LISTING_ROUTE = "vigil assess fetch code/repos"


def _validated_default_language(value: object) -> str | None:
    """Canonicalize the unknown-extension language, or refuse the ingest.

    This value is stamped verbatim onto every file whose extension Vigil does
    not recognize, and `code-index build`/`sync` bind the structural index
    against the backend's canonical language set. An unrecognized label here
    therefore does not degrade one file: it makes the next index publication
    refuse the entire repository, for a repository that was never classified.
    """
    if value in (None, ""):
        return None
    try:
        # Operator-typed, so casing is folded before the backend's own
        # canonicalization decides; `code-record classify` folds the same way.
        return canonical_backend_language(str(value).strip().lower())
    except ValueError:
        # The canonical set includes the empty language (an unclassified file),
        # which is what omitting this flag already means, so naming it here
        # would read as a usable value.
        accepted = ", ".join(sorted(name for name in CANONICAL_CODE_LANGUAGES if name))
        print(
            f"Cannot ingest repository: --default-language-for-unknown {value!r} is "
            "not a language the backend accepts, and stamping it would make the "
            "next `code-index build`/`sync` refuse this whole repository. "
            f"Accepted: {accepted}",
            file=sys.stderr,
        )
        raise SystemExit(1) from None


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "code-ingest",
        help="Ingest a code repository for analysis",
        epilog=(
            "code-ingest takes a repository path and has no subcommands. "
            f"To list the repositories already ingested, run `{CODE_REPO_LISTING_ROUTE}`; "
            "`vigil assess code-coverage` reports their coverage and binding state."
        ),
    )
    p.add_argument("repo_path", type=input_path, help="Path to the repository root")
    p.add_argument("--name", default=None, help="Repository name (default: directory basename)")
    p.add_argument("--language", default=None, help="Override repository primary language (does NOT auto-tag unknown files; use --default-language-for-unknown for that)")
    p.add_argument(
        "--default-language-for-unknown",
        default=None,
        help="Explicit language to stamp on files whose extension is unrecognized. "
             "Opt-in replacement for the old --language fallback behavior. Use sparingly: "
             "stamping unknown files with a wrong language pollutes coverage math and "
             "structural indexing.",
    )
    p.add_argument("--repo-key", default=None, help="Explicit repository key (default: stable name+path hash)")
    p.add_argument(
        "--git-status-timeout", type=_positive_seconds,
        default=_GIT_STATUS_TIMEOUT_SECONDS,
        help="Seconds allowed for each Git worktree status check (default: 30). Provenance checks remain required.",
    )
    p.add_argument(
        "--role",
        choices=CODE_REPO_ROLES,
        default=None,
        help=(
            "Repository obligation role. 'analysis' (the default for a new "
            "repository) is the reviewed subject: every admitted file owes a "
            "queue row, terminal accounting, variant coverage and phase "
            "readiness. 'reference' is host/framework source loaded only so a "
            "specialist can resolve a symbol and cite it — sealed, indexed, "
            "searchable and citable, but never coverage. Omit on a re-ingest to "
            "keep the role the repository already has."
        ),
    )
    p.add_argument(
        "--exclude-path", action="append", default=[],
        help="Exclude a relative file-path glob or directory and record its files in the exclusion manifest; repeatable. Exclusions take precedence over inclusion overrides.",
    )
    p.add_argument(
        "--include-minified",
        action="store_true",
        help=(
            "Include minified or bundled JavaScript/CSS (.min.*, .bundle.*, hashed *.chunk.*, "
            "or a file whose line shape is minified) at any size instead of only listing it "
            "in the skipped manifest."
        ),
    )
    p.add_argument(
        "--include-skipped",
        action="store_true",
        help=(
            "Include otherwise skipped generated/binary-extension files when they are encountered. "
            "Skipped directories still require --include-path or build-artifact/minified handling."
        ),
    )
    p.add_argument(
        "--include-path",
        action="append",
        default=[],
        help=(
            "Glob matched against the full relative FILE path, to include even if normally "
            "skipped; repeatable (e.g. '**/ResetPassword.min.js'). A bare directory is not an "
            "implicit glob \u2014 'dist' is auto-expanded to 'dist/**' and a pattern that matches "
            "nothing is reported."
        ),
    )
    p.add_argument(
        "--policy-preset",
        choices=POLICY_PRESETS,
        default="application",
        help=(
            "Skip policy for this ingest. 'application' (default) treats dist/build/.next/.nuxt "
            "as generated output; 'package' admits them because a shipped-bundle repo's dist/ IS "
            "the executed bytes. node_modules stays excluded under both."
        ),
    )
    p.add_argument(
        "--max-included-skipped-bytes",
        type=int,
        default=DEFAULT_MAX_INCLUDED_SKIPPED_BYTES,
        help=(
            "Maximum size for an explicitly included generated, binary-extension or "
            f"skipped-directory file (default {DEFAULT_MAX_INCLUDED_SKIPPED_BYTES}). Minified "
            "or bundled JavaScript/CSS is never capped. Each file the cap keeps out is named "
            "on stderr with the value that admits it."
        ),
    )
    p.add_argument(
        "--skipped-manifest",
        default=None,
        help=(
            "Optional skipped-artifact projection root (default: "
            "tools/analysis-state/skipped-artifacts/<repo-id>/<generation>/)."
        ),
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Read and hash all admitted and excluded files, then compare the scanned manifest with the active backend generation without staging or committing it, printing each refresh set counted (unchanged, changed, metadata-only, renamed, new, retired) and any processing analysis leases. This is a full content scan, not a cheap selection preview.",
    )
    p.add_argument(
        "--json", dest="as_json", action="store_true",
        help="With --dry-run: print the backend's refresh preview, every path of every set, as JSON",
    )
    p.add_argument(
        "--new-repo", action="store_true",
        help=(
            "Create a separate repository even though this Git checkout shares history with an "
            "analysis repository of the engagement (ingest refuses that by default and names "
            "the --repo-key that refreshes the existing one; a --role reference ingest is not "
            "refused, and a source without Git history is never compared)"
        ),
    )
    p.set_defaults(func=run)


def _positive_seconds(value: str) -> float:
    import argparse

    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("timeout must be a finite positive number of seconds") from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("timeout must be a finite positive number of seconds")
    return seconds


def _max_included_skipped_bytes(args) -> int:
    return int(
        getattr(args, "max_included_skipped_bytes", DEFAULT_MAX_INCLUDED_SKIPPED_BYTES)
    )


def _effective_skip_dirs(args) -> frozenset[str]:
    """Return the directory denylist this invocation ingests against."""
    if getattr(args, "policy_preset", "application") == "package":
        return SKIP_DIRS - _PACKAGE_PRESET_ADMITTED_DIRS
    return SKIP_DIRS


def _named_skip_dir_reason(dirname: str, skip_dirs: frozenset[str] = SKIP_DIRS) -> str | None:
    """The skip reason a directory earns by its name alone, or None."""
    if dirname in skip_dirs:
        return f"skipped_dir:{dirname}"
    return None


def _skip_file_reason(
    rel_path: str, filename: str, skip_dirs: frozenset[str] = SKIP_DIRS
) -> str | None:
    """Return the path-only skip reason for a file, or None.

    `vendor` and `env` directories and minified content need the tree itself;
    `_SkipPolicy.file_reason` adds those for the ingest walks.
    """
    if filename in SKIP_BASENAMES:
        return f'skipped_basename:{filename}'
    ext = Path(filename).suffix.lower()
    if ext in SKIP_EXTENSIONS:
        if ext == '.map':
            return 'source_map'
        return f'skipped_extension:{ext}'
    lower_name = filename.lower()
    if lower_name.endswith(_BUNDLE_SUFFIXES) or _HASHED_CHUNK_RE.search(lower_name):
        return 'minified_or_bundle'
    if lower_name.endswith(('.woff', '.woff2')):
        return 'skipped_extension:font'
    for part in PurePosixPath(rel_path.replace(os.sep, "/")).parts[:-1]:
        reason = _named_skip_dir_reason(part, skip_dirs)
        if reason:
            return reason
    return None


class _LineShape:
    """Streaming line-length statistics for the minified-content rule."""

    def __init__(self) -> None:
        self.current = 0
        self.lines = 0
        self.long_lines = 0
        self.short_line_bytes = 0
        self.line_bytes = 0

    def feed(self, chunk: bytes) -> None:
        # A CRLF's LF ends an empty line, which `_end_line` ignores, so a CR
        # needs no carrying across reads.
        start = 0
        for line_end in _LINE_END.finditer(chunk):
            self.current += line_end.start() - start
            self._end_line()
            start = line_end.end()
        self.current += len(chunk) - start

    def _end_line(self) -> None:
        length = self.current
        self.current = 0
        if length == 0:
            return
        self.lines += 1
        self.line_bytes += length
        if length > MINIFIED_LONG_LINE_BYTES:
            self.long_lines += 1
        else:
            self.short_line_bytes += length

    def is_minified(self) -> bool:
        self._end_line()
        if not self.lines or self.line_bytes / self.lines <= MINIFIED_AVERAGE_LINE_BYTES:
            return False
        return (
            self.long_lines * 2 >= self.lines
            or self.short_line_bytes <= MINIFIED_MAX_SHORT_LINE_BYTES
        )


class _SkipPolicy:
    """One walk's skip decisions over a pinned source tree.

    Admission, exclusion, the run loop and verification each build one, so the
    tree-dependent rules (a `vendor` or `env` directory is recognized by its
    tool's output, a minified file by its bytes) are asked the same question by
    every partition pass. `_verify_source_inventory` re-runs both passes, so a
    file that changes between reads fails the run instead of landing on the
    wrong side.
    """

    def __init__(self, source_tree: RootedSourceTree, args) -> None:
        self.tree = source_tree
        self.args = args
        self.skip_dirs = _effective_skip_dirs(args)
        self._tool_output: dict[str, bool] = {}

    def directory_reason(self, rel_dir: str, dirname: str) -> str | None:
        named = _named_skip_dir_reason(dirname, self.skip_dirs)
        if named:
            return named
        return self.tool_output_reason(rel_dir)

    def tool_output_reason(self, rel_dir: str) -> str | None:
        """The reason a `vendor` or `env` directory earns by holding its tool's output."""
        lowered = PurePosixPath(rel_dir).name.lower()
        markers = _TOOL_OUTPUT_DIR_MARKERS.get(lowered)
        if markers is None:
            return None
        if rel_dir not in self._tool_output:
            self._tool_output[rel_dir] = any(
                self._holds(rel_dir, marker) for marker in markers
            )
        return f"skipped_dir:{lowered}" if self._tool_output[rel_dir] else None

    def _holds(self, rel_dir: str, marker: str) -> bool:
        """Whether *marker*'s path shape exists under *rel_dir*.

        A segment is an exact name, `*` for one directory, `**` for any number
        of levels within `_TOOL_OUTPUT_MARKER_DEPTH`, `*.<ext>` for a file with
        that extension, or `@host` for a Go module host. Exact names are
        compared verbatim, so a case-folding filesystem cannot read a
        first-party `src/Vendor/Bundle/` as Bundler's `bundle/`.
        """
        segments = marker.split("/")
        candidates = [rel_dir]
        for position, segment in enumerate(segments):
            if segment == "**":
                candidates = self._within_marker_depth(candidates)
                continue
            last = position == len(segments) - 1
            matched: list[str] = []
            for candidate in candidates:
                listing = self._listing(candidate)
                if listing is None:
                    continue
                if segment.startswith("*."):
                    # An extension only ever names the marker itself.
                    if last and any(
                        name.endswith(segment[1:]) for name in listing.regular_files
                    ):
                        return True
                    continue
                names = self._segment_matches(segment, listing)
                if names and last:
                    return True
                matched.extend(f"{candidate}/{name}" for name in names)
            if not matched:
                return False
            candidates = matched
        return True

    def _listing(self, rel_dir: str):
        """One level of *rel_dir*, or None when it cannot be read."""
        try:
            return next(self.tree.walk(rel_dir))
        except (OSError, ValueError, StopIteration):
            return None

    @staticmethod
    def _segment_matches(segment: str, listing) -> list[str]:
        """The entries of *listing* one marker segment names.

        Sorted before the breadth cap applies, so the same tree answers the same
        way on every pass — `_verify_source_inventory` re-runs this walk and
        compares the partition it produced.
        """
        if segment == "*":
            names = sorted(listing.directories)
        elif segment == "@host":
            names = sorted(
                name for name in listing.directories if _GO_MODULE_HOST_RE.match(name)
            )
        elif segment in listing.directories or segment in listing.regular_files:
            return [segment]
        else:
            return []
        return names[:_TOOL_OUTPUT_MARKER_BREADTH]

    def _within_marker_depth(self, roots: list[str]) -> list[str]:
        """*roots* and the directories under them a `**` segment can reach."""
        reached = list(roots)
        frontier = roots
        for _ in range(_TOOL_OUTPUT_MARKER_DEPTH):
            following: list[str] = []
            for candidate in frontier:
                if len(reached) + len(following) >= _TOOL_OUTPUT_MARKER_DIRS:
                    break
                listing = self._listing(candidate)
                if listing is None:
                    continue
                following.extend(
                    f"{candidate}/{name}"
                    for name in sorted(listing.directories)[:_TOOL_OUTPUT_MARKER_BREADTH]
                )
            if not following:
                break
            reached.extend(following)
            frontier = following
        return reached

    def file_reason(self, rel_path: str, filename: str) -> str | None:
        reason = _skip_file_reason(rel_path, filename, self.skip_dirs)
        if reason:
            return reason
        parts = PurePosixPath(rel_path).parts[:-1]
        for depth in range(1, len(parts) + 1):
            tool_output = self.tool_output_reason("/".join(parts[:depth]))
            if tool_output:
                return tool_output
        return self._content_reason(rel_path, filename)

    def _content_reason(self, rel_path: str, filename: str) -> str | None:
        if not filename.lower().endswith(_MINIFIED_CONTENT_SUFFIXES):
            return None
        if self.tree.regular_file_size(rel_path) < MINIFIED_MIN_BYTES:
            return None
        shape = _LineShape()
        self.tree.capture(rel_path, retain_spool=False, chunk_consumer=shape.feed).close()
        if not shape.is_minified():
            return None
        return 'minified_or_bundle'

    def included_size_cap(self, skip_reason: str) -> int | None:
        """Byte cap on an explicitly included skipped file, or None for no cap.

        The cap bounds generated, binary-extension and skipped-directory
        artifacts. Minified or bundled JavaScript/CSS is executed product code
        whether a name rule or its line shape flagged it, and a shipped bundle
        repository consists of multi-megabyte chunks, so capping it would leave
        `--include-minified` unable to restore the repository.
        """
        if skip_reason == 'minified_or_bundle':
            return None
        return _max_included_skipped_bytes(self.args)


def _pattern_matches(normalized: str, pattern: str) -> bool:
    return fnmatch.fnmatch(normalized, pattern) or (
        pattern.startswith("**/")
        and fnmatch.fnmatch(normalized, pattern.removeprefix("**/"))
    )


def _include_path_matches(rel_path: str, patterns: list[str] | None) -> list[str]:
    """Every supplied pattern this path satisfies, not just the first."""
    normalized = rel_path.replace(os.sep, '/')
    return [pattern for pattern in patterns or [] if _pattern_matches(normalized, pattern)]


def _exclude_path_match(rel_path: str, args) -> str | None:
    normalized = rel_path.replace(os.sep, '/')
    for pattern in getattr(args, "exclude_path", []) or []:
        directory = pattern.rstrip('/')
        if _pattern_matches(normalized, pattern) or (
            directory and not any(char in directory for char in '*?[')
            and normalized.startswith(directory + '/')
        ):
            return pattern
    return None


def _expand_directory_include_patterns(repo_path: str, args) -> None:
    """Turn a metacharacter-free `--include-path` directory into a real glob.

    `--include-path` is documented as a glob and matched against the full
    relative FILE path, so a bare directory can never match anything — while
    the walker still descends into it. Expand only a pattern that names a real
    directory and carries no glob metacharacter, so an invocation that already
    works cannot widen.
    """
    patterns = list(getattr(args, "include_path", []) or [])
    if not patterns:
        return
    expanded: list[str] = []
    for pattern in patterns:
        candidate = pattern.rstrip('/')
        if (
            candidate
            and not any(char in candidate for char in '*?[')
            and os.path.isdir(os.path.join(repo_path, candidate))
        ):
            replacement = f"{candidate}/**"
            print(
                f"code-ingest: --include-path '{pattern}' names a directory; "
                f"expanded to '{replacement}'.",
                file=sys.stderr,
            )
            expanded.append(replacement)
            continue
        expanded.append(pattern)
    args.include_path = expanded


_SIZE_CAPPED_INCLUDE_MARKER = "; include requested by "


def _size_capped_includes(records: list[dict[str, object]]) -> list[tuple[str, str, int]]:
    """(path, include reason, size) of each included file the size cap kept out."""
    capped: list[tuple[str, str, int]] = []
    for record in records:
        reason = str(record.get("reason", ""))
        if _SIZE_CAPPED_INCLUDE_MARKER not in reason:
            continue
        include_reason = reason.split(_SIZE_CAPPED_INCLUDE_MARKER, 1)[1].split(" but ", 1)[0]
        capped.append((str(record["path"]), include_reason, int(record.get("size") or 0)))
    return capped


def _size_capped_include_patterns(records: list[dict[str, object]]) -> set[str]:
    """Patterns that DID match, but whose file exceeded the include size cap.

    Reporting those as "matched 0 files" would send the operator after a glob
    bug that is not there; the real remedy is --max-included-skipped-bytes.
    """
    return {
        include_reason.removeprefix("include_path:")
        for _, include_reason, _ in _size_capped_includes(records)
        if include_reason.startswith("include_path:")
    }


def _warn_size_capped_includes(records: list[dict[str, object]], args) -> None:
    """Name every file an include asked for that the size cap kept out.

    The census row alone reads like any other skip, so a run that dropped a
    file the operator explicitly requested would otherwise look complete.
    """
    capped = _size_capped_includes(records)
    if not capped:
        return
    count = len(capped)
    print(
        f"WARN code-ingest: {count} explicitly included file{' was' if count == 1 else 's were'} "
        f"not ingested: {'it exceeds' if count == 1 else 'each exceeds'} "
        f"--max-included-skipped-bytes {_max_included_skipped_bytes(args)} and is recorded "
        "in the exclusion manifest only.",
        file=sys.stderr,
    )
    for path, include_reason, size in capped:
        print(f"  {path} ({size:,} bytes, requested by {include_reason})", file=sys.stderr)
    largest = max(size for _, _, size in capped)
    print(
        f"  Re-run with --max-included-skipped-bytes {largest} to ingest "
        f"{'it' if count == 1 else 'all of them'}. A changed admitted set advances the "
        "repository generation.",
        file=sys.stderr,
    )


def _report_unmatched_include_patterns(
    matched: set[str], capped: set[str], args
) -> bool:
    """Warn per pattern that admitted nothing.

    Returns True when EVERY supplied pattern matched nothing — the run did not
    do what was asked, so the caller refuses rather than committing a
    generation that silently omits all of it.
    """
    patterns = list(getattr(args, "include_path", []) or [])
    if not patterns:
        return False
    for pattern in patterns:
        if pattern in capped and pattern not in matched:
            print(
                f"code-ingest: --include-path '{pattern}' matched a file that "
                "exceeds --max-included-skipped-bytes; it is recorded in the "
                "exclusion manifest, not ingested.",
                file=sys.stderr,
            )
    unmatched = [
        pattern
        for pattern in patterns
        if pattern not in matched and pattern not in capped
    ]
    for pattern in unmatched:
        message = f"code-ingest: --include-path '{pattern}' matched 0 files."
        if not any(char in pattern for char in '*?['):
            bare = pattern.rstrip('/')
            message += (
                " Directory patterns are not implicit globs — use "
                f"'{bare}/**' or '**/{bare}/*'."
            )
        print(message, file=sys.stderr)
    ineffective = [pattern for pattern in patterns if pattern not in matched]
    if len(ineffective) != len(patterns):
        return False
    print(
        "code-ingest: no --include-path pattern admitted a single file; refusing "
        "to commit a generation that omits everything you asked to include.",
        file=sys.stderr,
    )
    return True


def _skip_reason_census(records: list[dict[str, object]]) -> list[tuple[str, int]]:
    """Per-reason skipped-file census, most-discarded first.

    Directory records are excluded: each skipped directory is also enumerated
    file-by-file, so counting both would double-count the same bytes.
    """
    counts: dict[str, int] = {}
    for record in records:
        if record.get("kind") == "directory":
            continue
        reason = str(record.get("reason", "")) or "unknown"
        counts[reason] = counts.get(reason, 0) + 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def _print_skip_census(census: list[tuple[str, int]], admitted: int, stream) -> None:
    total = admitted + sum(count for _, count in census)
    print(f"Admitted files: {admitted} of {total} total ({total - admitted} skipped)", file=stream)
    for reason, count in census:
        print(f"  skipped {reason}: {count}", file=stream)


def _warn_on_collapsed_admission(census: list[tuple[str, int]], admitted: int) -> None:
    """Say so, loudly, when the skip policy discarded almost the whole repo."""
    skipped = sum(count for _, count in census)
    total = admitted + skipped
    if not total or skipped < _COLLAPSED_ADMISSION_MIN_SKIPPED:
        return
    if admitted / total >= _COLLAPSED_ADMISSION_RATIO:
        return
    print(
        f"code-ingest: WARNING — admitted {admitted} of {total} files "
        f"({admitted / total:.1%}); the default skip policy discarded most of "
        "this repository.",
        file=sys.stderr,
    )
    for reason, count in census[:3]:
        print(f"  {reason}: {count}", file=sys.stderr)
    dominant = census[0][0] if census else ""
    if dominant.startswith("skipped_dir:"):
        directory = dominant.split(":", 1)[1]
        if directory in BUILD_ARTIFACT_DIRS:
            remedy = "--policy-preset package --include-minified"
        elif directory in _TOOL_OUTPUT_DIR_MARKERS:
            # The reason folds the letter case; the glob must match the tree.
            remedy = f"--include-path '**/<{directory} dir, as cased in the tree>/**'"
        else:
            remedy = f"--include-path '**/{directory}/**'"
    elif dominant == "minified_or_bundle":
        remedy = "--include-minified"
    elif dominant:
        remedy = "--include-skipped"
    else:
        remedy = "--include-path '<glob>'"
    print(
        "  If those bytes are the executed product (a shipped bundle repo), "
        f"re-run with {remedy}. A changed admitted set advances the repository generation.",
        file=sys.stderr,
    )


def _vendor_named_admission_census(admitted) -> dict[str, int]:
    """Admitted files per `vendor`- or `env`-named directory holding them.

    Counted against the shallowest such ancestor, so one installed tree is one
    row however many `vendor/` directories nest inside it.
    """
    census: dict[str, int] = {}
    for rel_path in admitted:
        parts = PurePosixPath(rel_path.replace(os.sep, "/")).parts[:-1]
        for depth, part in enumerate(parts, 1):
            if part.lower() in _TOOL_OUTPUT_DIR_MARKERS:
                rel_dir = "/".join(parts[:depth])
                census[rel_dir] = census.get(rel_dir, 0) + 1
                break
    return census


def _warn_on_vendor_named_admission(admitted, args) -> None:
    """Say so when a `vendor`- or `env`-named directory is most of what was kept.

    `_warn_on_collapsed_admission` covers the opposite failure, a skip policy
    that discarded the repository, and stays silent here by construction: a
    large admitted vendor tree pushes the admitted ratio towards 1.0. The risk
    on this side is a third-party distribution whose generated files were never
    committed, which no marker can recognize and which is then hashed, sealed,
    parsed and reviewed as the operator's own code with nothing saying so.

    Naming the directory and the flag that drops it leaves the decision with
    the operator, who is the authority over their own engagement
    ([ADR 0019](docs/adr/0019-vigil-does-not-defend-against-its-own-operator.md));
    capping the ingest would instead refuse legitimate work on a large
    first-party tree.
    """
    total = len(admitted)
    if not total:
        return
    census = sorted(
        _vendor_named_admission_census(admitted).items(),
        key=lambda item: (-item[1], item[0]),
    )
    for rel_dir, count in census:
        if count < _VENDOR_NAMED_ADMISSION_MIN_FILES:
            continue
        if count / total < _VENDOR_NAMED_ADMISSION_RATIO:
            continue
        if _should_descend_skipped_dir(rel_dir, PurePosixPath(rel_dir).name, args):
            # An explicit include put these here; the operator already knows.
            continue
        print(
            f"code-ingest: WARNING — {rel_dir}/ holds {count} of {total} admitted "
            f"files ({count / total:.1%}) and nothing in it was written by a "
            "package manager or a virtualenv, so it was ingested as first-party "
            "source.",
            file=sys.stderr,
        )
        print(
            "  If those bytes are somebody else's distribution, re-run with "
            f"--exclude-path '{rel_dir}'. A changed admitted set advances the "
            "repository generation.",
            file=sys.stderr,
        )


def _should_descend_skipped_dir(rel_dir: str, dirname: str, args) -> bool:
    """Descend into a skipped directory only when an explicit include can need it."""
    patterns = getattr(args, "include_path", []) or []
    normalized = rel_dir.replace(os.sep, '/')
    if getattr(args, "include_minified", False) and dirname in BUILD_ARTIFACT_DIRS:
        return True
    if getattr(args, "include_skipped", False) and dirname in BUILD_ARTIFACT_DIRS:
        return True
    for pattern in patterns:
        if dirname in BUILD_ARTIFACT_DIRS and (
            "**" in pattern or ".min." in pattern or ".bundle." in pattern or ".chunk." in pattern
        ):
            return True
        if pattern.startswith((f"{normalized}/", f"**/{normalized}/")):
            return True
        if fnmatch.fnmatch(normalized, pattern.rstrip('/')):
            return True
        # Pattern names dirname as a path segment (e.g. '**/vendor/foo.min.js'
        # for rel_dir='src/vendor'). Walking pattern segments lets nested
        # skipped directories be reached without the user having to pre-encode
        # the parent prefix.
        if pattern == dirname or pattern.startswith(f"{dirname}/") or f"/{dirname}/" in pattern:
            return True
    return False


def _include_reason(rel_path: str, skip_reason: str | None, args) -> str | None:
    matched = _include_path_matches(rel_path, getattr(args, "include_path", []) or [])
    if matched and matched[0]:
        return f'include_path:{matched[0]}'
    if skip_reason == 'minified_or_bundle' and getattr(args, "include_minified", False):
        return 'include_minified'
    if skip_reason and getattr(args, "include_skipped", False):
        return 'include_skipped'
    return None


def _snapshots_relative(
    source_tree: RootedSourceTree, snapshots_root: Path
) -> Path | None:
    """The snapshots directory relative to the repository root, or None outside it."""
    try:
        return snapshots_root.resolve(strict=False).relative_to(source_tree.root.resolve())
    except ValueError:
        return None


def _prune_directories(
    listing, policy: _SkipPolicy, args, snapshots_relative: Path | None
) -> list[tuple[str, str]]:
    """Stop the walk descending into directories neither inventory pass admits.

    Assigning `listing.directories` IN PLACE is what stops the walker, and the
    test order is load-bearing: `.git` first, then anything at or under the
    snapshots root, then the skip policy's own reason. Returns the (path,
    reason) of each directory the policy excluded — which the excluded-records
    pass records and enumerates, and the admitted-paths pass discards — so the
    two passes cannot drift into partitioning the tree differently.
    """
    kept: list[str] = []
    skipped: list[tuple[str, str]] = []
    for dirname in listing.directories:
        rel_dir = f"{listing.relative_dir}/{dirname}" if listing.relative_dir else dirname
        relative = Path(rel_dir)
        if dirname == ".git":
            continue
        if snapshots_relative is not None and (
            relative == snapshots_relative or relative.is_relative_to(snapshots_relative)
        ):
            continue
        dir_reason = policy.directory_reason(rel_dir, dirname)
        if dir_reason and not _should_descend_skipped_dir(rel_dir, dirname, args):
            skipped.append((rel_dir, dir_reason))
            continue
        kept.append(dirname)
    listing.directories[:] = kept
    return skipped


def _admitted_source_paths(
    source_tree: RootedSourceTree,
    args,
    snapshots_root: Path,
    *,
    included_skip_reasons: dict[str, str] | None = None,
):
    """Yield the exact path set eligible for the sealed source manifest.

    This predicate and `_collect_excluded_records` partition the same tree, so
    every admission rule here needs its exact mirror there — otherwise
    `_verify_source_inventory` raises on every run. *included_skip_reasons*,
    when given, receives the skip reason of each path admitted by an explicit
    include, so the caller need not re-read a file to classify it.
    """
    policy = _SkipPolicy(source_tree, args)
    snapshots_relative = _snapshots_relative(source_tree, snapshots_root)
    for listing in source_tree.walk():
        _prune_directories(listing, policy, args, snapshots_relative)
        for filename in listing.regular_files:
            rel_path = (
                f"{listing.relative_dir}/{filename}" if listing.relative_dir else filename
            )
            if rel_path == ".git" or rel_path.startswith(".git/"):
                continue
            if _exclude_path_match(rel_path, args):
                continue
            skip_reason = policy.file_reason(rel_path, filename)
            include_reason = _include_reason(rel_path, skip_reason, args)
            if skip_reason and not include_reason:
                continue
            if skip_reason and include_reason:
                try:
                    size = source_tree.regular_file_size(rel_path)
                except (OSError, ValueError) as exc:
                    raise SourceSnapshotRaceError(
                        f"{rel_path} changed while verifying the sealed source"
                    ) from exc
                cap = policy.included_size_cap(skip_reason)
                if cap is not None and size > cap:
                    continue
                if included_skip_reasons is not None:
                    included_skip_reasons[rel_path] = skip_reason
            yield rel_path


def _verify_source_inventory(
    source_tree: RootedSourceTree,
    args,
    snapshots_root: Path,
    expected: dict[str, tuple[str, int, bool]],
    expected_excluded: list[dict[str, object]],
) -> None:
    verified: dict[str, tuple[str, int, bool]] = {}
    verified_bytes = 0
    for rel_path in _admitted_source_paths(source_tree, args, snapshots_root):
        captured = source_tree.capture(rel_path, retain_spool=False)
        verified[rel_path] = (captured.sha256, captured.size, captured.executable)
        verified_bytes += captured.size
        if len(verified) % _SCAN_PROGRESS_FILES == 0:
            print(f"Verified {len(verified):,} source files ({verified_bytes:,} bytes)", file=sys.stderr, flush=True)
    source_tree.verify_root_identity()
    if verified != expected:
        added = sorted(set(verified) - set(expected))
        removed = sorted(set(expected) - set(verified))
        changed = sorted(
            path for path in set(expected) & set(verified) if expected[path] != verified[path]
        )
        raise SourceSnapshotRaceError(
            "source inventory changed after capture "
            f"(added={added}, removed={removed}, changed={changed})"
        )
    verified_excluded = _collect_excluded_records(source_tree, args, snapshots_root)
    if verified_excluded != expected_excluded:
        raise SourceSnapshotRaceError(
            "excluded source inventory changed after capture; retry code-ingest"
        )


def _source_hints(rel_path: str) -> dict[str, str]:
    lower = rel_path.lower()
    hints: dict[str, str] = {}
    if lower.endswith(('.min.js', '.min.css')):
        stem = rel_path.rsplit('.min.', 1)
        if len(stem) == 2:
            hints['source_equivalent_candidate'] = f"{stem[0]}.{stem[1]}"
        hints['source_map_candidate'] = f"{rel_path}.map"
    elif lower.endswith(('.bundle.js', '.bundle.css')):
        stem = rel_path.rsplit('.bundle.', 1)
        if len(stem) == 2:
            hints['source_equivalent_candidate'] = f"{stem[0]}.{stem[1]}"
        hints['source_map_candidate'] = f"{rel_path}.map"
    elif _HASHED_CHUNK_RE.search(lower):
        hints['source_map_candidate'] = f"{rel_path}.map"
    elif lower.endswith('.map'):
        hints['mapped_artifact_candidate'] = rel_path[:-4]
    return hints


def _captured_skipped_record(
    rel_path: str,
    reason: str,
    captured,
) -> dict[str, object]:
    record: dict[str, object] = {
        "path": rel_path,
        "kind": "file",
        "reason": reason,
        "size": captured.size,
        "sha256": captured.sha256,
        "language": _captured_language(Path(rel_path).name, captured) or "",
    }
    record.update(_source_hints(rel_path))
    return record


def _enumerate_rooted_skipped_dir(
    source_tree: RootedSourceTree,
    rel_dir: str,
    reason: str,
) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for listing in source_tree.walk(rel_dir):
        for child_dirname in listing.directories:
            records.append(
                {
                    "path": f"{listing.relative_dir}/{child_dirname}",
                    "kind": "directory",
                    "reason": reason,
                }
            )
        for filename in listing.regular_files:
            rel_path = f"{listing.relative_dir}/{filename}"
            captured = source_tree.capture(rel_path, retain_spool=False)
            records.append(_captured_skipped_record(rel_path, reason, captured))
        for name in listing.other_entries:
            rel_path = f"{listing.relative_dir}/{name}"
            records.append(
                {
                    "path": rel_path,
                    "kind": source_tree.entry_kind(rel_path),
                    "reason": reason,
                }
            )
    return records


def _collect_excluded_records(
    source_tree: RootedSourceTree,
    args,
    snapshots_root: Path,
) -> list[dict[str, object]]:
    """Capture every excluded file/special entry for the sealed audit boundary.

    The exclusion predicate here is the exact complement of
    `_admitted_source_paths`; the two are verified against each other on every
    run by `_verify_source_inventory`.
    """
    policy = _SkipPolicy(source_tree, args)
    records: list[dict[str, object]] = []
    snapshots_relative = _snapshots_relative(source_tree, snapshots_root)
    for listing in source_tree.walk():
        for rel_dir, dir_reason in _prune_directories(
            listing, policy, args, snapshots_relative
        ):
            records.append(
                {"path": rel_dir, "kind": "directory", "reason": dir_reason}
            )
            records.extend(
                _enumerate_rooted_skipped_dir(source_tree, rel_dir, dir_reason)
            )

        for name in listing.other_entries:
            rel_path = (
                f"{listing.relative_dir}/{name}"
                if listing.relative_dir
                else name
            )
            records.append(
                {
                    "path": rel_path,
                    "kind": source_tree.entry_kind(rel_path),
                    "reason": "unsupported_entry_type",
                }
            )

        for filename in listing.regular_files:
            rel_path = (
                f"{listing.relative_dir}/{filename}"
                if listing.relative_dir
                else filename
            )
            if rel_path == ".git" or rel_path.startswith(".git/"):
                continue
            exclude_pattern = _exclude_path_match(rel_path, args)
            if exclude_pattern:
                captured = source_tree.capture(rel_path, retain_spool=False)
                records.append(_captured_skipped_record(rel_path, f"exclude_path:{exclude_pattern}", captured))
                continue
            skip_reason = policy.file_reason(rel_path, filename)
            include_reason = _include_reason(rel_path, skip_reason, args)
            if not skip_reason:
                continue
            captured = source_tree.capture(rel_path, retain_spool=False)
            if not include_reason:
                records.append(
                    _captured_skipped_record(rel_path, skip_reason, captured)
                )
                continue
            max_bytes = policy.included_size_cap(skip_reason)
            if max_bytes is not None and captured.size > max_bytes:
                records.append(
                    _captured_skipped_record(
                        rel_path,
                        f"{skip_reason}{_SIZE_CAPPED_INCLUDE_MARKER}{include_reason} but "
                        f"size {captured.size} exceeds max {max_bytes}",
                        captured,
                    )
                )
    return sorted(
        records,
        key=lambda record: (
            str(record["path"]),
            str(record["kind"]),
            str(record["reason"]),
        ),
    )


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write while publishing exclusion manifest")
        view = view[written:]


def _write_skipped_manifest(
    args,
    *,
    cfg,
    repo_id: int,
    repo_key: str,
    repo_name: str,
    repo_path: str,
    repo_generation: int,
    source_manifest_digest: str,
    snapshot_digest: str,
    snapshot_manifest_path: str,
    records: list[dict[str, object]],
) -> str | None:
    if not records:
        return None
    configured_root = getattr(args, "skipped_manifest", None)
    if configured_root:
        root = Path(configured_root).expanduser()
    else:
        eng_dir = Path(getattr(cfg, "engagement_dir", "") or repo_path)
        root = eng_dir / "tools" / "analysis-state" / "skipped-artifacts"
    path = (
        root
        / str(repo_id)
        / str(repo_generation)
        / f"{source_manifest_digest}-{snapshot_digest}.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "code-exclusion-manifest/v1",
        "repo_id": repo_id,
        "repo_key": repo_key,
        "repo_name": repo_name,
        "source_origin_path": repo_path,
        "repo_generation": repo_generation,
        "source_manifest_digest": source_manifest_digest,
        "snapshot_digest": snapshot_digest,
        "snapshot_manifest_path": snapshot_manifest_path,
        "policy": {
            "preset": str(getattr(args, "policy_preset", "application")),
            "default_skip_generated_output": (
                str(getattr(args, "policy_preset", "application")) != "package"
            ),
            "include_minified": bool(getattr(args, "include_minified", False)),
            "include_skipped": bool(getattr(args, "include_skipped", False)),
            "include_path": list(getattr(args, "include_path", []) or []),
            "exclude_path": list(getattr(args, "exclude_path", []) or []),
            "max_included_skipped_bytes": _max_included_skipped_bytes(args),
        },
        "excluded_entries": records,
    }
    content = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    temp_fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        _write_all(temp_fd, content)
        os.fsync(temp_fd)
    finally:
        os.close(temp_fd)
    os.chmod(temp_path, 0o444, follow_symlinks=False)
    try:
        os.link(temp_path, path, follow_symlinks=False)
    except FileExistsError:
        existing = (
            capture_regular_file(path, retain_spool=False)
            if path.is_file() and not path.is_symlink()
            else None
        )
        if (
            existing is None
            or existing.size != len(content)
            or existing.sha256 != hashlib.sha256(content).hexdigest()
        ):
            raise ValueError(f"conflicting generation-scoped exclusion manifest: {path}")
    finally:
        temp_path.unlink(missing_ok=True)
    return str(path)




def _captured_language(filename: str, captured) -> str | None:
    """Decode the longer head only for a suffix whose opening text decides it."""
    decided = Path(filename).suffix.lower() in HEADER_DECIDED_EXTENSIONS
    return detect_language(filename, captured.head if decided else captured.header)


def _repo_key_for_path(repo_name: str, repo_path: str) -> str:
    normalized_name = re.sub(r"[^a-z0-9._-]+", "-", repo_name.lower()).strip("._-")
    normalized_name = normalized_name[:242].rstrip("._-") or "repo"
    canonical_path = os.path.realpath(repo_path)
    path_hash = hashlib.sha256(canonical_path.encode('utf-8')).hexdigest()[:12]
    return validate_repo_key(f"{normalized_name}-{path_hash}")






def _git_warn(message: str) -> None:
    print(f"Warning: {message}", file=sys.stderr)


def _run_git(repo_path: str, git_path: str, arguments: list[str], **kwargs):
    """Every Git call over the ingested repository; see trusted_exec.TargetGit."""
    return run_target_git(git_path, repo_path, arguments, **kwargs)


_GIT_STATUS_ARGUMENTS = [
    "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=dirty",
    "--", ".",
]


def _populated_submodules(repo_path: str, stage_listing: str) -> list[str]:
    """Worktrees of the checked-out gitlinks in a `git ls-files --stage -z` listing."""
    root = Path(repo_path).resolve()
    worktrees: list[str] = []
    for entry in stage_listing.split("\0"):
        stage, _, rel_path = entry.partition("\t")
        if stage.split(" ", 1)[0] != "160000":
            continue
        parts = PurePosixPath(rel_path).parts
        if (
            not rel_path
            or rel_path.startswith("/")
            or any(part in {".", "..", ".git"} for part in parts)
        ):
            raise ValueError(f"index names an unsafe submodule path: {rel_path!r}")
        candidate = root.joinpath(*parts)
        if candidate.is_symlink() or not candidate.resolve().is_relative_to(root):
            raise ValueError(f"submodule path leaves the worktree: {rel_path!r}")
        if git_layout(candidate) is not None:
            worktrees.append(str(candidate))
    return worktrees


def _git_worktree_dirty(
    repo_path: str, git_path: str, status_timeout: float, source_root: str,
) -> bool:
    """Whether the worktree, or any checked-out submodule's, differs from HEAD.

    Git's own submodule check runs a child `git status` under the submodule's
    configuration, so status stops at the gitlink commit
    (`--ignore-submodules=dirty`) and each checked-out submodule is inspected
    here through the same isolated invocation.
    """
    options = {
        "capture_output": True, "text": True, "errors": "surrogateescape",
        "timeout": status_timeout, "source_root": source_root,
    }
    status_result = _run_git(repo_path, git_path, _GIT_STATUS_ARGUMENTS, **options)
    if status_result.returncode != 0:
        detail = status_result.stderr.strip()
        raise ValueError(f"cannot inspect repository worktree status: {detail or repo_path}")
    if status_result.stdout:
        return True
    listing = _run_git(repo_path, git_path, ["ls-files", "--stage", "-z"], **options)
    if listing.returncode != 0:
        detail = listing.stderr.strip()
        raise ValueError(f"cannot list repository submodules: {detail or repo_path}")
    return any(
        _git_worktree_dirty(submodule, git_path, status_timeout, source_root)
        for submodule in _populated_submodules(repo_path, listing.stdout)
    )


def _git_provenance(
    repo_path: str, git_path: str,
    status_timeout: float = _GIT_STATUS_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Validate a worktree and return its HEAD, branch, and dirty bit."""
    common = {"capture_output": True, "text": True, "timeout": 30}
    inside = _run_git(repo_path, git_path, ["rev-parse", "--is-inside-work-tree"], **common)
    if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
        detail = inside.stderr.strip()
        raise ValueError(f"repository marker is not a usable Git worktree: {detail or repo_path}")

    head = _run_git(repo_path, git_path, ["rev-parse", "--verify", "HEAD^{commit}"], **common)
    if head.returncode != 0 or not head.stdout.strip():
        detail = head.stderr.strip()
        raise ValueError(f"cannot resolve repository HEAD: {detail or repo_path}")

    branch_result = _run_git(
        repo_path,
        git_path,
        ["symbolic-ref", "--quiet", "--short", "HEAD"],
        **common,
    )
    branch = branch_result.stdout.strip() if branch_result.returncode == 0 else ""
    try:
        dirty = _git_worktree_dirty(repo_path, git_path, status_timeout, repo_path)
    except subprocess.TimeoutExpired as exc:
        raise ValueError(
            f"Git worktree status timed out after {status_timeout:g}s; "
            "increase --git-status-timeout for this repository"
        ) from exc
    return {
        "head": head.stdout.strip(),
        "branch": branch,
        "dirty": dirty,
    }


def _verify_git_provenance(
    repo_path: str,
    git_path: str,
    expected: dict[str, object],
    status_timeout: float = _GIT_STATUS_TIMEOUT_SECONDS,
) -> None:
    """Reject a source snapshot whose Git provenance changed during sealing."""
    current = _git_provenance(repo_path, git_path, status_timeout)
    if current != expected:
        changed = sorted(key for key in expected if current.get(key) != expected.get(key))
        raise SourceSnapshotRaceError(
            f"Git provenance changed while sealing source (changed={changed})"
        )


def _prepare_git_source(
    repo_path: str, status_timeout: float = _GIT_STATUS_TIMEOUT_SECONDS,
) -> tuple[str, dict[str, object]]:
    marker = Path(repo_path) / ".git"
    try:
        marker_stat = marker.lstat()
    except OSError as exc:
        raise ValueError(f"repository has no .git marker: {repo_path}") from exc
    if stat.S_ISLNK(marker_stat.st_mode) or not (
        stat.S_ISDIR(marker_stat.st_mode) or stat.S_ISREG(marker_stat.st_mode)
    ):
        raise ValueError(f"repository .git marker is not a directory or gitfile: {marker}")
    git_path = _resolve_trusted_tool("git", source_root=repo_path)
    if not git_path:
        raise ValueError("trusted Git executable not found on absolute non-repository PATH entries")
    return git_path, _git_provenance(repo_path, git_path, status_timeout)


def _prepare_source(
    repo_path: str, status_timeout: float = _GIT_STATUS_TIMEOUT_SECONDS,
) -> tuple[str | None, str, dict[str, object]]:
    marker = Path(repo_path) / ".git"
    if not marker.exists() and not marker.is_symlink():
        return None, "directory", {"head": "", "branch": "", "dirty": None}
    git_path, provenance = _prepare_git_source(repo_path, status_timeout)
    return git_path, "git", provenance


def _git_commit_count(repo_path: str) -> int | None:
    """Return the total commit count for *repo_path*, or None if unavailable."""
    try:
        git_path = _resolve_trusted_tool("git", source_root=repo_path)
        if not git_path:
            _git_warn("trusted Git executable disappeared before history scan")
            return None
        result = _run_git(
            repo_path,
            git_path,
            ['rev-list', '--count', '--all'],
            capture_output=True,
            text=True,
            timeout=_GIT_REV_LIST_TIMEOUT_SECONDS,
        )
        if result.returncode != 0:
            detail = result.stderr.strip()
            suffix = f": {detail}" if detail else ""
            _git_warn(f"could not count commits for {repo_path}{suffix}")
            return None
        return int(result.stdout.strip())
    except subprocess.TimeoutExpired:
        _git_warn(
            f"timed out counting commits for {repo_path} after {_GIT_REV_LIST_TIMEOUT_SECONDS}s; "
            "using default git history scan scope"
        )
    except (OSError, ValueError) as exc:
        _git_warn(f"could not count commits for {repo_path}: {exc}")
    return None


def _git_security_history_args(commit_count: int | None) -> list[str]:
    """Return the git log scope for security-history scanning."""
    if commit_count is not None and commit_count > _GIT_LARGE_HISTORY_COMMIT_THRESHOLD:
        return [f'--since={_GIT_SECURITY_LOOKBACK}']
    return ['--all']


def _analyzed_churn(
    churn_scores: dict[str, int], files: list[dict[str, object]]
) -> tuple[dict[str, int], int]:
    """Churn restricted to the files this generation analyzes, plus what that dropped.

    `git log` reports every path in the window, so raw churn names build
    artifacts, vendored bundles, and files deleted before HEAD — none of which
    this ingest admitted. The count of what was set aside is returned with it so
    the caller can say so instead of silently presenting a shorter list.
    """
    analyzed_paths = {str(record["file_path"]) for record in files}
    analyzed = {
        path: score for path, score in churn_scores.items() if path in analyzed_paths
    }
    return analyzed, len(churn_scores) - len(analyzed)


def _streamed_git_log(
    repo_path: str,
    arguments: list[str],
    *,
    scan_label: str,
    incomplete_note: str,
    consume: Callable[[str], None],
) -> None:
    """Run one bounded `git log` over the ingested repository, line by line.

    Both history scans share this scaffold: spooled stdout/stderr so an enormous
    log never lands in memory, the trusted-binary resolution, the bounded
    timeout, the non-zero-status report that reads git's own stderr, and the
    stripped-line walk. The accumulator stays with the caller, so a scan that
    warns leaves whatever it had already gathered in place.
    """
    try:
        with tempfile.TemporaryFile(mode='w+t', encoding='utf-8') as stdout, tempfile.TemporaryFile(
            mode='w+t', encoding='utf-8'
        ) as stderr:
            git_path = _resolve_trusted_tool("git", source_root=repo_path)
            if not git_path:
                _git_warn(f"trusted Git executable disappeared before {scan_label} scan")
                return
            result = _run_git(
                repo_path,
                git_path,
                arguments,
                stdout=stdout,
                stderr=stderr,
                text=True,
                timeout=_GIT_LOG_TIMEOUT_SECONDS,
            )
            if result.returncode != 0:
                stderr.seek(0)
                detail = stderr.read().strip()
                suffix = f": {detail}" if detail else ""
                _git_warn(f"git {scan_label} scan failed for {repo_path}{suffix}")
                return

            stdout.seek(0)
            for line in stdout:
                consume(line.strip())
    except subprocess.TimeoutExpired:
        _git_warn(
            f"git {scan_label} scan timed out for {repo_path} after "
            f"{_GIT_LOG_TIMEOUT_SECONDS}s; {incomplete_note}"
        )
    except (OSError, ValueError) as exc:
        _git_warn(f"git {scan_label} scan failed for {repo_path}: {exc}")


def _git_churn_scores(repo_path: str, since: str = _GIT_CHURN_LOOKBACK) -> dict[str, int]:
    """Compute per-file churn scores from git log --numstat over a bounded time window."""
    churn: dict[str, int] = {}

    def _tally(line: str) -> None:
        if not line:
            return
        parts = line.split('\t')
        if len(parts) == 3:
            added, deleted, filepath = parts
            try:
                total = int(added) + int(deleted)
            except ValueError:
                # Binary files show '-' for added/deleted
                return
            churn[filepath] = churn.get(filepath, 0) + total

    _streamed_git_log(
        repo_path,
        ['log', '--numstat', f'--since={since}', '--format=%H'],
        scan_label="churn",
        incomplete_note="git churn data will be incomplete",
        consume=_tally,
    )
    return churn


def _git_security_files(repo_path: str, history_args: list[str] | None = None) -> set[str]:
    """Identify files with past security-related commits."""
    sec_files: set[str] = set()
    history_args = history_args or ['--all']

    def _collect(line: str) -> None:
        if line and not line.startswith('commit:'):
            sec_files.add(line)

    _streamed_git_log(
        repo_path,
        [
            'log',
            *history_args,
            # Commit messages capitalize freely: "Security fix", "cve-2026-1".
            '--regexp-ignore-case',
            f'--grep={SECURITY_HISTORY_GIT_GREP}',
            '--format=commit:%H',
            '--name-only',
        ],
        scan_label="security-history",
        incomplete_note="security-history annotations will be incomplete",
        consume=_collect,
    )
    return sec_files


def run(args) -> None:
    if getattr(args, "as_json", False) and not getattr(args, "dry_run", False):
        print(
            "ERROR: --json prints the refresh preview and requires --dry-run",
            file=sys.stderr,
        )
        sys.exit(2)
    default_language = _validated_default_language(
        getattr(args, "default_language_for_unknown", None)
    )
    args.default_language_for_unknown = default_language
    repo_path = os.path.realpath(os.path.abspath(args.repo_path))
    if not os.path.isdir(repo_path):
        message = f"Repository path not found: {repo_path}"
        # A bare word with no separator is almost always a verb the operator
        # expected this command to take. Naming the real route costs one
        # sentence; accepting a literal `list` would shadow a directory that is
        # genuinely named `list`.
        raw = str(args.repo_path)
        if not any(separator in raw for separator in ("/", os.sep)):
            message += (
                f". `code-ingest` takes a repository path, not a subcommand: run "
                f"`{CODE_REPO_LISTING_ROUTE}` to list the repositories already "
                "ingested"
            )
        print(message, file=sys.stderr)
        sys.exit(1)

    _expand_directory_include_patterns(repo_path, args)
    repo_name = args.name or os.path.basename(repo_path)
    try:
        repo_key = (
            validate_repo_key(args.repo_key)
            if args.repo_key is not None
            else _repo_key_for_path(repo_name, repo_path)
        )
    except ValueError as exc:
        print(f"Cannot ingest repository: {exc}", file=sys.stderr)
        sys.exit(1)
    try:
        status_timeout = getattr(args, "git_status_timeout", _GIT_STATUS_TIMEOUT_SECONDS)
        git_path, source_kind, git_provenance = _prepare_source(repo_path, status_timeout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Cannot ingest repository: {exc}", file=sys.stderr)
        sys.exit(1)

    # A present Git marker is validated before configuration lookup or artifact
    # creation. Marker-free directories intentionally use directory provenance.
    cfg = load_config(args.engagement_dir)
    engagement_value = getattr(cfg, "engagement_dir", "") or ""
    if not getattr(args, "dry_run", False) and not engagement_value:
        print("Cannot determine engagement directory for sealed source snapshot", file=sys.stderr)
        sys.exit(1)
    engagement_dir = Path(engagement_value) if engagement_value else Path(repo_path)
    snapshots_root = engagement_dir / "tools" / "analysis-state" / "code-snapshots"
    if source_kind == "git" and (
        args.repo_key is None or getattr(args, "new_repo", False)
    ):
        assert git_path is not None
        _refuse_a_second_checkout(
            cfg, args, repo_path=repo_path, git_path=git_path, repo_key=repo_key,
        )
    elif source_kind != "git" and getattr(args, "new_repo", False):
        print(
            "NOTE code-ingest: --new-repo has no effect on a source without Git history: "
            "ingest compares only Git checkouts with the engagement's repositories, and "
            "this one's repository is the one its repo key names",
            file=sys.stderr,
        )

    # Collect Git-derived ranking metadata through the same trusted executable
    # boundary used for provenance.
    churn_scores: dict[str, int] = {}
    security_files: set[str] = set()
    if source_kind == "git":
        print("Scanning git history for churn and security commits...", file=sys.stderr)
        commit_count = _git_commit_count(repo_path)
        security_history_args = _git_security_history_args(commit_count)
        if commit_count is not None and commit_count > _GIT_LARGE_HISTORY_COMMIT_THRESHOLD:
            print(
                f"  git history: {commit_count:,} commits detected; "
                f"limiting security scan to current branch over the last {_GIT_SECURITY_LOOKBACK}",
                file=sys.stderr,
            )
        churn_scores = _git_churn_scores(repo_path)
        security_files = _git_security_files(repo_path, security_history_args)

    files: list[dict[str, object]] = []
    total_loc = 0
    skipped = 0
    skipped_records: list[dict[str, object]] = []
    included_skipped = 0
    include_patterns = list(getattr(args, "include_path", []) or [])
    matched_include_patterns: set[str] = set()
    source_bindings: dict[str, tuple[str, int, bool]] = {}
    admitted_build_files: dict[str, bytes] = {}
    builder = None if getattr(args, "dry_run", False) else SnapshotBuilder(snapshots_root, repo_key)
    captured_bytes = 0
    print(
        "code-ingest: dry-run reads and hashes the full source inventory before comparison."
        if getattr(args, "dry_run", False)
        else "Capturing source inventory...",
        file=sys.stderr, flush=True,
    )
    try:
        repo_root = Path(repo_path)
        with RootedSourceTree(repo_root) as source_tree:
            skipped_records = _collect_excluded_records(source_tree, args, snapshots_root)
            included_skip_reasons: dict[str, str] = {}
            for rel_path in _admitted_source_paths(
                source_tree, args, snapshots_root,
                included_skip_reasons=included_skip_reasons,
            ):
                try:
                    captured = source_tree.capture(
                        rel_path,
                        retain_spool=builder is not None or _is_build_reference_file(rel_path),
                    )
                except (OSError, ValueError, SourceSnapshotRaceError) as exc:
                    raise SourceSnapshotRaceError(
                        f"{rel_path} changed while being sealed; retry code-ingest"
                    ) from exc
                try:
                    filename = Path(rel_path).name
                    matched_include_patterns.update(
                        _include_path_matches(rel_path, include_patterns)
                    )
                    if rel_path in included_skip_reasons:
                        included_skipped += 1

                    lang = _captured_language(filename, captured)
                    if lang is None and getattr(args, "default_language_for_unknown", None):
                        lang = args.default_language_for_unknown
                    total_loc += captured.loc
                    file_record = {
                        "file_path": rel_path,
                        "language": lang or "",
                        "loc": captured.loc,
                        "file_hash": captured.sha256,
                        "header_snippet": captured.header,
                        "git_churn_score": churn_scores.get(rel_path, 0),
                        "has_past_cve_fix": rel_path in security_files,
                    }
                    files.append(file_record)
                    captured_bytes += captured.size
                    if len(files) % _SCAN_PROGRESS_FILES == 0:
                        print(f"Captured {len(files):,} source files ({captured_bytes:,} bytes)", file=sys.stderr, flush=True)
                    if _is_build_reference_file(rel_path) and captured.size <= _BUILD_REFERENCE_SCAN_BYTES:
                        admitted_build_files[rel_path] = captured.read_bounded(_BUILD_REFERENCE_SCAN_BYTES)
                    source_bindings[rel_path] = (
                        captured.sha256,
                        captured.size,
                        captured.executable,
                    )
                    if builder is not None:
                        builder.add(rel_path, captured, language=lang or "")
                finally:
                    captured.close()

            _verify_source_inventory(
                source_tree,
                args,
                snapshots_root,
                source_bindings,
                skipped_records,
            )
            if source_kind == "git":
                assert git_path is not None
                _verify_git_provenance(repo_path, git_path, git_provenance, status_timeout)
    except (OSError, ValueError, SourceSnapshotRaceError) as exc:
        if builder is not None:
            builder.abort()
        print(f"Cannot seal source snapshot: {exc}", file=sys.stderr)
        sys.exit(1)
    except Exception:
        if builder is not None:
            builder.abort()
        raise

    skipped = sum(record.get("kind") != "directory" for record in skipped_records)
    skip_census = _skip_reason_census(skipped_records)
    # Churn comes from `git log` over the WHOLE history, so it names paths this
    # ingest never admitted — skipped build artifacts and vendored bundles, and
    # files deleted before HEAD. Ranking those alongside analyzed source told
    # the operator a minified stylesheet and two lockfiles were where the change
    # was concentrated, one screen after listing them as skipped. Restrict every
    # ranking to files this generation actually analyzes, and say how much was
    # set aside rather than quietly shrinking the list. Per-file
    # `git_churn_score` is unaffected: those records only exist for admitted
    # files already.
    analyzed_churn_scores, unanalyzed_churn_paths = _analyzed_churn(churn_scores, files)
    # Language support controls structural indexing, not whether sealed source
    # remains reviewable through direct source analysis.
    analyzable_files = len(files)
    if not files:
        print(
            "No analyzable files found; committing a complete empty manifest.",
            file=sys.stderr,
        )

    _warn_on_collapsed_admission(skip_census, len(files))
    _warn_on_vendor_named_admission([str(record["file_path"]) for record in files], args)
    for warning in _excluded_build_reference_warnings(
        admitted_build_files, skipped_records,
        {str(record["file_path"]) for record in files},
    ):
        print(f"WARN code-ingest: {warning}", file=sys.stderr)
    # A --dry-run must produce the same warnings as a real run, or the warning
    # is untestable by the operator before the generation is committed.
    _warn_size_capped_includes(skipped_records, args)
    if _report_unmatched_include_patterns(
        matched_include_patterns,
        _size_capped_include_patterns(skipped_records),
        args,
    ):
        if builder is not None:
            builder.abort()
        sys.exit(1)

    if getattr(args, "dry_run", False):
        _print_skip_census(skip_census, len(files), sys.stderr)
        with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
            preview = client.post(
                "code/repos/refresh/preview", {"repo_key": repo_key, "files": files}
            )
        if getattr(args, "as_json", False):
            print(json.dumps(preview, indent=2, ensure_ascii=False))
            return
        _print_refresh_preview(preview, repo_name=repo_name, repo_key=repo_key)
        return

    assert builder is not None
    snapshot = builder.finish(
        repo_key=repo_key,
        repo_name=repo_name,
        source_origin_path=str(Path(repo_path).resolve()),
        git=git_provenance,
        excluded_entries=skipped_records,
    )
    if source_kind == "git":
        assert git_path is not None
        try:
            _verify_git_provenance(repo_path, git_path, git_provenance, status_timeout)
        except (OSError, ValueError, subprocess.SubprocessError, SourceSnapshotRaceError) as exc:
            print(f"Cannot publish source snapshot: {exc}", file=sys.stderr)
            sys.exit(1)

    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        # Stage a complete generation. The backend only promotes it after every
        # batch arrives, so a crash or transport failure cannot expose a
        # half-refreshed source tree.
        repo_payload = {
            'repo_key': repo_key,
            'name': repo_name,
            'language': args.language or '',
            'repo_path': str(snapshot.source_path),
            'source_origin_path': str(Path(repo_path).resolve()),
            'source_kind': source_kind,
            'snapshot_manifest_path': str(snapshot.manifest_path),
            'snapshot_digest': snapshot.snapshot_digest,
            'source_manifest_version': 'v1',
            'source_snapshot_quality': 'verified',
            'worktree_dirty': git_provenance['dirty'],
            'total_files': len(files) + skipped,
            'analyzable_files': analyzable_files,
            'total_loc': total_loc,
            'commit_hash': str(git_provenance['head']),
            'branch': str(git_provenance['branch']),
            'git_churn': (
                {
                    'churn_scores': dict(
                        sorted(analyzed_churn_scores.items(), key=lambda x: -x[1])[:30]
                    )
                }
                if analyzed_churn_scores
                else {}
            ),
        }
        # Omitted means "keep the role this repository already declared", so a
        # routine re-ingest of framework source cannot silently re-arm coverage.
        if getattr(args, 'role', None) is not None:
            repo_payload['repo_role'] = args.role
        refresh = client.post('code/repos/refresh/start', repo_payload)
        repo_id, refresh_token = _require_refresh_start_receipt(refresh)

        batch_size = 200
        created_count = 0
        for i in range(0, len(files), batch_size):
            batch = files[i:i + batch_size]
            files_payload = {
                'refresh_token': refresh_token,
                'files': batch,
            }
            # Staging a batch writes one row per file with its header snippet,
            # so a full batch cannot be held to the default response budget any
            # more than the commit below can.
            stage_timeout = _REFRESH_STAGE_SECONDS_PER_FILE * len(batch)
            resp = client.post(
                f'code/repos/{repo_id}/refresh/files',
                files_payload,
                **(
                    {"read_timeout": stage_timeout}
                    if stage_timeout > DEFAULT_READ_TIMEOUT_SECONDS
                    else {}
                ),
            )
            require_write_result(
                resp,
                operation="stage code repository files",
                expected={"staged": len(batch)},
                nonnegative_counts=("staged",),
            )
            created_count += resp["staged"]
        # Promotion independently hashes the source and reconciles every file.
        commit_timeout = max(
            DEFAULT_READ_TIMEOUT_SECONDS,
            _REFRESH_SECONDS_PER_FILE * (len(files) + len(skipped_records))
            + captured_bytes / _REFRESH_BYTES_PER_SECOND,
        )
        commit: object = None
        try:
            commit = client.post(
                f'code/repos/{repo_id}/refresh/commit',
                {'refresh_token': refresh_token, 'manifest_complete': True},
                **({"read_timeout": commit_timeout} if commit_timeout > DEFAULT_READ_TIMEOUT_SECONDS else {}),
            )
        except AssessError as exc:
            # A sent commit may still be promoting, and a resend of one that
            # landed finds its token already spent.
            lost = isinstance(exc, AssessTransportError) and exc.request_sent
            spent = str(exc).startswith("HTTP 409") and "refresh token is stale" in str(exc)
            if not lost and not spent:
                raise
            repo_generation, committed_digest, committed_role = _confirm_refresh_commit(
                client, repo_id, refresh_token, snapshot,
                requested_role=getattr(args, "role", None),
                wait_seconds=commit_timeout, error=exc,
            )
        else:
            repo_generation, committed_digest, committed_role = (
                _require_refresh_commit_receipt(commit, requested_repo_id=repo_id)
            )
        identical: list[dict[str, object]] | str = []
        if committed_role == "analysis":
            if commit is None:
                identical = _identical_content_repos(client, repo_id)
            else:
                reported = commit.get("identical_content_repos") if isinstance(commit, dict) else None
                identical = (
                    [other for other in reported if isinstance(other, dict)]
                    if isinstance(reported, list)
                    else "the commit receipt carried no identical_content_repos"
                )

        ctags_output = (
            engagement_dir
            / "tools"
            / "analysis-state"
            / "ctags"
            / repo_key
            / f"{repo_generation}-{committed_digest[:12]}"
        )
        try:
            lsp_ctags = _setup_ctags(
                snapshot.source_path,
                ctags_output,
                [
                    {
                        "file_path": str(item["file_path"]),
                        "source_sha256": str(item["file_hash"]),
                    }
                    for item in sorted(files, key=lambda row: str(row["file_path"]))
                ],
                repo_generation=repo_generation,
                source_manifest_digest=committed_digest,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"  ctags: error: {exc}", file=sys.stderr)
            lsp_ctags = {
                "available": False,
                "tags_path": "",
                "universal": False,
                "repo_generation": repo_generation,
                "source_manifest_digest": committed_digest,
            }
        published_lsp = client.post(
            f"code/repos/{repo_id}/lsp-config",
            {
                "repo_generation": repo_generation,
                "source_manifest_digest": committed_digest,
                "lsp_config": {"ctags": lsp_ctags},
            },
        )
        require_write_result(
            published_lsp,
            operation="publish code repository LSP config",
            expected={
                "id": repo_id,
                "active_generation": repo_generation,
                "source_manifest_digest": committed_digest,
                "lsp_config": {"ctags": lsp_ctags},
            },
            positive_ids=("id",),
        )

    try:
        skipped_manifest = _write_skipped_manifest(
            args,
            cfg=cfg,
            repo_id=repo_id,
            repo_key=repo_key,
            repo_name=repo_name,
            repo_path=repo_path,
            repo_generation=repo_generation,
            source_manifest_digest=committed_digest,
            snapshot_digest=snapshot.snapshot_digest,
            snapshot_manifest_path=str(snapshot.manifest_path),
            records=skipped_records,
        )
    except (OSError, ValueError) as exc:
        skipped_manifest = None
        print(
            "Warning: could not publish the generation-bound skipped-artifact "
            f"projection: {exc}",
            file=sys.stderr,
        )

    print("\n=== Code Ingest Summary ===")
    print(f"Repository: {repo_name} (id: {repo_id})")
    print(f"repo_id: {repo_id}")
    print(f"Sealed source: {snapshot.source_path}")
    print(f"Snapshot digest: {snapshot.snapshot_digest}")
    print(f"Source manifest digest: {committed_digest}")
    print(f"Repository generation: {repo_generation}")
    carry_owed = _print_refresh_receipt(commit, repo_generation)
    role_note = (
        "" if committed_role == "analysis"
        else " (indexed and citable; no coverage, queue or readiness obligation)"
    )
    print(f"Repository role: {committed_role}{role_note}")
    _print_skip_census(skip_census, len(files), sys.stdout)
    print(f"Analyzable files: {analyzable_files}")
    if included_skipped:
        print(f"Included skipped artifacts: {included_skipped}")
    if skipped_manifest:
        print(f"Skipped artifact manifest: {skipped_manifest}")
    print(f"Total LOC: {total_loc:,} ({captured_bytes:,} bytes captured)")
    long_line_hint = _long_line_files_hint(
        files, source_bindings, captured_bytes, snapshot.manifest_path
    )
    if long_line_hint:
        print(long_line_hint)

    if analyzed_churn_scores:
        sorted_churn = sorted(
            analyzed_churn_scores.items(), key=lambda x: x[1], reverse=True
        )[:10]
        print("\nTop 10 highest-churn analyzed files (last year):")
        for path, score in sorted_churn:
            marker = " [security-history]" if path in security_files else ""
            print(f"  {score:>6}  {path}{marker}")
        if unanalyzed_churn_paths:
            print(
                f"  ({unanalyzed_churn_paths} churning paths excluded: skipped "
                "artifacts, or files not present in this generation)"
            )
    elif churn_scores:
        print(
            f"\nNo analyzed file changed in the last year "
            f"({len(churn_scores)} churning paths are all skipped artifacts or "
            "absent from this generation)."
        )

    if security_files:
        print(f"\nFiles with security-related commit history: {len(security_files)}")

    print("\nNext:")
    print(
        f"  vigil assess code-index build --repo-id {repo_id} "
        f"{shlex.quote(str(snapshot.source_path))}"
    )
    print(f"  vigil assess code-index sync --repo-id {repo_id}")
    if carry_owed and committed_role == "analysis":
        print(f"  vigil assess code-carry --repo-id {repo_id} --dry-run")
    if committed_role == "analysis":
        for line in _classify_map_next_steps(cfg):
            print(f"  {line}")

    if not lsp_ctags.get('available'):
        print("\nSymbol index: ctags not available", file=sys.stderr)
    _warn_identical_content(
        identical, repo_id=repo_id, repo_key=repo_key, repo_path=repo_path, admitted=len(files)
    )


# Paths each refresh set names in the human dry-run before saying how many more.
_PREVIEW_SAMPLE_PATHS = 5
# The refresh sets in the order every refresh summary prints them: (label,
# preview key, commit-receipt key, meaning).
_REFRESH_SETS = (
    ("unchanged", "unchanged", "unchanged", "identical bytes"),
    ("changed", "changed", "changed", "bytes differ: review reopens"),
    ("metadata-only", "metadata_only", "metadata_only",
     "identical bytes; churn/CVE-history ranking moved (no review reopens)"),
    ("renamed", "renamed", "renamed", "identical bytes at a new path"),
    ("new", "added", "inserted", "admitted for the first time"),
    ("retired", "removed", "retired", "no longer admitted"),
)


def _preview_path(entry: object) -> str:
    if isinstance(entry, dict):
        return f"{entry.get('from', '?')} -> {entry.get('to', '?')}"
    return str(entry)


def _print_refresh_preview(preview: object, *, repo_name: str, repo_key: str) -> None:
    """The dry run's refresh sets, each counted in full with sample paths.

    `--json` prints every path; open analysis leases are warned about because
    a commit that advances the generation is refused while any is processing.
    """
    sets = preview if isinstance(preview, dict) else {}
    print(f"\n=== Refresh preview: {repo_name} (repo_key {repo_key}) ===")
    for label, key, _receipt_key, meaning in _REFRESH_SETS:
        entries = sets.get(key) if isinstance(sets.get(key), list) else []
        print(f"  {label:<14} {len(entries):>7,}  {meaning}")
        if key == "unchanged":
            if entries:
                print("      (counted only; every path: re-run with --dry-run --json)")
            continue
        for entry in entries[:_PREVIEW_SAMPLE_PATHS]:
            print(f"      {_preview_path(entry)}")
        omitted = len(entries) - _PREVIEW_SAMPLE_PATHS
        if omitted > 0:
            print(f"      ... {omitted:,} more not shown: re-run with --dry-run --json")
    leases = sets.get("open_leases") if isinstance(sets.get("open_leases"), dict) else {}
    total = int(leases.get("total") or 0)
    if total:
        holders = "; ".join(
            f"queue item {row.get('queue_item_id', '?')} ({row.get('file_path', '?')}) held by "
            f"{row.get('agent_name', '?')}"
            for row in leases.get("rows") or [] if isinstance(row, dict)
        )
        omitted = int(leases.get("rows_omitted") or 0)
        more = f"; {omitted:,} more" if omitted else ""
        print(
            f"WARN code-ingest: {total:,} processing analysis lease(s) on this repository: "
            f"{holders}{more}. A refresh that changes the source is refused until each ends "
            f"or is recovered; list them with `{leases.get('full_list', '')}`",
            file=sys.stderr,
        )


def _print_refresh_receipt(commit: object, repo_generation: int) -> bool:
    """Print the Refresh block from the commit receipt; True when code-carry has work.

    A first ingest has nothing to compare and prints none. `carry_candidates`
    counts the replaced generation's terminal attempts, so code-carry has work
    only when it is positive. A commit whose response was lost carries no
    counts, so the block says so and the carry step is still named.
    """
    if repo_generation <= 1:
        return False
    if not isinstance(commit, dict):
        print(
            "Refresh: counts unavailable (the commit response was lost); "
            "`vigil assess code-carry --repo-id <id> --dry-run` counts every set"
        )
        return True
    if commit.get("generation_changed") is False:
        print(f"Refresh: source unchanged; generation {repo_generation} kept")
        return False
    print(f"\nRefresh (generation {repo_generation - 1} -> {repo_generation}):")
    for label, _key, receipt_key, meaning in _REFRESH_SETS:
        value = commit.get(receipt_key)
        count = f"{value:,}" if isinstance(value, int) and not isinstance(value, bool) else "?"
        print(f"  {label:<14} {count:>7}  {meaning}")
    candidates = commit.get("carry_candidates")
    known = isinstance(candidates, int) and not isinstance(candidates, bool)
    print(
        f"  {'carry candidates':<16} {f'{candidates:,}' if known else '?':>5}  terminal "
        f"attempts of generation {repo_generation - 1} that `code-carry` judges"
    )
    print()
    return not known or candidates > 0


def _git_root_commits(repo_path: str, git_path: str, revision: str = "HEAD") -> set[str]:
    """The parentless commits *revision* descends from in this checkout's history.

    Read through the trusted Git path (no repository config, no network); an
    unknown revision has none.
    """
    result = _run_git(
        repo_path, git_path, ["rev-list", "--max-parents=0", revision, "--"],
        capture_output=True, text=True, timeout=_GIT_REV_LIST_TIMEOUT_SECONDS,
    )
    if result.returncode != 0:
        return set()
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


_COMMIT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def _refuse_a_second_checkout(
    cfg, args, *, repo_path: str, git_path: str, repo_key: str,
) -> None:
    """Refuse a derived new repo key for a checkout of an analysis repository's history.

    The repo key is derived from the checkout path, so moving or re-cloning the
    source would silently start a second repository that owes the whole review
    again. An analysis repository whose recorded commit resolves in this
    checkout to a shared root commit is the same project: name `--repo-key` to
    refresh it, or `--new-repo` to separate deliberately. `--new-repo` is in
    turn refused when the key already names a repository (that is a refresh).
    A `--role reference` ingest is exempt: a reference baseline of the same
    project is a deliberate second repository that owes no review.

    The comparison fails open: when an analysis repository's recorded commit
    does not resolve in this checkout (a shallow clone, or commits the earlier
    checkout never pushed), nothing ties the two, and a new repository starts.
    """
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        repos = client.get("code/repos")
    repos = [repo for repo in repos if isinstance(repo, dict)] if isinstance(repos, list) else []
    existing = next((repo for repo in repos if repo.get("repo_key") == repo_key), None)
    if getattr(args, "new_repo", False):
        if existing is not None:
            print(
                f"Cannot ingest repository: --new-repo asks for a separate repository, but repo "
                f"key {repo_key} already names repository {existing.get('id')}. Omit --new-repo "
                "to refresh it, or pass a different --name or --repo-key",
                file=sys.stderr,
            )
            sys.exit(2)
        return
    if existing is not None or getattr(args, "role", None) == "reference":
        return
    candidates = [
        repo for repo in repos
        if (repo.get("repo_role") or "analysis") == "analysis"
        and repo.get("source_kind") == "git"
        and _COMMIT_ID.fullmatch(str(repo.get("commit_hash") or ""))
    ]
    if not candidates:
        return
    try:
        roots = _git_root_commits(repo_path, git_path)
        # A recorded commit this checkout does not hold resolves to no roots
        # and matches nothing: fail open (see the docstring).
        matches = [
            repo for repo in candidates
            if roots and roots & _git_root_commits(repo_path, git_path, str(repo["commit_hash"]))
        ]
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(
            f"NOTE code-ingest: could not compare this checkout's Git history with the "
            f"engagement's repositories ({exc}); if it is a new checkout of one of them, "
            "re-run with --repo-key <its key> to refresh it",
            file=sys.stderr,
        )
        return
    if not matches:
        return
    named = "; ".join(
        f"repository {repo.get('id')} {repo.get('repo_key')} (ingested from "
        f"{repo.get('source_origin_path') or 'an unrecorded path'} at commit "
        f"{str(repo.get('commit_hash'))[:12]})"
        for repo in matches
    )
    first = matches[0]
    print(
        f"Cannot ingest repository: this checkout shares Git history with {named}, but its "
        f"path derives the new repo key {repo_key}, which would start a second repository "
        "owing the whole review again. To refresh that repository from this checkout: "
        f"vigil assess code-ingest {shlex.quote(repo_path)} --repo-key "
        f"{shlex.quote(str(first.get('repo_key')))}. To create a separate repository "
        f"deliberately: vigil assess code-ingest {shlex.quote(repo_path)} --new-repo",
        file=sys.stderr,
    )
    sys.exit(1)


def _identical_content_repos(client, repo_id: int) -> list[dict[str, object]] | str:
    """The other active repositories holding this one's file hashes, or the read's error.

    The commit receipt carries this list; a commit confirmed after a lost
    response has no receipt, so the list is read back instead.
    """
    try:
        rows = client.get(f"code/repos/review-progress?repo_id={int(repo_id)}")
    except AssessError as exc:
        return str(exc)
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and row.get("repo_id") == repo_id:
            return [other for other in row.get("identical_content_repos") or [] if isinstance(other, dict)]
    return f"code/repos/review-progress returned no row for repo {repo_id}"


def _warn_identical_content(
    identical: list[dict[str, object]] | str,
    *,
    repo_id: int,
    repo_key: str,
    repo_path: str,
    admitted: int,
) -> None:
    """Say when a byte-identical copy of another repository was just ingested.

    A copy under a new repo key owes the whole review again, so readiness reads
    blocked on work already done elsewhere; `--role reference` keeps the copy
    indexed and citable and drops the obligation.
    """
    if isinstance(identical, str):
        print(
            "NOTE code-ingest: could not check whether another repository holds the same "
            f"files ({identical}); `vigil assess code-coverage` names identical repositories "
            "under Repository Progress.",
            file=sys.stderr,
        )
        return
    for other in identical:
        print(
            f"WARN code-ingest: repo {repo_id} holds the same file hashes as repo "
            f"{other.get('repo_id')} {other.get('repo_key')} ({other.get('repo_role')}), so "
            f"its {admitted} admitted file(s) owe review a second time. If this copy is not "
            "the one under review, re-ingest it as reference (indexed and citable, no "
            f"coverage obligation): vigil assess code-ingest {shlex.quote(repo_path)} "
            f"--repo-key {shlex.quote(repo_key)} --role reference",
            file=sys.stderr,
        )


_LONG_LINE_FILES_NAMED = 5


def _long_line_files_hint(
    files: list[dict[str, object]],
    source_bindings: dict[str, tuple[str, int, bool]],
    captured_bytes: int,
    manifest_path: Path,
) -> str:
    """Name admitted files whose lines are long enough that LOC understates them.

    Minified, generated or data-bearing files carry most of their bytes on a
    few lines; the same average line length the minified-content rule uses
    marks them. Empty when no admitted file of at least MINIFIED_MIN_BYTES does.
    """
    long_files: list[tuple[int, int, str]] = []
    for record in files:
        path = str(record["file_path"])
        size = source_bindings.get(path, ("", 0, False))[1]
        loc = int(record.get("loc") or 0)
        if size >= MINIFIED_MIN_BYTES and size / max(loc, 1) > MINIFIED_AVERAGE_LINE_BYTES:
            long_files.append((size, loc, path))
    if not long_files:
        return ""
    long_files.sort(key=lambda item: (-item[0], item[2]))
    long_bytes = sum(size for size, _, _ in long_files)
    share = f", {long_bytes * 100 // captured_bytes}% of captured bytes" if captured_bytes else ""
    count = len(long_files)
    named = "; ".join(
        f"{path} ({size:,} bytes, {loc:,} line{'' if loc == 1 else 's'})"
        for size, loc, path in long_files[:_LONG_LINE_FILES_NAMED]
    )
    more = count - _LONG_LINE_FILES_NAMED
    tail = f"; {more} more" if more > 0 else ""
    return (
        f"Long-line files: {count} admitted file{' averages' if count == 1 else 's average'} over "
        f"{MINIFIED_AVERAGE_LINE_BYTES} bytes per line ({long_bytes:,} bytes{share}), so LOC "
        f"understates their review volume; size their review by bytes: {named}{tail}. "
        f"Every file's size and loc: `files` in {manifest_path}"
    )


def _current_code_phase(cfg) -> str | None:
    """The engagement's code-track phase from scope.json, or None when unreadable."""
    try:
        scope = json.loads((Path(cfg.engagement_dir) / "scope.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    return track_phases(scope).get("code") if isinstance(scope, dict) else None


def _classify_map_next_steps(cfg) -> list[str]:
    """The code workflow's next step after ingest: Code Phase 1 (classify-map)."""
    phase = CODE_CLASSIFY_PHASE
    after = CODE_PHASES[CODE_PHASES.index(phase) + 1]
    step = (
        f"Code Phase {CODE_PHASES.index(phase)} ({phase}): dispatch code-architect to classify "
        f"every admitted file and record the module map and threat model ({code_phase_doc(phase)})"
    )
    lines = [f"vigil assess code-coverage --require-transition-ready {phase}"]
    current = _current_code_phase(cfg)
    if current in (None, CODE_PHASES[0]):
        return [*lines, f"vigil assess transition-phase {phase}", step]
    return [
        *lines,
        f"The engagement is already in {current}: `vigil assess code-coverage "
        f"--require-transition-ready {after}` names the classification and threat model this "
        f"generation still owes. {step}",
    ]
