"""Docker-exec wrapping and two-namespace kill cascade for kali runs.

Owns the side-effect-heavy plumbing that sits between the host helper and
the runtime container: building the wrapper shell that records the in-
container PID, reading that PID back through ``docker exec``, and exact-PID
cleanup that has to cross the PID namespace boundary on timeout. The
host-side ``os.killpg`` cascade in the orchestrator complements these
helpers when the PID file is unavailable.
"""
from __future__ import annotations

import subprocess
import sys
from contextlib import redirect_stdout
from typing import Any

from .client import AssessError, default_runtime_container


_validated_managed_runtimes: set[tuple[str, str]] = set()


def docker_timeout() -> float | None:
    """Seconds a short docker call may take: ``VIGIL_DOCKER_TIMEOUT`` or the
    CLI default, resolved by the same helper the ``vigil`` CLI uses (``None``
    when the operator disabled the bound)."""
    from vigil_cli.docker import resolve_timeout

    return resolve_timeout()


def docker_timeout_message(exc: subprocess.TimeoutExpired) -> str:
    """What a docker call that outran :func:`docker_timeout` means. Docker was
    reachable but slow, so its state is unknown; starting it is not the fix."""
    return (
        f"Docker did not answer within {exc.timeout:g}s ({' '.join(map(str, exc.cmd))}); "
        "the container state is unknown. Retry the command, or raise "
        "VIGIL_DOCKER_TIMEOUT (seconds; 0 removes the bound) if Docker is slow but healthy."
    )


def _docker_probe(
    argv: list[str],
    *,
    text: bool = False,
) -> subprocess.CompletedProcess[Any] | None:
    """Run one short, non-raising docker probe.

    Canonical home for the ``check=False, capture_output=True`` idiom, bounded
    by :func:`docker_timeout`, that every docker probe in this module and in
    ``kali_jobs`` shares. Returns ``None`` when docker itself could not be
    reached (missing binary or probe timeout) so each caller keeps its own
    docker-unreachable answer; callers that need the exception instance for a
    diagnostic keep their own ``try``."""
    try:
        return subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=text,
            timeout=docker_timeout(),
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


def _docker_state_query(argv: list[str]) -> subprocess.CompletedProcess[str] | None:
    """Run one docker state query whose answer a caller acts on.

    Like :func:`_docker_probe`, but a timeout raises :class:`AssessError` with
    :func:`docker_timeout_message`: a slow daemon leaves the state unknown, and
    reading that as "absent" would restart a runtime or misreport a job.
    Returns ``None`` when the docker binary is missing."""
    try:
        return subprocess.run(
            argv, check=False, capture_output=True, text=True, timeout=docker_timeout()
        )
    except subprocess.TimeoutExpired as exc:
        raise AssessError(docker_timeout_message(exc)) from exc
    except FileNotFoundError:
        return None


def _container_identity(container_name: str) -> str:
    """Return the current container instance ID, or an empty string if unknown.

    Raises :class:`AssessError` when docker does not answer in time."""
    result = _docker_state_query(["docker", "inspect", "-f", "{{.Id}}", container_name])
    if result is None:
        return ""
    return (result.stdout or "").strip() if result.returncode == 0 else ""


def _container_pid_file(run_uuid: str) -> str:
    """Path inside the container where the wrapper shell records the user
    command's PID. Sharing the engagement-wide ``run_uuid`` here means the
    audit row and this pid file key on the same identifier — the operator
    can grep one ID across both.

    Canonical home for the pid-file path formula — ``kali_jobs`` and
    ``kali_sweep_orphans`` import this rather than re-deriving the literal."""
    return f"/tmp/vigil-pid-{run_uuid}.pid"


def _docker_ps_names_filter_argv(container_name: str) -> list[str]:
    """Canonical ``docker ps`` exact-name filter argv.

    Single source of truth for the ``--filter name=^<name>$`` idiom shared by
    the raising :func:`_check_container_running` and the boolean
    :func:`_container_running`. Returning the argv (not running it) lets each
    caller keep its own error handling — raise vs bool — without duplicating
    the literal command."""
    return ["docker", "ps", "--format", "{{.Names}}", "--filter", f"name=^{container_name}$"]


def _container_running(container_name: str) -> bool:
    """Boolean liveness check: True iff the exact-named container is in
    ``docker ps`` output. A missing docker binary reads as ``False``; a docker
    that does not answer in time raises :class:`AssessError`, since its state
    is unknown (callers that need every unreachable case told apart from absent
    use :func:`_check_container_running`)."""
    result = _docker_state_query(_docker_ps_names_filter_argv(container_name))
    if result is None:
        return False
    return container_name in (result.stdout or "").splitlines()


def _cat_container_pid_file(container_name: str, pid_file: str) -> tuple[int | None, str]:
    """Core ``docker exec cat <pid_file>`` reader shared by every pid-read
    helper. Returns ``(pid, reason)`` where ``pid`` is ``None`` for any failure
    mode and ``reason`` is a stable diagnostic tag:

    - ``pid-probe-failed:<ExcName>`` — docker unreachable (FileNotFound/Timeout)
    - ``pid-file-missing``           — rc!=0 and stderr names a missing file
    - ``pid-probe-failed``           — rc!=0 for any other reason
    - ``pid-file-empty``             — file read but empty
    - ``pid-file-invalid``           — contents not an int
    - ``pid-read``                   — success

    Callers that only need ``int | None`` take ``[0]``; ``kali_sweep_orphans``
    maps the full tuple into its ``_PidReadResult`` so its richer dry-run
    reason strings are preserved."""
    try:
        result = subprocess.run(
            ["docker", "exec", container_name, "cat", pid_file],
            check=False,
            capture_output=True,
            text=True,
            timeout=docker_timeout(),
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return None, f"pid-probe-failed:{exc.__class__.__name__}"
    if result.returncode != 0:
        stderr = (result.stderr or "").lower()
        if "no such file" in stderr or "cannot open" in stderr:
            return None, "pid-file-missing"
        return None, "pid-probe-failed"
    raw = (result.stdout or "").strip().splitlines()
    if not raw:
        return None, "pid-file-empty"
    try:
        return int(raw[0]), "pid-read"
    except ValueError:
        return None, "pid-file-invalid"


def _env_args(pairs) -> list[str]:
    """``--env NAME=value`` docker-exec argument pairs, in the given order.

    Single source for the env mirror shared by the synchronous exec wrapper
    (:func:`_build_docker_exec`) and the async dtach job argv
    (``kali_jobs.start_job``) — CODE-MAP flags this as a deliberate coupling, so
    they must not drift. Anything routed through here reaches BOTH lanes for
    free, which is why identity material for script-driven runs is carried as
    env rather than as an argv rewrite: env crosses into a script FILE, where an
    appended ``-H`` would only become the script's ``$1``.

    Values are passed to ``docker exec`` as a single argv token, so no shell
    quoting is applied or needed — but a NAME containing ``=`` would silently
    truncate the value, so callers must validate names (see
    ``kali.resolve_identity_env``).
    """
    args: list[str] = []
    for name, value in pairs:
        if not name:
            continue
        args.extend(["--env", f"{name}={value}"])
    return args


def _engagement_env_args(engagement_key: str | None) -> list[str]:
    """Canonical ``--env ENGAGEMENT_KEY=<key>`` docker-exec argument pair.

    Surfacing ``ENGAGEMENT_KEY`` inside the runtime lets skill examples like
    ``nuclei -l /engagements/$ENGAGEMENT_KEY/scans/...`` expand to the engagement
    name rather than the empty string. Returns ``[]`` for an empty key so the
    sync path's prior ``if engagement_key`` guard is preserved verbatim."""
    if not engagement_key:
        return []
    return _env_args([("ENGAGEMENT_KEY", engagement_key)])


def _build_docker_exec(
    cmd: list[str],
    *,
    container_name: str,
    run_uuid: str,
    working_dir: str | None = None,
    engagement_key: str | None = None,
    env_pairs=None,
) -> list[str]:
    """Wrap the user command in a tiny shell that records the in-container
    PID before ``exec``-ing the real command.

    The captured PID is the user command's PID because ``exec`` in POSIX
    shells reuses the calling shell's PID when replacing the process image.
    On wall-clock timeout the host helper reads this file via ``docker exec
    cat`` and issues ``docker exec kill -TERM/-KILL`` against the captured
    PID — that crosses the PID namespace boundary that ``os.killpg`` cannot.
    Without this, tools that trap SIGTERM (sqlmap, nuclei) survive the
    host-side process-group kill because they never see a signal."""
    pid_file = _container_pid_file(run_uuid)
    # Two-prong wrapper: try to record the in-container PID for the timeout
    # cascade, but never let a pid-write failure (ENOSPC, read-only /tmp,
    # missing dir) stop the user command from running. If the write fails,
    # surface the reason on stderr so orphan analysis isn't a silent guess.
    #
    # B1 race fix: ``sync`` after the pid-file write forces the kernel to flush
    # the file's directory entry before ``exec`` swaps the shell out. Without
    # the sync, the host helper's ``docker exec cat <pid_file>`` can race and
    # see an empty file even though the in-container process is alive — the
    # wrapper has written the bytes but the dirent has not been published yet.
    # ``sync`` here is cheap (one page-cache flush against a 6-byte file) and
    # eliminates the race deterministically; the alternative ``fsync`` is not
    # available without a Python helper and POSIX ``sh`` cannot fsync an FD
    # opened by ``>``. We do not gate the ``exec`` on sync's exit because
    # ``sync`` cannot fail in any way that should block the user command.
    tail = 'exec "$@"'
    wrapper = (
        f'echo $$ > {pid_file} && sync && {tail} || '
        f'(echo "vigil: PID write to {pid_file} failed (errno=$?); proceeding without pid-file" >&2; {tail})'
    )
    docker_argv = [
        "docker",
        "exec",
    ]
    # See _engagement_env_args: without this, output lands at
    # `/engagements//scans/...` instead of the engagement path.
    docker_argv.extend(_engagement_env_args(engagement_key))
    # Identity material for --identity-env, carried the one way that reaches a
    # shell SCRIPT FILE's own requests.
    docker_argv.extend(_env_args(env_pairs or []))
    if working_dir:
        docker_argv.extend(["-w", working_dir])
    docker_argv.extend(
        [
            container_name,
            "sh",
            "-c",
            wrapper,
            "sh",
            *cmd,
        ]
    )
    return docker_argv


def _read_container_pid(container_name: str, run_uuid: str) -> int | None:
    """Best-effort fetch of the wrapper-recorded PID from inside the container.
    Returns ``None`` for any failure mode — empty file, container gone, race
    where the wrapper exec'd but hadn't yet written the file. Callers should
    fall back to host-side ``os.killpg`` when this returns ``None``."""
    return _cat_container_pid_file(container_name, _container_pid_file(run_uuid))[0]


def _kill_in_container(container_name: str, pid: int, signal_name: str) -> None:
    """Issue ``docker exec kill`` against the captured in-container PID. All
    failure modes are swallowed: the process may have already exited, the
    container may be gone, docker may not be reachable. Caller still has the
    host-side process-group kill as belt-and-braces."""
    _docker_probe(
        ["docker", "exec", container_name, "kill", f"-{signal_name}", str(pid)]
    )


# Signals one process and every descendant of it inside the container: the
# descendants are listed (deepest first) with ``pgrep -P`` BEFORE anything is
# signalled, so a child reparented by its parent's death is still reached. It
# selects by PID ancestry only, never by binary name: the runtime is shared by
# parallel lanes, and a name selector would reach their runs too.
_TREE_SIGNAL_SCRIPT = (
    'desc() { for c in $(pgrep -P "$1" 2>/dev/null); do desc "$c"; echo "$c"; done; }; '
    'kill -"$2" $(desc "$1") "$1" 2>/dev/null; exit 0'
)


def _signal_tree_in_container(container_name: str, pid: int, signal_name: str) -> str | None:
    """Send ``signal_name`` to ``pid`` and its descendants inside the container.

    Returns ``None`` when docker ran the signal, else why it could not (docker
    missing or not answering in time), so the caller can say the kill is
    unconfirmed instead of reporting it done."""
    try:
        subprocess.run(
            [
                "docker", "exec", container_name, "sh", "-c", _TREE_SIGNAL_SCRIPT,
                "sh", str(int(pid)), signal_name,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=docker_timeout(),
        )
    except subprocess.TimeoutExpired as exc:
        return docker_timeout_message(exc)
    except FileNotFoundError as exc:
        return f"docker is not available: {exc}"
    return None


_TREE_PIDS_SCRIPT = (
    'desc() { for c in $(pgrep -P "$1" 2>/dev/null); do desc "$c"; echo "$c"; done; }; '
    'desc "$1"; echo "$1"'
)


def _container_tree_pids(container_name: str, pid: int) -> list[int] | None:
    """``pid`` and its descendants inside the container, deepest first; ``None``
    when docker could not answer."""
    result = _docker_probe(
        ["docker", "exec", container_name, "sh", "-c", _TREE_PIDS_SCRIPT, "sh", str(int(pid))],
        text=True,
    )
    if result is None or result.returncode != 0:
        return None
    return [int(line) for line in (result.stdout or "").split() if line.isdigit()]


def _signal_pids_in_container(container_name: str, pids: list[int], signal_name: str) -> str | None:
    """Send ``signal_name`` to exactly these in-container pids (never by name).

    Returns ``None`` when docker ran the signal, else why it could not."""
    try:
        subprocess.run(
            [
                "docker", "exec", container_name, "sh", "-c",
                'sig="$1"; shift; kill -"$sig" "$@" 2>/dev/null; exit 0',
                "sh", signal_name, *(str(int(pid)) for pid in pids),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=docker_timeout(),
        )
    except subprocess.TimeoutExpired as exc:
        return docker_timeout_message(exc)
    except FileNotFoundError as exc:
        return f"docker is not available: {exc}"
    return None


def _container_pids_alive(container_name: str, pids: list[int]) -> bool | None:
    """``True`` while any of ``pids`` is alive in the container, ``False`` once
    none is; ``None`` when docker could not answer, which is never "gone"."""
    result = _docker_probe([
        "docker", "exec", container_name, "sh", "-c",
        'for p; do kill -0 "$p" 2>/dev/null && exit 0; done; exit 1',
        "sh", *(str(int(pid)) for pid in pids),
    ])
    if result is None:
        return None
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    return None


def _container_pid_alive(container_name: str, pid: int) -> bool | None:
    """``True``/``False`` from an in-container ``kill -0``; ``None`` when docker
    could not answer, which a caller must not read as "gone"."""
    result = _docker_probe(["docker", "exec", container_name, "kill", "-0", str(int(pid))])
    if result is None:
        return None
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    return None


def _cleanup_container_pid_file(container_name: str, run_uuid: str) -> None:
    pid_file = _container_pid_file(run_uuid)
    _docker_probe(["docker", "exec", container_name, "rm", "-f", pid_file])


def _check_container_running(container_name: str) -> None:
    try:
        result = subprocess.run(
            _docker_ps_names_filter_argv(container_name),
            check=False,
            capture_output=True,
            text=True,
            timeout=docker_timeout(),
        )
    except subprocess.TimeoutExpired as exc:
        raise AssessError(docker_timeout_message(exc)) from exc
    except FileNotFoundError as exc:
        raise AssessError(
            f"Docker is unavailable: {exc}\n"
            "Start or unpause Docker, then retry this command. Vigil prepares the testing environment automatically."
        ) from exc
    if result.returncode != 0:
        raise AssessError(
            f"Docker is unavailable: {result.stderr.strip() or result.stdout.strip()}\n"
            "Start or unpause Docker, then retry this command. Vigil prepares the testing environment automatically."
        )
    running = container_name in (result.stdout or "").splitlines()
    if container_name != default_runtime_container():
        if not running:
            raise AssessError(f"external runtime container '{container_name}' is not running; start it explicitly")
        return

    try:
        from vigil_cli.paths import resolve_install_root
        from vigil_cli.runtime import RuntimeOptions, start_runtime
    except ImportError as exc:
        raise AssessError("Managed runtime startup needs the matched Vigil CLI; run `vigil runtime start`.") from exc

    install_root = resolve_install_root()
    install_identity = str(install_root.expanduser().resolve())
    container_identity = _container_identity(container_name) if running else ""
    validation_key = (container_identity, install_identity)
    if not running or not container_identity or validation_key not in _validated_managed_runtimes:
        try:
            # Reuse the canonical startup path and its process lock. Existing
            # jobs own their detached supervisors, independent of this client.
            # Even an already-running managed container goes through this path:
            # its global name can belong to another Vigil install, whose
            # /engagements bind mount cannot execute this engagement.
            if not running:
                print('Preparing the testing environment...', file=sys.stderr, flush=True)
            with redirect_stdout(sys.stderr):
                start_runtime(
                    RuntimeOptions(install_root=install_root, container_name=container_name),
                    allow_existing=True,
                    # A fresh start writes subfinder's provider config; reuse keeps it.
                    refresh_provider_config=not running,
                )
        except (OSError, SystemExit) as exc:
            raise AssessError(f"Could not start managed runtime '{container_name}': {exc}") from exc
        if not _container_running(container_name):
            raise AssessError(f"managed runtime '{container_name}' did not become ready")
        container_identity = _container_identity(container_name)
        if container_identity:
            _validated_managed_runtimes.add((container_identity, install_identity))
        if not running:
            print('Testing environment ready.', file=sys.stderr, flush=True)
