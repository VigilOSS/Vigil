"""vigil assess kali stop <run> — stop one running synchronous kali run.

Every synchronous kali run records its in-container PID to
``/tmp/vigil-pid-<run_uuid>.pid``. This verb reads that file through the runtime
and signals the process tree rooted at that PID: SIGTERM, then SIGKILL when any
process of the tree is still alive after a grace, including a child its root
left behind. It selects by PID only, never by binary name, because parallel
lanes share the runtime container.

Before signalling it writes ``<run_uuid>.stop`` beside the run's spill, so the
run's own recorder finalizes the row ``killed`` rather than reading the
signal's exit status as a tool failure. A run whose recorder is gone stays
``running`` until ``kali sweep-orphans`` finalizes it.

Like ``sweep-orphans`` and ``tool-help`` this is a maintenance verb: it sends
nothing to a target and takes no audit flags.
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

from assess.lib.client import AssessError, AssessmentClient, default_runtime_container
from assess.lib.config import load_config
from assess.lib.kali import run_stop_marker
from assess.lib.kali_runtime_exec import (
    _check_container_running,
    _container_pid_file,
    _container_pids_alive,
    _container_tree_pids,
    _read_container_pid,
    _signal_pids_in_container,
    _signal_tree_in_container,
)

_STOP_GRACE_SECONDS = 10.0
_KILL_GRACE_SECONDS = 5.0
_POLL_SECONDS = 0.25
_RUNNING_STATUSES = frozenset({"running", "queued"})
_RUN_UUID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "stop",
        help=(
            "Stop one running synchronous kali run by command-run id or run_uuid: "
            "SIGTERM, then SIGKILL, to its own in-container process tree."
        ),
    )
    p.add_argument("run", help="command-run id (`command-run list`) or the run's run_uuid")
    p.add_argument(
        "--container-name",
        dest="container_name",
        default=default_runtime_container(),
        help="Runtime container the run executes in (default: %(default)s).",
    )
    p.set_defaults(func=run)


def _resolve_row(client: AssessmentClient, ref: str) -> dict:
    ref = str(ref or "").strip()
    if ref.isdigit():
        row = client.get(f"command-runs/{int(ref)}")
    else:
        if not _RUN_UUID_RE.match(ref):
            raise AssessError(
                f"kali stop: {ref!r} is neither a command-run id nor a run_uuid"
            )
        page = client.get(f"command-runs/page?q={ref}&limit=10")
        items = page.get("items") if isinstance(page, dict) else None
        row = None
        for item in items or []:
            if isinstance(item, dict) and item.get("id") is not None:
                candidate = client.get(f"command-runs/{int(item['id'])}")
                if isinstance(candidate, dict) and candidate.get("run_uuid") == ref:
                    row = candidate
                    break
        if row is None:
            raise AssessError(
                f"kali stop: no command run has run_uuid {ref!r}; find the run with "
                "`vigil assess command-run list --q <tool>`"
            )
    if not isinstance(row, dict) or row.get("id") is None:
        raise AssessError(f"kali stop: the backend returned no command run for {ref!r}")
    return row


def _job_owning(client: AssessmentClient, run_id: int) -> dict | None:
    jobs = client.get(f"jobs?parent_command_run_id={run_id}")
    for job in jobs if isinstance(jobs, list) else []:
        if isinstance(job, dict) and job.get("parent_command_run_id") == run_id:
            return job
    return None


def _wait_gone(container: str, pids: list[int], seconds: float) -> bool | None:
    """True once every PID is gone, False if one is still alive at the deadline,
    None if docker could not tell."""
    deadline = time.monotonic() + seconds
    while True:
        alive = _container_pids_alive(container, pids)
        if alive is False:
            return True
        if time.monotonic() >= deadline:
            return False if alive else None
        time.sleep(_POLL_SECONDS)


def _write_stop_marker(row: dict, engagement_dir: Path) -> None:
    raw = str(row.get("stdout_path") or "").strip()
    spill = Path(raw).resolve() if raw else None
    kali_root = (engagement_dir / "scans" / "kali").resolve()
    if spill is None or not spill.is_relative_to(kali_root):
        print(
            f"warning: kali stop: run {row.get('id')} has no spill under {kali_root}, so "
            "its recorder cannot be told about the stop; the row will read the "
            "signal's exit status",
            file=sys.stderr,
        )
        return
    try:
        run_stop_marker(spill).write_text(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), encoding="utf-8")
    except OSError as exc:
        print(
            f"warning: kali stop: could not write the stop marker beside {spill}: {exc}; "
            "the row will read the signal's exit status",
            file=sys.stderr,
        )


def run(args) -> None:
    cfg = load_config(args.engagement_dir)
    container = args.container_name or default_runtime_container()
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        row = _resolve_row(client, args.run)
        run_id = int(row["id"])
        status = str(row.get("status") or "").strip()
        if status not in _RUNNING_STATUSES:
            raise AssessError(
                f"kali stop: command run {run_id} is {status or 'of unknown status'}, not "
                "running; there is nothing to stop"
            )
        if str(row.get("route") or "") == "host_exec":
            raise AssessError(
                f"kali stop: command run {run_id} ran on the host through host-exec; this "
                "verb stops runtime-container runs. Stop it from the host-exec call that "
                "started it; a host process whose caller is gone is reaped by `vigil "
                "assess kali sweep-orphans --scope host-processes`"
            )
        job = _job_owning(client, run_id)
        if job is not None:
            raise AssessError(
                f"kali stop: command run {run_id} belongs to kali job {job.get('id')}; stop "
                f"it with `vigil assess kali job stop {job.get('id')}`, which records the "
                "job's outcome"
            )
    run_uuid = str(row.get("run_uuid") or "").strip()
    if not _RUN_UUID_RE.match(run_uuid):
        raise AssessError(f"kali stop: command run {run_id} carries no usable run_uuid")
    _check_container_running(container)
    pid = _read_container_pid(container, run_uuid)
    if pid is None:
        raise AssessError(
            f"kali stop: {_container_pid_file(run_uuid)} is not readable in container "
            f"'{container}', so nothing was signalled. The run has ended, or it never "
            f"started its process; `vigil assess command-run get {run_id}` shows its state, "
            "and `vigil assess kali sweep-orphans` finalizes a row left running"
        )
    _write_stop_marker(row, Path(cfg.engagement_dir).resolve())
    # The tree as it stands before any signal: a child that outlives its root is
    # reparented, out of reach of a walk from the root, so it is waited on and
    # killed by the pid recorded here.
    tree = _container_tree_pids(container, pid) or [pid]
    signals = ["TERM"]
    failure = _signal_tree_in_container(container, pid, "TERM")
    gone = None if failure else _wait_gone(container, tree, _STOP_GRACE_SECONDS)
    if gone is not True and not failure:
        signals.append("KILL")
        # The recorded tree plus anything the root started since.
        current = _container_tree_pids(container, pid) or []
        failure = _signal_pids_in_container(
            container, list(dict.fromkeys([*current, *tree])), "KILL"
        )
        gone = None if failure else _wait_gone(container, tree, _KILL_GRACE_SECONDS)
    if failure:
        raise AssessError(f"kali stop: command run {run_id} (pid {pid}): {failure}")
    if gone is None:
        raise AssessError(
            f"kali stop: sent {' then '.join(signals)} to command run {run_id} (pid {pid}) "
            "but docker could not confirm it exited; re-run `kali stop` to check"
        )
    if gone is False:
        raise AssessError(
            f"kali stop: command run {run_id} (pid {pid}) is still running after SIGTERM "
            "and SIGKILL; check the runtime with `vigil runtime status`"
        )
    print(json.dumps({
        "command_run_id": run_id,
        "run_uuid": run_uuid,
        "container_pid": pid,
        "signals": signals,
        "stopped": True,
        "row": (
            "finalized `killed` by the run's own kali call; if that call is gone, "
            "`vigil assess kali sweep-orphans` finalizes it"
        ),
    }, indent=2))
