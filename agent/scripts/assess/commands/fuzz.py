"""vigil assess fuzz — run a code fuzz campaign through Vigil's shipped runtime driver.

Every action stages ``agent/scripts/fuzz/runtime_driver.py`` under the
engagement by content (``tools/fuzz-state/driver/runtime_driver-<sha256
prefix>.py``) and runs it in the runtime container through ``kali_exec``, so the
run is audited like any other kali command. Before anything runs, the verb
resolves the repository's current Code Source Identity from the backend, refuses
a config whose ``source_identity`` is stale, validates the engagement's sealed
snapshot (deeply before a build) and applies the driver's own config checks on
the host. The driver then re-proves containment and identity inside the runtime,
where the paths are executed. ``campaign --job`` starts the same driver argv as
an audited ``kali job`` for a deep campaign.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
from functools import cache
from pathlib import Path
from types import ModuleType
from typing import Any

from assess.lib.client import AssessError, AssessmentClient, default_runtime_container
from assess.lib.code_snapshot import engagement_sealed_source, validate_snapshot
from assess.lib.config import load_config
from assess.lib.kali import ALLOWED_PHASES, ScopedErrorParser, kali_exec
from assess.lib.kali_audit import _resolve_agent_name, add_agent_id_argument, audit_phase_tag
from assess.lib.kali_cli import enforce_caller_timeout_ceiling
from assess.lib.kali_output import KaliResult, kali_exit_code

DRIVER_SOURCE = Path(__file__).resolve().parents[2] / "fuzz" / "runtime_driver.py"
STAGED_DRIVER_DIR = ("tools", "fuzz-state", "driver")
DEFAULT_TIMEOUT_SECONDS = 600
# The driver stops this long before kali exec's own timeout, so it can stop its
# tool and write its receipt instead of being killed mid-write.
DEADLINE_MARGIN_SECONDS = 15
# What `campaign --job` adds to the config's run budget when --timeout is omitted.
JOB_MARGIN_SECONDS = 300
# The audit row's statement for a program with required attribution headers,
# used when the attribution check cannot classify the staged driver's requests
# from its text: the driver builds and fuzzes sealed source inside the runtime.
# It runs as `python3 -I <script>` so isolated mode keeps a planted module in the
# writable staging directory off sys.path.
NO_TARGET_REQUESTS = (
    "fuzz runtime driver: builds, fuzzes and replays sealed source inside the runtime; "
    "it sends no request to a declared target"
)

ACTION_HELP = {
    "check-toolchain": "Report the compilers, fuzz engines and build tools on the runtime PATH (and which a config requires).",
    "build": "Build the config's binary from the sealed source with a sanitizer profile, then verify the sealed source is unchanged.",
    "seed-check": "Run every seed once through the verified binary; any seed that does not run cleanly fails.",
    "quick-run": "A short validation fuzz run (run_budget.quick_seconds, default 60) that lists every crash artifact.",
    "campaign": "A bounded fuzz campaign (run_budget.max_total_time) that lists every crash artifact; --job runs it as an audited kali job.",
    "minimize": "Minimize one crash input into <crash>.min beside it in crash_dir.",
    "reproduce": "Replay one crash --count times; passes only when every run hits the same sanitizer type and location.",
}
_PROBE_KIND = {
    "check-toolchain": "fingerprint",
    "build": "baseline",
    "seed-check": "baseline",
    "quick-run": "payload",
    "campaign": "payload",
    "minimize": "replay",
    "reproduce": "replay",
}


@cache
def load_driver() -> ModuleType:
    """The shipped driver as a module, so the host applies the same checks it does."""
    spec = importlib.util.spec_from_file_location("vigil_fuzz_runtime_driver", DRIVER_SOURCE)
    if spec is None or spec.loader is None:
        raise AssessError(f"fuzz: the shipped runtime driver {DRIVER_SOURCE} cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "fuzz",
        help=(
            "Build, run, minimize and reproduce a generation-bound fuzz campaign through "
            "Vigil's shipped runtime driver (audited kali exec)."
        ),
    )
    actions = parser.add_subparsers(dest="fuzz_action", parser_class=ScopedErrorParser)
    actions.required = False
    for action, help_text in ACTION_HELP.items():
        sub = actions.add_parser(action, help=help_text, description=help_text)
        sub.add_argument(
            "--config",
            required=action != "check-toolchain",
            help=(
                "Campaign config, engagement-relative under tools/fuzz-state/ "
                "(e.g. tools/fuzz-state/campaigns/<campaign_id>.json)."
            ),
        )
        if action == "build":
            sub.add_argument(
                "--profile",
                choices=("address-undefined", "memory", "afl", "afl-cmplog"),
                default=None,
                help=(
                    "Sanitizer build profile. Default: memory when the config's sanitizers "
                    "name memory, afl for an AFL++-only config, else address-undefined."
                ),
            )
        if action in ("minimize", "reproduce"):
            sub.add_argument(
                "--crash", required=True,
                help="Crash input, engagement-relative under crash_dir (or afl_out_dir).",
            )
        if action == "reproduce":
            sub.add_argument("--count", type=int, default=3, help="Replays that must agree (1-20, default 3).")
        if action == "campaign":
            sub.add_argument(
                "--job",
                action="store_true",
                help=(
                    "Start the campaign as an audited `kali job` instead of a blocking call, "
                    "for a budget beyond the blocking --timeout ceiling (operator-owned)."
                ),
            )
        sub.add_argument(
            "--timeout",
            type=int,
            default=None,
            help=(
                f"Wall-clock budget in seconds (default {DEFAULT_TIMEOUT_SECONDS}; keep a blocking "
                f"call at 600 or less). The driver stops {DEADLINE_MARGIN_SECONDS}s earlier to "
                "write its receipt. With --job the default is run_budget.max_total_time + "
                f"{JOB_MARGIN_SECONDS}."
            ),
        )
        sub.add_argument(
            "--phase",
            type=audit_phase_tag,
            choices=list(ALLOWED_PHASES),
            default="code-fuzz",
            help="Phase the dispatch was authorized for (default code-fuzz, the fuzz phase's audit tag).",
        )
        sub.add_argument("--intent", default=None, help="One-line purpose for the audit row (default: the action and campaign).")
        add_agent_id_argument(sub, dest="kali_agent_id")
        sub.add_argument("--container-name", dest="container_name", default=default_runtime_container())
        sub.add_argument("--force", action="store_true", help="Skip the dedup warning for an intentional identical re-run.")
        sub.set_defaults(func=run)
    parser.set_defaults(func=_missing_action)


def _missing_action(_args) -> None:
    print(f"usage: vigil assess fuzz {{{'|'.join(ACTION_HELP)}}} ...", file=sys.stderr)
    raise AssessError("missing fuzz action")


def stage_driver(engagement_dir: Path) -> tuple[Path, str]:
    """Write the shipped driver under the engagement by content; reuse an intact copy."""
    data = DRIVER_SOURCE.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    engagement_dir = engagement_dir.resolve()
    directory = engagement_dir.joinpath(*STAGED_DRIVER_DIR)
    directory.mkdir(parents=True, exist_ok=True)
    if not directory.resolve().is_relative_to(engagement_dir):
        raise AssessError(
            f"fuzz: {'/'.join(STAGED_DRIVER_DIR)} resolves outside the engagement "
            f"({directory.resolve()}); the runtime could not see the staged driver there"
        )
    target = directory / f"runtime_driver-{digest[:16]}.py"
    if target.is_file() and not target.is_symlink():
        if hashlib.sha256(target.read_bytes()).hexdigest() == digest:
            return target, digest
    if target.exists() or target.is_symlink():
        print(
            f"fuzz: replaced the staged driver {target.relative_to(engagement_dir)}, whose bytes "
            "no longer matched its content address",
            file=sys.stderr,
        )
    fd, temporary = tempfile.mkstemp(prefix=".runtime_driver-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(temporary, 0o444)
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return target, digest


def _repo_identity(repo: Any, repo_id: int) -> dict[str, Any]:
    if not isinstance(repo, dict):
        raise AssessError(f"fuzz: code repository {repo_id} returned an invalid response")
    identity = {
        "repo_id": repo.get("id"),
        "repo_key": repo.get("repo_key"),
        "repo_generation": repo.get("active_generation"),
        "source_manifest_digest": repo.get("source_manifest_digest"),
    }
    if (
        type(identity["repo_id"]) is not int
        or not isinstance(identity["repo_key"], str)
        or type(identity["repo_generation"]) is not int
        or identity["repo_generation"] < 1
        or not isinstance(identity["source_manifest_digest"], str)
        or len(identity["source_manifest_digest"]) != 64
    ):
        raise AssessError(
            f"fuzz: code repository {repo_id} has no complete published source identity; "
            "re-run `vigil assess code-ingest` and `vigil assess code-index sync`"
        )
    return identity


def _expected_identity(
    driver: ModuleType, engagement_dir: Path, config_raw: str, action: str, client_factory
) -> tuple[Any, list[str]]:
    """The current identity the driver must enforce, after the host-side checks."""
    try:
        rel = driver.relative_path(config_raw, label="--config")
        config = json.loads(engagement_dir.joinpath(*rel.parts).read_text(encoding="utf-8"))
    except driver.Refused as exc:
        raise AssessError(f"fuzz {action}: {exc}") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssessError(f"fuzz {action}: campaign config {config_raw} is unreadable: {exc}") from exc
    declared = config.get("source_identity") if isinstance(config, dict) else None
    repo_id = declared.get("repo_id") if isinstance(declared, dict) else None
    if type(repo_id) is not int:
        raise AssessError(
            f"fuzz {action}: {config_raw} has no source_identity.repo_id; copy repo_id, repo_key, "
            "repo_generation and source_manifest_digest from your Code Source Identity block"
        )
    with client_factory() as client:
        repo = client.get(f"code/repos/{repo_id}")
    current = _repo_identity(repo, repo_id)
    source = engagement_sealed_source(engagement_dir, str(repo.get("repo_path") or ""))
    if source is None or not source.is_dir():
        raise AssessError(
            f"fuzz {action}: repository {repo_id}'s sealed source is not under this engagement's "
            "tools/analysis-state/code-snapshots/, so the runtime cannot see it; re-run "
            "`vigil assess code-ingest` to establish a runtime-visible sealed generation"
        )
    try:
        manifest = validate_snapshot(
            source.parent,
            expected_digest=str(repo.get("snapshot_digest") or "") or None,
            deep=action == "build",
        )
    except ValueError as exc:
        raise AssessError(f"fuzz {action}: the sealed snapshot does not validate: {exc}") from exc
    expected = driver.Expected(
        repo_id=current["repo_id"],
        repo_key=current["repo_key"],
        repo_generation=current["repo_generation"],
        source_manifest_digest=current["source_manifest_digest"],
        snapshot=driver.relative_path(source.relative_to(engagement_dir).as_posix(), label="snapshot"),
        snapshot_digest=str(manifest["snapshot_digest"]),
    )
    try:
        campaign = driver.load_campaign(engagement_dir, config_raw, expected)
    except driver.Refused as exc:
        raise AssessError(f"fuzz {action}: {exc}") from exc
    flags = [
        "--repo-id", str(expected.repo_id),
        "--repo-key", expected.repo_key,
        "--repo-generation", str(expected.repo_generation),
        "--source-manifest-digest", expected.source_manifest_digest,
        "--snapshot", expected.snapshot.as_posix(),
        "--snapshot-digest", expected.snapshot_digest,
    ]
    return campaign, flags


def _require_budget_fits(driver: ModuleType, campaign: Any, action: str, *, timeout: int, job: bool, config: str) -> None:
    """Refuse, before an audit row exists, a run budget the driver would refuse."""
    field, default = {
        "campaign": ("max_total_time", None),
        "quick-run": ("quick_seconds", driver.DEFAULT_QUICK_SECONDS),
        "minimize": ("minimize_seconds", driver.DEFAULT_MINIMIZE_SECONDS),
    }.get(action, (None, None))
    if field is None:
        return
    seconds = campaign.run_budget.get(field, default)
    if seconds is None:
        return
    needed = seconds + driver.ENGINE_WIND_DOWN_SECONDS + driver.RECEIPT_RESERVE_SECONDS + DEADLINE_MARGIN_SECONDS
    if needed <= timeout:
        return
    if action == "campaign" and not job:
        remedy = (
            f"lower run_budget.max_total_time, or hand the config to the operator for "
            f"`vigil assess fuzz campaign --config {config} --job` (an audited kali job; "
            f"its --timeout defaults to the budget + {JOB_MARGIN_SECONDS}s)"
        )
    else:
        remedy = f"pass --timeout {needed} or more, or lower run_budget.{field}"
    raise AssessError(
        f"fuzz {action}: run_budget.{field} {seconds}s needs --timeout {needed}s (the budget plus "
        f"{needed - seconds}s for the engine to stop and the driver to write its receipt), "
        f"but this call has {timeout}s; {remedy}"
    )


def run(args) -> None:
    action = args.fuzz_action
    if getattr(args, "job", False) and action != "campaign":
        raise AssessError("fuzz: --job applies to `campaign` only")
    cfg = load_config(getattr(args, "engagement_dir", None))
    engagement_dir = Path(cfg.engagement_dir).resolve()
    driver = load_driver()

    campaign = None
    identity_flags: list[str] = []
    if args.config:
        campaign, identity_flags = _expected_identity(
            driver, engagement_dir, args.config, action,
            lambda: AssessmentClient(cfg.base_url, cfg.engagement_key),
        )

    job = bool(getattr(args, "job", False))
    timeout = args.timeout
    if timeout is None:
        budget = (campaign.run_budget.get("max_total_time") if campaign else None) or 0
        timeout = budget + JOB_MARGIN_SECONDS if job and budget else DEFAULT_TIMEOUT_SECONDS
    if timeout <= DEADLINE_MARGIN_SECONDS:
        raise AssessError(
            f"fuzz: --timeout must exceed {DEADLINE_MARGIN_SECONDS}s, the time the driver keeps "
            "to stop its tool and write its receipt"
        )
    if not job:
        timeout = int(enforce_caller_timeout_ceiling(timeout, verb="fuzz"))
    if campaign is not None:
        _require_budget_fits(driver, campaign, action, timeout=timeout, job=job, config=args.config)

    staged, digest = stage_driver(engagement_dir)
    key = engagement_dir.name
    command = [
        "python3", "-I",
        f"/engagements/{key}/{staged.relative_to(engagement_dir).as_posix()}",
        "--engagement-root", f"/engagements/{key}",
        "--driver-sha256", digest,
        "--deadline-seconds", str(timeout - DEADLINE_MARGIN_SECONDS),
        *identity_flags,
        action,
    ]
    if args.config:
        command += ["--config", args.config]
    if getattr(args, "profile", None):
        command += ["--profile", args.profile]
    if getattr(args, "crash", None):
        command += ["--crash", args.crash]
    if action == "reproduce":
        command += ["--count", str(args.count)]

    subject = f" {campaign.campaign_id} ({campaign.target_id})" if campaign else ""
    intent = args.intent or f"fuzz {action}{subject} via the shipped runtime driver"
    technique = "HEALTH" if action == "check-toolchain" else "FUZZ"
    agent_name = _resolve_agent_name(args.kali_agent_id, phase=args.phase, warn=True)

    if job:
        _start_job(args, command, technique=technique, intent=intent, timeout=timeout,
                   agent_name=agent_name, engagement_dir=engagement_dir)
        print(
            f"fuzz campaign: started as a kali job running the driver; `vigil assess kali job "
            f"status <job-id>` reports it, and the driver writes its receipt under "
            f"tools/fuzz-state/runs/{campaign.campaign_id}/",
            file=sys.stderr,
        )
        return

    result = kali_exec(
        command,
        technique=technique,
        intent=intent,
        probe_kind=_PROBE_KIND[action],
        phase=args.phase,
        timeout=timeout,
        agent_name=agent_name,
        engagement_dir=engagement_dir,
        force=bool(args.force),
        container_name=args.container_name,
        config=cfg,
        tool_name="python3",
        no_target_requests=NO_TARGET_REQUESTS,
    )
    _emit(action, result, staged=staged.relative_to(engagement_dir).as_posix(), digest=digest, config=args.config)


def _start_job(args, command, *, technique, intent, timeout, agent_name, engagement_dir) -> None:
    from assess.commands import kali_job

    kali_job._run_start(
        argparse.Namespace(
            technique=technique,
            intent=intent,
            probe_kind=_PROBE_KIND["campaign"],
            phase=args.phase,
            target_host=None,
            timeout=timeout,
            destructive=False,
            agent_id=agent_name,
            identity=None,
            identity_env=None,
            identity_scope="",
            identity_target="",
            no_target_requests=NO_TARGET_REQUESTS,
            container_name=args.container_name,
            parent_command_run_id=None,
            engagement_dir=str(engagement_dir),
            command=command,
        )
    )


def _driver_result(stdout_path: str) -> dict[str, Any] | None:
    """The driver's one JSON result line: the last non-empty line of its stdout."""
    try:
        text = Path(stdout_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in reversed(text.splitlines()):
        if line.strip():
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                return None
            return parsed if isinstance(parsed, dict) else None
    return None


def _emit(action: str, result: KaliResult, *, staged: str, digest: str, config: str | None) -> None:
    driver_result = _driver_result(result.stdout_path)
    print(
        json.dumps(
            {
                "action": action,
                "driver_result": driver_result,
                "run": {
                    "run_id": result.run_id,
                    "status": result.status,
                    "return_code": result.return_code,
                    "duration_ms": result.duration_ms,
                    "timed_out": result.timed_out,
                    "audit_finalized": result.audit_finalized,
                    "stdout_path": result.stdout_path,
                    "stderr_path": result.stderr_path,
                    "resolved_argv": result.resolved_argv,
                },
                "driver": {"staged_path": staged, "sha256": digest},
            },
            ensure_ascii=False,
        )
    )
    outcome = (driver_result or {}).get("outcome")
    if driver_result is None:
        print(
            f"fuzz {action}: the driver printed no result (run status {result.status}); its "
            f"output is in {result.stderr_path}",
            file=sys.stderr,
        )
    elif outcome in ("refused", "failed"):
        print(f"fuzz {action} {outcome}: {driver_result.get('reason')}", file=sys.stderr)
    elif outcome == "crashed":
        count = driver_result.get("crash_count", len(driver_result.get("crashes") or []))
        print(
            f"fuzz {action}: {count} crash artifact(s) listed in driver_result.crashes; triage "
            f"each with `vigil assess fuzz minimize --config {config} --crash <path>` then "
            f"`vigil assess fuzz reproduce --config {config} --crash <path>.min`",
            file=sys.stderr,
        )
    code = 7 if not result.audit_finalized else kali_exit_code(result.status)
    if not code and driver_result is None:
        code = kali_exit_code("failed")
    if code:
        sys.exit(code)
