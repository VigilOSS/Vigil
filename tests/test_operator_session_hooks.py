"""Executable contracts for the compaction and session-end operator hooks.

Both scripts run on a path where failure is expensive and invisible: one steers
every compaction of a live engagement, the other fires while a session is
already on its way out.  These tests exercise the real scripts as the clients
invoke them — hook JSON on stdin, exit status inspected — rather than asserting
on their text.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import shlex
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
HOOKS_DIR = REPO_ROOT / "agent" / "scripts" / "hooks"
PRE_COMPACT = HOOKS_DIR / "pre-compact.sh"
POST_COMPACT_RESUME = HOOKS_DIR / "post-compact-resume.sh"
SESSION_END = HOOKS_DIR / "session-end.sh"
POST_TOOL_LOG = HOOKS_DIR / "post-tool-log.sh"
CLAUDE_SETTINGS = REPO_ROOT / "agent" / ".claude" / "settings.json"
CODEX_CONFIG = REPO_ROOT / "agent" / ".codex" / "config.toml"


def _engagement(
    tmp_path: Path,
    *,
    status: str = "in_progress",
    engagement_type: str | None = None,
) -> Path:
    engagement_dir = tmp_path / "engagement"
    engagement_dir.mkdir()
    scope = {"status": status}
    if engagement_type is not None:
        scope["engagement_type"] = engagement_type
    (engagement_dir / "scope.json").write_text(
        json.dumps(scope), encoding="utf-8"
    )
    return engagement_dir


def _run_hook(
    script: Path,
    payload: object,
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    stdin: str | None = None,
    trace: bool = False,
    timeout: float = 60,
) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    environment.pop("ENGAGEMENT_DIR", None)
    environment.pop("VIGIL_AGENT_ROOT", None)
    environment.pop("VIGIL_CLIENT_NAME", None)
    environment.pop("VIGIL_OPERATOR_MODE", None)
    environment.pop("VIGIL_CLI", None)
    if env:
        environment.update(env)
    return subprocess.run(
        ["bash", *(["-x"] if trace else []), str(script)],
        input=json.dumps(payload) if stdin is None else stdin,
        capture_output=True,
        text=True,
        cwd=str(cwd),
        env=environment,
        timeout=timeout,
    )


# --------------------------------------------------------------------------
# pre-compact.sh
# --------------------------------------------------------------------------


@pytest.mark.parametrize("trigger", ["manual", "auto"])
def test_pre_compact_emits_the_contract_for_both_triggers(
    tmp_path: Path, trigger: str
) -> None:
    """Auto-compaction fires unannounced; a manual-only contract would be absent
    exactly when nobody is watching."""
    engagement_dir = _engagement(tmp_path)
    result = _run_hook(
        PRE_COMPACT,
        {"trigger": trigger, "cwd": str(engagement_dir), "hook_event_name": "PreCompact"},
        cwd=engagement_dir,
    )
    assert result.returncode == 0
    assert result.stdout.strip()
    assert "vigil assess resume-brief" in result.stdout
    assert "vigil assess operator-checkpoint show" in result.stdout


def test_pre_compact_steers_a_specialist_summary_as_the_specialist(tmp_path: Path) -> None:
    """A dispatched specialist's summary must not be told it replaces an operator
    session or to reload an operator core, whatever mode the operator runs."""
    engagement_dir = _engagement(tmp_path, engagement_type="web")
    (engagement_dir / "COMPACT.md").write_text("OPERATOR-LOCAL-RULE\n", encoding="utf-8")
    result = _run_hook(
        PRE_COMPACT,
        {"trigger": "auto", "cwd": str(engagement_dir), "agent_type": "code-vuln-hunter"},
        cwd=engagement_dir,
        env={"VIGIL_OPERATOR_MODE": "web"},
    )
    assert result.returncode == 0
    assert "`code-vuln-hunter`" in result.stdout
    assert "dispatch packet" in result.stdout
    assert "operator mode" not in result.stdout
    assert "resume-brief" not in result.stdout
    assert "OPERATOR-LOCAL-RULE" not in result.stdout

    operator = _run_hook(
        PRE_COMPACT,
        {"trigger": "auto", "cwd": str(engagement_dir), "agent_type": "operator"},
        cwd=engagement_dir,
        env={"VIGIL_OPERATOR_MODE": "web"},
    )
    assert "session-selected `web` operator mode" in operator.stdout


def test_pre_compact_appends_engagement_local_compact_md(tmp_path: Path) -> None:
    """An engagement adds rules without editing the shared hook."""
    engagement_dir = _engagement(tmp_path)
    addition = "- Keep the tenant id mapping verbatim.\n"
    (engagement_dir / "COMPACT.md").write_text(addition, encoding="utf-8")
    result = _run_hook(
        PRE_COMPACT,
        {"trigger": "manual", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
    )
    assert result.returncode == 0
    assert result.stdout.rstrip().endswith(addition.rstrip())
    assert len(result.stdout) > len(addition)


def test_pre_compact_can_render_a_stable_prompt_without_local_additions(
    tmp_path: Path,
) -> None:
    """Codex's saved compact_prompt must not freeze a mutable COMPACT.md."""
    engagement_dir = _engagement(tmp_path)
    (engagement_dir / "COMPACT.md").write_text("STALE-LOCAL-RULE\n", encoding="utf-8")

    result = _run_hook(
        PRE_COMPACT,
        {
            "trigger": "manual-or-auto",
            "cwd": str(engagement_dir),
            "include_engagement_additions": False,
        },
        cwd=engagement_dir,
        env={"VIGIL_OPERATOR_MODE": "web"},
    )

    assert result.returncode == 0
    assert "STALE-LOCAL-RULE" not in result.stdout
    assert "session-selected `web`" not in result.stdout
    assert "session-selected `code`" not in result.stdout
    # Rendered once per engagement, it serves every mode: it names where the session's
    # mode lives and carries no mode-specific hydration list.
    assert "VIGIL_OPERATOR_MODE" in result.stdout
    assert "vigil engagement mode" in result.stdout
    for command in ("vigil assess resume-brief", "vigil remediation -k",
                    "vigil assess check-phase-readiness --phase report", "vigil assess code-coverage"):
        assert command not in result.stdout


def test_pre_compact_names_commands_with_the_bound_helper(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path)
    helper = "/opt/acme vigil/bin/vigil"

    result = _run_hook(
        PRE_COMPACT,
        {"trigger": "auto", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        env={"VIGIL_OPERATOR_MODE": "web", "VIGIL_CLI": helper},
    )

    assert result.returncode == 0
    assert f"'{helper}' assess resume-brief" in result.stdout
    assert f"'{helper}' assess check-phase-readiness --phase report" in result.stdout
    assert not [line for line in result.stdout.splitlines() if line.lstrip().startswith("vigil ")]


@pytest.mark.parametrize(
    ("engagement_type", "web_readiness", "code_readiness"),
    [
        ("web", True, False),
        ("code", False, True),
        ("both", False, False),
        ("android", False, False),
        ("blue", False, False),
    ],
    ids=("web", "code", "both", "android", "blue"),
)
def test_pre_compact_emits_mode_correct_operator_guidance(
    tmp_path: Path,
    engagement_type: str,
    web_readiness: bool,
    code_readiness: bool,
) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type=engagement_type)

    result = _run_hook(
        PRE_COMPACT,
        {"trigger": "auto", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
    )

    assert result.returncode == 0
    assert "vigil assess resume-brief" in result.stdout
    assert "vigil assess operator-checkpoint show" in result.stdout
    assert (
        "vigil assess check-phase-readiness --phase report" in result.stdout
    ) is web_readiness
    assert ("vigil assess code-coverage" in result.stdout) is code_readiness


def test_pre_compact_uses_neutral_guidance_when_mode_is_unavailable(
    tmp_path: Path,
) -> None:
    engagement_dir = _engagement(tmp_path)

    result = _run_hook(
        PRE_COMPACT,
        {"trigger": "auto", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
    )

    assert result.returncode == 0
    assert result.stdout.strip()
    assert "vigil assess check-phase-readiness --phase report" not in result.stdout
    assert "vigil assess code-coverage" not in result.stdout


@pytest.mark.parametrize(
    ("operator_mode", "web_readiness", "code_readiness"),
    [
        ("web", True, False),
        ("code", False, True),
        ("android", False, False),
        ("blue", False, False),
        ("remediation", False, False),
    ],
    ids=("web", "code", "android", "blue", "remediation"),
)
def test_pre_compact_uses_the_session_selected_operator_mode(
    tmp_path: Path,
    operator_mode: str,
    web_readiness: bool,
    code_readiness: bool,
) -> None:
    """A dual-capability engagement has no globally selected operator core."""
    engagement_dir = _engagement(tmp_path, engagement_type="offensive")
    (engagement_dir / "scope.json").write_text(
        json.dumps(
            {
                "status": "in_progress",
                "engagement_type": "offensive",
                "tracks": {"web": True, "code": True},
            }
        ),
        encoding="utf-8",
    )

    result = _run_hook(
        PRE_COMPACT,
        {"trigger": "auto", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        env={"VIGIL_OPERATOR_MODE": operator_mode},
    )

    assert result.returncode == 0
    assert f"session-selected `{operator_mode}` operator mode" in result.stdout
    assert (
        "vigil assess check-phase-readiness --phase report" in result.stdout
    ) is web_readiness
    assert ("vigil assess code-coverage" in result.stdout) is code_readiness


def test_pre_compact_does_not_choose_a_mode_for_a_dual_capability_engagement(
    tmp_path: Path,
) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="offensive")
    (engagement_dir / "scope.json").write_text(
        json.dumps(
            {
                "status": "in_progress",
                "engagement_type": "offensive",
                "tracks": {"web": True, "code": True},
            }
        ),
        encoding="utf-8",
    )

    result = _run_hook(
        PRE_COMPACT,
        {"trigger": "auto", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
    )

    assert result.returncode == 0
    assert "vigil engagement mode" in result.stdout
    assert "vigil assess check-phase-readiness --phase report" not in result.stdout
    assert "vigil assess code-coverage" not in result.stdout


@pytest.mark.parametrize(
    ("operator_mode", "include_additions"),
    [
        ("web", True),
        ("code", True),
        ("blue", True),
        ("android", True),
        (None, True),
        ("web", False),
    ],
    ids=("web", "code", "blue", "android", "no-mode", "codex-stable-prompt"),
)
def test_pre_compact_names_the_trigger_loaded_resume_rule(
    tmp_path: Path, operator_mode: str | None, include_additions: bool
) -> None:
    """The resume rule loads only on resume/compaction, so every compaction
    contract outside remediation must name the file the next turn reads."""
    engagement_dir = _engagement(tmp_path)
    payload: dict[str, object] = {"trigger": "auto", "cwd": str(engagement_dir)}
    if not include_additions:
        payload["include_engagement_additions"] = False
    result = _run_hook(
        PRE_COMPACT,
        payload,
        cwd=engagement_dir,
        env={"VIGIL_OPERATOR_MODE": operator_mode} if operator_mode else None,
    )
    assert result.returncode == 0
    assert "agent/rules/resume.md" in result.stdout


def test_pre_compact_uses_remediation_case_state_in_remediation_mode(
    tmp_path: Path,
) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="remediation")
    result = _run_hook(
        PRE_COMPACT,
        {"trigger": "auto", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        env={"VIGIL_OPERATOR_MODE": "remediation"},
    )
    assert result.returncode == 0
    assert "vigil remediation -k <key> list" in result.stdout
    assert "vigil assess resume-brief" not in result.stdout


@pytest.mark.parametrize(
    "stdin_text",
    ["", "not json at all", "{", '{"trigger": null}', '{"unrelated": 1}'],
)
def test_pre_compact_never_blocks_compaction_on_a_malformed_payload(
    tmp_path: Path, stdin_text: str
) -> None:
    """Exit 2 from a PreCompact hook BLOCKS compaction outright, which would
    wedge a session at its context limit.  No input can produce it."""
    engagement_dir = _engagement(tmp_path)
    result = _run_hook(
        PRE_COMPACT, None, cwd=engagement_dir, stdin=stdin_text
    )
    assert result.returncode == 0
    assert result.returncode != 2
    assert result.stdout.strip()


def test_pre_compact_still_emits_the_contract_outside_any_engagement(
    tmp_path: Path,
) -> None:
    """The contract is standing doctrine; it does not depend on resolving an
    engagement.  Only the optional COMPACT.md section does."""
    elsewhere = tmp_path / "not-an-engagement"
    elsewhere.mkdir()
    result = _run_hook(PRE_COMPACT, {"trigger": "auto"}, cwd=elsewhere)
    assert result.returncode == 0
    assert result.stdout.strip()


# --------------------------------------------------------------------------
# post-compact-resume.sh
# --------------------------------------------------------------------------


def _mode_cli(tmp_path: Path, *, mode: str | None = None, prompt: str | None = None,
              exit_code: int = 0, stderr: str = "", sleep: float = 0) -> Path:
    """A stand-in `engagement mode --json` helper; the hook receives it as VIGIL_CLI."""
    bin_dir = tmp_path / "mode-bin"
    bin_dir.mkdir(exist_ok=True)
    helper = bin_dir / "vigil helper"
    record = {"mode": mode, "prompt": prompt}
    helper.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys, time\n"
        f"time.sleep({sleep})\n"
        "assert sys.argv[1:] == ['engagement', 'mode', '--json'], sys.argv\n"
        "assert os.environ['VIGIL_SESSION_ENGAGEMENT_DIR'] == os.getcwd()\n"
        f"sys.stderr.write({stderr!r})\n"
        f"print(json.dumps({record!r}))\n"
        f"sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    helper.chmod(0o755)
    return helper


def _resume(engagement_dir: Path, cli: Path | None, mode: str | None, **payload: object) -> subprocess.CompletedProcess[str]:
    env = {"VIGIL_CLI": str(cli)} if cli else {"PATH": "/usr/bin:/bin:" + str(Path(shutil.which("jq") or "jq").parent)}
    if mode:
        env["VIGIL_OPERATOR_MODE"] = mode
    return _run_hook(
        POST_COMPACT_RESUME,
        {"source": "compact", "cwd": str(engagement_dir), "hook_event_name": "SessionStart", **payload},
        cwd=engagement_dir,
        env=env,
    )


@pytest.mark.parametrize("operator_mode", ["web", "code", "blue", "android"])
def test_post_compact_resume_states_the_verified_mode_prompt_and_files(
    tmp_path: Path, operator_mode: str
) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="offensive")
    (engagement_dir / "ENGAGEMENT.md").write_text("# Acme\n", encoding="utf-8")
    prompt = f"/opt/acme-vigil/agent/operator-core-{operator_mode}.md"
    cli = _mode_cli(tmp_path, mode=operator_mode, prompt=prompt)

    result = _resume(engagement_dir, cli, operator_mode)

    assert result.returncode == 0
    assert prompt in result.stdout
    assert f"'{cli}' assess resume-brief" in result.stdout
    assert "agent/rules/resume.md" in result.stdout
    assert "ENGAGEMENT.md present" in result.stdout
    assert "RESUME.md absent" in result.stdout
    assert "COMPACT.md absent" in result.stdout
    assert "STOP" not in result.stdout
    assert "vigil assess" not in result.stdout.replace(f"'{cli}' assess", "")


def test_post_compact_resume_inlines_compact_md(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="web")
    (engagement_dir / "COMPACT.md").write_text(
        "Preserve the engagement-local sentinel: COBALT-ORCHID.\n", encoding="utf-8"
    )
    cli = _mode_cli(tmp_path, mode="web", prompt="/opt/acme-vigil/agent/AGENTS.md")

    result = _resume(engagement_dir, cli, "web")

    assert result.returncode == 0
    assert str(engagement_dir / "COMPACT.md") in result.stdout
    assert result.stdout.rstrip().endswith("COBALT-ORCHID.")


def test_post_compact_resume_cuts_compact_md_to_the_context_limit_and_says_so(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="web")
    lines = [f"- rule {index:04d}: keep tenant mapping {index} verbatim ü" for index in range(400)]
    (engagement_dir / "COMPACT.md").write_text("\n".join(lines) + "\nFINAL-SENTINEL\n", encoding="utf-8")
    size = (engagement_dir / "COMPACT.md").stat().st_size
    cli = _mode_cli(tmp_path, mode="web", prompt="/opt/acme-vigil/agent/AGENTS.md")

    result = _resume(engagement_dir, cli, "web")

    assert result.returncode == 0
    assert len(result.stdout.encode()) <= 5000
    assert lines[0] in result.stdout
    assert "FINAL-SENTINEL" not in result.stdout
    marker = result.stdout.rstrip().splitlines()[-1]
    assert f"of {size} bytes" in marker
    assert str(engagement_dir / "COMPACT.md") in marker
    shown = result.stdout.split("cannot replace or rescind it.\n\n", 1)[1].rsplit("\n[", 1)[0] + "\n"
    assert f"{len(shown.encode())} of {size} bytes" in marker
    assert all(line in lines for line in shown.splitlines())


@pytest.mark.parametrize(
    ("cli_kwargs", "reason"),
    [
        ({"exit_code": 1, "stderr": "operator mode 'web' is not enabled for this engagement\n"},
         "operator mode 'web' is not enabled for this engagement"),
        ({"mode": "web", "prompt": None}, "printed no mode and prompt"),
        ({"mode": "web", "prompt": "/x", "sleep": 10}, "timed out after 2.5 s"),
    ],
    ids=("helper-refuses", "helper-prints-nothing", "helper-hangs"),
)
def test_post_compact_resume_fails_open_when_the_mode_cannot_be_verified(
    tmp_path: Path, cli_kwargs: dict, reason: str
) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="web")
    cli = _mode_cli(tmp_path, **cli_kwargs)

    result = _resume(engagement_dir, cli, "web")

    assert result.returncode == 0
    assert reason in result.stdout
    assert f"'{cli}' engagement mode" in result.stdout
    assert f"'{cli}' assess resume-brief" in result.stdout
    assert "STOP" not in result.stdout


def test_post_compact_resume_fails_open_without_a_helper(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="web")

    result = _resume(engagement_dir, None, "web")

    assert result.returncode == 0
    assert "vigil engagement mode" in result.stdout
    assert "vigil assess resume-brief" in result.stdout
    assert "STOP" not in result.stdout


def test_post_compact_resume_stops_when_the_helper_resolves_another_mode(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="offensive")
    cli = _mode_cli(tmp_path, mode="code", prompt="/opt/acme-vigil/agent/operator-core-code.md")

    result = _resume(engagement_dir, cli, "web")

    assert result.returncode == 0
    assert "STOP" in result.stdout
    assert "assess resume-brief" not in result.stdout


def test_post_compact_resume_stops_without_a_session_mode(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="offensive")
    result = _resume(engagement_dir, None, None)
    assert result.returncode == 0
    assert "vigil engagement mode" in result.stdout
    assert "STOP" in result.stdout


def test_post_compact_resume_uses_the_engagements_remediation_case_commands(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="remediation")
    cli = _mode_cli(tmp_path, mode="remediation", prompt="/opt/acme-vigil/agent/operator-core-remediation.md")

    result = _resume(engagement_dir, cli, "remediation")

    assert result.returncode == 0
    assert f"'{cli}' remediation -k engagement list" in result.stdout
    assert "PROJECT.md" in result.stdout
    assert "resume-brief" not in result.stdout


def test_post_compact_resume_restores_a_specialist_without_an_operator_core(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path, engagement_type="web")
    cli = _mode_cli(tmp_path, mode="web", prompt="/opt/acme-vigil/agent/AGENTS.md")

    result = _resume(engagement_dir, cli, "web", agent_type="code-vuln-hunter")

    assert result.returncode == 0
    assert "code-vuln-hunter" in result.stdout
    assert "/opt/acme-vigil/agent/AGENTS.md" not in result.stdout
    assert "resume-brief" not in result.stdout


@pytest.mark.parametrize(
    ("source", "status"),
    [("startup", "in_progress"), ("compact", "closed")],
    ids=("ordinary-start", "closed-engagement"),
)
def test_post_compact_resume_is_silent_outside_a_live_compaction(
    tmp_path: Path, source: str, status: str
) -> None:
    engagement_dir = _engagement(tmp_path, status=status)

    result = _run_hook(
        POST_COMPACT_RESUME,
        {"source": source, "cwd": str(engagement_dir)},
        cwd=engagement_dir,
    )

    assert result.returncode == 0
    assert result.stdout == ""


def test_pre_compact_degrades_when_the_engagement_lib_is_missing(
    tmp_path: Path,
) -> None:
    """A truncated install must not turn compaction into an error."""
    lone_hooks = tmp_path / "scripts" / "hooks"
    lone_hooks.mkdir(parents=True)
    script = lone_hooks / "pre-compact.sh"
    shutil.copy2(PRE_COMPACT, script)
    engagement_dir = _engagement(tmp_path)

    result = _run_hook(
        script, {"trigger": "manual", "cwd": str(engagement_dir)}, cwd=engagement_dir
    )
    assert result.returncode == 0
    assert result.stdout.strip()


def test_compaction_steering_is_registered_for_claude_and_codex() -> None:
    """Pin each client's distinct, documented compaction mechanism."""
    claude_settings = json.loads(CLAUDE_SETTINGS.read_text(encoding="utf-8"))
    assert claude_settings["env"]["CLAUDE_CODE_AUTO_COMPACT_WINDOW"] == "510000"
    claude_hooks = claude_settings["hooks"]
    pre_compact = claude_hooks.get("PreCompact", [])
    assert pre_compact, (
        "agent/.claude/settings.json no longer registers PreCompact; Claude "
        "compaction now runs unsteered and the docs' 'run nothing afterwards' "
        "advice is wrong."
    )
    assert all("matcher" not in entry for entry in pre_compact), (
        "A matcher on PreCompact narrows it away from automatic compaction, "
        "which is the case the docs promise is covered."
    )
    assert any(
        "pre-compact.sh" in hook["command"]
        for entry in pre_compact
        for hook in entry["hooks"]
    )

    codex_config = tomllib.loads(CODEX_CONFIG.read_text(encoding="utf-8"))
    codex_hooks = codex_config.get("hooks", {})
    assert "PreCompact" not in codex_hooks, (
        "Codex ignores PreCompact stdout, so registering the canonical renderer "
        "there would look wired while leaving its summarizer unsteered."
    )
    assert codex_config["compact_prompt"] == "__VIGIL_RENDER_COMPACT_PROMPT__"
    assert codex_config["model_auto_compact_token_limit"] == 510_000
    session_start = codex_hooks["SessionStart"]
    assert len(session_start) == 1
    assert session_start[0]["matcher"] == "^compact$"
    assert "post-compact-resume.sh" in session_start[0]["hooks"][0]["command"]


# --------------------------------------------------------------------------
# session-end.sh
# --------------------------------------------------------------------------


def _fake_vigil(bin_dir: Path, capture: Path, *, exit_code: int = 0) -> None:
    """A `vigil` on PATH that appends its argv and environment to a capture file."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    executable = bin_dir / "vigil"
    executable.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        f"capture = {str(capture)!r}\n"
        "with open(capture, 'a', encoding='utf-8') as handle:\n"
        "    handle.write(json.dumps({\n"
        "        'argv': sys.argv[1:],\n"
        "        'engagement_dir_env': os.environ.get('ENGAGEMENT_DIR'),\n"
        "    }) + '\\n')\n"
        f"sys.exit({exit_code})\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)


def _session_end_env(bin_dir: Path, **extra: str) -> dict[str, str]:
    env = {"PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}
    env.update(extra)
    return env


def _captured(capture: Path) -> list[dict]:
    if not capture.exists():
        return []
    return [json.loads(line) for line in capture.read_text().splitlines() if line]


SessionEnd = Callable[..., tuple[subprocess.CompletedProcess[str], list[dict]]]


@pytest.fixture
def session_end(tmp_path: Path) -> SessionEnd:
    """Drive the real session-end hook against a fake `vigil` on PATH.

    ``run(payload, cwd=..., exit_code=..., stdin=..., **env)`` returns the
    hook's CompletedProcess and the receipts the launcher captured so far. The
    launcher's exit code stays a per-call parameter, so a test can still drive
    a failing backend and then a working one against the same capture file.
    """
    bin_dir = tmp_path / "bin"
    capture = tmp_path / "capture.jsonl"

    def run(
        payload: object, *, cwd: Path, exit_code: int = 0, stdin: str | None = None, **env: str
    ) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
        _fake_vigil(bin_dir, capture, exit_code=exit_code)
        result = _run_hook(
            SESSION_END, payload, cwd=cwd, env=_session_end_env(bin_dir, **env), stdin=stdin
        )
        return result, _captured(capture)

    return run


def test_session_end_records_one_activity_receipt_with_an_explicit_engagement_selector(
    tmp_path: Path, session_end: SessionEnd
) -> None:
    engagement_dir = _engagement(tmp_path)

    result, calls = session_end(
        {"session_id": "s-1", "reason": "other", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        VIGIL_CLIENT_NAME="claude",
    )

    assert result.returncode == 0
    assert len(calls) == 1
    argv = calls[0]["argv"]
    assert argv[:2] == ["assess", "--engagement-dir"]
    assert argv[2] == str(engagement_dir)
    assert argv[3:6] == ["--actor-kind", "hook", "log"]
    assert argv[6:8] == ["session-end-hook", "Client session ended"]
    assert "client=claude" in argv[8]
    assert "session=s-1" in argv[8]
    assert "reason=other" in argv[8]
    assert "current operator checkpoint" in argv[9]
    assert "operator-checkpoint" not in argv

    # ENGAGEMENT_DIR is an artifact-path variable that never selects assessment
    # state; setting it would risk a loud disagreement warning from a hook that
    # must stay silent.
    assert calls[0]["engagement_dir_env"] is None


def test_session_end_receipt_is_factual_and_does_not_replace_operator_intent(
    tmp_path: Path, session_end: SessionEnd
) -> None:
    """The hook records only the client lifecycle fact in normal activity.

    The operator checkpoint remains the current human-meaningful resume pointer.
    """
    engagement_dir = _engagement(tmp_path)

    _result, calls = session_end(
        {"session_id": "s-1", "reason": "clear", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
    )

    argv = calls[0]["argv"]
    assert argv[3:6] == ["--actor-kind", "hook", "log"]
    assert "reason=clear" in argv[8]
    assert "operator-checkpoint" not in argv
    for guessed in ("--finding", "--agent-id", "--command-run", "--artifact"):
        assert guessed not in argv


def test_session_end_is_idempotent_for_a_repeated_event(
    tmp_path: Path, session_end: SessionEnd
) -> None:
    """A duplicate row in an immutable operator-facing record is worse than a
    missing one."""
    engagement_dir = _engagement(tmp_path)
    payload = {"session_id": "s-1", "reason": "other", "cwd": str(engagement_dir)}

    first, _first_calls = session_end(payload, cwd=engagement_dir)
    second, calls = session_end(payload, cwd=engagement_dir)

    assert first.returncode == 0
    assert second.returncode == 0
    assert len(calls) == 1
    assert (engagement_dir / ".hook_session_end_seen").is_file()


def test_session_end_missing_ids_are_idempotent_per_normalized_client(
    tmp_path: Path, session_end: SessionEnd
) -> None:
    """A missing client session id must not merge different client exits.

    Claude and Codex can both operate on one engagement. Their fallback
    ``unknown-session`` receipts remain distinct even when the exit reason is
    identical, while each client's own repeat is still bounded.
    """
    engagement_dir = _engagement(tmp_path)
    payload = {"reason": "other", "cwd": str(engagement_dir)}

    for client in ("claude", "codex"):
        _result, calls = session_end(payload, cwd=engagement_dir, VIGIL_CLIENT_NAME=client)

    assert len(calls) == 2
    assert {call["argv"][8].split()[0] for call in calls} == {
        "client=claude",
        "client=codex",
    }
    assert (engagement_dir / ".hook_session_end_seen").read_text().splitlines() == [
        "claude|unknown-session|other",
        "codex|unknown-session|other",
    ]


def test_session_end_distinguishes_clear_from_the_eventual_exit(
    tmp_path: Path, session_end: SessionEnd
) -> None:
    """`/clear` and the real exit are different events of one session; both are
    worth a marker, and neither is a duplicate of the other."""
    engagement_dir = _engagement(tmp_path)

    for reason in ("clear", "other"):
        _result, calls = session_end(
            {"session_id": "s-1", "reason": reason, "cwd": str(engagement_dir)},
            cwd=engagement_dir,
        )

    assert len(calls) == 2


def test_session_end_exits_zero_and_retries_later_when_the_backend_is_down(
    tmp_path: Path, session_end: SessionEnd
) -> None:
    """A failing checkpoint must neither error the exit nor consume the marker."""
    engagement_dir = _engagement(tmp_path)
    payload = {"session_id": "s-1", "reason": "other", "cwd": str(engagement_dir)}

    result, _calls = session_end(payload, cwd=engagement_dir, exit_code=1)

    assert result.returncode == 0
    seen = engagement_dir / ".hook_session_end_seen"
    assert not seen.exists() or "s-1|other" not in seen.read_text()

    # The claim was released, so a later event for the same session can record.
    _retry, calls = session_end(payload, cwd=engagement_dir, exit_code=0)
    assert len(calls) == 2


def test_session_end_exits_zero_with_no_runner_available(tmp_path: Path) -> None:
    """No `vigil` on PATH and no assess.py beside the hook: still a clean exit."""
    engagement_dir = _engagement(tmp_path)
    scripts_dir = tmp_path / "scripts"
    lone_hooks = scripts_dir / "hooks"
    lone_hooks.mkdir(parents=True)
    script = lone_hooks / "session-end.sh"
    shutil.copy2(SESSION_END, script)
    # The engagement-resolution lib is present; only the runners are absent.
    shutil.copytree(HOOKS_DIR.parent / "lib", scripts_dir / "lib")
    path_without_vigil = _path_without_vigil(tmp_path)

    result = _run_hook(
        script,
        {"session_id": "s-1", "reason": "other", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        env={"PATH": path_without_vigil},
    )
    assert result.returncode == 0
    # The claim was taken and then released, so nothing is left blocking a retry.
    assert not (engagement_dir / ".hook_session_end_seen").read_text().strip()


def test_session_end_is_a_silent_no_op_when_jq_is_unusable(tmp_path: Path) -> None:
    """Every Vigil hook degrades to a no-op without a working jq, never an error.

    Without jq the scope status cannot be read, and a checkpoint must not be
    written against an engagement whose state the hook could not confirm.
    """
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    broken = tmp_path / "broken-bin"
    broken.mkdir()
    (broken / "jq").write_text("#!/usr/bin/env bash\nexit 127\n", encoding="utf-8")
    (broken / "jq").chmod(0o755)

    result = _run_hook(
        SESSION_END,
        {"session_id": "s-1", "reason": "other", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        env={"PATH": f"{broken}:{tmp_path / 'bin'}:{os.environ.get('PATH', '')}"},
    )
    assert result.returncode == 0
    assert _captured(capture) == []


@pytest.mark.parametrize("stdin_text", ["", "garbage", "{"])
def test_session_end_exits_zero_on_a_malformed_payload(
    tmp_path: Path, session_end: SessionEnd, stdin_text: str
) -> None:
    engagement_dir = _engagement(tmp_path)

    result, _calls = session_end(None, cwd=engagement_dir, stdin=stdin_text)
    assert result.returncode == 0


def test_session_end_does_not_checkpoint_a_closed_engagement(
    tmp_path: Path, session_end: SessionEnd
) -> None:
    """Reopening a client in a finished engagement must not grow new rows."""
    engagement_dir = _engagement(tmp_path, status="completed")

    result, calls = session_end(
        {"session_id": "s-1", "reason": "other", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
    )
    assert result.returncode == 0
    assert calls == []


def test_session_end_outside_any_engagement_is_a_silent_no_op(
    tmp_path: Path, session_end: SessionEnd
) -> None:
    elsewhere = tmp_path / "not-an-engagement"
    elsewhere.mkdir()

    result, calls = session_end({"session_id": "s-1", "reason": "other"}, cwd=elsewhere)
    assert result.returncode == 0
    assert result.stderr == ""
    assert calls == []


def test_session_end_drops_an_unrecognized_client_name(
    tmp_path: Path, session_end: SessionEnd
) -> None:
    """`--client-name` is a closed set in the verb; an unknown label must not
    cost the whole checkpoint to an argparse rejection."""
    engagement_dir = _engagement(tmp_path)

    _result, calls = session_end(
        {"session_id": "s-1", "reason": "other", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        VIGIL_CLIENT_NAME="something-else",
    )

    argv = calls[0]["argv"]
    assert "--client-name" not in argv


@pytest.mark.parametrize("client", ["claude", "codex", "goose", "kimi", "opencode", "pi", "zcode"])
def test_session_end_records_every_launcher_client_name(
    tmp_path: Path, session_end: SessionEnd, client: str
) -> None:
    engagement_dir = _engagement(tmp_path)

    _result, calls = session_end(
        {"session_id": "s-1", "reason": "other", "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        VIGIL_CLIENT_NAME=client,
    )

    argv = calls[0]["argv"]
    assert f"client={client}" in argv[8]


# --------------------------------------------------------------------------
# post-tool-log.sh
# --------------------------------------------------------------------------


def _isolated_hook(tmp_path: Path, script: Path) -> Path:
    """Copy one hook into a scripts tree of its own, with the shared libs beside it.

    ``$ASSESS_PY`` is resolved relative to the hook, so a copy is the only way a
    test can control which runner the fallback branch finds.
    """
    scripts_dir = tmp_path / "scripts"
    hooks_dir = scripts_dir / "hooks"
    hooks_dir.mkdir(parents=True)
    shutil.copytree(HOOKS_DIR.parent / "lib", scripts_dir / "lib")
    copy = hooks_dir / script.name
    shutil.copy2(script, copy)
    return copy


def _fake_assess_py(scripts_dir: Path, capture: Path) -> Path:
    """An executable ``assess.py`` whose SHEBANG is what makes it work.

    The real one is a PEP 723 script — ``#!/usr/bin/env -S uv run --script`` —
    which provisions its inline dependency set before Python ever sees the file.
    This stand-in encodes the same property in the cheapest form a test can
    assert on: it is a shell script. Executed directly (correct), its shebang
    runs it and the call is recorded. Run as ``python3 assess.py`` (the bug), the
    interpreter chokes and nothing is recorded — exactly as the real script would
    fail once ``log`` needs anything outside the stdlib.
    """
    assess = scripts_dir / "assess.py"
    assess.write_text(
        "#!/bin/sh\n" f'printf "%s\\n" "$*" >> {str(capture)!r}\n' "exit 0\n",
        encoding="utf-8",
    )
    assess.chmod(0o755)
    return assess


def _path_without_vigil(tmp_path: Path) -> str:
    jq = shutil.which("jq")
    assert jq is not None, "jq is required by every Vigil hook"
    bin_dir = tmp_path / "hook-bin"
    bin_dir.mkdir()
    (bin_dir / "jq").symlink_to(jq)
    path = f"{bin_dir}:/usr/bin:/bin"
    assert shutil.which("vigil", path=path) is None
    return path


_BASH_PAYLOAD = {
    "tool_name": "Bash",
    "tool_input": {"command": "whoami"},
    "tool_response": {"stdout": "operator", "exitCode": 0},
    "tool_use_id": "tu-1",
}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _call_identity(client: str, session: str, tool_use_id: str) -> str:
    """The digest naming one native call: its claim marker, spool row and activity metadata."""
    return _sha256(json.dumps([client, session, tool_use_id], separators=(",", ":"), ensure_ascii=False))


def _split_identity_digest(argv: list[str]) -> tuple[list[str], str]:
    """The logger argv without its one ``--identity-digest=`` word, and that digest.

    Every hook row names its call by the digest a replay of the unrecorded-activity
    spool is deduplicated by, so the word is present on every call.
    """
    words = [arg for arg in argv if arg.startswith("--identity-digest=")]
    assert len(words) == 1, argv
    digest = words[0].split("=", 1)[1]
    assert len(digest) == 64
    int(digest, 16)
    return [arg for arg in argv if arg is not words[0]], digest


def _spooled(engagement_dir: Path) -> list[dict]:
    spool = engagement_dir / ".vigil-activity-unrecorded.jsonl"
    if not spool.exists():
        return []
    return [json.loads(line) for line in spool.read_text(encoding="utf-8").splitlines() if line]


def test_post_tool_log_records_through_the_vigil_launcher(tmp_path: Path) -> None:
    """The audit entry is written by `vigil assess log`, not a bare interpreter."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)

    result = _run_hook(
        POST_TOOL_LOG,
        {**_BASH_PAYLOAD, "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        env={"PATH": f"{tmp_path / 'bin'}:{os.environ.get('PATH', '')}"},
    )

    assert result.returncode == 0
    calls = _captured(capture)
    assert len(calls) == 1
    argv = calls[0]["argv"]
    assert argv[:2] == ["assess", "--engagement-dir"]
    assert argv[2] == str(engagement_dir)
    assert argv[3] == "log"
    assert argv[argv.index("--actor-kind") + 1] == "hook"
    assert "bash: whoami" in argv


def test_post_tool_log_fallback_execs_assess_py_through_its_own_shebang(
    tmp_path: Path,
) -> None:
    """With no `vigil` on PATH, assess.py runs DIRECTLY — never under `python3`.

    This is the regression that matters. ``python3 assess.py`` skips the PEP 723
    dependency provisioning the shebang performs; it works today only because
    ``log`` reaches nothing outside the stdlib. This is the audit-logging hook, so
    the failure mode of getting it wrong is a silently missing audit trail.
    """
    engagement_dir = _engagement(tmp_path)
    hook = _isolated_hook(tmp_path, POST_TOOL_LOG)
    capture = tmp_path / "assess-calls.txt"
    _fake_assess_py(hook.parent.parent, capture)

    result = _run_hook(
        hook,
        {**_BASH_PAYLOAD, "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        env={"PATH": _path_without_vigil(tmp_path)},
    )

    assert result.returncode == 0
    assert capture.exists(), (
        "assess.py was never executed through its own shebang — the hook is still "
        "invoking it under a bare interpreter, which skips PEP 723 dependency "
        "provisioning"
    )
    recorded = capture.read_text(encoding="utf-8")
    assert f"--engagement-dir {engagement_dir} log" in recorded
    assert "--actor-kind hook" in recorded


def test_post_tool_log_is_silent_and_clean_when_no_runner_is_available(
    tmp_path: Path,
) -> None:
    """No `vigil`, no assess.py: the tool call is neither blocked nor annotated."""
    engagement_dir = _engagement(tmp_path)
    hook = _isolated_hook(tmp_path, POST_TOOL_LOG)

    result = _run_hook(
        hook,
        {**_BASH_PAYLOAD, "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        env={"PATH": _path_without_vigil(tmp_path)},
    )

    assert result.returncode == 0
    assert result.stdout == ""
    assert result.stderr == ""


def test_post_tool_log_stays_silent_when_the_backend_write_fails(
    tmp_path: Path,
) -> None:
    """A PostToolUse hook fires per tool call; a failed write must not become noise."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture, exit_code=1)

    result = _run_hook(
        POST_TOOL_LOG,
        {**_BASH_PAYLOAD, "cwd": str(engagement_dir)},
        cwd=engagement_dir,
        env={"PATH": f"{tmp_path / 'bin'}:{os.environ.get('PATH', '')}"},
    )

    assert result.returncode == 0
    assert result.stdout == ""
    assert result.stderr == ""
    assert len(_captured(capture)) == 1


def test_post_tool_log_releases_failed_dedup_claim_for_retry(tmp_path: Path) -> None:
    """A transient backend failure must not make the event permanently invisible."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture, exit_code=1)
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ.get('PATH', '')}"}
    payload = {**_BASH_PAYLOAD, "cwd": str(engagement_dir)}

    first = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=env)
    second = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=env)

    assert first.returncode == second.returncode == 0
    assert first.stdout == first.stderr == second.stdout == second.stderr == ""
    assert len(_captured(capture)) == 2
    seen = engagement_dir / ".hook_seen_tool_uses"
    assert not seen.exists() or "tu-1" not in seen.read_text(encoding="utf-8").splitlines()


def test_post_tool_log_spools_a_row_the_backend_did_not_record(tmp_path: Path) -> None:
    """A lost row is kept for replay, keyed by the call identity its metadata also carries."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture, exit_code=1)
    payload = _native_log_payload(engagement_dir)

    result = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=_session_end_env(tmp_path / "bin"))

    assert result.returncode == 0
    assert result.stdout == result.stderr == ""
    digest = _call_identity("opencode", "session-1", "tu-1")
    (call,) = _captured(capture)
    assert _split_identity_digest(call["argv"])[1] == digest
    (row,) = _spooled(engagement_dir)
    assert list(row) == ["recorded_at", "error", "identity_digest", "payload"]
    assert row["payload"] == payload
    assert row["identity_digest"] == digest
    assert row["error"]
    assert datetime.fromisoformat(row["recorded_at"]).tzinfo is not None
    assert not (engagement_dir / ".vigil-hook-claims" / digest).exists()


def test_post_tool_log_spools_an_unnamed_row_by_its_payload_bytes(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path)
    hook = _isolated_hook(tmp_path, POST_TOOL_LOG)
    text = json.dumps({key: value for key, value in _BASH_PAYLOAD.items() if key != "tool_use_id"}
                      | {"cwd": str(engagement_dir)})

    result = _run_hook(hook, None, stdin=text, cwd=engagement_dir, env={"PATH": _path_without_vigil(tmp_path)})

    assert result.returncode == 0
    assert result.stdout == result.stderr == ""
    (row,) = _spooled(engagement_dir)
    assert row["identity_digest"] == _sha256(text)
    assert row["payload"] == json.loads(text)


def test_post_tool_log_does_not_follow_a_symlinked_spool(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture, exit_code=1)
    elsewhere = tmp_path / "elsewhere.jsonl"
    (engagement_dir / ".vigil-activity-unrecorded.jsonl").symlink_to(elsewhere)

    result = _run_hook(POST_TOOL_LOG, _native_log_payload(engagement_dir), cwd=engagement_dir,
                       env=_session_end_env(tmp_path / "bin"))

    assert result.returncode == 0
    assert not elsewhere.exists()


def test_post_tool_log_does_not_spool_a_recorded_row(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path)
    _fake_vigil(tmp_path / "bin", tmp_path / "capture.jsonl")

    result = _run_hook(POST_TOOL_LOG, _native_log_payload(engagement_dir), cwd=engagement_dir,
                       env=_session_end_env(tmp_path / "bin"))

    assert result.returncode == 0
    assert _spooled(engagement_dir) == []


def _native_log_payload(engagement_dir: Path, **identity: str) -> dict:
    return {
        **_BASH_PAYLOAD,
        "cwd": str(engagement_dir),
        "client_name": "opencode",
        "session_id": "session-1",
        **identity,
    }


@pytest.mark.parametrize("changed", ["tool_use_id", "session_id", "client_name"])
def test_post_tool_log_distinguishes_native_calls(tmp_path: Path, changed: str) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    env = _session_end_env(tmp_path / "bin")
    payload = _native_log_payload(engagement_dir)

    first = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=env)
    second = _run_hook(
        POST_TOOL_LOG, {**payload, changed: "distinct"}, cwd=engagement_dir, env=env
    )

    assert first.returncode == second.returncode == 0
    assert len(_captured(capture)) == 2


def test_post_tool_log_claims_one_concurrent_native_delivery(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    env = _session_end_env(tmp_path / "bin")
    payload = {
        **_native_log_payload(engagement_dir),
        "tool_name": "Agent",
        "tool_input": {"subagent_type": "reviewer", "description": "Review changes"},
    }

    def deliver(_: int) -> subprocess.CompletedProcess[str]:
        return _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=env)

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(deliver, range(24)))

    assert all(result.returncode == 0 for result in results)
    assert len(_captured(capture)) == 1


def test_post_tool_log_claim_is_atomic_during_delayed_seen_reads(tmp_path: Path) -> None:
    """Two already-completed empty reads must not both acquire one delivery."""
    engagement_dir = _engagement(tmp_path)
    (engagement_dir / ".hook_seen_tool_uses").write_text("", encoding="utf-8")
    capture = tmp_path / "capture.jsonl"
    bin_dir = tmp_path / "bin"
    _fake_vigil(bin_dir, capture)
    real_grep = shutil.which("grep")
    assert real_grep
    barrier = tmp_path / "read-barrier"
    barrier.mkdir()
    delayed_grep = bin_dir / "grep"
    delayed_grep.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib, subprocess, sys, time\n"
        f"result = subprocess.run([{real_grep!r}, *sys.argv[1:]], check=False)\n"
        "if len(sys.argv) > 1 and sys.argv[1] == '-Fxq':\n"
        f"    barrier = pathlib.Path({str(barrier)!r})\n"
        "    (barrier / str(os.getpid())).touch()\n"
        "    deadline = time.monotonic() + 3\n"
        "    while len(list(barrier.iterdir())) < 2 and time.monotonic() < deadline:\n"
        "        pass\n"
        "sys.exit(result.returncode)\n",
        encoding="utf-8",
    )
    delayed_grep.chmod(0o755)
    payload = {
        **_native_log_payload(engagement_dir),
        "tool_name": "Agent",
        "tool_input": {"subagent_type": "reviewer", "description": "Review changes"},
    }

    env = _session_end_env(bin_dir)

    def deliver(_: int) -> subprocess.CompletedProcess[str]:
        # Preserve each actual delivery's trace: rerunning a race after failure
        # cannot explain which branch the original process took.
        return _run_hook(
            POST_TOOL_LOG, payload, cwd=engagement_dir, env=env, trace=True
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(deliver, range(2)))

    calls = _captured(capture)
    if any(result.returncode != 0 for result in results) or len(calls) != 1:
        pytest.fail(json.dumps({
            "captured_calls": calls,
            "deliveries": [
                {"returncode": result.returncode, "stdout": result.stdout,
                 "stderr": result.stderr}
                for result in results
            ],
            "native_claims": sorted(
                path.name for path in engagement_dir.glob(".vigil-hook-claims/[0-9a-f]*")
            ),
            "executables": {
                name: shutil.which(name, path=env["PATH"])
                for name in ("bash", "jq", "mkdir", "rmdir", "shasum", "sha256sum", "vigil")
            },
        }, indent=2))



def test_post_tool_log_claim_stays_exclusive_when_mkdir_masks_eexist(tmp_path: Path) -> None:
    """Model uutils <=0.10 turning a lost mkdir race into exit status zero."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    bin_dir = tmp_path / "bin"
    _fake_vigil(bin_dir, capture)
    barrier = tmp_path / "mkdir-barrier"
    barrier.mkdir()
    mkdir = bin_dir / "mkdir"
    mkdir.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib, sys, time\n"
        "claim = pathlib.Path(sys.argv[-1])\n"
        "if claim.exists(): sys.exit(1)\n"
        f"barrier = pathlib.Path({str(barrier)!r})\n"
        "(barrier / str(os.getpid())).touch()\n"
        "deadline = time.monotonic() + 3\n"
        "while len(list(barrier.iterdir())) < 2 and time.monotonic() < deadline: pass\n"
        "try: claim.mkdir(mode=0o700)\n"
        "except FileExistsError: pass\n",
        encoding="utf-8",
    )
    mkdir.chmod(0o755)
    payload = _native_log_payload(engagement_dir)
    env = _session_end_env(bin_dir)

    def deliver(_: int) -> subprocess.CompletedProcess[str]:
        return _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=env)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(deliver, range(2)))
    assert all(result.returncode == 0 for result in results)
    assert len(_captured(capture)) == 1

    repeated = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=env)
    assert repeated.returncode == 0
    assert len(_captured(capture)) == 1


def test_post_tool_log_keeps_claims_in_one_directory_and_reaps_stale_ones(tmp_path: Path) -> None:
    """One marker per call must not pile up in the engagement root forever: claims
    live under one directory and a day-old claim is reaped, while a fresh one and
    the duplicate suppression it gives stay."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    claims = engagement_dir / ".vigil-hook-claims"
    claims.mkdir()
    two_days_ago = time.time() - 2 * 86400
    stale = claims / ("a" * 64)
    fresh = claims / ("c" * 64)
    legacy = engagement_dir / (".hook_tool_use_" + "b" * 64)
    for marker in (stale, fresh, legacy):
        marker.write_text("", encoding="utf-8")
    for marker in (stale, legacy):
        os.utime(marker, (two_days_ago, two_days_ago))
    payload = _native_log_payload(engagement_dir)
    env = _session_end_env(tmp_path / "bin")

    for _ in range(2):
        result = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=env)
        assert result.returncode == 0, result.stderr

    assert len(_captured(capture)) == 1
    digest = _call_identity("opencode", "session-1", "tu-1")
    assert (claims / digest).is_file()
    assert fresh.is_file()
    assert not stale.exists() and not legacy.exists()
    assert not list(engagement_dir.glob(".hook_tool_use_*"))


@pytest.mark.parametrize("kind", ["file", "directory", "fifo", "dangling_symlink"])
def test_post_tool_log_existing_native_claim_is_a_nonblocking_noop(
    tmp_path: Path, kind: str
) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    identity = json.dumps(["opencode", "session-1", "tu-1"], separators=(",", ":"))
    digest = hashlib.sha256(identity.encode()).hexdigest()
    claim = engagement_dir / ".vigil-hook-claims" / digest
    claim.parent.mkdir()
    if kind == "file":
        claim.write_text("successful prior delivery", encoding="utf-8")
    elif kind == "directory":
        claim.mkdir()
    elif kind == "fifo":
        os.mkfifo(claim)
    else:
        claim.symlink_to(tmp_path / "absent")

    result = _run_hook(
        POST_TOOL_LOG, _native_log_payload(engagement_dir), cwd=engagement_dir,
        env=_session_end_env(tmp_path / "bin"), timeout=3,
    )
    assert result.returncode == 0
    assert result.stdout == result.stderr == ""
    assert _captured(capture) == []

def test_post_tool_log_does_not_follow_native_claim_symlink(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    identity = json.dumps(["opencode", "session-1", "tu-1"], separators=(",", ":"))
    digest = hashlib.sha256(identity.encode()).hexdigest()
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "sentinel"
    sentinel.write_text("preserve", encoding="utf-8")
    claim = engagement_dir / ".vigil-hook-claims" / digest
    claim.parent.mkdir()
    claim.symlink_to(outside, target_is_directory=True)

    result = _run_hook(
        POST_TOOL_LOG,
        _native_log_payload(engagement_dir),
        cwd=engagement_dir,
        env=_session_end_env(tmp_path / "bin"),
    )

    assert result.returncode == 0
    assert _captured(capture) == []
    assert sentinel.read_text(encoding="utf-8") == "preserve"
    assert claim.is_symlink()


def test_post_tool_log_without_native_identity_retains_short_window_dedup(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    payload = {key: value for key, value in _BASH_PAYLOAD.items() if key != "tool_use_id"}
    env = _session_end_env(tmp_path / "bin")

    first = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=env)
    second = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=env)

    assert first.returncode == second.returncode == 0
    assert len(_captured(capture)) == 1


# Each case: the hook's stdin (a payload gets the engagement as ``cwd``; a string
# has ``<ENG>`` replaced) and the (agent, title, action, result) handed to
# `vigil assess log`, one tuple per expected call. Byte truncation, jq's raw and
# pretty printing, and its failure modes all reach the activity row, so the
# exact argv is pinned.
_LONG_UNICODE = "Z" * 281 + "é" * 30
_POST_TOOL_LOG_PIN_CASES: list[tuple[str, object, list[list[str]]]] = [
    ("bash_success", {
        "tool_name": "Bash", "agent_type": "code-vuln-hunter", "tool_use_id": "tu-ok",
        "tool_input": {"command": "rg -n 'parse' src/acme"},
        "tool_response": {"stdout": "src/acme/a.py:1:def parse():", "stderr": "", "exitCode": 0},
    }, [["code-vuln-hunter", "Bash", "bash: rg -n 'parse' src/acme", "src/acme/a.py:1:def parse():"]]),
    ("bash_nonzero_without_stdout", {
        "tool_name": "Bash", "tool_use_id": "tu-nz",
        "tool_input": {"command": "make test"},
        "tool_response": {"stdout": "", "stderr": "boom", "exitCode": 2},
    }, [["operator", "Bash", "bash: make test", "exit=2"]]),
    ("bash_nonzero_with_output", {
        "tool_name": "Bash", "agent_name": "codex-lane", "tool_use_id": "tu-nz2",
        "tool_input": {"command": "pytest -q"},
        "tool_response": {"stdout": "1 failed\n\n", "exit_code": 1},
    }, [["codex-lane", "Bash", "bash: pytest -q", "exit=1 | 1 failed"]]),
    ("bash_codex_string_response", {
        "tool_name": "Bash", "tool_use_id": "tu-cx", "client_name": "codex",
        "tool_input": {"command": "id -u\n\n"},
        "tool_response": "Exit code: 0\nWall time: 0.1 seconds\nOutput:\n501\n",
    }, [["operator", "Bash", "bash: id -u", "Exit code: 0\nWall time: 0.1 seconds\nOutput:\n501"]]),
    ("bash_object_exit_code_and_fallback_text", {
        "tool_name": "Bash", "tool_use_id": "tu-ob",
        "tool_input": {"command": "uname -a"},
        "tool_response": {"return_code": {"signal": 9}, "interrupted": False},
    }, [["operator", "Bash", "bash: uname -a", "exit={\n  \"signal\": 9\n} | {\"return_code\":{\"signal\":9},\"interrupted\":false}"]]),
    ("bash_long_unicode_output_is_byte_truncated", {
        "tool_name": "Bash", "tool_use_id": "tu-lu",
        "tool_input": {"command": "x" * 230},
        "tool_response": {"stdout": _LONG_UNICODE, "exitCode": "0"},
    }, [["operator", "Bash", "bash: " + "x" * 230, "Z" * 281 + "é" * 9 + "\udcc3"]]),
    ("bash_nul_inside_the_kept_output", {
        "tool_name": "Bash", "tool_use_id": "tu-nul",
        "tool_input": {"command": "xxd -r dump"},
        "tool_response": {"stdout": "a\u0000b", "exitCode": 0},
    }, [["operator", "Bash", "bash: xxd -r dump", "ab"]]),
    ("bash_nul_after_the_kept_output", {
        "tool_name": "Bash", "tool_use_id": "tu-nul2",
        "tool_input": {"command": "xxd -r dump"},
        "tool_response": {"stdout": "Q" * 400 + "\u0000", "exitCode": 0},
    }, [["operator", "Bash", "bash: xxd -r dump", "Q" * 300]]),
    # A NUL byte (a \u0000 escape, or a raw byte in the payload) never reaches a field.
    ("bash_nul_inside_the_command", {
        "tool_name": "Bash", "tool_use_id": "tu-nulc", "tool_input": {"command": "rg a\u0000b"},
    }, [["operator", "Bash", "bash: rg ab", ""]]),
    ("agent_nul_inside_the_kept_prompt", {
        "tool_name": "Agent", "tool_use_id": "tu-nulp",
        "tool_input": {"subagent_type": "recon-specialist", "description": "Map", "prompt": "P\u0000" + "Q" * 200},
    }, [["operator", "Dispatch: recon-specialist", "Map", "P" + "Q" * 148]]),
    ("mcp_nul_inside_the_result", {
        "tool_name": "mcp__acme__x", "tool_use_id": "tu-nulm", "tool_input": {"q": "a\u0000"},
        "tool_response": {"result": "r\u0000s"},
    }, [["operator", "mcp__acme__x", 'mcp args={"q":"a\\u0000"}', "rs"]]),
    ("apply_patch_nul_inside_a_file_name", {
        "tool_name": "apply_patch", "tool_use_id": "tu-nula",
        "tool_input": {"command": "*** Begin Patch\n*** Add File: a\u0000b.py\n*** End Patch"},
        "tool_response": {"output": "ok"},
    }, [["operator", "apply_patch", "files=ab.py", "ok"]]),
    ("raw_nul_byte_in_the_payload",
     '{"tool_name":"Bash","cwd":"<ENG>","tool_use_id":"tu-raw",\x00"tool_input":{"command":"rg raw"}}',
     [["operator", "Bash", "bash: rg raw", ""]]),
    ("bash_echo_option_command", {
        "tool_name": "Bash", "tool_use_id": "tu-dash",
        "tool_input": {"command": "-n"},
        "tool_response": {"stdout": "-e", "exitCode": 0},
    }, [["operator", "Bash", "bash: -n", "-e"]]),
    ("bash_in_scope_raw_curl_is_flagged", {
        "tool_name": "Bash", "tool_use_id": "tu-curl",
        "tool_input": {"command": "cd x && /usr/bin/curl -sk https://EXAMPLE.com:8443/login"},
        "tool_response": {"stdout": "", "exitCode": 7},
    }, [["operator", "Bash", "bash: cd x && /usr/bin/curl -sk https://EXAMPLE.com:8443/login", "VIOLATION: host-side target traffic bypassed 'vigil assess kali'. exit=7"]]),
    ("bash_out_of_scope_curl_is_not_flagged", {
        "tool_name": "Bash", "tool_use_id": "tu-curl2",
        "tool_input": {"command": "curl -s https://api.example.org/x"},
        "tool_response": {"stdout": "{}", "exitCode": 0},
    }, [["operator", "Bash", "bash: curl -s https://api.example.org/x", "{}"]]),
    ("bash_raw_curl_to_a_carved_out_host_is_flagged", {
        "tool_name": "Bash", "tool_use_id": "tu-curl3",
        "tool_input": {"command": "curl -s https://admin.example.com/x"},
        "tool_response": {"stdout": "{}", "exitCode": 0},
    }, [["operator", "Bash", "bash: curl -s https://admin.example.com/x", "VIOLATION: host-side traffic to an out_of_scope host bypassed 'vigil assess kali'. {}"]]),
    ("bash_noise_is_skipped", {
        "tool_name": "Bash", "tool_use_id": "tu-ls", "tool_input": {"command": "ls -la"},
    }, []),
    ("bash_simple_noise_with_a_redirect_is_skipped", {
        "tool_name": "Bash", "tool_use_id": "tu-echo", "tool_input": {"command": "echo done > notes.txt"},
    }, []),
    # A noise prefix hides only a single simple command: a compound line can carry target traffic.
    ("bash_compound_echo_prefix_reaches_the_audit_trail", {
        "tool_name": "Bash", "tool_use_id": "tu-cmp1",
        "tool_input": {"command": "echo start; curl -s https://app.example.com/"},
    }, [["operator", "Bash", "bash: echo start; curl -s https://app.example.com/",
         "VIOLATION: host-side target traffic bypassed 'vigil assess kali'. "]]),
    ("bash_compound_test_prefix_reaches_the_audit_trail", {
        "tool_name": "Bash", "tool_use_id": "tu-cmp2",
        "tool_input": {"command": "test -f x && curl -s https://example.com/"},
    }, [["operator", "Bash", "bash: test -f x && curl -s https://example.com/",
         "VIOLATION: host-side target traffic bypassed 'vigil assess kali'. "]]),
    ("bash_piped_cat_prefix_is_logged", {
        "tool_name": "Bash", "tool_use_id": "tu-cmp3", "tool_input": {"command": "cat urls.txt | xargs -n1 wc -c"},
    }, [["operator", "Bash", "bash: cat urls.txt | xargs -n1 wc -c", ""]]),
    ("bash_multiline_ls_prefix_is_logged", {
        "tool_name": "Bash", "tool_use_id": "tu-cmp4", "tool_input": {"command": "ls\nwc -l notes.txt"},
    }, [["operator", "Bash", "bash: ls\nwc -l notes.txt", ""]]),
    ("bash_non_string_input_is_skipped", {
        "tool_name": "Bash", "tool_use_id": "tu-str", "tool_input": "rg x",
    }, []),
    ("agent_dispatch", {
        "tool_name": "Agent", "agent_type": "operator", "tool_use_id": "tu-agent",
        "tool_input": {"subagent_type": "code-vuln-hunter", "description": "Hunt parsers",
                       "prompt": "P" * 140 + "ü" * 20},
    }, [["operator", "Dispatch: code-vuln-hunter", "Hunt parsers", "P" * 140 + "ü" * 5]]),
    ("agent_dispatch_description_only", {
        "tool_name": "Agent", "tool_use_id": "tu-agent2", "tool_input": {"description": "Map routes"},
    }, [["operator", "Dispatch: Map routes", "Map routes", ""]]),
    ("write_inside_engagements", {
        "tool_name": "Write", "tool_use_id": "tu-w",
        "tool_input": {"file_path": "/work/engagements/acme/notes.md", "content": "x"},
    }, [["operator", "Write", "file=engagements/acme/notes.md", ""]]),
    ("edit_outside_engagements_is_skipped", {
        "tool_name": "Edit", "tool_use_id": "tu-e", "tool_input": {"file_path": "/work/acme/app.py"},
    }, []),
    ("apply_patch", {
        "tool_name": "apply_patch", "tool_use_id": "tu-patch",
        "tool_input": {"command": "*** Begin Patch\n*** Update File: src/b.py\n*** Add File: src/a.py\n"
                                  "*** Update File: src/b.py\n*** Delete File: old.py\n*** End Patch"},
        "tool_response": {"output": "Success.\nM src/b.py"},
    }, [["operator", "apply_patch", "files=old.py, src/a.py, src/b.py", "Success.\nM src/b.py"]]),
    ("mcp_tool_with_object_result", {
        "tool_name": "mcp__acme__search", "tool_use_id": "tu-mcp",
        "tool_input": {"query": "parse", "limit": 5, "nested": {"a": [1, 2]}},
        "tool_response": {"result": {"hits": [{"path": "src/a.py", "line": 1}]}},
    }, [["operator", "mcp__acme__search", 'mcp args={"query":"parse","limit":5,"nested":{"a":[1,2]}}', "{\n  \"hits\": [\n    {\n      \"path\": \"src/a.py\",\n      \"line\": 1\n    }\n  ]\n}"]]),
    ("mcp_tool_with_long_args", {
        "tool_name": "mcp__acme__fetch", "tool_use_id": "tu-mcp2",
        "tool_input": {"blob": "q" * 290 + "ß" * 20}, "tool_response": [{"type": "text", "text": "ok"}],
    }, [["operator", "mcp__acme__fetch", 'mcp args={"blob":"' + "q" * 290 + "\udcc3",
      '[{"type":"text","text":"ok"}]']]),
    ("read_is_not_logged", {
        "tool_name": "Read", "tool_use_id": "tu-read", "tool_input": {"file_path": "/work/x"},
    }, []),
    ("two_json_documents", '{"tool_name":"Bash","cwd":"<ENG>","tool_input":{"command":"rg a"}}'
                           '{"tool_name":"Bash","cwd":"<ENG>","tool_input":{"command":"rg b"}}', []),
    # The ignored-tool shortcut reads tool_name before jq; these shapes must reach jq unchanged.
    ("nested_tool_name_key_does_not_hide_the_call", {
        "tool_input": {"command": "rg acme", "tool_name": "Read"}, "tool_name": "Bash", "tool_use_id": "tu-nest",
    }, [["operator", "Bash", "bash: rg acme", ""]]),
    ("tool_name_quoted_inside_a_command", {
        "tool_name": "Bash", "tool_use_id": "tu-quoted", "tool_input": {"command": 'rg \'"tool_name": "Read"\''},
    }, [["operator", "Bash", 'bash: rg \'"tool_name": "Read"\'', ""]]),
    ("escaped_ignored_tool_name", '{"tool_name":"Re\\u0061d","cwd":"<ENG>","tool_use_id":"tu-esc"}', []),
    ("escaped_logged_tool_name",
     '{"tool_name":"B\\u0061sh","cwd":"<ENG>","tool_use_id":"tu-esc2","tool_input":{"command":"rg q"}}',
     [["operator", "Bash", "bash: rg q", ""]]),
    ("spaced_ignored_tool_name", '{"tool_name" :\n "Grep","cwd":"<ENG>","tool_use_id":"tu-sp"}', []),
    ("spaced_logged_tool_name", '{"tool_name" : "Agent","cwd":"<ENG>","tool_use_id":"tu-sp2","tool_input":{"description":"d"}}',
     [["operator", "Dispatch: d", "d", ""]]),
    ("duplicate_tool_name_keys_take_the_last",
     '{"tool_name":"Read","tool_name":"Bash","cwd":"<ENG>","tool_use_id":"tu-dup","tool_input":{"command":"rg dup"}}',
     [["operator", "Bash", "bash: rg dup", ""]]),
    ("non_string_tool_name_is_skipped", {"tool_name": 5, "tool_use_id": "tu-num"}, []),
    ("trailing_garbage_after_the_payload",
     '{"tool_name":"Agent","cwd":"<ENG>","tool_use_id":"tu-tg","tool_input":{"description":"d"}} xx', [["operator\noperator", "Dispatch: d", "d", ""]]),
]


@pytest.mark.parametrize("jq_flavor", ["installed", "without_raw_output0"])
@pytest.mark.parametrize(
    ("stdin", "expected"),
    [pytest.param(stdin, expected, id=name) for name, stdin, expected in _POST_TOOL_LOG_PIN_CASES],
)
def test_post_tool_log_hands_the_logger_the_exact_activity_fields(
    tmp_path: Path, stdin: object, expected: list[list[str]], jq_flavor: str
) -> None:
    """The fields reaching `vigil assess log` are pinned for every tool shape.

    The second flavor models a jq without ``--raw-output0`` (jq 1.6), which must
    yield the same rows.
    """
    engagement_dir = _engagement(tmp_path)
    (engagement_dir / "scope.json").write_text(json.dumps({
        "status": "in_progress", "hostname": "example.com", "scope": ["*.example.com"],
        "out_of_scope": ["admin.example.com"],
    }), encoding="utf-8")
    capture = tmp_path / "capture.jsonl"
    bin_dir = tmp_path / "bin"
    _fake_vigil(bin_dir, capture)
    if jq_flavor == "without_raw_output0":
        real_jq = shutil.which("jq")
        assert real_jq
        jq = bin_dir / "jq"
        jq.write_text(
            "#!/bin/sh\n"
            'for arg in "$@"; do [ "$arg" = --raw-output0 ] && '
            '{ echo "jq: Unknown arguments: $arg" >&2; exit 2; }; done\n'
            f'exec {shlex.quote(real_jq)} "$@"\n',
            encoding="utf-8",
        )
        jq.chmod(0o755)
    text = (
        stdin.replace("<ENG>", str(engagement_dir)) if isinstance(stdin, str)
        else json.dumps({**stdin, "cwd": str(engagement_dir)})
    )

    result = _run_hook(
        POST_TOOL_LOG, None, stdin=text, cwd=engagement_dir, env=_session_end_env(bin_dir)
    )

    assert result.returncode == 0
    assert result.stdout == result.stderr == ""
    calls = _captured(capture)
    assert [call["argv"][:5] for call in calls] == [
        ["assess", "--engagement-dir", str(engagement_dir), "log", "--actor-kind"]
    ] * len(expected)
    assert [_split_identity_digest(call["argv"])[0][5:] for call in calls] == [
        ["hook", "--", *fields] for fields in expected
    ]


def test_post_tool_log_claims_non_ascii_native_identities_by_their_compact_json(
    tmp_path: Path,
) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    payload = {**_native_log_payload(engagement_dir), "tool_use_id": "tü-✓ \"q\"\t1"}
    identity = json.dumps(
        ["opencode", "session-1", payload["tool_use_id"]], separators=(",", ":"), ensure_ascii=False
    )
    claim = engagement_dir / ".vigil-hook-claims" / hashlib.sha256(identity.encode()).hexdigest()

    result = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=_session_end_env(tmp_path / "bin"))

    assert result.returncode == 0
    assert len(_captured(capture)) == 1
    assert claim.is_file()


def test_post_tool_log_reads_the_payload_with_one_jq_process(tmp_path: Path) -> None:
    """The hook runs after every tool call; its payload fields come from one jq read.

    The second jq process reads scope.json's status.
    """
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    bin_dir = tmp_path / "bin"
    _fake_vigil(bin_dir, capture)
    real_jq = shutil.which("jq")
    assert real_jq
    jq_calls = tmp_path / "jq-calls"
    jq = bin_dir / "jq"
    jq.write_text(
        f'#!/bin/sh\necho x >> {shlex.quote(str(jq_calls))}\nexec {shlex.quote(real_jq)} "$@"\n',
        encoding="utf-8",
    )
    jq.chmod(0o755)

    result = _run_hook(
        POST_TOOL_LOG, {**_BASH_PAYLOAD, "cwd": str(engagement_dir)},
        cwd=engagement_dir, env=_session_end_env(bin_dir),
    )

    assert result.returncode == 0
    assert len(_captured(capture)) == 1
    assert len(jq_calls.read_text(encoding="utf-8").splitlines()) == 2


def _counting_jq(bin_dir: Path, calls: Path) -> None:
    real_jq = shutil.which("jq")
    assert real_jq
    bin_dir.mkdir(parents=True, exist_ok=True)
    jq = bin_dir / "jq"
    jq.write_text(f'#!/bin/sh\necho x >> {shlex.quote(str(calls))}\nexec {shlex.quote(real_jq)} "$@"\n', encoding="utf-8")
    jq.chmod(0o755)


@pytest.mark.parametrize("tool", ["Read", "Grep", "Glob", "WebFetch", "WebSearch", "TodoWrite", "Skill"])
def test_post_tool_log_settles_an_ignored_tool_before_reading_the_payload(tmp_path: Path, tool: str) -> None:
    """An ignored tool never yields a row, so the hook neither runs jq nor claims the call."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    bin_dir = tmp_path / "bin"
    _fake_vigil(bin_dir, capture)
    jq_calls = tmp_path / "jq-calls"
    _counting_jq(bin_dir, jq_calls)

    result = _run_hook(
        POST_TOOL_LOG,
        {"tool_name": tool, "tool_use_id": "tu-ignored", "session_id": "s", "client_name": "opencode",
         "tool_input": {"file_path": "/work/engagements/acme/notes.md", "command": "nmap acme.example"},
         "cwd": str(engagement_dir)},
        cwd=engagement_dir, env=_session_end_env(bin_dir),
    )

    assert result.returncode == 0
    assert result.stdout == result.stderr == ""
    assert _captured(capture) == []
    assert not jq_calls.exists()
    assert not list(engagement_dir.glob(".vigil-hook-claims/[0-9a-f]*"))


@pytest.mark.parametrize(("occurred_at", "forwarded"), [
    *[(value, value) for value in ("2026-11-16T10:00:00.123Z", "2026-11-16T10:00:00+00:00", "yesterday",
                                   "2026-11-16T10:00:00.123Z --actor-kind operator", "-n", "Z" * 65, "Z" * 4096)],
    ("", ""), ("Z" * 4097, ""), (1794928482, ""), (None, ""),
])
def test_post_tool_log_dates_the_row_by_the_calls_finish(tmp_path: Path, occurred_at: object, forwarded: str) -> None:
    """A queued native logger names when the call finished; `vigil assess log` alone judges the value.

    It travels as one ``--occurred-at=`` word, so an option-shaped value stays that flag's value. Only a
    string is passed, and only one that keeps the logger's argv small."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)

    result = _run_hook(
        POST_TOOL_LOG, {**_native_log_payload(engagement_dir), "occurred_at": occurred_at},
        cwd=engagement_dir, env=_session_end_env(tmp_path / "bin"),
    )

    assert result.returncode == 0
    (call,) = _captured(capture)
    assert _split_identity_digest(call["argv"])[0][5:] == ["hook", *([f"--occurred-at={forwarded}"] if forwarded else []),
                                "--", "operator", "Bash", "bash: whoami", "operator"]


def _recording_vigil(bin_dir: Path, capture: Path) -> None:
    """A `vigil` that runs the real `vigil assess log` and records the payload it posts.

    Only the backend is replaced, so a test sees the row `log` writes, or that it wrote none."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    executable = bin_dir / "vigil"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"sys.path[:0] = [{str(REPO_ROOT / 'agent' / 'scripts')!r}, {str(REPO_ROOT / 'src')!r}]\n"
        "from assess import cli\n"
        "from assess.commands import log_entry\n"
        "from assess.lib import config\n"
        "class Recorder:\n"
        "    def __init__(self, *_args): pass\n"
        "    def __enter__(self): return self\n"
        "    def __exit__(self, *_exc): return False\n"
        "    def post_engagement(self, endpoint, payload):\n"
        f"        with open({str(capture)!r}, 'a', encoding='utf-8') as handle:\n"
        "            handle.write(json.dumps(payload) + '\\n')\n"
        "        return {**payload, 'id': 1}\n"
        "    def post_event(self, _payload): return None\n"
        "log_entry.AssessmentClient = Recorder\n"
        "config._verify_backend = lambda _cfg: None\n"
        "cli.main(sys.argv[2:])\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)


@pytest.mark.parametrize("occurred_at", [
    "2026-13-45T25:61:61Z", "2026-11-16T10:00:00", "yesterday", "-n", "2999-01-01T00:00:00Z",
    "2026-04-17T12:00:00." + "1" * 40 + "+00:00",
])
def test_post_tool_log_records_the_row_when_its_finish_time_is_unusable(tmp_path: Path, occurred_at: str) -> None:
    """The row is still written, dated by the backend when it records it."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _recording_vigil(tmp_path / "bin", capture)

    result = _run_hook(
        POST_TOOL_LOG, {**_native_log_payload(engagement_dir), "occurred_at": occurred_at},
        cwd=engagement_dir, env=_session_end_env(tmp_path / "bin", ORCHESTRATOR_BASE_URL="http://127.0.0.1:9"),
    )

    assert result.returncode == 0
    assert _captured(capture) == [{"actor_kind": "hook", "actor_name": "operator", "title": "Bash",
                                   "action": "bash: whoami", "result": "operator",
                                   "metadata": {"identity_digest": _call_identity("opencode", "session-1", "tu-1")}}]
    assert list(engagement_dir.glob(".vigil-hook-claims/[0-9a-f]*"))


def test_post_tool_log_records_the_row_at_its_finish_time(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _recording_vigil(tmp_path / "bin", capture)

    result = _run_hook(
        POST_TOOL_LOG, {**_native_log_payload(engagement_dir), "occurred_at": "2026-11-16T10:00:00.123Z"},
        cwd=engagement_dir, env=_session_end_env(tmp_path / "bin", ORCHESTRATOR_BASE_URL="http://127.0.0.1:9"),
    )

    assert result.returncode == 0
    assert _captured(capture) == [{"actor_kind": "hook", "actor_name": "operator", "title": "Bash",
                                   "action": "bash: whoami", "result": "operator",
                                   "occurred_at": "2026-11-16T10:00:00.123Z",
                                   "metadata": {"identity_digest": _call_identity("opencode", "session-1", "tu-1")}}]


@pytest.mark.parametrize(
    ("identity", "expected"),
    [
        (
            {"agent_id": 'agent-"1"', "session_id": "session-1"},
            {"native_agent": {"client": "claude", "session_id": "session-1",
                              "agent_id": 'agent-"1"'}},
        ),
        ({"agent_id": "agent-1", "session_id": None}, None),
        ({"agent_id": 42, "session_id": "session-1"}, None),
    ],
)
def test_post_tool_log_records_only_namespaced_native_agent_identity(
    tmp_path: Path, identity: dict, expected: dict | None
) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _recording_vigil(tmp_path / "bin", capture)
    payload = {**_BASH_PAYLOAD, "cwd": str(engagement_dir), "agent_type": "reviewer", **identity}
    result = _run_hook(
        POST_TOOL_LOG, payload, cwd=engagement_dir,
        env=_session_end_env(tmp_path / "bin", VIGIL_CLIENT_NAME="claude"),
    )
    assert result.returncode == 0
    (entry,) = _captured(capture)
    assert entry["actor_name"] == "reviewer"
    digest = _call_identity("claude", identity["session_id"] or "legacy", "tu-1")
    assert entry["metadata"] == {"identity_digest": digest, **(expected or {})}


def test_post_tool_log_omits_identity_from_a_partial_payload(tmp_path: Path) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _recording_vigil(tmp_path / "bin", capture)
    payload = {
        "tool_name": "Agent", "cwd": str(engagement_dir), "tool_use_id": "tool-1",
        "tool_input": {"description": "Acme review"}, "agent_id": "agent-1",
        "client_name": "claude", "session_id": "session-1",
    }
    result = _run_hook(
        POST_TOOL_LOG, None, stdin=json.dumps(payload) + " xx", cwd=engagement_dir,
        env=_session_end_env(tmp_path / "bin"),
    )
    assert result.returncode == 0
    (entry,) = _captured(capture)
    assert entry["title"] == "Dispatch: Acme review"
    assert entry["metadata"] == {"identity_digest": _call_identity("claude", "session-1", "tool-1")}


def _parsing_vigil(bin_dir: Path, capture: Path) -> None:
    """A `vigil` that parses its argv with the real `vigil assess log` parser.

    It records the fields `log` would write, or the parser's refusal, so a test
    sees what reaches the activity row rather than the raw argv.
    """
    bin_dir.mkdir(parents=True, exist_ok=True)
    executable = bin_dir / "vigil"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import contextlib, io, json, sys\n"
        f"sys.path[:0] = [{str(REPO_ROOT / 'agent' / 'scripts')!r}, {str(REPO_ROOT / 'src')!r}]\n"
        "from assess import cli\n"
        "argv = cli._hoist_root_flags(sys.argv[2:])\n"
        "row = {}\n"
        "try:\n"
        "    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):\n"
        "        args = cli._build_parser('log', argv).parse_args(argv)\n"
        "    row = {key: getattr(args, key, None) for key in\n"
        "           ('engagement_dir', 'eng_dir', 'actor_kind', 'agent', 'title', 'action', 'result')}\n"
        "except SystemExit as refusal:\n"
        "    row = {'refused': refusal.code}\n"
        f"with open({str(capture)!r}, 'a', encoding='utf-8') as handle:\n"
        "    handle.write(json.dumps(row) + '\\n')\n"
        "sys.exit(0 if 'refused' not in row else 2)\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)


@pytest.mark.parametrize(
    ("payload", "fields"),
    [
        pytest.param(
            {"tool_name": "Bash", "tool_input": {"command": "rg -c x"},
             "tool_response": {"stdout": "-n", "exitCode": 0}},
            ("operator", "Bash", "bash: rg -c x", "-n"),
            id="bash_output_shaped_like_an_option",
        ),
        pytest.param(
            {"tool_name": "Bash", "tool_input": {"command": "printf -- --help"},
             "tool_response": {"stdout": "--help", "exitCode": 0}},
            ("operator", "Bash", "bash: printf -- --help", "--help"),
            id="bash_output_shaped_like_help",
        ),
        pytest.param(
            {"tool_name": "Agent", "agent_type": "-x",
             "tool_input": {"subagent_type": "recon-specialist", "description": "--engagement-dir",
                            "prompt": "--actor-kind"}},
            ("-x", "Dispatch: recon-specialist", "--engagement-dir", "--actor-kind"),
            id="agent_fields_shaped_like_root_flags",
        ),
    ],
)
def test_post_tool_log_rows_survive_option_shaped_values(
    tmp_path: Path, payload: dict, fields: tuple[str, str, str, str]
) -> None:
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _parsing_vigil(tmp_path / "bin", capture)

    result = _run_hook(
        POST_TOOL_LOG, {**payload, "tool_use_id": "tu-dash", "cwd": str(engagement_dir)},
        cwd=engagement_dir, env=_session_end_env(tmp_path / "bin"),
    )

    assert result.returncode == 0
    agent, title, action, outcome = fields
    assert _captured(capture) == [{
        "engagement_dir": str(engagement_dir), "eng_dir": None, "actor_kind": "hook",
        "agent": agent, "title": title, "action": action, "result": outcome,
    }]


# --------------------------------------------------------------------------
# goose-hook-adapter.sh
# --------------------------------------------------------------------------

GOOSE_ADAPTER = HOOKS_DIR / "goose-hook-adapter.sh"


@pytest.mark.parametrize(
    ("goose", "expected"),
    [
        ({"tool_name": "shell", "tool_input": {"command": "rg acme"}},
         {"tool_name": "Bash", "tool_input": {"command": "rg acme"}}),
        ({"tool_name": "developer__shell", "tool_input": {"command": "rg acme"}},
         {"tool_name": "Bash", "tool_input": {"command": "rg acme"}}),
        ({"tool_name": "write", "tool_input": {"path": "/work/engagements/acme/notes.md", "content": "x"}},
         {"tool_name": "Write", "tool_input": {"file_path": "/work/engagements/acme/notes.md"}}),
        ({"tool_name": "edit", "tool_input": {"path": "/work/engagements/acme/notes.md"}},
         {"tool_name": "Edit", "tool_input": {"file_path": "/work/engagements/acme/notes.md"}}),
        ({"tool_name": "text_editor", "tool_input": {"command": "str_replace", "path": "/work/a.md"}},
         {"tool_name": "Edit", "tool_input": {"file_path": "/work/a.md"}}),
        ({"tool_name": "delegate", "tool_input": {"recipe": "recon-specialist", "instructions": "Map acme"}},
         {"tool_name": "Agent", "tool_input": {"subagent_type": "recon-specialist", "description": "",
                                               "prompt": "Map acme"}}),
        ({"tool_name": "acme_search__query", "tool_input": {"q": "x"}},
         {"tool_name": "mcp__acme_search__query", "tool_input": {"q": "x"}}),
        ({"tool_name": "tree", "tool_input": {"path": "/work"}}, None),
        ({"tool_name": "read_image", "tool_input": {"path": "/work/a.png"}}, None),
        ({"tool_name": "text_editor", "tool_input": {"command": "view", "path": "/work/a.md"}}, None),
    ],
    ids=("shell", "doc-form-shell", "write", "edit", "text-editor-edit", "delegate", "extension-tool",
         "tree", "read-image", "text-editor-view"),
)
def test_goose_adapter_maps_tools_onto_the_logged_tool_set(tmp_path: Path, goose: dict, expected: dict | None) -> None:
    capture = tmp_path / "reshaped.json"
    target = tmp_path / "target.sh"
    target.write_text(f"#!/bin/bash\ncat > {shlex.quote(str(capture))}\n", encoding="utf-8")

    result = subprocess.run(
        ["bash", str(GOOSE_ADAPTER), str(target)],
        input=json.dumps({**goose, "cwd": "/work/engagements/acme", "tool_use_id": "call-1"}),
        capture_output=True, text=True, timeout=30,
    )

    assert result.returncode == 0
    if expected is None:
        assert not capture.exists()
        return
    reshaped = json.loads(capture.read_text(encoding="utf-8"))
    assert {key: reshaped[key] for key in expected} == expected
    assert reshaped["cwd"] == "/work/engagements/acme"
    assert reshaped["tool_use_id"] == "call-1"


def test_goose_adapter_carries_goose_call_and_session_identity(tmp_path: Path) -> None:
    """Goose names a call `tool_call_id` in a session; without them every repeat
    of an identical call would share one payload digest and be recorded once."""
    capture = tmp_path / "reshaped.json"
    target = tmp_path / "target.sh"
    target.write_text(f"#!/bin/bash\ncat > {shlex.quote(str(capture))}\n", encoding="utf-8")

    result = subprocess.run(
        ["bash", str(GOOSE_ADAPTER), str(target)],
        input=json.dumps({"tool_name": "shell", "tool_input": {"command": "ls"},
                          "working_dir": "/work/engagements/acme", "session_id": "goose-session-1",
                          "tool_call_id": "toolu-7"}),
        capture_output=True, text=True, timeout=30,
    )

    assert result.returncode == 0
    reshaped = json.loads(capture.read_text(encoding="utf-8"))
    assert reshaped["tool_use_id"] == "toolu-7"
    assert reshaped["session_id"] == "goose-session-1"


# --------------------------------------------------------------------------
# The unrecorded-activity spool, end to end: the real hook writes the row and
# spools what it could not confirm, and the real `vigil assess log --replay`
# re-runs the hook against a backend that keeps one row per identity digest.
# --------------------------------------------------------------------------


ASSESS_PY = REPO_ROOT / "agent" / "scripts" / "assess.py"


@pytest.fixture
def activity_backend(tmp_path: Path):
    """An activity backend over HTTP, keyed like the real one on ``metadata.identity_digest``.

    ``mode`` is ``up``, ``down`` (refuses each write) or ``lost_ack`` (records the
    row, then answers with an unreadable acknowledgement). ``run(argv, env)`` runs
    the real assess CLI against it, and ``env()`` puts a `vigil` on PATH that does
    the same, as the logging hook calls it.
    """
    state: dict = {"rows": [], "mode": "up"}

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status: int, body: object) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            url = urlsplit(self.path)
            if url.path.endswith("/activity-entries"):
                digest = parse_qs(url.query).get("identity_digest", [""])[0]
                hits = [row for row in state["rows"] if row.get("metadata", {}).get("identity_digest") == digest]
                return self._reply(200, {"total": len(hits), "items": hits[:1]})
            return self._reply(200, {"key": url.path.rsplit("/", 1)[-1]})

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path.endswith("/events"):
                return self._reply(200, {})
            if state["mode"] == "down":
                return self._reply(503, {"detail": "backend unavailable"})
            digest = body.get("metadata", {}).get("identity_digest")
            row = next((row for row in state["rows"]
                        if digest and row.get("metadata", {}).get("identity_digest") == digest), None)
            created = row is None
            if created:
                row = {**body, "id": len(state["rows"]) + 1}
                state["rows"].append(row)
            if state["mode"] == "lost_ack":
                return self._reply(200, {})
            return self._reply(201 if created else 200, row)

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    bin_dir = tmp_path / "backend-bin"
    bin_dir.mkdir()
    vigil = bin_dir / "vigil"
    vigil.write_text(
        "#!/bin/sh\n"
        '[ "$1" = assess ] || exit 64\n'
        "shift\n"
        f'exec {shlex.quote(sys.executable)} {shlex.quote(str(ASSESS_PY))} "$@"\n',
        encoding="utf-8",
    )
    vigil.chmod(0o755)

    def env(**extra: str) -> dict[str, str]:
        return {"PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                "ORCHESTRATOR_BASE_URL": f"http://127.0.0.1:{server.server_port}",
                "VIGIL_CONFIG": str(tmp_path / "vigil-config.json"), **extra}

    def replay(engagement_dir: Path) -> tuple[subprocess.CompletedProcess[str], dict]:
        environment = {key: value for key, value in os.environ.items()
                       if key not in ("ENGAGEMENT_DIR", "VIGIL_SESSION_ENGAGEMENT_DIR", "VIGIL_CLIENT_NAME")}
        result = subprocess.run(
            [sys.executable, str(ASSESS_PY), "--engagement-dir", str(engagement_dir), "log", "--replay"],
            capture_output=True, text=True, cwd=str(engagement_dir), env={**environment, **env()}, timeout=120,
        )
        return result, json.loads(result.stdout)

    state["env"] = env
    state["replay"] = replay
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_a_spooled_row_carries_the_live_attempts_digest_and_replay_does_not_record_it_twice(
    tmp_path: Path, activity_backend: dict,
) -> None:
    """The write landed but its acknowledgement did not: the spooled row is the same call."""
    engagement_dir = _engagement(tmp_path)
    payload = _native_log_payload(engagement_dir)
    activity_backend["mode"] = "lost_ack"

    result = _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=activity_backend["env"]())

    assert result.returncode == 0
    assert result.stdout == result.stderr == ""
    (landed,) = activity_backend["rows"]
    (row,) = _spooled(engagement_dir)
    assert row["identity_digest"] == landed["metadata"]["identity_digest"]
    assert row["identity_digest"] == _call_identity("opencode", "session-1", "tu-1")

    activity_backend["mode"] = "up"
    replayed, summary = activity_backend["replay"](engagement_dir)

    assert replayed.returncode == 0, replayed.stderr
    assert summary["already_recorded"] == 1 and summary["recorded"] == summary["kept"] == 0
    assert activity_backend["rows"] == [landed]
    assert _spooled(engagement_dir) == []


@pytest.mark.parametrize("named", [True, False], ids=["native-call", "anonymous"])
def test_replay_records_an_unrecorded_row_once_through_the_real_hook(
    tmp_path: Path, activity_backend: dict, named: bool,
) -> None:
    """A row the backend refused is recorded by replay, once, under the digest it was spooled with.

    A native call's claim survives a logger that timed out; replay clears it, so the
    replayed call is not taken for a duplicate. An anonymous row is named by its
    original bytes, which the replay's re-serialized payload no longer has.
    """
    engagement_dir = _engagement(tmp_path)
    payload = _native_log_payload(engagement_dir)
    if not named:
        payload.pop("tool_use_id")
    stdin = json.dumps(payload, indent=1)
    activity_backend["mode"] = "down"

    result = _run_hook(POST_TOOL_LOG, None, stdin=stdin, cwd=engagement_dir, env=activity_backend["env"]())

    assert result.returncode == 0
    assert activity_backend["rows"] == []
    (row,) = _spooled(engagement_dir)
    digest = _call_identity("opencode", "session-1", "tu-1") if named else _sha256(stdin)
    assert row["identity_digest"] == digest
    if named:
        (engagement_dir / ".vigil-hook-claims").mkdir(exist_ok=True)
        (engagement_dir / ".vigil-hook-claims" / digest).touch()

    activity_backend["mode"] = "up"
    replayed, summary = activity_backend["replay"](engagement_dir)

    assert replayed.returncode == 0, replayed.stderr
    assert summary["recorded"] == 1 and summary["kept"] == 0
    (recorded,) = activity_backend["rows"]
    assert recorded["metadata"]["identity_digest"] == digest
    assert recorded["action"] == "bash: whoami"
    assert _spooled(engagement_dir) == []

    # The same row spooled again (a second writer kept it too) is already recorded.
    (engagement_dir / ".vigil-activity-unrecorded.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    again, summary = activity_backend["replay"](engagement_dir)
    assert again.returncode == 0, again.stderr
    assert summary["already_recorded"] == 1 and summary["recorded"] == 0
    assert activity_backend["rows"] == [recorded]
    assert _spooled(engagement_dir) == []


def test_post_tool_log_names_a_replayed_call_by_the_digest_it_was_spooled_with(tmp_path: Path) -> None:
    """Under replay the spooled digest names the call: its claim and the digest `log` records."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    spooled = "b" * 64

    result = _run_hook(POST_TOOL_LOG, _native_log_payload(engagement_dir), cwd=engagement_dir,
                       env=_session_end_env(tmp_path / "bin", VIGIL_ACTIVITY_IDENTITY_DIGEST=spooled))

    assert result.returncode == 0
    (call,) = _captured(capture)
    assert f"--identity-digest={spooled}" in call["argv"]
    assert (engagement_dir / ".vigil-hook-claims" / spooled).is_file()
    assert not (engagement_dir / ".vigil-hook-claims" / _call_identity('opencode', 'session-1', 'tu-1')).exists()


@pytest.mark.parametrize("length", [65536, 70000])
def test_post_tool_log_hands_over_the_whole_command_or_says_where_it_was_cut(tmp_path: Path, length: int) -> None:
    """The activity row is the only record of a host command: a cut is named, with the command's size."""
    engagement_dir = _engagement(tmp_path)
    capture = tmp_path / "capture.jsonl"
    _fake_vigil(tmp_path / "bin", capture)
    command = "curl https://acme.example/" + "a" * (length - 26)

    result = _run_hook(POST_TOOL_LOG, {**_native_log_payload(engagement_dir), "tool_input": {"command": command}},
                       cwd=engagement_dir, env=_session_end_env(tmp_path / "bin"))

    assert result.returncode == 0
    (call,) = _captured(capture)
    action = call["argv"][-2]
    if length == 65536:
        assert action == f"bash: {command}"
    else:
        assert action == f"bash: {command[:65536]} [cut: the command is {length} bytes; this row keeps the first 65536]"


def test_replay_finds_the_landed_write_of_a_row_spooled_without_a_digest(
    tmp_path: Path, activity_backend: dict,
) -> None:
    """An earlier adapter spooled rows without a digest; replay names them as the hook named the call.

    jq, which names the call in the hook, escapes DEL in its compact JSON."""
    engagement_dir = _engagement(tmp_path)
    payload = {**_native_log_payload(engagement_dir), "session_id": "ses_\x7f-é"}
    activity_backend["mode"] = "lost_ack"
    _run_hook(POST_TOOL_LOG, payload, cwd=engagement_dir, env=activity_backend["env"]())
    (landed,) = activity_backend["rows"]
    (row,) = _spooled(engagement_dir)
    legacy = {"recorded_at": row["recorded_at"], "error": row["error"], "unconfirmed_this_session": 1,
              "payload": row["payload"]}
    (engagement_dir / ".vigil-activity-unrecorded.jsonl").write_text(json.dumps(legacy) + "\n", encoding="utf-8")

    activity_backend["mode"] = "up"
    replayed, summary = activity_backend["replay"](engagement_dir)

    assert replayed.returncode == 0, replayed.stderr
    assert summary["already_recorded"] == 1 and summary["recorded"] == 0
    assert activity_backend["rows"] == [landed]


def test_replay_records_distinct_anonymous_calls_with_the_same_command(
    tmp_path: Path, activity_backend: dict,
) -> None:
    """The hook's short duplicate window is for live deliveries; spooled rows are told apart by digest."""
    engagement_dir = _engagement(tmp_path)
    payload = {key: value for key, value in _native_log_payload(engagement_dir).items() if key != "tool_use_id"}
    rows = [{"recorded_at": "2026-12-01T10:00:00Z", "error": "vigil log exited 1", "identity_digest": digest,
             "payload": {**payload, "occurred_at": occurred_at}}
            for digest, occurred_at in (("1" * 64, "2026-12-01T09:59:58Z"), ("2" * 64, "2026-12-01T09:59:59Z"))]
    (engagement_dir / ".vigil-activity-unrecorded.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    replayed, summary = activity_backend["replay"](engagement_dir)

    assert replayed.returncode == 0, replayed.stderr
    assert summary["recorded"] == 2
    assert sorted(row["metadata"]["identity_digest"] for row in activity_backend["rows"]) == ["1" * 64, "2" * 64]
