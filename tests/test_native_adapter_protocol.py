"""Native subprocess and activity contracts, without GUI or backend access."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

import pytest
from test_opencode2_plugin import _hook_identity_digest, _spool_rows


ROOT = Path(__file__).resolve().parents[1]
OPENCODE = ROOT / "agent/.opencode/plugin/assessment-hooks.js"
ZCODE = ROOT / "agent/.zcode/assessment/hooks/context.mjs"


def _binding(tmp_path: Path, *, client: str) -> tuple[Path, dict]:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "scope.json").write_text(json.dumps({
        "status": "in_progress", "tracks": {"code": {"phase": "hunt"}},
    }))
    agent = tmp_path / "agent"
    hooks = agent / "scripts/hooks"
    hooks.mkdir(parents=True)
    capture = tmp_path / "capture.json"
    (hooks / "post-tool-log.sh").write_text(f"#!/bin/bash\n/bin/cat > {str(capture)!r}\n")
    context = {
        "schema_version": 1, "client": client, "mode": "code",
        "workspace": str(workspace), "engagement_dir": str(engagement),
        "agent_root": str(agent), "vigil_cli": "/bin/false",
        "install_root": str(tmp_path), "release_id": "test-release",
        "tools": {"bash": "/bin/bash"},
    }
    binding = workspace / ".vigil-client-context.json"
    binding.write_text(json.dumps(context))
    return binding, context


def _zcode_plugin(tmp_path: Path) -> Path:
    plugin = tmp_path / "plugin"
    hooks = plugin / "hooks"
    hooks.mkdir(parents=True)
    script = hooks / "context.mjs"
    shutil.copy2(ZCODE, script)
    (plugin / "vigil-release.json").write_text('{"release_id":"test-release"}')
    return script


def _written(path: Path, *, within: float = 15) -> str:
    """The text a detached logger writes, once it has finished writing it."""
    deadline = time.monotonic() + within
    while time.monotonic() < deadline:
        if path.exists() and path.read_text().endswith("}"):
            return path.read_text()
        time.sleep(0.05)
    raise AssertionError(f"{path} was not written within {within} s")


def _zcode_run(script: Path, payload: dict, *, cwd: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.pop("ZCODE_PLUGIN_DATA", None)
    return subprocess.run(["node", str(script)], input=json.dumps(payload), cwd=cwd,
                          env=env, text=True, capture_output=True, timeout=10, check=True)


# The OpenCode runtime's session reads, as the plugin context answers them for an operator
# session with no history; `request(id)` is one session.context event for that session.
_OPENCODE_PRELUDE = """
const ctx = {session: {get: async ({sessionID}) => ({id: sessionID, agent: 'operator'}), context: async () => []}};
const request = sessionID => ({sessionID, agent: 'operator', model: {id: 'model', providerID: 'provider'}, system: []});
"""


def _opencode_run(script: str, binding: Path) -> subprocess.CompletedProcess:
    """Runs ``script`` with ``module`` (the runtime), ``ctx`` and ``request`` defined."""
    return subprocess.run(["node", "--input-type=module", "-e", "import {readFileSync} from 'node:fs';"
        "const module = await import('data:text/javascript;base64,' + readFileSync(process.argv[1]).toString('base64'));"
        + _OPENCODE_PRELUDE + script, str(OPENCODE)], env={**os.environ, "VIGIL_CLIENT_CONTEXT": str(binding)},
        capture_output=True, text=True, timeout=10, check=True)


@pytest.mark.parametrize("kind", ["code", "both"])
def test_zcode_legacy_scope_uses_canonical_mode_helper(tmp_path: Path, kind: str) -> None:
    binding, context = _binding(tmp_path, client="zcode")
    scope = {"status": "in_progress", "engagement_type": kind, "current_phase": "hunt", "code_phase": "hunt"}
    (Path(context["engagement_dir"]) / "scope.json").write_text(json.dumps(scope))
    helper = tmp_path / "vigil"
    helper.write_text("#!/bin/sh\nprintf '%s' '{\"mode\":\"code\",\"enabled_tracks\":[\"code\"]}'\n")
    helper.chmod(0o755)
    context["vigil_cli"] = str(helper)
    binding.write_text(json.dumps(context))
    result = _zcode_run(_zcode_plugin(tmp_path), {
        "hook_event_name": "SessionStart", "source": "startup", "session_id": "legacy-session",
        "cwd": context["workspace"],
    }, cwd=Path(context["workspace"]))
    output = json.loads(result.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Restore the session-selected code Vigil operator" in output
    assert list(Path(context["workspace"]).glob(".vigil-health-*.json"))


def test_zcode_specialist_receives_role_context_without_operator_hydration(tmp_path: Path) -> None:
    _, context = _binding(tmp_path, client="zcode")
    result = _zcode_run(_zcode_plugin(tmp_path), {
        "hook_event_name": "SessionStart", "source": "compact", "session_id": "child-session",
        "agent_type": "code-architect", "cwd": context["workspace"],
    }, cwd=Path(context["workspace"]))
    output = json.loads(result.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Restore only this specialist" in output
    assert context["vigil_cli"] in output


def test_zcode_session_start_identity_failure_stops_dependent_work(tmp_path: Path) -> None:
    script = _zcode_plugin(tmp_path)
    # Missing session identity: the task's context cannot be bound, so dependent work stops.
    result = _zcode_run(script, {"hook_event_name": "SessionStart", "source": "startup"}, cwd=tmp_path)
    output = json.loads(result.stdout)["hookSpecificOutput"]
    assert output["hookEventName"] == "SessionStart"
    assert "STOP" in output["additionalContext"]
    assert result.stderr


@pytest.mark.parametrize("event", ["PostToolUse", "PostToolUseFailure"])
def test_zcode_tool_hook_failure_is_a_diagnostic_not_context(tmp_path: Path, event: str) -> None:
    """A tool result already succeeded; a logging or lookup failure must not steer the model."""
    script = _zcode_plugin(tmp_path)
    result = _zcode_run(script, {"hook_event_name": event}, cwd=tmp_path)
    assert result.stdout == ""
    assert result.stderr


def _legacy_scope_with_helper(tmp_path: Path, context: dict, binding: Path, helper_body: str) -> Path:
    scope = {"status": "in_progress", "engagement_type": "code", "current_phase": "hunt", "code_phase": "hunt"}
    (Path(context["engagement_dir"]) / "scope.json").write_text(json.dumps(scope))
    helper = tmp_path / "vigil"
    helper.write_text("#!/bin/sh\n" + helper_body)
    helper.chmod(0o755)
    context["vigil_cli"] = str(helper)
    binding.write_text(json.dumps(context))
    return helper


def test_zcode_tool_hook_neither_probes_the_mode_nor_waits_for_the_logger(tmp_path: Path) -> None:
    binding, context = _binding(tmp_path, client="zcode")
    _legacy_scope_with_helper(tmp_path, context, binding, "sleep 20\n")
    capture = tmp_path / "capture.json"
    (Path(context["agent_root"]) / "scripts/hooks/post-tool-log.sh").write_text(
        f"#!/bin/bash\nsleep 3\n/bin/cat > {str(capture)!r}\n")
    started = time.monotonic()
    result = _zcode_run(_zcode_plugin(tmp_path), {
        "hook_event_name": "PostToolUse", "session_id": "session-1", "tool_use_id": "call-1",
        "cwd": context["workspace"], "tool_name": "Bash", "tool_input": {"command": "whoami"},
    }, cwd=Path(context["workspace"]))
    assert time.monotonic() - started < 2.5
    assert result.stdout == ""
    payload = json.loads(_written(capture))
    assert payload["tool_input"] == {"command": "whoami"}
    assert payload["cwd"] == context["engagement_dir"]


def test_zcode_logger_that_cannot_start_spools_the_row(tmp_path: Path) -> None:
    binding, context = _binding(tmp_path, client="zcode")
    context["tools"] = {"bash": str(tmp_path / "missing" / "bash")}
    binding.write_text(json.dumps(context))
    # jq, which names the call in the hook, escapes DEL in its compact JSON; JSON.stringify does not.
    result = _zcode_run(_zcode_plugin(tmp_path), {
        "hook_event_name": "PostToolUse", "session_id": "session-\x7f-é", "tool_use_id": "call-1",
        "cwd": context["workspace"], "tool_name": "Bash", "tool_input": {"command": "whoami"},
    }, cwd=Path(context["workspace"]))
    assert result.stdout == ""
    spool = Path(context["engagement_dir"]) / ".vigil-activity-unrecorded.jsonl"
    assert str(spool) in result.stderr
    assert f"/bin/false assess --engagement-dir {context['engagement_dir']} log --replay" in result.stderr
    ((row, body),) = _spool_rows(spool)
    assert list(row) == ["recorded_at", "error", "identity_digest", "payload"]
    assert row["identity_digest"] == _hook_identity_digest(body)
    assert row["payload"]["tool_input"] == {"command": "whoami"}
    assert row["payload"]["cwd"] == context["engagement_dir"]


def _compact(tmp_path: Path, context: dict) -> tuple[str, float]:
    started = time.monotonic()
    result = _zcode_run(_zcode_plugin(tmp_path), {
        "hook_event_name": "SessionStart", "source": "compact", "session_id": "session-1",
        "cwd": context["workspace"],
    }, cwd=Path(context["workspace"]))
    return json.loads(result.stdout)["hookSpecificOutput"]["additionalContext"], time.monotonic() - started


def test_zcode_compaction_recovery_runs_with_the_bound_helper(tmp_path: Path) -> None:
    _, context = _binding(tmp_path, client="zcode")
    (Path(context["agent_root"]) / "scripts/hooks/post-compact-resume.sh").write_text(
        "#!/bin/bash\nprintf 'recovery via %s for %s' \"$VIGIL_CLI\" \"$VIGIL_OPERATOR_MODE\"\n")
    output, _ = _compact(tmp_path, context)
    assert f"recovery via {context['vigil_cli']} for code" in output


@pytest.mark.parametrize("body", ["exit 3\n", "exec sleep 20\n", "exit 0\n"], ids=("fails", "hangs", "silent"))
def test_zcode_compaction_recovery_fails_open(tmp_path: Path, body: str) -> None:
    """The dispatcher kills this hook at 4.5 s; recovery must answer before it, without STOP."""
    binding, context = _binding(tmp_path, client="zcode")
    _legacy_scope_with_helper(tmp_path, context, binding, "exit 1\n")
    (Path(context["agent_root"]) / "scripts/hooks/post-compact-resume.sh").write_text("#!/bin/bash\n" + body)
    output, elapsed = _compact(tmp_path, context)
    assert elapsed < 4.4
    assert "STOP" not in output
    assert f"{json.dumps(context['vigil_cli'])} engagement mode" in output


def test_zcode_health_receipt_identifies_exact_binding(tmp_path: Path) -> None:
    binding, context = _binding(tmp_path, client="zcode")
    result = _zcode_run(_zcode_plugin(tmp_path), {
        "hook_event_name": "SessionStart", "source": "startup", "session_id": "session-1",
        "cwd": context["workspace"],
    }, cwd=Path(context["workspace"]))
    assert json.loads(result.stdout)["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    health = list(Path(context["workspace"]).glob(".vigil-health-*.json"))
    assert len(health) == 1
    receipt = json.loads(health[0].read_text())
    assert receipt["binding_sha256"] == hashlib.sha256(binding.read_bytes()).hexdigest()
    assert receipt["release_id"] == context["release_id"]


def test_opencode_health_receipt_identifies_exact_binding(tmp_path: Path) -> None:
    binding, context = _binding(tmp_path, client="opencode")
    _opencode_run("await (await module.VigilAssessmentHooksV2({ctx}))['session.context'](request('session-1'));", binding)
    health = list(Path(context["workspace"]).glob(".vigil-health-*.json"))
    assert len(health) == 1
    receipt = json.loads(health[0].read_text())
    assert receipt["binding_sha256"] == hashlib.sha256(binding.read_bytes()).hexdigest()
    assert receipt["release_id"] == context["release_id"]


@pytest.mark.parametrize("client", ["opencode", "zcode"])
def test_health_write_can_retry_after_rename_failure(tmp_path: Path, client: str) -> None:
    binding, context = _binding(tmp_path, client=client)
    source = _zcode_plugin(tmp_path) if client == "zcode" else OPENCODE
    script = """
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {Readable} from 'node:stream';
import {pathToFileURL} from 'node:url';
const rename = fs.renameSync;
let failed = false;
fs.renameSync = (source, target) => {
  if (!failed && String(target).includes('.vigil-health-')) {failed=true; throw new Error('injected transient rename failure')}
  return rename(source,target);
};
syncBuiltinESMExports();
if (process.argv[2] === 'opencode') {
  const module = await import('data:text/javascript;base64,' + fs.readFileSync(process.argv[1]).toString('base64'));
""" + _OPENCODE_PRELUDE + """
  const adapter = await module.VigilAssessmentHooksV2({ctx});
  for (let attempt=0;attempt<2;attempt++) await adapter['session.context'](request('session-1'));
} else {
  for(let attempt=0;attempt<2;attempt++) {
    Object.defineProperty(process,'stdin',{value:Readable.from([JSON.stringify({hook_event_name:'SessionStart',
      source:'startup',session_id:'session-1',cwd:process.argv[3]})]),configurable:true});
    await import(pathToFileURL(process.argv[1]).href+'?attempt='+attempt);
  }
}
"""
    env = {**os.environ, "VIGIL_CLIENT_CONTEXT": str(binding)}
    env.pop("ZCODE_PLUGIN_DATA", None)
    subprocess.run(["node", "--input-type=module", "-e", script, str(source), client, context["workspace"]],
                   env=env, capture_output=True, text=True, timeout=10, check=True)
    health = list(Path(context["workspace"]).glob(".vigil-health-*.json"))
    assert len(health) == 1, "A recoverable receipt-write error must allow the next observation"
    receipt = json.loads(health[0].read_text())
    assert receipt["session_id"] == "session-1"


@pytest.mark.parametrize("client", ["opencode", "zcode"])
def test_observations_from_other_binding_do_not_verify_current_binding(tmp_path: Path, client: str) -> None:
    binding, context = _binding(tmp_path, client=client)
    health = Path(context["workspace"]) / (
        ".vigil-health-" + hashlib.sha256(b"session-1").hexdigest() + ".json"
    )
    health.write_text(json.dumps({
        "schema_version": 1, "client": client, "session_id": "session-1",
        "release_id": context["release_id"], "binding_sha256": "other-binding",
        "compact_observed": True, "compacting_observed": True,
    }))
    if client == "zcode":
        _zcode_run(_zcode_plugin(tmp_path), {
            "hook_event_name": "SessionStart", "source": "startup", "session_id": "session-1",
            "cwd": context["workspace"],
        }, cwd=Path(context["workspace"]))
    else:
        _opencode_run("await (await module.VigilAssessmentHooksV2({ctx}))['session.context'](request('session-1'));", binding)
    receipt = json.loads(health.read_text())
    assert receipt["binding_sha256"] == hashlib.sha256(binding.read_bytes()).hexdigest()
    assert not receipt.get("compact_observed", False)
    assert not receipt.get("compacting_observed", False)


def test_opencode_in_memory_observations_are_scoped_to_exact_binding(tmp_path: Path) -> None:
    binding, context = _binding(tmp_path, client="opencode")
    (Path(context["agent_root"]) / "scripts/hooks/pre-compact.sh").write_text("printf 'Acme context'\n")
    _opencode_run("""
const {writeFileSync} = await import('node:fs');
const adapter = await module.VigilAssessmentHooksV2({ctx});
await adapter['session.context'](request('session-1'));
await adapter['session.compaction'](request('session-1'));
const binding = JSON.parse(readFileSync(process.env.VIGIL_CLIENT_CONTEXT, 'utf8'));
binding.backend_url = 'http://127.0.0.1:9';
writeFileSync(process.env.VIGIL_CLIENT_CONTEXT, JSON.stringify(binding));
await adapter['session.context'](request('session-1'));
""", binding)
    health = list(Path(context["workspace"]).glob(".vigil-health-*.json"))
    assert len(health) == 1
    receipt = json.loads(health[0].read_text())
    assert receipt["binding_sha256"] == hashlib.sha256(binding.read_bytes()).hexdigest()
    assert not receipt.get("compacting_observed", False)


def test_zcode_activity_without_native_actor_is_unknown(tmp_path: Path) -> None:
    binding, context = _binding(tmp_path, client="zcode")
    result = _zcode_run(_zcode_plugin(tmp_path), {
        "hook_event_name": "PostToolUse", "session_id": "session-1", "tool_use_id": "call-1",
        "cwd": context["workspace"], "tool_name": "Bash", "tool_input": {"command": "whoami"},
        "tool_response": {"stdout": "Acme", "exit_code": 0},
    }, cwd=Path(context["workspace"]))
    assert result.stdout == ""
    payload = json.loads(_written(tmp_path / "capture.json"))
    assert payload["agent_type"] == "unknown"
