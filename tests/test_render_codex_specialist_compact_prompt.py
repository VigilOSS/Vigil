"""The renderer embeds each Codex specialist's own compaction contract, or fails the render.

pre-compact.sh picks the specialist branch from the payload's `agent_type`. When that
branch does not run (the hook cannot read the payload, for example without jq), its
output is the operator contract; baking that into every specialist role file would tell
each specialist to load an operator core after compaction.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[1]


def _prompt_sources(application: Path, pre_compact: str) -> Path:
    agent = application / "agent"
    (application / "orchestrator").mkdir(parents=True)
    (agent / "scripts" / "hooks").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "agent/scripts/render-operator-prompts.sh", agent / "scripts")
    (agent / "scripts/hooks/pre-compact.sh").write_text(pre_compact)
    for name in ("operator-core.md", "operator-core-blue.md"):
        shutil.copy2(REPO_ROOT / "agent" / name, agent / name)
    for name in ("agents", "commands"):
        shutil.copytree(REPO_ROOT / "agent" / name, agent / name)
    return agent


def _render(agent: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "scripts/render-operator-prompts.sh", "repo"], cwd=agent,
                          capture_output=True, text=True, timeout=300)


def test_a_compaction_contract_that_does_not_name_the_specialist_fails_the_render(tmp_path):
    agent = _prompt_sources(tmp_path / "acme", "#!/bin/sh\ncat >/dev/null\n"
                            "printf '# Vigil compaction contract (trigger: manual-or-auto)\\n\\n"
                            "This summary replaces the working context of a live Vigil operator session.\\n'\n")
    result = _render(agent)
    assert result.returncode != 0
    assert "pre-compact.sh" in result.stderr and "specialist" in result.stderr


def test_each_codex_specialist_role_carries_its_own_compaction_contract(tmp_path):
    agent = _prompt_sources(tmp_path / "acme", (REPO_ROOT / "agent/scripts/hooks/pre-compact.sh").read_text())
    result = _render(agent)
    assert result.returncode == 0, result.stderr
    roles = sorted((agent / ".codex/agents").glob("*.toml"))
    assert roles
    for role in roles:
        text = role.read_text()
        if role.stem == "operator":
            assert "compact_prompt" not in text
        else:
            assert f"specialist `{role.stem}`" in text, role.name
