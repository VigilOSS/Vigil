from __future__ import annotations

from pathlib import Path

import pytest

from assess.commands.agent import _code_source_identity_lines


class _Client:
    def get(self, endpoint):
        assert endpoint == "code/repos"
        return [
            {"id": 1, "repo_key": "application", "repo_role": "analysis",
             "active_generation": 3, "source_manifest_digest": "a" * 64,
             "repo_path": "/sealed/application", "structural_index_schema": "v1",
             "structural_index_manifest_path": "/sealed/index.json",
             "threat_model_generation": 3},
            {"id": 2, "repo_key": "framework", "repo_role": "reference",
             "active_generation": 2, "source_manifest_digest": "b" * 64,
             "repo_path": "/sealed/framework"},
        ]


def test_code_dispatch_selects_analysis_repo_and_points_to_reference_repo():
    lines = _code_source_identity_lines(
        _Client(), agent_role="code-vuln-hunter", requested_repo_id=None,
        engagement_dir="/engagements/acme",
    )
    rendered = "\n".join(lines)
    assert "repo_id: 1" in rendered
    assert "framework" in rendered
    assert "navigation only" in rendered


_DIGEST = "c" * 64


class _MovedClient:
    """Backend rows recorded while the engagement lived somewhere else."""

    def get(self, endpoint):
        assert endpoint == "code/repos"
        sealed = f"/old/engagements/acme/tools/analysis-state/code-snapshots/{{key}}/{_DIGEST}/source"
        return [
            {"id": 1, "repo_key": "application", "repo_role": "analysis",
             "active_generation": 3, "source_manifest_digest": "a" * 64,
             "repo_path": sealed.format(key="application"), "structural_index_schema": "v1",
             "structural_index_manifest_path": "/sealed/index.json",
             "threat_model_generation": 3},
            {"id": 2, "repo_key": "framework", "repo_role": "reference",
             "active_generation": 2, "source_manifest_digest": "b" * 64,
             "repo_path": sealed.format(key="framework")},
        ]


def test_a_moved_engagement_points_at_its_own_sealed_snapshot(tmp_path: Path):
    engagement = tmp_path / "engagements" / "acme"

    rendered = "\n".join(_code_source_identity_lines(
        _MovedClient(), agent_role="code-vuln-hunter", requested_repo_id=None,
        engagement_dir=engagement,
    ))

    snapshots = engagement.resolve() / "tools" / "analysis-state" / "code-snapshots"
    assert f"snapshot_path: {snapshots / 'application' / _DIGEST / 'source'}" in rendered
    assert f"snapshot_path={snapshots / 'framework' / _DIGEST / 'source'}" in rendered
    assert "/old/engagements" not in rendered


class _ThreatModelClient:
    def __init__(self, threat_model_generation):
        self.threat_model_generation = threat_model_generation

    def get(self, endpoint):
        assert endpoint == "code/repos"
        return [
            {"id": 1, "repo_key": "application", "repo_role": "analysis",
             "active_generation": 3, "source_manifest_digest": "a" * 64,
             "repo_path": "/sealed/application", "structural_index_schema": "v1",
             "structural_index_manifest_path": "/sealed/index.json",
             "threat_model_generation": self.threat_model_generation},
        ]


def _identity_refusal(capsys, threat_model_generation, role="code-vuln-hunter", **kwargs) -> str:
    with pytest.raises(SystemExit):
        _code_source_identity_lines(
            _ThreatModelClient(threat_model_generation), agent_role=role, requested_repo_id=None,
            engagement_dir="/engagements/acme", **kwargs,
        )
    return capsys.readouterr().err


def test_a_hunter_on_a_repo_without_a_threat_model_is_refused(capsys):
    err = _identity_refusal(capsys, None)
    assert err.startswith("agent start: ")
    assert "repo 1 (application) has no threat model" in err
    assert "classify-map" in err and "code-architect" in err
    assert "agent/phases/code-phase-1-classify-map.md" in err
    assert "--require-transition-ready hunt" in err


def test_a_hunter_on_a_stale_threat_model_is_refused(capsys):
    err = _identity_refusal(capsys, 2)
    assert "recorded for generation 2" in err and "active generation 3" in err


def test_a_current_threat_model_or_the_architect_resolves_without_a_refusal(capsys):
    for generation, role in ((3, "code-vuln-hunter"), (None, "code-architect")):
        lines = _code_source_identity_lines(
            _ThreatModelClient(generation), agent_role=role, requested_repo_id=None,
            engagement_dir="/engagements/acme",
        )
        assert "repo_id: 1" in lines
    assert capsys.readouterr().err == ""


def test_the_threat_model_refusal_names_the_verb_that_reached_it(capsys):
    err = _identity_refusal(capsys, None, verb="agent start-swarm")
    assert err.startswith("agent start-swarm: repo 1 (application) has no threat model")


@pytest.mark.parametrize("role", ["exploit-developer", "source-analyzer"])
def test_a_code_mode_mixed_role_resolves_source_identity_and_needs_the_threat_model(capsys, role):
    """Code mode reads sealed source, so it gets Code Source Identity without --code-repo-id."""
    lines = _code_source_identity_lines(
        _ThreatModelClient(3), agent_role=role, requested_repo_id=None,
        engagement_dir="/engagements/acme", assessment_mode="code",
    )
    assert "## Code Source Identity" in lines
    err = _identity_refusal(capsys, None, role=role, assessment_mode="code")
    assert "has no threat model" in err


@pytest.mark.parametrize("role", ["exploit-developer", "source-analyzer"])
def test_a_web_mode_mixed_role_is_never_refused_for_a_threat_model(capsys, role):
    assert _code_source_identity_lines(
        _ThreatModelClient(None), agent_role=role, requested_repo_id=None,
        engagement_dir="/engagements/acme", assessment_mode="web",
    ) == []
    lines = _code_source_identity_lines(
        _ThreatModelClient(None), agent_role=role, requested_repo_id=1,
        engagement_dir="/engagements/acme", assessment_mode="web",
    )
    assert "repo_id: 1" in lines
    assert capsys.readouterr().err == ""
