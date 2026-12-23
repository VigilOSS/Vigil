from __future__ import annotations

from pathlib import Path

from assess.commands.agent import _code_source_identity_lines


class _Client:
    def get(self, endpoint):
        assert endpoint == "code/repos"
        return [
            {"id": 1, "repo_key": "application", "repo_role": "analysis",
             "active_generation": 3, "source_manifest_digest": "a" * 64,
             "repo_path": "/sealed/application", "structural_index_schema": "v1",
             "structural_index_manifest_path": "/sealed/index.json"},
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
             "structural_index_manifest_path": "/sealed/index.json"},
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


def _identity_warnings(capsys, threat_model_generation, role="code-vuln-hunter") -> str:
    _code_source_identity_lines(
        _ThreatModelClient(threat_model_generation), agent_role=role, requested_repo_id=None,
        engagement_dir="/engagements/acme",
    )
    return capsys.readouterr().err


def test_a_hunter_on_a_repo_without_a_threat_model_is_warned(capsys):
    err = _identity_warnings(capsys, None)
    assert "WARN agent start" in err
    assert "repo 1 (application) has no threat model" in err
    assert "classify-map" in err and "code-architect" in err
    assert "agent/phases/code-phase-1-classify-map.md" in err
    assert "--require-transition-ready hunt" in err


def test_a_hunter_on_a_stale_threat_model_is_warned(capsys):
    err = _identity_warnings(capsys, 2)
    assert "recorded for generation 2" in err and "active generation 3" in err


def test_a_current_threat_model_or_the_architect_draws_no_warning(capsys):
    assert _identity_warnings(capsys, 3) == ""
    assert _identity_warnings(capsys, None, role="code-architect") == ""


def test_the_threat_model_warning_names_the_verb_that_reached_it(capsys):
    _code_source_identity_lines(
        _ThreatModelClient(None), agent_role="code-vuln-hunter", requested_repo_id=None,
        engagement_dir="/engagements/acme", verb="agent start-swarm",
    )
    assert "WARN agent start-swarm: repo 1 (application) has no threat model" in capsys.readouterr().err
