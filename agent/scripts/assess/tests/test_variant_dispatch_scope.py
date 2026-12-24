"""Proof-bearing variant dispatches must name their parent findings."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from assess.commands import agent


def test_verify_variant_rotation_requires_finding_slugs_before_dispatch(
    monkeypatch, tmp_path, capsys
):
    (tmp_path / "scope.json").write_text(
        json.dumps({"engagement_type": "web", "current_phase": "verify"}),
        encoding="utf-8",
    )
    payload = {
        "agent_id": "variant-1",
        "agent_role": "vulnerability-analyst",
        "dispatch_mode": "variant-rotation",
        "task": "Hunt siblings of confirmed finding",
    }

    class _Client:
        def close(self):
            pass

        def record_dispatch(self, _payload):
            raise AssertionError("must reject before writing a dispatch")

    monkeypatch.setattr(agent.dispatch, "_build_register_payload", lambda _args: payload)
    monkeypatch.setattr(
        agent.dispatch, "_client_for", lambda _args: (
            _Client(),
            SimpleNamespace(engagement_dir=str(tmp_path), agent_root=str(tmp_path)),
        ),
    )
    monkeypatch.setattr(agent, "_attach_dispatch_provenance", lambda *_args: [])
    monkeypatch.setattr(agent, "_code_source_identity_lines", lambda *_args, **_kwargs: [])
    with pytest.raises(SystemExit) as exc:
        agent._start(SimpleNamespace(dry_run=False, allow_duplicate=True, emit_prompt=False))
    assert exc.value.code == 1
    assert "--finding-slugs" in capsys.readouterr().err


def test_exploratory_fuzzer_rotation_keeps_unscoped_dispatch(tmp_path):
    (tmp_path / "scope.json").write_text(
        json.dumps({"engagement_type": "web", "current_phase": "verify"}),
        encoding="utf-8",
    )
    agent._require_proof_variant_parent_set(
        {"agent_role": "fuzzer", "dispatch_mode": "variant-rotation"}, tmp_path
    )


def test_code_verify_variant_requires_parent_finding_slugs(tmp_path, capsys):
    (tmp_path / "scope.json").write_text(
        json.dumps({"engagement_type": "code", "current_phase": "verify-variant"}),
        encoding="utf-8",
    )
    payload = {"agent_role": "code-variant-hunter"}
    with pytest.raises(SystemExit) as exc:
        agent._require_proof_variant_parent_set(payload, tmp_path)
    assert exc.value.code == 1
    assert "--finding-slugs" in capsys.readouterr().err
    agent._require_proof_variant_parent_set(
        {**payload, "finding_slugs": ["parent-finding"]}, tmp_path
    )


class _ReadinessClient:
    def __init__(self, blockers):
        self.blockers = blockers
        self.reads: list[str] = []

    def get(self, endpoint):
        self.reads.append(endpoint)
        assert endpoint == "code/readiness?target_phase=fuzz", endpoint
        return {"blockers": self.blockers}


_SOURCE = ["## Code Source Identity", "repo_id: 7", "repo_generation: 3"]


def test_frozen_resolves_the_current_phase_2_root_set_for_the_dispatch_repo(capsys):
    payload = {"agent_role": "code-variant-hunter", "finding_slugs": ["frozen"]}
    client = _ReadinessClient([
        {"code": "variant_checks_incomplete", "repo_id": 9, "variant_parent_finding_slugs": ["OTHER-1"]},
        {"code": "variant_checks_incomplete", "repo_id": 7,
         "variant_parent_finding_slugs": ["CH-004", "CH-001"], "finding_slugs": ["CH-001"]},
    ])

    agent._freeze_variant_parent_set(payload, client, _SOURCE, verb="agent start")

    assert payload["finding_slugs"] == ["CH-001", "CH-004"]
    err = capsys.readouterr().err
    assert "CH-001" in err and "CH-004" in err and "repo 7" in err


def test_frozen_with_no_open_variant_obligation_is_refused(capsys):
    payload = {"agent_role": "code-variant-hunter", "finding_slugs": ["frozen"]}
    with pytest.raises(SystemExit):
        agent._freeze_variant_parent_set(payload, _ReadinessClient([]), _SOURCE, verb="agent start")
    assert "variant_checks_incomplete" in capsys.readouterr().err


def test_frozen_is_only_for_the_code_variant_hunter(capsys):
    payload = {"agent_role": "vulnerability-analyst", "finding_slugs": ["frozen"]}
    with pytest.raises(SystemExit):
        agent._freeze_variant_parent_set(payload, _ReadinessClient([]), [], verb="agent start")
    assert "code-variant-hunter" in capsys.readouterr().err


def test_explicit_slugs_are_never_read_from_readiness():
    payload = {"agent_role": "code-variant-hunter", "finding_slugs": ["CH-001"]}
    client = _ReadinessClient([])
    agent._freeze_variant_parent_set(payload, client, _SOURCE, verb="agent start")
    assert payload["finding_slugs"] == ["CH-001"]
    assert client.reads == []


def test_the_verify_variant_refusal_names_the_frozen_form(tmp_path, capsys):
    (tmp_path / "scope.json").write_text(
        json.dumps({"engagement_type": "code", "current_phase": "verify-variant"}), encoding="utf-8")
    with pytest.raises(SystemExit):
        agent._require_proof_variant_parent_set({"agent_role": "code-variant-hunter"}, tmp_path)
    assert "--finding-slugs frozen" in capsys.readouterr().err
