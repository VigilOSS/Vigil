"""Code-record receipt verbs derive their snapshot identity instead of copying it.

`threat-model`, `fuzz-decision`, `fuzz-campaign` and `variant-check` each bind
a record to one repository's current generation and sealed manifest digest —
the same mechanical values `finding record` and `finding verify` derive from
the repository rows. An omitted value is filled from the current binding, a
supplied one must equal it (the refusal names the field, both values and the
next step), and the backend still receives every field.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_client import StubClient

from assess.commands import (
    code_record_fuzz_campaign,
    code_record_fuzz_decision,
    code_record_threat_model,
    code_record_variant_check,
)
from assess.lib.client import AssessError

_DIGEST = "a" * 64
_STALE_DIGEST = "c" * 64
_ACME_API = {"id": 7, "repo_key": "acme-api", "active_generation": 3,
             "source_manifest_digest": _DIGEST, "repo_role": "analysis"}
_ACME_WEB = {"id": 8, "repo_key": "acme-web", "active_generation": 5,
             "source_manifest_digest": "d" * 64, "repo_role": "analysis"}
_ACME_VENDOR = {"id": 9, "repo_key": "acme-vendor", "active_generation": 1,
                "source_manifest_digest": "e" * 64, "repo_role": "reference"}


class _Backend(StubClient):
    def __init__(self, repos: list[dict]) -> None:
        self.repos = repos
        self.posts: list[tuple[str, dict]] = []

    def get(self, endpoint: str):
        if endpoint == "code/repos":
            return self.repos
        if endpoint.startswith("code/repos/"):
            repo_id = int(endpoint.rsplit("/", 1)[1])
            return next(repo for repo in self.repos if repo["id"] == repo_id)
        if endpoint.startswith("dispatches/"):
            return {"id": 17, "agent_id": endpoint.removeprefix("dispatches/")}
        raise AssertionError(f"unexpected GET {endpoint}")

    def post(self, endpoint: str, body: dict):
        self.posts.append((endpoint, json.loads(json.dumps(body))))
        if endpoint == "code/threat-model":
            return {"id": body["repo_id"], "active_generation": body["repo_generation"],
                    "threat_model_generation": body["repo_generation"],
                    "source_manifest_digest": body["source_manifest_digest"],
                    "threat_model": body["threat_model"]}
        return {"id": 91, "current_file_id": body.get("file_id"), "current": True, **body}


def _install(monkeypatch, module, tmp_path: Path, repos: list[dict]) -> _Backend:
    backend = _Backend(repos)
    monkeypatch.setattr(module, "AssessmentClient", lambda *_a, **_k: backend)
    monkeypatch.setattr(module, "load_config", lambda *_a, **_k: SimpleNamespace(
        base_url="http://backend.example", engagement_key="acme", engagement_dir=str(tmp_path)))
    return backend


def _write(tmp_path: Path, payload: object) -> str:
    path = tmp_path / "record.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _decision(**identity) -> dict:
    return {
        **identity,
        "decision": "required",
        "target_ids": ["parser-reset"],
        "evidence_ref": "tools/fuzz-state/applicability.json",
        "rationale": "The native parser accepts attacker-controlled state sequences.",
    }


def _campaign(**identity) -> dict:
    return {
        **identity,
        "target_id": "parser-reset",
        "covered_finding_slugs": ["VF-003"],
        "engine": "libfuzzer",
        "sanitizers": ["address"],
        "run_budget_seconds": 60,
        "executions": 25000,
        "outcome": "completed_no_crash",
        "crash_count": 0,
        "triage_summary": "No sanitizer crash observed during the bounded campaign.",
        "evidence_ref": "tools/fuzz-state/campaign.json",
        "rationale": "Built the real parser entrypoint and exercised reset sequences.",
    }


def _variant(**identity) -> dict:
    return {
        **identity,
        "file_id": 42,
        "file_sha256": "b" * 64,
        "parent_finding_slugs": ["CH-001"],
        "status": "completed",
        "evidence_ref": "artifacts/variant-checks/parser.json",
        "rationale": "Checked each parent pattern against every match in this file.",
    }


def _run(module, tmp_path: Path, payload: dict) -> None:
    if module is code_record_fuzz_decision:
        args = SimpleNamespace(decision_json=_write(tmp_path, payload))
    else:
        args = SimpleNamespace(receipt_json=_write(tmp_path, payload), agent_id="acme-agent-1")
    args.engagement_dir = str(tmp_path)
    module.run(args)


_RECEIPT_VERBS = [
    pytest.param(code_record_fuzz_decision, _decision, id="fuzz-decision"),
    pytest.param(code_record_fuzz_campaign, _campaign, id="fuzz-campaign"),
    pytest.param(code_record_variant_check, _variant, id="variant-check"),
]
_CURRENT = {"repo_id": 7, "repo_generation": 3, "source_manifest_digest": _DIGEST}


@pytest.mark.parametrize(("module", "build"), _RECEIPT_VERBS)
def test_an_omitted_identity_is_filled_from_the_one_analysis_repository(
    monkeypatch, tmp_path, capsys, module, build
):
    backend = _install(monkeypatch, module, tmp_path, [_ACME_API, _ACME_VENDOR])

    _run(module, tmp_path, build())

    [(_endpoint, posted)] = backend.posts
    assert {field: posted[field] for field in _CURRENT} == _CURRENT
    out, err = capsys.readouterr()
    assert json.loads(out)["repo_generation"] == 3
    assert "repo_generation" in err and "source_manifest_digest" in err


@pytest.mark.parametrize(("module", "build"), _RECEIPT_VERBS)
def test_a_named_repository_fills_its_own_generation_and_digest(
    monkeypatch, tmp_path, module, build
):
    backend = _install(monkeypatch, module, tmp_path, [_ACME_API, _ACME_WEB])

    _run(module, tmp_path, build(repo_id=8))

    [(_endpoint, posted)] = backend.posts
    assert (posted["repo_id"], posted["repo_generation"], posted["source_manifest_digest"]) == (
        8, 5, "d" * 64)


@pytest.mark.parametrize(("module", "build"), _RECEIPT_VERBS)
@pytest.mark.parametrize(("field", "supplied", "current"), [
    ("repo_generation", 2, 3),
    ("source_manifest_digest", _STALE_DIGEST, _DIGEST),
])
def test_a_supplied_value_that_contradicts_the_current_binding_is_refused(
    monkeypatch, tmp_path, module, build, field, supplied, current
):
    backend = _install(monkeypatch, module, tmp_path, [_ACME_API])

    with pytest.raises(AssessError) as refused:
        _run(module, tmp_path, build(repo_id=7, **{field: supplied}))

    assert backend.posts == []
    message = str(refused.value)
    assert field in message and repr(supplied) in message and repr(current) in message
    assert f"omit {field}" in message


@pytest.mark.parametrize(("module", "build"), _RECEIPT_VERBS)
def test_a_matching_supplied_identity_is_posted_unchanged(monkeypatch, tmp_path, capsys, module,
                                                          build):
    backend = _install(monkeypatch, module, tmp_path, [_ACME_API])

    _run(module, tmp_path, build(**_CURRENT))

    [(_endpoint, posted)] = backend.posts
    assert {field: posted[field] for field in _CURRENT} == _CURRENT
    assert "filled" not in capsys.readouterr().err


@pytest.mark.parametrize(("module", "build"), _RECEIPT_VERBS)
def test_two_analysis_repositories_without_a_repo_id_are_refused_with_candidates(
    monkeypatch, tmp_path, module, build
):
    backend = _install(monkeypatch, module, tmp_path, [_ACME_API, _ACME_WEB])

    with pytest.raises(AssessError) as refused:
        _run(module, tmp_path, build())

    assert backend.posts == []
    message = str(refused.value)
    assert "acme-api" in message and "acme-web" in message
    # The remedy names the receipt's own field, not a flag this verb lacks.
    assert "repo_id" in message and "--code-repo-id" not in message
    assert '"repo_generation":5' in message and "code_snapshot" not in message


def _threat_model_args(tmp_path: Path, document: object, **flags) -> SimpleNamespace:
    return SimpleNamespace(repo_id="7", threat_model_json=_write(tmp_path, document),
                           engagement_dir=str(tmp_path),
                           repo_generation=flags.get("repo_generation"),
                           source_manifest_digest=flags.get("source_manifest_digest"))


_MODEL = {"assets": ["orders"], "trust_boundaries": ["public API"]}


def test_threat_model_without_identity_flags_is_bound_to_the_current_snapshot(
    monkeypatch, tmp_path, capsys
):
    backend = _install(monkeypatch, code_record_threat_model, tmp_path, [_ACME_API])

    code_record_threat_model.run(_threat_model_args(tmp_path, _MODEL))

    [(_endpoint, posted)] = backend.posts
    assert posted == {**_CURRENT, "threat_model": _MODEL}
    assert "repo_generation" in capsys.readouterr().err


def test_threat_model_flag_contradicting_the_current_snapshot_is_refused(monkeypatch, tmp_path):
    backend = _install(monkeypatch, code_record_threat_model, tmp_path, [_ACME_API])

    with pytest.raises(AssessError) as refused:
        code_record_threat_model.run(_threat_model_args(tmp_path, _MODEL, repo_generation=2))

    assert backend.posts == []
    message = str(refused.value)
    assert "repo_generation" in message and "2" in message and "3" in message


def test_threat_model_envelope_identity_is_checked_against_the_current_snapshot(
    monkeypatch, tmp_path, capsys
):
    backend = _install(monkeypatch, code_record_threat_model, tmp_path, [_ACME_API])
    envelope = {"repo_id": 7, "repo_generation": 2, "threat_model": _MODEL}

    with pytest.raises(SystemExit):
        code_record_threat_model.run(_threat_model_args(tmp_path, envelope))

    assert backend.posts == []
    assert "repo_generation" in capsys.readouterr().err


class _CarryBackend(_Backend):
    """The backend's carried re-record: the stored model, labelled with its origin."""

    def post(self, endpoint: str, body: dict):
        self.posts.append((endpoint, json.loads(json.dumps(body))))
        return {"id": body["repo_id"], "active_generation": body["repo_generation"],
                "threat_model_generation": body["repo_generation"],
                "threat_model_carried_from_generation": body["carried_from_generation"],
                "source_manifest_digest": body["source_manifest_digest"],
                "threat_model": _MODEL}


def test_a_carried_threat_model_names_its_origin_generation_and_no_file(
    monkeypatch, tmp_path, capsys
):
    backend = _CarryBackend([_ACME_API])
    monkeypatch.setattr(code_record_threat_model, "AssessmentClient", lambda *_a, **_k: backend)
    monkeypatch.setattr(code_record_threat_model, "load_config", lambda *_a, **_k: SimpleNamespace(
        base_url="http://backend.example", engagement_key="acme", engagement_dir=str(tmp_path)))

    code_record_threat_model.run(SimpleNamespace(
        repo_id="7", threat_model_json=None, carried_from=2, engagement_dir=str(tmp_path),
        repo_generation=None, source_manifest_digest=None,
    ))

    [(endpoint, posted)] = backend.posts
    assert endpoint == "code/threat-model"
    assert posted == {**_CURRENT, "carried_from_generation": 2}
    out = capsys.readouterr().out
    assert "carried from generation 2" in out


@pytest.mark.parametrize(
    ("document", "carried_from", "named"),
    [(_MODEL, 2, "not both"), (None, None, "--carried-from")],
)
def test_a_threat_model_takes_exactly_one_of_a_file_and_carried_from(
    monkeypatch, tmp_path, capsys, document, carried_from, named
):
    backend = _install(monkeypatch, code_record_threat_model, tmp_path, [_ACME_API])

    with pytest.raises(SystemExit) as refused:
        code_record_threat_model.run(SimpleNamespace(
            repo_id="7",
            threat_model_json=_write(tmp_path, document) if document is not None else None,
            carried_from=carried_from, engagement_dir=str(tmp_path),
            repo_generation=None, source_manifest_digest=None,
        ))

    assert refused.value.code == 2
    assert backend.posts == []
    assert named in capsys.readouterr().err
