"""Write verbs accept every input they can turn into the exact canonical request.

Each refusal pinned here used to reject an input the CLI could make exact on its
own: prose with line breaks, a list in the wrong order, a status spelled with the
other separator, a dispatch the caller can only name by agent_id, a module key
that is merely unusual. The tests drive the real command path against a stub
backend and assert what is posted, what is refused, and what the refusal says.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_client import StubClient

from assess.commands import (
    agent,
    code_record,
    code_record_fuzz_campaign,
    code_record_fuzz_decision,
    code_record_modules,
    code_record_variant_check,
    resolve,
)
from assess.commands.dispatch import agent as dispatch_agent

REPO_ROOT = Path(__file__).resolve().parents[4]
AGENT_ROOT = REPO_ROOT / "agent"


def _config(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(base_url="http://acme.example", engagement_key="eng",
                           engagement_dir=str(tmp_path))


class _RecordingClient(StubClient):
    """Answers every POST with the posted body, and dispatch reads from a table."""

    def __init__(self, *_args, dispatches: dict[str, dict] | None = None, **_kwargs) -> None:
        self.posts: list[tuple[str, dict]] = []
        self.patches: list[tuple[str, dict]] = []
        self.dispatches = dispatches or {}

    def get(self, endpoint: str):
        if endpoint.startswith("dispatches/"):
            return self.dispatches.get(endpoint.removeprefix("dispatches/"))
        if endpoint.startswith("code/modules"):
            return []
        if endpoint == "code/repos/7":
            return {"id": 7, "repo_key": "acme-api", "active_generation": 3,
                    "source_manifest_digest": "a" * 64, "repo_role": "analysis"}
        raise AssertionError(f"unexpected GET {endpoint}")

    def post(self, endpoint: str, body: dict):
        self.posts.append((endpoint, json.loads(json.dumps(body))))
        if endpoint == "code/modules":
            return [
                {"id": index, "repo_id": body["repo_id"], "module_key": module["module_key"],
                 "name": module.get("name", "")}
                for index, module in enumerate(body["modules"], start=1)
            ]
        return {"id": 91, "current_file_id": body.get("file_id"), "current": True, **body}

    def patch(self, endpoint: str, body: dict):
        self.patches.append((endpoint, dict(body)))
        return {"id": int(endpoint.rsplit("/", 1)[1]), **body}


def _install(monkeypatch, module, tmp_path: Path, client: _RecordingClient) -> None:
    monkeypatch.setattr(module, "load_config", lambda *_a, **_k: _config(tmp_path))
    monkeypatch.setattr(module, "AssessmentClient", lambda *_a, **_k: client)


def _decision() -> dict:
    return {
        "repo_id": 7,
        "repo_generation": 3,
        "source_manifest_digest": "a" * 64,
        "decision": "required",
        "target_ids": ["parser-reset"],
        "evidence_ref": "tools/fuzz-state/applicability.json",
        "rationale": "The native parser accepts attacker-controlled state sequences.",
    }


def _campaign(**overrides) -> dict:
    payload = {
        "dispatch_id": 17,
        "repo_id": 7,
        "repo_generation": 3,
        "source_manifest_digest": "a" * 64,
        "target_id": "parser-reset",
        "covered_finding_slugs": ["VF-003"],
        "engine": "libfuzzer",
        "sanitizers": ["address", "undefined"],
        "run_budget_seconds": 60,
        "executions": 25000,
        "outcome": "completed_no_crash",
        "crash_count": 0,
        "triage_summary": "No sanitizer crash observed during the bounded campaign.",
        "evidence_ref": "tools/fuzz-state/campaign.json",
        "rationale": "Built the real parser entrypoint and exercised reset sequences.",
    }
    payload.update(overrides)
    return payload


def _write(tmp_path: Path, payload: dict, name: str = "record.json") -> str:
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _record_decision(monkeypatch, tmp_path, payload) -> _RecordingClient:
    client = _RecordingClient()
    _install(monkeypatch, code_record_fuzz_decision, tmp_path, client)
    code_record_fuzz_decision.run(
        SimpleNamespace(decision_json=_write(tmp_path, payload), engagement_dir=str(tmp_path))
    )
    return client


def _record_campaign(monkeypatch, tmp_path, payload, *, agent_id=None, dispatches=None):
    client = _RecordingClient(dispatches=dispatches)
    _install(monkeypatch, code_record_fuzz_campaign, tmp_path, client)
    code_record_fuzz_campaign.run(
        SimpleNamespace(receipt_json=_write(tmp_path, payload), agent_id=agent_id,
                        engagement_dir=str(tmp_path))
    )
    return client


# ── W4: prose fields carry line breaks and tabs ─────────────────────────────


def test_fuzz_prose_fields_keep_line_breaks_and_tabs(monkeypatch, tmp_path, capsys):
    decision = _decision()
    decision["rationale"] = "Inventory:\n\t- parser.c reads the wire format\n\t- reset() re-enters it"
    posted = _record_decision(monkeypatch, tmp_path, decision).posts
    assert posted[0][1]["rationale"] == decision["rationale"]

    campaign = _campaign(
        triage_summary="No crash.\nCorpus: 412 seeds.",
        rationale="Harness:\n\tLLVMFuzzerTestOneInput -> parse_frame",
    )
    posted = _record_campaign(monkeypatch, tmp_path, campaign).posts
    assert posted[0][1]["triage_summary"] == campaign["triage_summary"]
    assert posted[0][1]["rationale"] == campaign["rationale"]


def test_fuzz_prose_is_trimmed_rather_than_refused(monkeypatch, tmp_path):
    decision = _decision()
    decision["rationale"] = "  The parser is reachable from the network.\n"
    posted = _record_decision(monkeypatch, tmp_path, decision).posts
    assert posted[0][1]["rationale"] == "The parser is reachable from the network."


@pytest.mark.parametrize(
    ("field", "value", "named"),
    [
        ("rationale", "bell\x07inside", "U+0007"),
        ("rationale", "carriage\rreturn", "U+000D"),
        ("engine", "lib\nfuzzer", "engine"),
        ("evidence_ref", "tools/fuzz\tstate.json", "evidence_ref"),
    ],
)
def test_other_control_characters_and_identifier_breaks_stay_refused(
    monkeypatch, tmp_path, capsys, field, value, named
):
    with pytest.raises(SystemExit):
        _record_campaign(monkeypatch, tmp_path, _campaign(**{field: value}))
    err = capsys.readouterr().err
    assert field in err and named in err


# ── W16: the CLI sorts lists and refuses only duplicates ────────────────────


def test_fuzz_lists_are_sorted_by_the_cli(monkeypatch, tmp_path):
    decision = _decision()
    decision["target_ids"] = ["zz-target", "aa-target"]
    posted = _record_decision(monkeypatch, tmp_path, decision).posts
    assert posted[0][1]["target_ids"] == ["aa-target", "zz-target"]

    posted = _record_campaign(
        monkeypatch, tmp_path, _campaign(sanitizers=["undefined", "address"],
                                         covered_finding_slugs=["VF-009", "VF-003"]),
    ).posts
    assert posted[0][1]["sanitizers"] == ["address", "undefined"]
    assert posted[0][1]["covered_finding_slugs"] == ["VF-003", "VF-009"]


def test_fuzz_list_duplicates_are_refused_by_value(monkeypatch, tmp_path, capsys):
    decision = _decision()
    decision["target_ids"] = ["parser-reset", "framing", "parser-reset"]
    with pytest.raises(SystemExit):
        _record_decision(monkeypatch, tmp_path, decision)
    err = capsys.readouterr().err
    assert "target_ids" in err and "'parser-reset'" in err and "once" in err


def _variant_receipt(slugs: list[str]) -> dict:
    return {
        "dispatch_id": 17,
        "file_id": 42,
        "repo_id": 7,
        "repo_generation": 3,
        "source_manifest_digest": "a" * 64,
        "file_sha256": "b" * 64,
        "parent_finding_slugs": slugs,
        "status": "completed",
        "evidence_ref": "artifacts/variant-checks/parser.json",
        "rationale": "Checked each parent pattern against every match in this file.",
    }


def test_variant_check_parent_slugs_are_sorted_by_the_cli(monkeypatch, tmp_path):
    client = _RecordingClient()
    _install(monkeypatch, code_record_variant_check, tmp_path, client)
    code_record_variant_check.run(SimpleNamespace(
        receipt_json=_write(tmp_path, _variant_receipt(["CH-004", "CH-001"])),
        agent_id=None, engagement_dir=str(tmp_path),
    ))
    assert client.posts[0][1]["parent_finding_slugs"] == ["CH-001", "CH-004"]


def test_variant_check_duplicate_parent_slugs_are_refused_by_value(monkeypatch, tmp_path, capsys):
    client = _RecordingClient()
    _install(monkeypatch, code_record_variant_check, tmp_path, client)
    with pytest.raises(SystemExit):
        code_record_variant_check.run(SimpleNamespace(
            receipt_json=_write(tmp_path, _variant_receipt(["CH-004", "CH-001", "CH-004"])),
            agent_id=None, engagement_dir=str(tmp_path),
        ))
    assert "'CH-004'" in capsys.readouterr().err
    assert client.posts == []


def _register_args(finding_slugs: str) -> SimpleNamespace:
    return SimpleNamespace(
        agent_id="code-variant-hunter-acme", agent_role="code-variant-hunter",
        finding_slugs=finding_slugs, no_target_traffic=True, action="start",
    )


def test_variant_hunter_scope_slugs_are_sorted_by_the_cli():
    payload = dispatch_agent._build_register_payload(_register_args("VF-012, VF-003"))
    assert payload["finding_slugs"] == ["VF-003", "VF-012"]


def test_variant_hunter_scope_duplicates_are_refused_by_value(capsys):
    with pytest.raises(SystemExit):
        dispatch_agent._build_register_payload(_register_args("VF-012,VF-003,VF-012"))
    assert "'VF-012'" in capsys.readouterr().err


# ── W13: resolve surface folds case, '-' and '_' ────────────────────────────


@pytest.mark.parametrize(
    ("target_kind", "spelled", "canonical"),
    [
        ("surface", "not-applicable", "not_applicable"),
        ("surface", "partially_covered", "partially-covered"),
        ("surface", "Administratively Closed", "administratively-closed"),
        ("coverage-item", "NOT-APPLICABLE", "not_applicable"),
    ],
)
def test_resolve_folds_status_separators(monkeypatch, tmp_path, capsys, target_kind, spelled, canonical):
    client = _RecordingClient()
    _install(monkeypatch, resolve, tmp_path, client)
    resolve.run(SimpleNamespace(
        target_kind=target_kind, ids=["5"], status=spelled, rationale="static page",
        source_name="", evidence_ref="",
        followup_condition="authenticated pass" if canonical == "partially-covered" else "",
        engagement_dir=str(tmp_path),
    ))
    assert client.patches[0][1]["status"] == canonical


def test_resolve_still_refuses_a_word_outside_the_vocabulary(monkeypatch, tmp_path, capsys):
    client = _RecordingClient()
    _install(monkeypatch, resolve, tmp_path, client)
    with pytest.raises(SystemExit):
        resolve.run(SimpleNamespace(
            target_kind="surface", ids=["5"], status="done", rationale="r",
            source_name="", evidence_ref="", followup_condition="",
            engagement_dir=str(tmp_path),
        ))
    assert "invalid status 'done'" in capsys.readouterr().err
    assert client.patches == []


# ── W1: fuzz-campaign binds its dispatch through --agent-id ─────────────────


def _code_record_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    code_record.register(parser.add_subparsers())
    return parser


def test_fuzz_campaign_accepts_agent_id():
    args = _code_record_parser().parse_args(
        ["code-record", "fuzz-campaign", "receipt.json", "--agent-id", "acme-fuzz-1"]
    )
    assert args.agent_id == "acme-fuzz-1"


def test_fuzz_campaign_binds_dispatch_id_from_agent_id(monkeypatch, tmp_path):
    payload = _campaign()
    del payload["dispatch_id"]
    client = _record_campaign(
        monkeypatch, tmp_path, payload, agent_id="acme-fuzz-1",
        dispatches={"acme-fuzz-1": {"id": 23, "agent_id": "acme-fuzz-1"}},
    )
    assert client.posts[0][1]["dispatch_id"] == 23


def test_fuzz_campaign_refuses_a_dispatch_id_naming_another_dispatch(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit):
        _record_campaign(
            monkeypatch, tmp_path, _campaign(dispatch_id=17), agent_id="acme-fuzz-1",
            dispatches={"acme-fuzz-1": {"id": 23, "agent_id": "acme-fuzz-1"}},
        )
    err = capsys.readouterr().err
    assert "17" in err and "23" in err and "--agent-id" in err


def test_fuzz_campaign_without_either_names_agent_id(monkeypatch, tmp_path, capsys):
    payload = _campaign()
    del payload["dispatch_id"]
    with pytest.raises(SystemExit):
        _record_campaign(monkeypatch, tmp_path, payload)
    err = capsys.readouterr().err
    assert "dispatch_id" in err and "--agent-id" in err


# ── W23: module labels are advisory except exact placeholders ───────────────


def _record_modules(monkeypatch, tmp_path, modules: list[dict]) -> _RecordingClient:
    client = _RecordingClient()
    _install(monkeypatch, code_record_modules, tmp_path, client)
    code_record_modules.run(SimpleNamespace(
        repo_id="7", modules_json=_write(tmp_path, modules, "modules.json"),
        engagement_dir=str(tmp_path),
    ))
    return client


def test_a_numbered_module_label_with_a_subsystem_word_is_advisory(monkeypatch, tmp_path, capsys):
    client = _record_modules(monkeypatch, tmp_path, [
        {"module_key": "auth_module_1", "name": "Auth module 1"},
        {"module_key": "billing_core", "name": "unknown"},
    ])
    assert [m["module_key"] for m in client.posts[0][1]["modules"]] == ["auth_module_1", "billing_core"]
    err = capsys.readouterr().err
    assert "WARN" in err and "auth_module_1" in err and "name='unknown'" in err


@pytest.mark.parametrize("key", ["module_3", "unknown", "unknown_module", "undefined"])
def test_an_exact_placeholder_module_key_is_refused(monkeypatch, tmp_path, capsys, key):
    with pytest.raises(SystemExit):
        _record_modules(monkeypatch, tmp_path, [{"module_key": key, "name": "Payments"}])
    assert f"module_key='{key}'" in capsys.readouterr().err


# ── F8: start-swarm --workers defaults to covering every item ───────────────


class _SwarmClient(StubClient):
    def __init__(self) -> None:
        self.recorded: list[dict] = []

    def list_dispatches(self, **_filters) -> list[dict]:
        return []

    def record_dispatch(self, payload: dict) -> dict:
        self.recorded.append(payload)
        packet = dict(payload.get("prompt_packet") or {})
        packet["sha256"] = hashlib.sha256(packet["rendered_prompt"].encode()).hexdigest()
        return {"id": len(self.recorded), **payload, "status": "in-progress",
                "prompt_packet": packet, "launch_required": True}


def _agent_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    agent.register(parser.add_subparsers())
    return parser


def _swarm(monkeypatch, tmp_path, *, items: int, extra: list[str]) -> _SwarmClient:
    items_file = tmp_path / "items.txt"
    items_file.write_text("\n".join(f"src/file_{i}.c" for i in range(items)), encoding="utf-8")
    # A code-track swarm stamps its phase from scope.json (or is refused without one).
    (tmp_path / "scope.json").write_text(
        json.dumps({"engagement_type": "code", "current_phase": "hunt"}), encoding="utf-8"
    )
    client = _SwarmClient()
    monkeypatch.setattr(agent.dispatch, "_client_for",
                        lambda _args: (client, SimpleNamespace(engagement_dir=str(tmp_path))))
    monkeypatch.setattr(agent, "_attach_dispatch_provenance", lambda *_args: [])
    monkeypatch.setattr(agent, "_code_source_identity_lines", lambda *_a, **_k: [])
    args = _agent_parser().parse_args([
        "agent", "start-swarm", "--role", "code-vuln-hunter", "--task", "review files",
        "--batch-size", "2", "--items-file", str(items_file), "--no-target-traffic", *extra,
    ])
    agent._start_swarm(args)
    return client


def test_start_swarm_without_workers_covers_every_item(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("VIGIL_CLIENT_CONCURRENCY_BUDGET", raising=False)
    client = _swarm(monkeypatch, tmp_path, items=5, extra=[])
    captured = capsys.readouterr()
    assert len(client.recorded) == 3
    rows = json.loads(captured.out.splitlines()[0])["swarm"]
    assert [row["items"] for row in rows] == ["1-2", "3-4", "5-5"]
    assert "NOT covered" not in captured.err


def test_start_swarm_help_names_the_workers_default(capsys):
    with pytest.raises(SystemExit):
        _agent_parser().parse_args(["agent", "start-swarm", "--help"])
    help_text = " ".join(capsys.readouterr().out.split())
    assert "Default: ceil(items / --batch-size)" in help_text


def test_an_explicit_short_swarm_names_the_uncovered_range(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("VIGIL_CLIENT_CONCURRENCY_BUDGET", raising=False)
    client = _swarm(monkeypatch, tmp_path, items=5, extra=["--workers", "1"])
    err = capsys.readouterr().err
    assert len(client.recorded) == 1
    assert "items 3-5" in err and "omit --workers" in err


# ── C-35: the packet renders the dispatch tier ──────────────────────────────


def test_agent_start_renders_tier_in_runtime_identity(monkeypatch, capsys, tmp_path):
    engagement = tmp_path / "engagements" / "2026-01-05-acme-ir"
    engagement.mkdir(parents=True)
    client = _SwarmClient()
    cfg = SimpleNamespace(engagement_dir=str(engagement), agent_root=str(AGENT_ROOT))
    monkeypatch.setattr(agent.dispatch, "_client_for", lambda _args: (client, cfg))
    monkeypatch.setattr(agent, "_attach_dispatch_provenance", lambda *_args: [])
    monkeypatch.setattr(agent, "_warn_missing_native_wrapper", lambda *_args: None)
    context = tmp_path / "context.json"
    context.write_text(json.dumps({"authorized_phase": "investigate"}), encoding="utf-8")
    args = _agent_parser().parse_args([
        "agent", "start", "--agent-id", "acme-investigator-a", "--role", "osint-analyst",
        "--tier", "L2", "--no-target-traffic", "--prompt-context-json", str(context),
    ])
    args.func(args)
    rendered = client.recorded[0]["prompt_packet"]["rendered_prompt"]
    identity = rendered.split("\n\n", 1)[0]
    assert "\ntier: L2" in identity
