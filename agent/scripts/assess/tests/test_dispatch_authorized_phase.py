"""A dispatch packet can never ship without a resolved `authorized_phase`.

Three lanes in one wave received `authorized_phase: not supplied` because every
optional prompt-context key renders that same generic placeholder. The code role
files make an absent phase a hard stop before reading source, so the lanes
resolved the ambiguity three different ways — one of them silently ran the
strictly less privileged branch and emitted no receipts at all.

`agent start` therefore establishes the phase itself from durable scope state and
echoes what it stamped; when scope state cannot supply one the packet says
MALFORMED in a way the role gate names, instead of a soft "not supplied" that
reads like ordinary missing context.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_client import StubClient

from assess.commands import agent

REPO_ROOT = Path(__file__).resolve().parents[4]


class _Client(StubClient):
    def __init__(self) -> None:
        self.writes: list[dict] = []

    def record_dispatch(self, payload):
        self.writes.append(payload)
        packet = dict(payload.get("prompt_packet") or {})
        packet["sha256"] = hashlib.sha256(packet.get("rendered_prompt", "").encode()).hexdigest()
        return {"id": 11, **payload, "status": "in-progress", "prompt_packet": packet,
                "launch_required": True, "idempotent_replay": False}

def _start_args(monkeypatch, tmp_path, *, role="code-vuln-hunter", mode="code", scope=None,
                prompt_context=None, finding_slugs=None):
    if scope is not None:
        (tmp_path / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    parser = argparse.ArgumentParser()
    agent.register(parser.add_subparsers())
    args = parser.parse_args(["agent", "start", "--agent-id", "acme-lane", "--role", role,
                              "--task", "Review the assigned batch", "--no-target-traffic"])
    args.engagement_dir = str(tmp_path)
    args.allow_duplicate = True
    args.prompt_context = prompt_context
    client = _Client()
    cfg = SimpleNamespace(engagement_dir=str(tmp_path), agent_root=str(tmp_path))
    monkeypatch.setattr(agent.dispatch, "_build_register_payload", lambda _: {
        "agent_id": "acme-lane", "agent_role": role, "task": args.task, "assessment_mode": mode,
        **({"finding_slugs": finding_slugs} if finding_slugs else {}),
    })
    monkeypatch.setattr(agent.dispatch, "_client_for", lambda _: (client, cfg))
    monkeypatch.setattr(agent, "_attach_dispatch_provenance", lambda *_: [])
    monkeypatch.setattr(agent, "_code_source_identity_lines", lambda *_, **__: [])
    monkeypatch.setattr(agent, "_require_proof_variant_parent_set", lambda *_: None)
    return args, client


def test_start_establishes_the_phase_from_scope_state_and_echoes_what_it_stamped(
    monkeypatch, tmp_path, capsys
):
    args, client = _start_args(
        monkeypatch, tmp_path,
        scope={"engagement_type": "code", "current_phase": "hunt"},
    )
    agent._start(args)
    captured = capsys.readouterr()
    packet = client.writes[0]["prompt_packet"]

    assert packet["context"]["authorized_phase"] == "hunt"
    assert "authorized_phase: hunt" in packet["rendered_prompt"]
    assert f"authorized_phase: {agent._UNSET_AUTHORIZED_PHASE}" not in packet["rendered_prompt"]
    # The operator must be able to see what was stamped without opening the packet.
    assert "authorized_phase" in captured.err and "hunt" in captured.err
    assert json.loads(captured.out.splitlines()[0])["authorized_phase"] == "hunt"


def test_an_unestablishable_phase_refuses_a_code_track_dispatch_before_it_is_recorded(
    monkeypatch, tmp_path, capsys
):
    """A code lane with no authorized phase cannot write a receipt, so it is never recorded."""
    args, client = _start_args(
        monkeypatch, tmp_path, scope={"engagement_type": "code", "current_phase": "complete"},
    )
    with pytest.raises(SystemExit):
        agent._start(args)
    err = capsys.readouterr().err
    assert client.writes == []
    assert "authorized_phase" in err and "--prompt-context-json" in err
    # The refusal names what scope.json actually holds, not a generic guess.
    assert "complete" in err


def test_a_missing_scope_file_refuses_a_lease_bearing_dispatch(monkeypatch, tmp_path, capsys):
    args, client = _start_args(monkeypatch, tmp_path)
    with pytest.raises(SystemExit):
        agent._start(args)
    assert client.writes == []
    assert "scope.json" in capsys.readouterr().err


def test_a_web_role_on_a_two_track_engagement_still_starts_with_the_marker(
    monkeypatch, tmp_path, capsys
):
    """Only code-track and lease-bearing dispatches are refused; a role neither track owns starts."""
    args, client = _start_args(
        monkeypatch, tmp_path, role="recon-specialist", mode="",
        scope={"engagement_type": "both", "current_phase": "verify", "code_phase": "hunt"},
    )
    agent._start(args)
    captured = capsys.readouterr()
    packet = client.writes[0]["prompt_packet"]
    assert packet["context"]["authorized_phase"] == agent._UNSET_AUTHORIZED_PHASE
    assert f"authorized_phase: {agent._UNSET_AUTHORIZED_PHASE}" in packet["rendered_prompt"]
    assert "authorized_phase: not supplied" not in packet["rendered_prompt"]
    assert "WARN agent start" in captured.err and "authorized_phase" in captured.err


@pytest.mark.parametrize(("role", "scope", "named"), [
    # A blue incident-response role on a web+code engagement: no track it serves.
    ("investigator", {"engagement_type": "both", "current_phase": "verify", "code_phase": "hunt"},
     ("web", "code")),
    ("ir-lead", {"engagement_type": "web", "current_phase": "recon"}, ("web",)),
    # A red role on a blue-only engagement.
    ("recon-specialist", {"engagement_type": "blue", "current_phase": "triage"}, ("blue",)),
])
def test_a_role_that_serves_no_track_of_the_engagement_is_refused(
    monkeypatch, tmp_path, capsys, role, scope, named
):
    """It registered with authorized_phase MISSING and a packet its role gate stops on."""
    args, client = _start_args(monkeypatch, tmp_path, role=role, mode="", scope=scope)
    with pytest.raises(SystemExit):
        agent._start(args)
    err = capsys.readouterr().err
    assert client.writes == []
    assert role in err
    for track in named:
        assert track in err


def test_a_shared_role_on_a_web_engagement_starts(monkeypatch, tmp_path, capsys):
    args, client = _start_args(monkeypatch, tmp_path, role="osint-analyst", mode="",
                               scope={"engagement_type": "web", "current_phase": "recon"})
    agent._start(args)
    capsys.readouterr()
    assert client.writes


@pytest.mark.parametrize(("role", "scope"), [
    ("report-writer", {"engagement_type": "blue", "current_phase": "report"}),
    ("investigator", {"engagement_type": "blue", "current_phase": "investigate"}),
    ("investigator", {"tracks": {"web": {"phase": "recon"}, "blue": {"phase": "triage"}}}),
    ("recon-specialist", {"tracks": {"web": {"phase": "recon"}, "blue": {"phase": "triage"}}}),
])
def test_a_role_that_serves_a_track_of_the_engagement_passes_the_track_check(tmp_path, role, scope):
    (tmp_path / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    agent._require_role_track({"agent_role": role}, engagement_dir=tmp_path, verb="agent start")


def test_the_blue_only_role_mirror_matches_the_renderer_roster():
    """The renderer's BLUE_AGENT_NAMES less the shared roles is the blue-only set."""
    import re

    script = (REPO_ROOT / "agent" / "scripts" / "render-operator-prompts.sh").read_text(encoding="utf-8")
    blue = set(re.search(r"BLUE_AGENT_NAMES=\(\n(.*?)\n\)", script, re.S).group(1).split())
    red = set(re.search(r"\nAGENT_NAMES=\(\n(.*?)\n\)", script, re.S).group(1).split())
    assert agent._BLUE_ONLY_ROLES == blue - red


def test_an_explicitly_authored_phase_is_never_restamped_from_scope_state(
    monkeypatch, tmp_path, capsys
):
    args, client = _start_args(
        monkeypatch, tmp_path,
        scope={"engagement_type": "code", "current_phase": "hunt"},
        prompt_context={"authorized_phase": "verify-variant"},
    )
    agent._start(args)
    capsys.readouterr()
    packet = client.writes[0]["prompt_packet"]
    assert packet["context"]["authorized_phase"] == "verify-variant"
    assert "authorized_phase: verify-variant" in packet["rendered_prompt"]


def test_a_receipt_bearing_variant_dispatch_is_stamped_with_the_phase_its_authority_requires(
    monkeypatch, tmp_path, capsys
):
    """`--finding-slugs` renders Phase 3 receipt authority, whatever phase scope.json is at.

    The report blocker's own remediation command carries no phase, so stamping
    scope.json's code phase (here `ingest`) shipped a packet that declared Phase 0
    authority over a Phase 3 obligation, which the role gate defines as malformed.
    """
    args, client = _start_args(
        monkeypatch, tmp_path, role="code-variant-hunter",
        scope={"engagement_type": "code", "current_phase": "ingest"},
        finding_slugs=["CH-001", "CH-004"],
    )
    agent._start(args)
    err = capsys.readouterr().err
    packet = client.writes[0]["prompt_packet"]

    assert packet["context"]["authorized_phase"] == "verify-variant"
    assert "authorized_phase: verify-variant" in packet["rendered_prompt"]
    assert "## Variant Receipt Authority" in packet["rendered_prompt"]
    assert "verify-variant" in err and "--finding-slugs" in err


def test_a_variant_discovery_dispatch_is_a_phase_2_hunt_pass(monkeypatch, tmp_path, capsys):
    args, client = _start_args(
        monkeypatch, tmp_path, role="code-variant-hunter",
        scope={"engagement_type": "code", "current_phase": "hunt"},
    )
    agent._start(args)
    capsys.readouterr()
    packet = client.writes[0]["prompt_packet"]
    assert packet["context"]["authorized_phase"] == "hunt"
    assert "## Variant Receipt Authority" not in packet["rendered_prompt"]


def test_a_receipt_bearing_variant_dispatch_granted_another_phase_is_refused_with_the_flag(
    monkeypatch, tmp_path, capsys
):
    args, client = _start_args(
        monkeypatch, tmp_path, role="code-variant-hunter",
        scope={"engagement_type": "code", "current_phase": "hunt"},
        prompt_context={"authorized_phase": "hunt"},
        finding_slugs=["CH-001"],
    )
    with pytest.raises(SystemExit):
        agent._start(args)
    err = capsys.readouterr().err
    assert client.writes == []
    assert '{"authorized_phase": "verify-variant"}' in err
    assert "--finding-slugs" in err


def test_the_code_verify_audit_tag_grants_receipt_authority(monkeypatch, tmp_path, capsys):
    args, client = _start_args(
        monkeypatch, tmp_path, role="code-variant-hunter",
        scope={"engagement_type": "code", "current_phase": "fuzz"},
        prompt_context={"authorized_phase": "code-verify"},
        finding_slugs=["CH-001"],
    )
    agent._start(args)
    capsys.readouterr()
    assert client.writes[0]["prompt_packet"]["context"]["authorized_phase"] == "verify-variant"


def test_an_off_roster_phase_is_advised_rather_than_refused(monkeypatch, tmp_path, capsys):
    args, client = _start_args(
        monkeypatch, tmp_path, prompt_context={"authorized_phase": "phase-2b"},
    )
    agent._start(args)
    err = capsys.readouterr().err
    assert client.writes[0]["prompt_packet"]["context"]["authorized_phase"] == "phase-2b"
    assert "phase-2b" in err


def test_a_continued_legacy_packet_keeps_the_marker_and_its_stop_names_that_token(
    monkeypatch, tmp_path, capsys
):
    """`agent continue` inherits a legacy packet whose phase nobody granted.

    Continuation is not refused (the predecessor already exists), so the packet
    itself has to carry the stop: Runtime Identity shows the marker and the
    Authority block's stop names the same token, or the stop is unreachable.
    """
    hashlib_mod = hashlib
    args, client = _start_args(monkeypatch, tmp_path)
    prior = {"id": 3, "agent_id": "acme-prior", "agent_role": "recon-specialist",
             "status": "failed", "assessment_mode": None}
    old_text = "## Runtime Identity\nagent_id: acme-prior\n"
    packet = {"context": {"authorized_phase": "not supplied",
                          "traffic_declaration": {"no_target_traffic": True, "rate_budget": None}},
              "rendered_prompt": old_text,
              "sha256": hashlib_mod.sha256(old_text.encode()).hexdigest()}
    client.get_dispatch = lambda _: prior
    client.get = lambda endpoint: packet if endpoint.endswith("prompt-packet") else {}
    args.extra = ["acme-prior"]
    args.task = "Finish the recon pass"
    args.agent_id = "acme-replacement"
    args.assessment_mode = None
    agent._continue(args)
    rendered = client.writes[0]["prompt_packet"]["rendered_prompt"]
    identity, _, rest = rendered.partition("## Authority")
    assert f"authorized_phase: {agent._UNSET_AUTHORIZED_PHASE}" in identity
    assert agent._UNSET_AUTHORIZED_PHASE in rest.split("## Dispatch Mindset")[0]
    assert "WARN agent continue" in capsys.readouterr().err


def test_a_hunter_lane_with_no_queue_lease_is_flagged_as_receiptless(monkeypatch, tmp_path, capsys):
    """No lease means `code-record analysis` is unreachable for every file read.

    A lane dispatched without queue items or a lane file read ~22 files in full
    and carried no receipts, so `code-coverage` reported them unreviewed and a
    later wave re-read them.
    """
    args, client = _start_args(
        monkeypatch, tmp_path,
        scope={"engagement_type": "code", "current_phase": "hunt"},
    )
    agent._start(args)
    err = capsys.readouterr().err
    assert "non-covering" in err
    assert "code-record analysis" in err
    # A lane may lease for itself, so the advisory names how it becomes covering
    # instead of predicting that it cannot.
    assert "code-dispatch fetch" in err and "acme-lane" in err
    assert client.writes


def test_a_hunter_lane_holding_queue_items_is_not_flagged_as_receiptless(
    monkeypatch, tmp_path, capsys
):
    args, _client = _start_args(
        monkeypatch, tmp_path,
        scope={"engagement_type": "code", "current_phase": "hunt"},
        prompt_context={"queue_item_ids": [44]},
    )
    monkeypatch.setattr(agent, "_backend_queue_manifest", lambda *_, **__: ["Queue manifest"])
    monkeypatch.setattr(
        agent, "_code_source_identity_lines",
        lambda *_, **__: ["repo_id: 7", "repo_generation: 3"],
    )
    agent._start(args)
    assert "non-covering" not in capsys.readouterr().err


@pytest.mark.parametrize(("scope", "mode", "role", "expected"), [
    ({"engagement_type": "code", "current_phase": "hunt"}, "code", "code-vuln-hunter",
     ("hunt", "code")),
    ({"engagement_type": "both", "current_phase": "verify", "code_phase": "verify-variant"},
     "code", "code-variant-hunter", ("verify-variant", "code")),
    ({"engagement_type": "both", "current_phase": "verify", "code_phase": "verify-variant"},
     "web", "vulnerability-analyst", ("verify", "web")),
    ({"engagement_type": "blue", "current_phase": "investigate"}, "", "investigator",
     ("investigate", "blue")),
    ({"tracks": {"code": {"phase": "fuzz"}}}, "", "code-fuzz-engineer", ("fuzz", "code")),
    # Two live tracks and a role that belongs to neither: guessing a track here
    # would stamp one track's phase onto the other's work.
    ({"engagement_type": "both", "current_phase": "verify"}, "", "recon-specialist", ("", "")),
    # A finished track authorizes nothing.
    ({"engagement_type": "code", "current_phase": "complete"}, "code", "code-vuln-hunter",
     ("", "")),
    # Legacy two-track scope whose code phase was never repaired.
    ({"engagement_type": "both", "current_phase": "verify"}, "code", "code-vuln-hunter",
     ("", "")),
])
def test_the_stamped_phase_comes_from_this_dispatchs_own_track(
    tmp_path, scope, mode, role, expected
):
    (tmp_path / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    assert agent._scope_track_phase(tmp_path, assessment_mode=mode, agent_role=role) == expected


def test_an_unreadable_scope_file_stamps_nothing(tmp_path):
    (tmp_path / "scope.json").write_text("{not json", encoding="utf-8")
    assert agent._scope_track_phase(tmp_path, assessment_mode="code", agent_role="code-vuln-hunter") == ("", "")
