"""The launch receipt carries the facts `agent start` used to warn about.

A defaulted dispatch_mode, self-selected skills, an unrecorded model recipe, and
a stamped breadth or lens are legitimate paths, so they are receipt facts, not
stderr warnings that train an operator to skim past the real ones. The receipt
also carries the live in-progress count against the client concurrency budget
(advisory, never a refusal), the numeric dispatch_id, and a launch message that
starts with the packet verification verb.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace


from assess.commands import agent

_AGENT_ROOT = Path(__file__).resolve().parents[3]
_WEB_SCOPE = {"engagement_type": "web", "current_phase": "consume-test"}


class _Client:
    def __init__(self, in_progress: list[dict] | None = None, listing_error: Exception | None = None):
        self.writes: list[dict] = []
        self.in_progress = in_progress or []
        self.listing_error = listing_error

    def list_dispatches(self, **filters):
        if self.listing_error is not None:
            raise self.listing_error
        if filters.get("status") != "in-progress":
            return []
        offset = int(filters.get("offset") or 0)
        limit = int(filters.get("limit") or len(self.in_progress) or 1)
        return self.in_progress[offset:offset + limit]

    def record_dispatch(self, payload):
        self.writes.append(payload)
        packet = dict(payload.get("prompt_packet") or {})
        packet["sha256"] = hashlib.sha256(packet.get("rendered_prompt", "").encode()).hexdigest()
        return {"id": 41, **payload, "status": "in-progress", "prompt_packet": packet,
                "launch_required": True, "idempotent_replay": False}

    def get(self, endpoint):
        assert endpoint == "findings/count", endpoint
        return {"total": 0}

    def close(self):
        pass


def _start(monkeypatch, tmp_path, *, client=None, argv=(), payload_extra=None, role="exploit-developer"):
    (tmp_path / "scope.json").write_text(json.dumps(_WEB_SCOPE), encoding="utf-8")
    parser = argparse.ArgumentParser()
    agent.register(parser.add_subparsers())
    args = parser.parse_args(["agent", "start", "--agent-id", "acme-lane", "--role", role,
                              "--assessment-mode", "web", "--task", "Chain the confirmed primitive",
                              "--no-target-traffic", *argv])
    args.engagement_dir = str(tmp_path)
    args.allow_duplicate = True
    client = client or _Client()
    cfg = SimpleNamespace(engagement_dir=str(tmp_path), agent_root=str(_AGENT_ROOT))
    real_build = agent.dispatch._build_register_payload

    def build(build_args):
        payload = real_build(build_args)
        payload.update(payload_extra or {})
        return payload

    monkeypatch.setattr(agent.dispatch, "_build_register_payload", build)
    monkeypatch.setattr(agent.dispatch, "_client_for", lambda _: (client, cfg))
    monkeypatch.setattr(agent, "_attach_dispatch_provenance", lambda *_: [])
    monkeypatch.setattr(agent, "_code_source_identity_lines", lambda *_, **__: [])
    monkeypatch.delenv("VIGIL_CLIENT_CONCURRENCY_BUDGET", raising=False)
    monkeypatch.delenv("VIGIL_CLIENT_NAME", raising=False)
    monkeypatch.setenv("VIGIL_CONFIG", str(tmp_path / "absent-config.json"))
    return args, client


def _receipt(capsys) -> tuple[dict, str, str]:
    captured = capsys.readouterr()
    return json.loads(captured.out.splitlines()[0]), captured.out, captured.err


def test_defaults_are_receipt_facts_not_warnings(monkeypatch, tmp_path, capsys):
    args, client = _start(monkeypatch, tmp_path)

    agent._start(args)

    receipt, _out, err = _receipt(capsys)
    assert receipt["defaults"]["dispatch_mode"] == "deep-manual (role default)"
    assert receipt["defaults"]["hunt_scope"] == "deep (role default)"
    assert receipt["defaults"]["mindset_lens"] == "agent/rules/mindsets/chain-impact.md (role default)"
    assert receipt["defaults"]["skills"].startswith("self-selected")
    assert receipt["not_recorded"] == ["requested_model", "requested_reasoning"]
    assert [line for line in err.splitlines() if line.startswith("WARN")] == []
    assert client.writes[0]["dispatch_mode"] == "deep-manual"


def test_supplied_values_leave_no_default_facts(monkeypatch, tmp_path, capsys):
    args, _client = _start(monkeypatch, tmp_path, argv=(
        "--dispatch-mode", "deep-manual", "--skills", "deserialization-testing",
        "--model", "acme-model", "--reasoning", "high",
        "--prompt-context-json", json.dumps({"hunt_scope": "deep",
                                             "mindset_lens": "agent/rules/mindsets/chain-impact.md"}),
    ))

    agent._start(args)

    receipt, _out, _err = _receipt(capsys)
    assert receipt["defaults"] == {}
    assert receipt["not_recorded"] == []


def test_an_unknown_dispatch_mode_still_warns(monkeypatch, tmp_path, capsys):
    args, _client = _start(monkeypatch, tmp_path, payload_extra={"dispatch_mode": "fire-and-forget"})

    agent._start(args)

    err = capsys.readouterr().err
    assert "fire-and-forget" in err and "WARN" in err


def test_the_receipt_reports_live_lanes_against_the_budget(monkeypatch, tmp_path, capsys):
    old = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat()
    fresh = datetime.now(timezone.utc).isoformat()
    rows = [{"agent_id": f"busy-{i}", "agent_role": "vulnerability-analyst", "status": "in-progress",
             "dispatched_at": old if i < 2 else fresh} for i in range(5)]
    args, client = _start(monkeypatch, tmp_path, client=_Client(rows))

    agent._start(args)

    receipt, _out, err = _receipt(capsys)
    concurrency = receipt["concurrency"]
    assert concurrency["in_progress"] == 5
    assert concurrency["with_this_dispatch"] == 6
    assert concurrency["budget"] == 20
    assert concurrency["stale_in_progress"] == 2
    assert "concurrency budget" not in err
    assert client.writes


def test_past_the_budget_warns_and_still_records(monkeypatch, tmp_path, capsys):
    rows = [{"agent_id": f"busy-{i}", "agent_role": "recon-specialist", "status": "in-progress",
             "dispatched_at": datetime.now(timezone.utc).isoformat()} for i in range(3)]
    args, client = _start(monkeypatch, tmp_path, client=_Client(rows))
    monkeypatch.setenv("VIGIL_CLIENT_CONCURRENCY_BUDGET", "3")

    agent._start(args)

    receipt, _out, err = _receipt(capsys)
    assert len(client.writes) == 1
    assert receipt["concurrency"]["budget"] == 3
    [warning] = [line for line in err.splitlines() if "concurrency budget" in line]
    assert warning.startswith("WARN agent start:")
    assert "3 in-progress" in warning and "VIGIL_CLIENT_CONCURRENCY_BUDGET" in warning


def test_an_unreadable_listing_is_reported_not_counted_as_zero(monkeypatch, tmp_path, capsys):
    args, client = _start(monkeypatch, tmp_path, client=_Client(listing_error=RuntimeError("listing down")))

    agent._start(args)

    receipt, _out, err = _receipt(capsys)
    assert len(client.writes) == 1
    assert receipt["concurrency"]["in_progress"] is None
    assert "listing down" in receipt["concurrency"]["unavailable"]


def test_a_client_without_a_recorded_limit_is_told_the_default_is_claude_codes(
    monkeypatch, tmp_path, capsys
):
    args, _client = _start(monkeypatch, tmp_path)
    monkeypatch.setenv("VIGIL_CLIENT_NAME", "codex")

    agent._start(args)

    receipt, _out, _err = _receipt(capsys)
    source = receipt["concurrency"]["budget_source"]
    assert "Claude Code" in source and "codex" in source
    assert "VIGIL_CLIENT_CONCURRENCY_BUDGET" in source


def test_the_launch_message_names_the_dispatch_id_and_the_verify_verb(monkeypatch, tmp_path, capsys):
    args, _client = _start(monkeypatch, tmp_path)

    agent._start(args)

    receipt, out, _err = _receipt(capsys)
    message = receipt["launch_message"]
    assert "dispatch_id 41" in message
    assert "vigil assess agent packet acme-lane" in message
    # The OpenCode plugin binds a native task to its dispatch from this path.
    assert re.search(r"tools/dispatch-packets/41/[0-9a-f]{64}\.md", message)
    assert message in out


def test_dry_run_prints_the_packet_it_would_record(monkeypatch, tmp_path, capsys):
    args, client = _start(monkeypatch, tmp_path, argv=("--dry-run",))

    agent._start(args)

    captured = capsys.readouterr()
    head, _, rest = captured.out.partition("\n")
    receipt = json.loads(head)
    assert client.writes == []
    assert receipt["dry_run"] is True and receipt["launch_required"] is False
    assert receipt["authorized_phase"] == "consume-test"
    assert receipt["packet_lines"] > 0
    assert receipt["defaults"]["dispatch_mode"] == "deep-manual (role default)"
    assert "## Runtime Identity" in rest
    assert "agent_id: acme-lane" in rest
    assert not list(tmp_path.rglob("*.md"))
