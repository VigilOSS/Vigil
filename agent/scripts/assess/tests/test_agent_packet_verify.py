"""`agent packet <agent-id>` checks the captured packet before a specialist uses it.

The packet and standing brief are content-addressed files in the engagement, and
the dispatch row records their SHA-256. Hashing them by hand was a ritual a model
can skip or botch, so the verb compares the bytes on disk with the recorded
digests, refuses on any difference or absence, and otherwise prints the verified
packet so the specialist reads exactly the bytes that were checked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from types import SimpleNamespace

import pytest

from assess.commands import agent

_PACKET = "## Runtime Identity\nagent_id: acme-lane\nagent_role: recon-specialist\n"
_BRIEF = "Shared operator context for the Acme wave.\n"


class _Client:
    def __init__(self, *, packet_text=_PACKET, brief=True, status="in-progress", row=True):
        digest = hashlib.sha256(packet_text.encode()).hexdigest()
        context = {"authorized_phase": "recon"}
        if brief:
            brief_digest = hashlib.sha256(_BRIEF.encode()).hexdigest()
            context["standing_brief"] = {"path": f"tools/dispatch-briefs/{brief_digest}.md",
                                         "sha256": brief_digest}
        self.packet = {"sha256": digest, "rendered_prompt": packet_text, "context": context}
        self.row = {"id": 9, "agent_id": "acme-lane", "status": status} if row else None

    def get_dispatch(self, agent_id):
        return self.row

    def get(self, endpoint):
        assert endpoint == "dispatches/acme-lane/prompt-packet", endpoint
        return self.packet

    def close(self):
        pass


def _capture(tmp_path, client, *, packet_bytes=None, brief_bytes=None):
    packet_dir = tmp_path / "tools" / "dispatch-packets" / "9"
    packet_dir.mkdir(parents=True)
    (packet_dir / f"{client.packet['sha256']}.md").write_bytes(
        _PACKET.encode() if packet_bytes is None else packet_bytes)
    reference = client.packet["context"].get("standing_brief")
    if reference:
        brief_path = tmp_path / reference["path"]
        brief_path.parent.mkdir(parents=True)
        brief_path.write_bytes(_BRIEF.encode() if brief_bytes is None else brief_bytes)


def _run(monkeypatch, tmp_path, client):
    parser = argparse.ArgumentParser()
    agent.register(parser.add_subparsers())
    args = parser.parse_args(["agent", "packet", "acme-lane"])
    args.engagement_dir = str(tmp_path)
    monkeypatch.setattr(agent.dispatch, "_client_for",
                        lambda _: (client, SimpleNamespace(engagement_dir=str(tmp_path))))
    agent.run(args)


def test_a_matching_packet_and_brief_are_verified_and_printed(monkeypatch, tmp_path, capsys):
    client = _Client()
    _capture(tmp_path, client)

    _run(monkeypatch, tmp_path, client)

    head, _, rest = capsys.readouterr().out.partition("\n")
    result = json.loads(head)
    assert result["verified"] is True
    assert result["dispatch_id"] == 9
    assert result["packet_sha256"] == client.packet["sha256"]
    assert result["standing_brief"]["verified"] is True
    assert _PACKET in rest and _BRIEF in rest


def test_an_altered_packet_is_refused(monkeypatch, tmp_path, capsys):
    client = _Client()
    _capture(tmp_path, client, packet_bytes=(_PACKET + "authorized_phase: exploit\n").encode())

    with pytest.raises(SystemExit) as exit_info:
        _run(monkeypatch, tmp_path, client)

    captured = capsys.readouterr()
    assert exit_info.value.code != 0
    assert captured.out == ""
    assert client.packet["sha256"] in captured.err
    assert "do not start" in captured.err.lower()


def test_a_missing_packet_is_refused(monkeypatch, tmp_path, capsys):
    client = _Client(brief=False)

    with pytest.raises(SystemExit):
        _run(monkeypatch, tmp_path, client)

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "tools/dispatch-packets/9" in captured.err


def test_an_altered_standing_brief_is_refused(monkeypatch, tmp_path, capsys):
    client = _Client()
    _capture(tmp_path, client, brief_bytes=b"Different context.\n")

    with pytest.raises(SystemExit):
        _run(monkeypatch, tmp_path, client)

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "standing brief" in captured.err


def test_an_unknown_dispatch_is_refused(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit):
        _run(monkeypatch, tmp_path, _Client(row=False))
    assert "acme-lane" in capsys.readouterr().err


def test_the_packet_verb_has_its_own_contract():
    from assess.lib import contracts

    assert "packet" in contracts.AGENT_VERBS
    assert contracts.get_contract("agent packet") is not None
