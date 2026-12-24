"""`credential_id` in a dispatch packet is resolved against the credential rows it names.

In code, `credential_id` names an `assessment_credentials` row (the captured
credentials `credential-tests`, chain edges and finding details reference). The
packet used to echo whatever was typed, so a mistyped id reached the specialist
as fact. `agent start` now resolves each integer id: a miss is refused before the
dispatch is recorded, a hit renders the row's recorded facts, and free text is
kept as authored (`auth_context` stays free text). That store records no
liveness, so none is claimed; a row linked to a named identity points at the
probe that checks it.
"""
from __future__ import annotations

import pytest

from assess.commands import agent
from test_dispatch_authorized_phase import _start_args

_WEB_SCOPE = {"engagement_type": "web", "current_phase": "consume-test"}
_ROWS = [
    {"id": 12, "credential_key": "acme-portal-admin", "kind": "password", "principal": "admin@acme.example",
     "status": "valid", "identity": "admin", "secret": "hunter2"},
    {"id": 15, "credential_key": "acme-api-token", "kind": "bearer", "principal": "",
     "status": "discovered", "identity": "", "secret": "tok"},
]


def _wire(monkeypatch, tmp_path, credential_id, *, rows=_ROWS, error=None):
    args, client = _start_args(
        monkeypatch, tmp_path, role="exploit-developer", mode="web", scope=_WEB_SCOPE,
        prompt_context={"credential_id": credential_id},
    )

    def get(endpoint):
        if endpoint == "credentials":
            if error is not None:
                raise error
            return rows
        raise AssertionError(endpoint)

    client.get = get
    return args, client


def _context_block(client) -> str:
    rendered = client.writes[0]["prompt_packet"]["rendered_prompt"]
    return rendered.split("## Dispatch Context", 1)[1].split("\n## ", 1)[0]


def test_each_named_credential_renders_its_recorded_facts(monkeypatch, tmp_path, capsys):
    args, client = _wire(monkeypatch, tmp_path, "12, 15")

    agent._start(args)

    block = _context_block(client)
    assert "credential_id: 12, 15" in block
    assert "credential 12: kind=password" in block and "status=valid" in block
    assert "identity=admin" in block
    assert "vigil assess auth status --probe --identity admin" in block
    assert "credential 15: kind=bearer" in block
    assert "liveness" in block


def test_an_unknown_credential_id_is_refused_before_recording(monkeypatch, tmp_path, capsys):
    args, client = _wire(monkeypatch, tmp_path, "12,99")

    with pytest.raises(SystemExit):
        agent._start(args)

    err = capsys.readouterr().err
    assert client.writes == []
    assert "99" in err and "credential" in err


def test_free_text_is_kept_as_authored_and_not_refused(monkeypatch, tmp_path):
    args, client = _wire(monkeypatch, tmp_path, "the admin session the operator imported")

    agent._start(args)

    assert "credential_id: the admin session the operator imported" in _context_block(client)


def test_an_unreadable_credential_store_is_reported_not_refused(monkeypatch, tmp_path, capsys):
    args, client = _wire(monkeypatch, tmp_path, "12", error=RuntimeError("store offline"))

    agent._start(args)

    err = capsys.readouterr().err
    assert len(client.writes) == 1
    assert "store offline" in err
    assert "credential_id: 12" in _context_block(client)


def test_a_missed_credential_id_is_refused_under_the_verb_that_rendered_it(capsys):
    """`agent continue` and `agent start-swarm` render the same packet lines."""
    class Client:
        def get(self, endpoint):
            assert endpoint == "credentials"
            return list(_ROWS)

    with pytest.raises(SystemExit):
        agent._credential_context_lines(Client(), "99", verb="agent continue")
    assert "agent continue" in capsys.readouterr().err
