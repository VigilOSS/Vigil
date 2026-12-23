"""`agent start` checks the Dispatch Mindset fields before it records a dispatch.

A vulnerability-analyst packet without `hunt_scope` is a dispatch the role
prompt tells the specialist to return blocked, and a `hunt_scope` outside
`wide`/`deep` is a breadth nobody reads the same way; both are refused before the
row exists. A `mindset_lens` that names no packet in the lens library launches a
specialist told to load a file that does not exist, so it is named on stderr.
"""
from __future__ import annotations

import pytest

from assess.commands import list_mindsets
from test_dispatch_authorized_phase import _start_args

_WEB_SCOPE = {"engagement_type": "web", "current_phase": "consume-test"}


def _va(monkeypatch, tmp_path, prompt_context):
    return _start_args(
        monkeypatch, tmp_path, role="vulnerability-analyst", mode="web",
        scope=_WEB_SCOPE, prompt_context=prompt_context,
    )


def test_a_vulnerability_analyst_without_hunt_scope_is_refused(monkeypatch, tmp_path, capsys):
    from assess.commands import agent

    args, client = _va(monkeypatch, tmp_path, {})

    with pytest.raises(SystemExit):
        agent._start(args)

    err = capsys.readouterr().err
    assert "hunt_scope" in err and "wide" in err and "deep" in err
    assert client.writes == []


def test_an_unknown_hunt_scope_is_refused_naming_the_accepted_values(
    monkeypatch, tmp_path, capsys
):
    from assess.commands import agent

    args, client = _start_args(
        monkeypatch, tmp_path, scope={"engagement_type": "code", "current_phase": "hunt"},
        prompt_context={"hunt_scope": "broad"},
    )

    with pytest.raises(SystemExit):
        agent._start(args)

    err = capsys.readouterr().err
    assert "'broad'" in err and "wide, deep" in err
    assert client.writes == []


def test_a_known_lens_and_scope_record_without_a_lens_warning(monkeypatch, tmp_path, capsys):
    from assess.commands import agent

    args, client = _va(monkeypatch, tmp_path, {
        "hunt_scope": "deep",
        "mindset_lens": "agent/rules/mindsets/idor-bac.md — two named identities available",
    })

    agent._start(args)

    assert len(client.writes) == 1
    assert "mindset_lens" not in capsys.readouterr().err


def test_an_unknown_lens_is_named_and_the_dispatch_still_records(monkeypatch, tmp_path, capsys):
    from assess.commands import agent

    args, client = _va(monkeypatch, tmp_path, {
        "hunt_scope": "deep",
        "mindset_lens": "agent/rules/mindsets/idor.md (Caching) — shared cache keys",
    })

    agent._start(args)

    assert len(client.writes) == 1
    err = capsys.readouterr().err
    assert "WARN agent start: mindset_lens names 'idor'" in err
    assert "vigil assess list-mindsets" in err
    for name in list_mindsets.mindset_names():
        assert name in err


def test_a_role_with_a_default_scope_may_omit_it(monkeypatch, tmp_path):
    from assess.commands import agent

    args, client = _start_args(
        monkeypatch, tmp_path, scope={"engagement_type": "code", "current_phase": "hunt"},
    )

    agent._start(args)

    assert len(client.writes) == 1
