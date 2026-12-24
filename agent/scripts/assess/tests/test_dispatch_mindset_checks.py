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


@pytest.mark.parametrize(
    "lens",
    [
        "idor-bac.md: numeric object references",
        "`agent/rules/mindsets/idor-bac.md` — two named identities",
        "idor-bac.md, then chain-impact.md once confirmed",
        "idor-bac.md—two named identities",
        "idor-bac — two named identities",
        "agent/rules/mindsets/developer.md (Caching) — shared CDN cache keys",
    ],
)
def test_a_known_lens_followed_by_punctuation_draws_no_warning(
    monkeypatch, tmp_path, capsys, lens
):
    from assess.commands import agent

    args, client = _va(monkeypatch, tmp_path, {"hunt_scope": "deep", "mindset_lens": lens})

    agent._start(args)

    assert len(client.writes) == 1
    assert "mindset_lens" not in capsys.readouterr().err


def test_a_fuzzer_lens_is_checked_without_requiring_hunt_scope(monkeypatch, tmp_path, capsys):
    """The fuzzer carries a mindset lens on every dispatch but reads no hunt_scope."""
    from assess.commands import agent

    args, client = _start_args(
        monkeypatch, tmp_path, role="fuzzer", mode="web", scope=_WEB_SCOPE,
        prompt_context={"mindset_lens": "injection.md — reflected parameters"},
    )

    agent._start(args)

    assert len(client.writes) == 1
    assert "WARN agent start: mindset_lens names 'injection'" in capsys.readouterr().err


def test_a_fuzzer_hunt_scope_is_not_validated(monkeypatch, tmp_path, capsys):
    from assess.commands import agent

    args, client = _start_args(
        monkeypatch, tmp_path, role="fuzzer", mode="web", scope=_WEB_SCOPE,
        prompt_context={"hunt_scope": "broad", "mindset_lens": "injection-surface.md"},
    )

    agent._start(args)

    assert len(client.writes) == 1
    assert capsys.readouterr().err.count("WARN agent start: mindset_lens") == 0


_CODE_SCOPE = {"engagement_type": "code", "current_phase": "hunt"}


@pytest.mark.parametrize(("role", "mode", "scope", "hunt_scope", "lens"), [
    ("exploit-developer", "web", _WEB_SCOPE, "deep", "agent/rules/mindsets/chain-impact.md"),
    ("code-vuln-hunter", "code", _CODE_SCOPE, "wide", None),
    ("code-variant-hunter", "code", _CODE_SCOPE, "deep", None),
    ("code-architect", "code", _CODE_SCOPE, "wide", None),
    ("source-analyzer", "web", _WEB_SCOPE, "wide", None),
    ("fuzzer", "web", _WEB_SCOPE, None, "agent/rules/mindsets/injection-surface.md"),
])
def test_an_omitted_breadth_or_lens_is_stamped_from_the_role_default_and_echoed(
    monkeypatch, tmp_path, capsys, role, mode, scope, hunt_scope, lens
):
    from assess.commands import agent

    args, client = _start_args(monkeypatch, tmp_path, role=role, mode=mode, scope=scope)

    agent._start(args)

    packet = client.writes[0]["prompt_packet"]
    err = capsys.readouterr().err
    if hunt_scope:
        assert packet["context"]["hunt_scope"] == hunt_scope
        assert f"hunt_scope: {hunt_scope}" in packet["rendered_prompt"]
        assert "hunt_scope" in err and hunt_scope in err
    else:
        assert packet["context"]["hunt_scope"] == "not supplied"
    if lens:
        assert packet["context"]["mindset_lens"] == lens
        assert f"mindset lens: {lens}" in packet["rendered_prompt"]
        assert lens in err
    else:
        # The hunter's and variant hunter's lens depend on the pass, and the
        # survey roles carry none, so nothing is stamped for them.
        assert packet["context"]["mindset_lens"] == "not supplied"
        assert "mindset lens:" not in packet["rendered_prompt"]


def test_an_authored_breadth_and_lens_are_never_replaced_by_the_role_default(
    monkeypatch, tmp_path, capsys
):
    from assess.commands import agent

    args, client = _start_args(
        monkeypatch, tmp_path, role="exploit-developer", mode="web", scope=_WEB_SCOPE,
        prompt_context={"hunt_scope": "wide", "mindset_lens": "agent/rules/mindsets/idor-bac.md"},
    )

    agent._start(args)

    context = client.writes[0]["prompt_packet"]["context"]
    assert context["hunt_scope"] == "wide"
    assert context["mindset_lens"] == "agent/rules/mindsets/idor-bac.md"


def test_role_defaults_are_values_the_roles_read_and_lenses_that_exist():
    from pathlib import Path

    from assess.lib.contract_registry import (
        HUNT_SCOPE_REQUIRED_ROLES,
        HUNT_SCOPE_ROLES,
        HUNT_SCOPES,
        MINDSET_LENS_ROLES,
        ROLE_DEFAULT_HUNT_SCOPE,
        ROLE_DEFAULT_MINDSET_LENS,
    )

    agent_root = Path(__file__).resolve().parents[3]
    assert set(ROLE_DEFAULT_HUNT_SCOPE) <= HUNT_SCOPE_ROLES - HUNT_SCOPE_REQUIRED_ROLES
    assert set(ROLE_DEFAULT_HUNT_SCOPE.values()) <= set(HUNT_SCOPES)
    assert set(ROLE_DEFAULT_MINDSET_LENS) <= MINDSET_LENS_ROLES
    for lens in ROLE_DEFAULT_MINDSET_LENS.values():
        assert (agent_root / lens.removeprefix("agent/")).is_file(), lens
