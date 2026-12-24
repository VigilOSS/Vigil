"""`work-buffer release <ids> --agent <name>` returns only the caller's own claims.

`reset-stale` returns every stale processing row in the engagement to pending,
sibling lanes' claims included, so a lane that claimed rows for triage had no
way to hand back just its own.
"""
from __future__ import annotations

import argparse

import pytest

from _fake_client import StubClient
from assess.commands import dispatch, work_buffer


class _Cfg:
    base_url = "http://backend.invalid"
    engagement_key = "test-eng"


class _Client(StubClient):
    def __init__(self, response: dict) -> None:
        self.response = response
        self.posts: list[tuple[str, dict]] = []

    def post(self, endpoint: str, payload: dict) -> dict:
        self.posts.append((endpoint, payload))
        return self.response


def _run(monkeypatch, argv: list[str], response: dict) -> _Client:
    client = _Client(response)
    monkeypatch.setattr(dispatch, "load_config", lambda *a, **k: _Cfg())
    monkeypatch.setattr(dispatch, "AssessmentClient", lambda *a, **k: client)
    parser = argparse.ArgumentParser()
    work_buffer.register(parser.add_subparsers())
    args = parser.parse_args(["work-buffer", *argv])
    args.engagement_dir = None
    work_buffer.run(args)
    return client


def test_release_posts_the_ids_and_the_claiming_agent(monkeypatch, capsys):
    client = _run(
        monkeypatch,
        ["release", "4", "5,6", "--agent", "vuln-1"],
        {"affected": 3, "ids": [4, 5, 6], "agent": "vuln-1", "not_released": [], "missing": []},
    )

    assert client.posts == [("work-items/release", {"ids": [4, 5, 6], "agent": "vuln-1"})]
    assert "Released 3" in capsys.readouterr().out


def test_release_names_every_row_it_left_alone(monkeypatch, capsys):
    _run(
        monkeypatch,
        ["release", "4", "7", "9", "--agent", "vuln-1"],
        {
            "affected": 1, "ids": [4], "agent": "vuln-1",
            "not_released": [{"id": 7, "status": "processing", "assigned_agent": "vuln-2"}],
            "missing": [9],
        },
    )

    err = capsys.readouterr().err
    assert "7" in err and "vuln-2" in err
    assert "9" in err


def test_release_that_matched_nothing_fails(monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        _run(
            monkeypatch,
            ["release", "7", "--agent", "vuln-1"],
            {
                "affected": 0, "ids": [], "agent": "vuln-1",
                "not_released": [{"id": 7, "status": "done", "assigned_agent": "vuln-1"}],
                "missing": [],
            },
        )

    assert exc.value.code == 1
    assert "done" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["release", "4"], ["release", "4", "--agent", "auto"], ["release", "--agent", "vuln-1"]])
def test_release_needs_ids_and_an_explicit_agent(monkeypatch, capsys, argv):
    with pytest.raises(SystemExit) as exc:
        _run(monkeypatch, argv, {})

    assert exc.value.code == 1
    assert "release" in capsys.readouterr().err
