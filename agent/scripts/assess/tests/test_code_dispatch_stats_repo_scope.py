"""`code-dispatch stats --repo-id N` reads one repository's lanes or refuses.

A per-repo coverage check that silently printed engagement-wide counts read as
a plausible wrong answer, so the flag reaches the backend and any other token
is refused before a request is made.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from assess.commands import code_dispatch
from _fake_client import StubClient


def _offline(monkeypatch) -> None:
    monkeypatch.setattr(
        code_dispatch,
        "load_config",
        lambda *_args: SimpleNamespace(base_url="http://example.test", engagement_key="eng"),
    )


def _stats(*extra: str) -> None:
    code_dispatch.run(SimpleNamespace(action="stats", extra=list(extra), engagement_dir=None))


def test_stats_repo_id_reaches_the_backend_and_labels_the_scope(monkeypatch, capsys):
    requested: list[str] = []

    class FakeClient(StubClient):
        def get(self, endpoint: str):
            requested.append(endpoint)
            return {"repo_id": 7, "pending": 2, "processing": 0, "done": 0, "error": 0,
                    "needs_context": 0, "total": 2}

    _offline(monkeypatch)
    monkeypatch.setattr(code_dispatch, "AssessmentClient", FakeClient)

    _stats("--repo-id", "7")

    assert requested == ["code/analysis-queue/stats?repo_id=7"]
    out = capsys.readouterr().out
    assert "=== Code Analysis Queue Stats (repo 7) ===" in out
    assert "  pending: 2" in out
    assert "repo_id: 7" not in out


def test_stats_for_a_repo_without_queue_rows_says_so(monkeypatch, capsys):
    class FakeClient(StubClient):
        def get(self, endpoint: str):
            return {"repo_id": 9, "pending": 0, "processing": 0, "done": 0, "error": 0,
                    "needs_context": 0, "total": 0}

    _offline(monkeypatch)
    monkeypatch.setattr(code_dispatch, "AssessmentClient", FakeClient)

    _stats("--repo-id", "9")

    out = capsys.readouterr().out
    assert "Repo 9 has no current queue rows" in out


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (["--repo", "7"], "Unknown or incomplete code-dispatch stats option: --repo"),
        (["--repo-id"], "Unknown or incomplete code-dispatch stats option: --repo-id"),
        (["--repo-id", "zero"], "--repo-id requires an integer >= 1"),
        (["7"], "Unknown or incomplete code-dispatch stats option: 7"),
    ],
)
def test_stats_refuses_any_other_token_before_a_request(monkeypatch, capsys, extra, message):
    class ForbiddenClient:
        def __init__(self, *_args, **_kwargs) -> None:
            raise AssertionError("a refused option must not reach the backend")

    _offline(monkeypatch)
    monkeypatch.setattr(code_dispatch, "AssessmentClient", ForbiddenClient)

    with pytest.raises(SystemExit) as exc:
        _stats(*extra)

    assert exc.value.code == 1
    assert message in capsys.readouterr().err
