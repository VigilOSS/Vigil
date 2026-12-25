"""`finding rebind` sends the verifier and its source observation, and nothing else.

The backend owns every rebind rule; the verb carries the verifier dispatch, the
receipt and an optional reason to `POST findings/{slug}/rebind`, and says on
stderr which generation the finding is now bound to. `finding verify` points a
stale finding whose cited source is unchanged at the rebind.
"""
from __future__ import annotations

import argparse

import pytest

from _fake_client import StubClient
from assess import cli
from assess.commands import rebind_finding
from assess.lib import config
from assess.lib.client import AssessmentClient


class _Cfg:
    def __init__(self, engagement_dir: str) -> None:
        self.engagement_dir = engagement_dir
        self.base_url = "http://backend.example"
        self.engagement_key = "test-eng"


class _Backend(StubClient):
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict]] = []

    def post(self, endpoint: str, payload: dict) -> dict:
        self.posts.append((endpoint, payload))
        return {
            "finding": {
                "slug": endpoint.split("/")[1],
                "verification_status": "confirmed",
                "provenance": {
                    "code_snapshot": {
                        "repo_id": 7, "repo_generation": 4,
                        "source_manifest_digest": "b" * 64,
                    },
                },
            },
            "transition": {"action": "code_snapshot_rebound"},
        }


def _run(monkeypatch, tmp_path, argv: list[str]) -> _Backend:
    backend = _Backend()
    monkeypatch.setattr(rebind_finding, "load_config", lambda *a, **k: _Cfg(str(tmp_path)))
    monkeypatch.setattr(rebind_finding, "AssessmentClient", lambda *a, **k: backend)
    parser = argparse.ArgumentParser()
    rebind_finding.register(parser.add_subparsers())
    args = parser.parse_args(argv)
    args.engagement_dir = str(tmp_path)
    rebind_finding.run(args)
    return backend


def test_rebind_posts_the_verifier_receipt_and_reason(tmp_path, monkeypatch, capsys):
    backend = _run(
        monkeypatch, tmp_path,
        ["rebind", "VA-001", "--agent-id", "VERIFY-1", "--proof-receipt-id", "42",
         "--reason", "Cited Acme parser bytes unchanged."],
    )

    assert backend.posts == [(
        "findings/VA-001/rebind",
        {"agent_id": "VERIFY-1", "proof_receipt_id": 42,
         "reason": "Cited Acme parser bytes unchanged."},
    )]
    captured = capsys.readouterr()
    assert "VA-001 bound to repo 7 generation 4" in captured.err
    assert '"code_snapshot_rebound"' in captured.out


def test_rebind_without_a_reason_lets_the_backend_derive_it(tmp_path, monkeypatch, capsys):
    backend = _run(
        monkeypatch, tmp_path,
        ["rebind", "VA-001", "--agent-id", "VERIFY-1", "--proof-receipt-id", "42"],
    )

    ((_endpoint, payload),) = backend.posts
    assert "reason" not in payload


@pytest.mark.parametrize("missing", ["--agent-id", "--proof-receipt-id"])
def test_rebind_requires_the_verifier_and_the_receipt(tmp_path, monkeypatch, missing):
    argv = ["rebind", "VA-001", "--agent-id", "VERIFY-1", "--proof-receipt-id", "42"]
    index = argv.index(missing)
    del argv[index:index + 2]
    with pytest.raises(SystemExit):
        _run(monkeypatch, tmp_path, argv)


def _stale_engagement(tmp_path):
    (tmp_path / "scope.json").write_text("{}\n", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    ("stale_reason", "points_at_rebind"),
    [("cited_source_unchanged", True), ("cited_source_changed", False)],
)
def test_verify_points_an_unchanged_stale_citation_at_the_rebind(
    tmp_path, monkeypatch, capsys, stale_reason, points_at_rebind
):
    monkeypatch.setattr(config, "_verify_backend", lambda _cfg: None)

    def get(_client, endpoint: str):
        assert endpoint == "findings/VA-001", endpoint
        return {
            "slug": "VA-001",
            "canonical_location": "file:src/app.py:42",
            "code_snapshot_status": "stale",
            "code_snapshot_stale_reason": stale_reason,
            "provenance": {"code_snapshot": {
                "repo_id": 7, "repo_generation": 2, "source_manifest_digest": "a" * 64,
            }},
        }

    posted: list[dict] = []
    monkeypatch.setattr(AssessmentClient, "get", get)
    monkeypatch.setattr(AssessmentClient, "post", lambda _c, _e, payload: posted.append(payload))

    with pytest.raises(SystemExit):
        cli.main([
            "--engagement-dir", str(_stale_engagement(tmp_path)),
            "finding", "verify", "VA-001", "--status", "disputed",
            "--agent-id", "VF-1", "--reason", "Needs a fresh look.",
        ])

    err = capsys.readouterr().err
    assert "superseded source snapshot" in err
    assert ("vigil assess finding rebind VA-001" in err) is points_at_rebind
    assert posted == []
