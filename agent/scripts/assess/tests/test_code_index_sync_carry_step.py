"""`code-index sync` names `code-carry` only when the backend says there is work.

The sync response carries `carry_prospect`: the replaced generation, how many
of its canonical attempts were terminal at promotion, and whether an apply is
already recorded. The next step is read from it, never guessed.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from assess.commands import code_index_sync
from assess.tests._fake_client import StubClient

_PAYLOAD = {
    "repo_id": 7,
    "repo_generation": 5,
    "source_manifest_digest": "a" * 64,
    "structural_input_digest": "b" * 64,
    "structural_index_schema": "vigil.structural-index/v1",
    "updates": [{"file_id": 11}],
}


def _sync(monkeypatch, tmp_path, prospect) -> None:
    class Client(StubClient):
        def get(self, endpoint):
            assert endpoint == "code/repos"
            return [{"id": 7, "repo_role": "analysis"}]

        def post(self, endpoint, payload, **_options):
            assert endpoint == "code/files/bulk-structural-metadata"
            return {
                **{key: payload[key] for key in (
                    "repo_id", "repo_generation", "source_manifest_digest",
                    "structural_input_digest", "structural_index_schema",
                )},
                "updated": 1,
                "carry_prospect": prospect,
            }

    monkeypatch.setattr(code_index_sync, "AssessmentClient", Client)
    monkeypatch.setattr(code_index_sync, "load_config", lambda _dir: SimpleNamespace(
        base_url="http://backend.example", engagement_key="eng", engagement_dir=str(tmp_path),
    ))
    monkeypatch.setattr(code_index_sync, "_load_manifest", lambda _path: {})
    monkeypatch.setattr(
        code_index_sync, "_resolve_per_repo_manifests",
        lambda _top, _path, **_filters: [("repo", {"repo_id": 7, "repo_key": "acme-api"})],
    )
    monkeypatch.setattr(
        code_index_sync, "_prepare_repo_payload",
        lambda _client, _backend, _manifest, _root, **_binding: dict(_PAYLOAD),
    )
    code_index_sync.run(SimpleNamespace(
        manifest=str(tmp_path / "manifest.json"), index_dir=str(tmp_path / "index"),
        repo_id=None, repo_key=None, engagement_dir=str(tmp_path),
    ))



def _next(capsys) -> list[str]:
    out = capsys.readouterr().out
    return [line.strip() for line in out.split("\nNext:\n", 1)[1].splitlines() if line.strip()]


def test_prior_terminal_attempts_put_the_carry_dry_run_first(monkeypatch, tmp_path, capsys):
    _sync(monkeypatch, tmp_path, {
        "from_generation": 4, "to_generation": 5, "prior_terminal_attempts": 301,
        "applied": False, "run_id": None,
    })

    commands = _next(capsys)
    assert commands[0] == "vigil assess code-carry --repo-id 7 --dry-run"
    assert "301" in commands[1] and "generation 4" in commands[1]


@pytest.mark.parametrize(
    "prospect",
    [
        None,
        {"from_generation": 4, "to_generation": 5, "prior_terminal_attempts": 0,
         "applied": False, "run_id": None},
        {"from_generation": 4, "to_generation": 5, "prior_terminal_attempts": 9,
         "applied": True, "run_id": 2},
    ],
)
def test_no_prior_work_or_a_recorded_apply_names_no_carry(monkeypatch, tmp_path, capsys, prospect):
    _sync(monkeypatch, tmp_path, prospect)

    assert not any("code-carry --repo-id 7 --dry-run" in command for command in _next(capsys))
