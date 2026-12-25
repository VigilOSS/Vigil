"""What `code-ingest` says about a refresh, and the checkout it refuses to fork.

A dry run prints the counted refresh sets (identical, byte-changed,
metadata-only, renamed, new, retired) and warns about processing leases that
would refuse the commit; `--json` prints the backend's lists. A real refresh
prints a Refresh block from the commit receipt and names `code-index sync` and
then `code-carry`. A checkout at a new path that shares Git history with an
analysis repository is refused unless the operator names that repository's key
or asks for a separate one with `--new-repo`.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from assess.commands import code_ingest
from assess.lib.trusted_exec import resolve_trusted_tool
from assess.tests._fake_client import StubClient

_PREVIEW = {
    "added": [f"src/new_{index}.py" for index in range(8)],
    "changed": ["src/parser.py"],
    "metadata_only": ["src/churned.py"],
    "renamed": [{"from": "src/old.py", "to": "src/moved.py", "file_hash": "b" * 64}],
    "removed": ["src/gone.py"],
    "unchanged": [f"src/same_{index}.py" for index in range(8)],
    "open_leases": {
        "total": 12,
        "rows": [
            {"queue_item_id": 41, "file_path": "src/parser.py", "agent_name": "hunter-1"},
        ],
        "rows_omitted": 11,
        "full_list": "vigil assess code-dispatch list --repo-id 7 --status processing",
    },
}


def _args(repo: Path, engagement: Path, **overrides) -> SimpleNamespace:
    base = dict(
        repo_path=str(repo), name="acme-api", language=None,
        default_language_for_unknown=None, repo_key=None, include_minified=False,
        include_skipped=False, include_path=[], exclude_path=[],
        policy_preset="application",
        max_included_skipped_bytes=code_ingest.DEFAULT_MAX_INCLUDED_SKIPPED_BYTES,
        skipped_manifest=None, dry_run=True, engagement_dir=str(engagement),
        new_repo=False, as_json=False,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _plain_source(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "acme-api"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("print('acme')\n", encoding="utf-8")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    return repo, engagement


def _config(monkeypatch, engagement: Path) -> None:
    monkeypatch.setattr(code_ingest, "load_config", lambda *_args: SimpleNamespace(
        base_url="http://example.test", engagement_key="eng", engagement_dir=str(engagement),
    ))
    monkeypatch.setattr(
        code_ingest, "_setup_ctags", lambda *_args, **kwargs: {"available": False, **kwargs},
    )


class _PreviewClient(StubClient):
    preview: dict = _PREVIEW

    def get(self, endpoint):
        assert endpoint == "code/repos"
        return []

    def post(self, endpoint, payload, **_options):
        assert endpoint == "code/repos/refresh/preview"
        return type(self).preview


def test_a_dry_run_prints_every_refresh_set_counted_and_warns_about_leases(
    monkeypatch, tmp_path, capsys
):
    repo, engagement = _plain_source(tmp_path)
    _config(monkeypatch, engagement)
    monkeypatch.setattr(code_ingest, "AssessmentClient", _PreviewClient)

    code_ingest.run(_args(repo, engagement))

    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    for label, count in (
        ("unchanged", "8"), ("changed", "1"), ("metadata-only", "1"), ("renamed", "1"),
        ("new", "8"), ("retired", "1"),
    ):
        assert any(line.split()[:2] == [label, count] for line in lines), (label, captured.out)
    # Every path of a short set is shown; a long one says what it left out, and
    # the unchanged paths are only counted.
    assert "src/old.py -> src/moved.py" in captured.out
    assert "src/churned.py" in captured.out
    assert "3 more not shown" in captured.out and "--dry-run --json" in captured.out
    assert "src/same_0.py" not in captured.out
    warning = next(line for line in captured.err.splitlines() if "processing analysis lease" in line)
    assert "12 processing analysis lease(s)" in warning
    assert "queue item 41 (src/parser.py) held by hunter-1" in warning
    assert "11 more" in warning
    assert "vigil assess code-dispatch list --repo-id 7 --status processing" in warning


def test_a_dry_run_with_json_prints_the_backend_lists(monkeypatch, tmp_path, capsys):
    repo, engagement = _plain_source(tmp_path)
    _config(monkeypatch, engagement)
    monkeypatch.setattr(code_ingest, "AssessmentClient", _PreviewClient)

    code_ingest.run(_args(repo, engagement, as_json=True))

    assert json.loads(capsys.readouterr().out) == _PREVIEW


def test_json_without_a_dry_run_is_refused(monkeypatch, tmp_path, capsys):
    repo, engagement = _plain_source(tmp_path)
    _config(monkeypatch, engagement)

    with pytest.raises(SystemExit) as refused:
        code_ingest.run(_args(repo, engagement, dry_run=False, as_json=True))

    assert refused.value.code == 2
    assert "--json" in capsys.readouterr().err


def _commit_client(receipt: dict):
    class Client(StubClient):
        def get(self, endpoint):
            assert endpoint == "code/repos"
            return []

        def post(self, endpoint, payload, **_options):
            if endpoint == "code/repos/refresh/start":
                return {"repo_id": 7, "refresh_token": "refresh-7"}
            if endpoint == "code/repos/7/refresh/files":
                return {"staged": len(payload["files"])}
            if endpoint == "code/repos/7/refresh/commit":
                return {
                    "repo_id": 7, "repo_role": "analysis", "identical_content_repos": [],
                    "source_manifest_digest": "d" * 64, **receipt,
                }
            if endpoint == "code/repos/7/lsp-config":
                return {
                    "id": 7, "active_generation": payload["repo_generation"],
                    "source_manifest_digest": payload["source_manifest_digest"],
                    "lsp_config": payload["lsp_config"],
                }
            raise AssertionError(endpoint)

    return Client


def _next_commands(out: str) -> list[str]:
    return [line.strip() for line in out.split("\nNext:\n", 1)[1].splitlines() if line.strip()]


def test_a_refresh_prints_its_receipt_counts_and_names_sync_then_carry(
    monkeypatch, tmp_path, capsys
):
    repo, engagement = _plain_source(tmp_path)
    _config(monkeypatch, engagement)
    monkeypatch.setattr(code_ingest, "AssessmentClient", _commit_client({
        "repo_generation": 5, "generation_changed": True, "inserted": 54, "changed": 91,
        "renamed": 6, "retired": 30, "unchanged": 1041, "metadata_only": 12,
        "carry_candidates": 301,
    }))

    code_ingest.run(_args(repo, engagement, dry_run=False))

    out = capsys.readouterr().out
    block = out.split("\nRefresh (generation 4 -> 5):\n", 1)[1].split("\n\n", 1)[0]
    assert re.search(r"carry candidates\s+301", block)
    assert re.search(r"unchanged\s+1,041", block)
    assert re.search(r"metadata-only\s+12", block)
    assert re.search(r"new\s+54", block) and re.search(r"retired\s+30", block)
    commands = _next_commands(out)
    sync = commands.index("vigil assess code-index sync --repo-id 7")
    assert commands[sync + 1] == "vigil assess code-carry --repo-id 7 --dry-run"


def test_a_refresh_with_no_terminal_attempt_to_judge_names_no_carry(
    monkeypatch, tmp_path, capsys
):
    repo, engagement = _plain_source(tmp_path)
    _config(monkeypatch, engagement)
    monkeypatch.setattr(code_ingest, "AssessmentClient", _commit_client({
        "repo_generation": 5, "generation_changed": True, "inserted": 3, "changed": 1,
        "renamed": 0, "retired": 0, "unchanged": 10, "metadata_only": 0,
        "carry_candidates": 0,
    }))

    code_ingest.run(_args(repo, engagement, dry_run=False))

    out = capsys.readouterr().out
    assert "\nRefresh (generation 4 -> 5):\n" in out
    assert not any("code-carry" in command for command in _next_commands(out))


def test_a_first_ingest_names_no_carry(monkeypatch, tmp_path, capsys):
    repo, engagement = _plain_source(tmp_path)
    _config(monkeypatch, engagement)
    monkeypatch.setattr(code_ingest, "AssessmentClient", _commit_client({
        "repo_generation": 1, "generation_changed": True, "inserted": 1, "changed": 0,
        "renamed": 0, "retired": 0, "unchanged": 0, "metadata_only": 0,
    }))

    code_ingest.run(_args(repo, engagement, dry_run=False))

    out = capsys.readouterr().out
    assert "\nRefresh (" not in out
    assert not any("code-carry" in command for command in _next_commands(out))


def test_an_unchanged_refresh_keeps_its_generation_and_names_no_carry(
    monkeypatch, tmp_path, capsys
):
    repo, engagement = _plain_source(tmp_path)
    _config(monkeypatch, engagement)
    monkeypatch.setattr(code_ingest, "AssessmentClient", _commit_client({
        "repo_generation": 4, "generation_changed": False, "inserted": 0, "changed": 0,
        "renamed": 0, "retired": 0, "unchanged": 1, "metadata_only": 0,
    }))

    code_ingest.run(_args(repo, engagement, dry_run=False))

    out = capsys.readouterr().out
    assert "Refresh: source unchanged; generation 4 kept" in out
    assert not any("code-carry" in command for command in _next_commands(out))


# --- D13: a checkout at a new path that shares history ----------------------


@pytest.fixture(scope="module")
def git_bin(tmp_path_factory) -> str:
    resolved = resolve_trusted_tool("git", source_root=tmp_path_factory.mktemp("no-source"))
    if not resolved:
        pytest.skip("trusted Git executable not available")
    return resolved


def _git(cwd: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", ""), "HOME": str(cwd),
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Acme Dev", "GIT_AUTHOR_EMAIL": "dev@acme.example",
        "GIT_COMMITTER_NAME": "Acme Dev", "GIT_COMMITTER_EMAIL": "dev@acme.example",
        "GIT_AUTHOR_DATE": "2026-06-01T12:00:00Z", "GIT_COMMITTER_DATE": "2026-06-01T12:00:00Z",
    }
    return subprocess.run(
        ["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True,
    ).stdout.strip()


def _git_repo(path: Path, content: str) -> str:
    (path / "src").mkdir(parents=True)
    (path / "src" / "app.py").write_text(content, encoding="utf-8")
    _git(path, "init", "-q", "-b", "main")
    _git(path, "add", "-A")
    _git(path, "commit", "-q", "-m", "initial")
    return _git(path, "rev-parse", "HEAD")


def _registered(head: str, *, role: str = "analysis") -> dict:
    return {
        "id": 3, "repo_key": "acme-api-0123456789ab", "repo_role": role, "source_kind": "git",
        "commit_hash": head, "source_origin_path": "/srv/acme-api",
    }


def _repos_client(repos: list[dict]):
    class Client(StubClient):
        previews: list[dict] = []

        def get(self, endpoint):
            assert endpoint == "code/repos"
            return repos

        def post(self, endpoint, payload, **_options):
            assert endpoint == "code/repos/refresh/preview"
            type(self).previews.append(payload)
            return {"added": [], "unchanged": ["src/app.py"]}

    return Client


def test_a_new_checkout_sharing_history_with_an_analysis_repository_is_refused(
    monkeypatch, tmp_path, capsys, git_bin
):
    original = tmp_path / "first" / "acme-api"
    head = _git_repo(original, "print('acme')\n")
    moved = tmp_path / "second" / "acme-api"
    shutil.copytree(original, moved)
    (moved / "src" / "app.py").write_text("print('acme v2')\n", encoding="utf-8")
    _git(moved, "commit", "-q", "-am", "update")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    _config(monkeypatch, engagement)
    client = _repos_client([_registered(head)])
    monkeypatch.setattr(code_ingest, "AssessmentClient", client)

    with pytest.raises(SystemExit) as refused:
        code_ingest.run(_args(moved, engagement))

    assert refused.value.code == 1
    assert client.previews == []
    err = capsys.readouterr().err
    assert "repository 3 acme-api-0123456789ab" in err
    assert "--repo-key acme-api-0123456789ab" in err
    assert "--new-repo" in err

    code_ingest.run(_args(moved, engagement, new_repo=True))
    assert len(client.previews) == 1


def test_an_unrelated_history_or_a_reference_repository_is_not_a_fork(
    monkeypatch, tmp_path, capsys, git_bin
):
    other_head = _git_repo(tmp_path / "other" / "widget", "print('widget')\n")
    shared = tmp_path / "shared" / "acme-api"
    shared_head = _git_repo(shared, "print('acme')\n")
    checkout = tmp_path / "checkout" / "acme-api"
    shutil.copytree(shared, checkout)
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    _config(monkeypatch, engagement)
    client = _repos_client([
        _registered(other_head), {**_registered(shared_head, role="reference"), "id": 4},
    ])
    monkeypatch.setattr(code_ingest, "AssessmentClient", client)

    code_ingest.run(_args(checkout, engagement))

    assert len(client.previews) == 1


def test_a_reference_ingest_sharing_history_with_an_analysis_repository_is_not_refused(
    monkeypatch, tmp_path, capsys, git_bin
):
    """A reference baseline of the same project is a deliberate second repository."""
    original = tmp_path / "first" / "acme-api"
    head = _git_repo(original, "print('acme')\n")
    baseline = tmp_path / "baseline" / "acme-api"
    shutil.copytree(original, baseline)
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    _config(monkeypatch, engagement)
    client = _repos_client([_registered(head)])
    monkeypatch.setattr(code_ingest, "AssessmentClient", client)

    code_ingest.run(_args(baseline, engagement, role="reference"))

    assert len(client.previews) == 1
    assert "Cannot ingest repository" not in capsys.readouterr().err


def test_new_repo_on_a_source_without_git_says_it_has_no_effect(monkeypatch, tmp_path, capsys):
    repo, engagement = _plain_source(tmp_path)
    _config(monkeypatch, engagement)
    monkeypatch.setattr(code_ingest, "AssessmentClient", _PreviewClient)

    code_ingest.run(_args(repo, engagement, new_repo=True))

    notice = [line for line in capsys.readouterr().err.splitlines() if "--new-repo" in line]
    assert notice and "no effect" in notice[0]


def test_new_repo_is_refused_when_the_key_already_names_a_repository(
    monkeypatch, tmp_path, capsys, git_bin
):
    checkout = tmp_path / "acme-api"
    _git_repo(checkout, "print('acme')\n")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    _config(monkeypatch, engagement)
    key = code_ingest._repo_key_for_path("acme-api", str(checkout))
    client = _repos_client([{**_registered("0" * 40), "repo_key": key}])
    monkeypatch.setattr(code_ingest, "AssessmentClient", client)

    with pytest.raises(SystemExit) as refused:
        code_ingest.run(_args(checkout, engagement, new_repo=True))

    assert refused.value.code == 2
    assert client.previews == []
    assert f"repo key {key} already names repository 3" in capsys.readouterr().err
