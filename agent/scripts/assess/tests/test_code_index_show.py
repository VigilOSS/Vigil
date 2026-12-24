"""`code-index show <path>` reads one file's structural artifact through its verified binding.

The index is built for real (`code-index build` with a stubbed parser) so the verb
reads the manifest layout, identity path and per-file bindings the builder writes.
The backend is a stub whose repository record plays the part `code-index sync`
leaves behind: the published generation, schema and absolute manifest path.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from assess.commands import code_index, code_index_show
from assess.lib.code_snapshot import SnapshotBuilder, capture_regular_file
from assess.lib.code_structural_identity import STRUCTURAL_INDEX_SCHEMA
from _fake_client import StubClient

_REPO_KEY = "acme-app"
_DIGEST = "d" * 64
_CALL_SITES = 60
_SOURCES = {
    "src/app.py": ("python", b"def handler(x):\n    run(x)\n    return x\n"),
    "src/big.py": ("python", b"def sink(q):\n    return q\n"),
    "config/app.yaml": ("yaml", b"name: acme\n"),
}
_SIGNALS = ("entry_points", "imports", "security_sinks", "security_sources")
_RECORDS = (
    "functions", "entry_points", "security_sinks", "security_sources", "call_sites",
    "imports", "import_targets", "exports", "classes",
)


def _artifact(rel_path: str, source: bytes) -> dict:
    lines = source.count(b"\n")
    base = {
        "language": "python", "total_lines": lines, "total_exports": 0,
        **{field: [] for field in _RECORDS},
        "structural_index_available": True, "analysis_mode": "tree_sitter",
        "source_size": len(source), "bytes_scanned": len(source),
        "unavailable_dimensions": [], "signal_counts": {field: 0 for field in _SIGNALS},
    }
    if rel_path == "src/app.py":
        return base | {
            "analysis_status": "complete", "degradation_reason": None,
            "artifact_truncated": False, "truncated_dimensions": [], "total_functions": 1,
            "functions": [{"name": "handler", "qualified_name": "handler",
                           "line_start": 1, "line_end": lines}],
            "call_sites": [{"caller": "handler", "callee": f"run{index}", "line": 2}
                           for index in range(_CALL_SITES)],
        }
    return base | {
        "analysis_status": "degraded", "degradation_reason": "artifact_signal_limit",
        "artifact_truncated": True, "truncated_dimensions": ["security_sinks"],
        "total_functions": 0,
        "signal_counts": {field: 0 for field in _SIGNALS} | {"security_sinks": 5000},
    }


def _writable(root: Path) -> None:
    for path in root.rglob("*"):
        if not path.is_symlink():
            path.chmod(0o700 if path.is_dir() else 0o600)


class _Workspace:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.engagement = tmp_path / "before" / "engagements" / "acme-eng"
        origin = tmp_path / "origin"
        builder = SnapshotBuilder(self.analysis_state / "code-snapshots", _REPO_KEY)
        self.rows: list[dict] = []
        for file_id, (rel_path, (language, raw)) in enumerate(sorted(_SOURCES.items()), 1):
            path = origin / rel_path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            builder.add(rel_path, capture_regular_file(path), language=language)
            self.rows.append({
                "id": file_id, "repo_id": 7, "file_path": rel_path, "language": language,
                "file_hash": hashlib.sha256(raw).hexdigest(),
            })
        snapshot = builder.finish(
            repo_key=_REPO_KEY, repo_name="acme-app", source_origin_path=str(origin),
            git={"head": "", "branch": "", "dirty": None},
            excluded_entries=[{"path": "vendor", "kind": "directory",
                               "reason": "skipped_dir:vendor"}],
        )
        self.source = snapshot.source_path
        self.repo = {
            "id": 7, "repo_key": _REPO_KEY, "repo_role": "analysis",
            "repo_path": str(self.source), "active_generation": 1,
            "source_manifest_digest": _DIGEST,
            "structural_index_generation": None, "structural_index_schema": "",
            "structural_index_manifest_path": "",
        }
        self.repos = [self.repo]

    @property
    def analysis_state(self) -> Path:
        return self.engagement / "tools" / "analysis-state"

    def structural_manifest(self) -> Path:
        top = json.loads((self.analysis_state / "structural-index-manifest.json").read_text())
        return (self.analysis_state / top["repos"]["7"]["manifest_path"]).resolve()

    def build_and_publish(self) -> None:
        """Build the index and record it on the repository as `code-index sync` does."""
        code_index.run(SimpleNamespace(
            repo_path=str(self.source), repo_id=7, repo_key=_REPO_KEY,
            output_dir=str(self.analysis_state), file_list=None,
            engagement_dir=str(self.engagement),
        ))
        manifest = json.loads(self.structural_manifest().read_text())
        self.repo.update(
            structural_index_generation=1, structural_index_schema=STRUCTURAL_INDEX_SCHEMA,
            structural_index_manifest_path=str(self.structural_manifest()),
        )
        for row in self.rows:
            binding = manifest["files"][row["file_path"]]
            artifact = json.loads(
                (self.analysis_state / "structural-index" / binding["index_path"]).read_text()
            )
            row.update(
                structural_analysis_status=artifact["analysis_status"],
                structural_analysis_mode=artifact["analysis_mode"],
                structural_degradation_reason=artifact["degradation_reason"] or "",
                structural_artifact_truncated=artifact["artifact_truncated"],
                structural_unavailable_dimensions=artifact["unavailable_dimensions"],
                structural_truncated_dimensions=artifact["truncated_dimensions"],
            )

    def move(self) -> None:
        os.rename(self.tmp_path / "before", self.tmp_path / "after")
        self.engagement = self.tmp_path / "after" / "engagements" / "acme-eng"


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    space = _Workspace(tmp_path)

    def page(items: list[dict]) -> dict:
        return {"items": items, "total": len(items), "offset": 0, "count": len(items),
                "has_more": False}

    class Client(StubClient):
        def get(self, endpoint):
            if endpoint == "code/repos":
                return space.repos
            if endpoint.startswith("code/repos/"):
                wanted = int(endpoint.rsplit("/", 1)[1])
                return next(repo for repo in space.repos if repo["id"] == wanted)
            assert endpoint == "code/files?limit=5000&offset=0&repo_id=7"
            return page(space.rows)

        def post(self, endpoint, payload, **_kwargs):
            assert endpoint == "code/files/lookup"
            return page([row for row in space.rows
                         if row["repo_id"] == payload["repo_id"]
                         and row["file_path"] in payload["file_paths"]])

    def config(flag=None):
        return SimpleNamespace(base_url="http://example.test", engagement_key="acme-eng",
                               engagement_dir=flag or str(space.engagement))

    for module in (code_index, code_index_show):
        monkeypatch.setattr(module, "AssessmentClient", Client)
        monkeypatch.setattr(module, "load_config", config)
    monkeypatch.setattr(
        code_index, "index_file",
        lambda rel_path, _language, source, **_kwargs: _artifact(rel_path, source),
    )
    space.build_and_publish()
    yield space
    _writable(tmp_path)


def _show(workspace, capsys, *argv: str) -> tuple[int, str, str]:
    parser = argparse.ArgumentParser()
    parser.add_argument("--engagement-dir", dest="engagement_dir", default=None)
    code_index.register(parser.add_subparsers(dest="command"))
    try:
        args = parser.parse_args(
            ["--engagement-dir", str(workspace.engagement), "code-index", "show", *argv]
        )
        args.func(args)
        code = 0
    except SystemExit as exc:
        code = int(exc.code or 0)
    out, err = capsys.readouterr()
    return code, out, err


def test_json_reads_the_artifact_through_its_binding_with_status(workspace, capsys) -> None:
    code, out, _err = _show(workspace, capsys, "src/app.py", "--json")

    assert code == 0
    result = json.loads(out)
    artifact_path = Path(result["artifact_path"])
    assert artifact_path.parent == workspace.structural_manifest().parent / "files"
    assert artifact_path.is_file()
    assert result["status"]["analysis_status"] == "complete"
    assert result["status"]["artifact_truncated"] is False
    assert result["whole_file_read_required"] is False
    assert result["identity"] == {
        "repo_id": 7, "repo_key": _REPO_KEY, "repo_generation": 1,
        "source_manifest_digest": _DIGEST,
    }
    assert len(result["artifact"]["call_sites"]) == _CALL_SITES


def test_text_prints_status_before_the_maps_and_caps_each_map_with_a_way_to_the_rest(
    workspace, capsys
) -> None:
    code, out, _err = _show(workspace, capsys, "src/app.py")

    assert code == 0
    assert out.index("analysis_status: complete") < out.index("functions")
    assert out.index("artifact_truncated: false") < out.index("call_sites")
    printed_call_sites = [line for line in out.splitlines() if '"callee"' in line]
    assert 0 < len(printed_call_sites) < _CALL_SITES
    assert "--field call_sites" in out


def test_field_prints_one_whole_map(workspace, capsys) -> None:
    code, out, _err = _show(workspace, capsys, "src/app.py", "--field", "call_sites")

    assert code == 0
    assert len([line for line in out.splitlines() if '"callee"' in line]) == _CALL_SITES
    assert '"qualified_name"' not in out


def test_field_json_prints_only_that_map(workspace, capsys) -> None:
    code, out, _err = _show(workspace, capsys, "src/app.py", "--field", "functions", "--json")

    assert code == 0
    result = json.loads(out)
    assert set(result["artifact"]) == {"functions"}
    assert result["status"]["analysis_status"] == "complete"


def test_an_unknown_field_is_refused_naming_the_valid_ones(workspace, capsys) -> None:
    code, _out, err = _show(workspace, capsys, "src/app.py", "--field", "callers")

    assert code == 2
    assert "call_sites" in err and "functions" in err


@pytest.mark.parametrize("rel_path", ["src/big.py", "config/app.yaml"])
def test_a_degraded_truncated_or_unsupported_artifact_requires_a_whole_file_read(
    workspace, capsys, rel_path: str
) -> None:
    code, out, _err = _show(workspace, capsys, rel_path, "--json")

    assert code == 0
    result = json.loads(out)
    assert result["whole_file_read_required"] is True
    assert result["sealed_source_path"] == str(workspace.source.resolve() / rel_path)

    code, out, _err = _show(workspace, capsys, rel_path)
    assert code == 0
    assert str(workspace.source.resolve() / rel_path) in out


def test_status_is_what_sync_published_when_it_differs_from_the_artifact(
    workspace, capsys
) -> None:
    row = next(row for row in workspace.rows if row["file_path"] == "src/app.py")
    row.update(structural_analysis_status="degraded",
               structural_analysis_mode="streaming_security_fallback",
               structural_degradation_reason="invalid_structural_artifact",
               structural_unavailable_dimensions=["call_sites", "classes", "dataflow",
                                                  "exports", "functions"])

    code, out, err = _show(workspace, capsys, "src/app.py", "--json")

    assert code == 0
    result = json.loads(out)
    assert result["status"]["analysis_status"] == "degraded"
    assert result["whole_file_read_required"] is True
    assert err


def test_a_stale_index_generation_is_refused_with_the_rebuild_commands(workspace, capsys) -> None:
    workspace.repo["active_generation"] = 2

    code, out, err = _show(workspace, capsys, "src/app.py")

    assert code == 1
    assert out == ""
    assert "code-index build" in err and str(workspace.source.resolve()) in err
    assert "code-index sync --repo-id 7" in err


def test_a_manifest_that_differs_from_the_backend_identity_is_refused(workspace, capsys) -> None:
    workspace.repo["source_manifest_digest"] = "e" * 64

    code, _out, err = _show(workspace, capsys, "src/app.py")

    assert code == 1
    assert "source_manifest_digest" in err
    assert "code-index sync --repo-id 7" in err


def test_an_index_built_before_the_engagement_moved_still_resolves(workspace, capsys) -> None:
    workspace.move()

    code, out, _err = _show(workspace, capsys, "src/app.py", "--json")

    assert code == 0
    assert Path(json.loads(out)["artifact_path"]).is_relative_to(workspace.engagement)


def test_a_path_code_ingest_excluded_is_reported_as_not_admitted(workspace, capsys) -> None:
    code, out, err = _show(workspace, capsys, "vendor/acme/lib.py")

    assert code == 1
    assert out == ""
    assert "not admitted" in err and "skipped_dir:vendor" in err


@pytest.mark.parametrize(
    ("reason", "readmit"),
    [
        ("minified_or_bundle", "--include-minified"),
        (
            "skipped_extension:.wasm; include requested by include_skipped but size "
            "3000000 exceeds max 2000000",
            "--max-included-skipped-bytes 3000000",
        ),
    ],
)
def test_an_excluded_path_names_the_flag_that_readmits_it(
    monkeypatch, tmp_path, reason, readmit
) -> None:
    record = {"path": "web/acme.bin", "kind": "file", "reason": reason, "size": 3_000_000}
    monkeypatch.setattr(code_index_show, "_exclusion_for", lambda source, rel_path: record)

    refusal = code_index_show._not_indexed(
        "web/acme.bin", row=None, repo={"id": 7, "active_generation": 1},
        source=tmp_path, indexed_paths=[], repair="",
    )

    assert f"re-ingest with {readmit} " in str(refusal)


def test_a_path_absent_from_the_snapshot_is_refused_with_near_matches(workspace, capsys) -> None:
    code, _out, err = _show(workspace, capsys, "app.py")

    assert code == 1
    assert "not admitted" in err
    assert "src/app.py" in err


def test_an_admitted_file_missing_from_the_index_is_reported_as_not_indexed(
    workspace, capsys
) -> None:
    workspace.rows.append({"id": 9, "repo_id": 7, "file_path": "src/new.py",
                           "language": "python", "file_hash": "a" * 64})

    code, _out, err = _show(workspace, capsys, "src/new.py")

    assert code == 1
    assert "not indexed" in err
    assert "code-index sync --repo-id 7" in err


def test_an_absolute_path_inside_the_sealed_source_is_accepted(workspace, capsys) -> None:
    code, out, _err = _show(workspace, capsys, str(workspace.source / "src" / "app.py"), "--json")

    assert code == 0
    assert json.loads(out)["file_path"] == "src/app.py"


def test_several_analysis_repositories_require_repo_id(workspace, capsys) -> None:
    workspace.repos.append(workspace.repo | {"id": 8, "repo_key": "acme-api"})
    workspace.repos.append(workspace.repo | {"id": 9, "repo_key": "acme-docs",
                                             "repo_role": "reference"})

    code, _out, err = _show(workspace, capsys, "src/app.py")

    assert code == 1
    assert "--repo-id" in err and "7" in err and "8" in err
    assert "acme-docs" not in err

    code, out, _err = _show(workspace, capsys, "src/app.py", "--repo-id", "7", "--json")
    assert code == 0
    assert json.loads(out)["identity"]["repo_id"] == 7
