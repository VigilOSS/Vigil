"""I-108 / I-109 / I-115 — `code-ingest` admission policy must be honest.

Three separate ways a `code-ingest` run could measure nothing and say nothing:

* I-108 — `--include-path` is a glob matched against the full relative FILE
  path, so a bare directory could never match while the walker still descended
  into it. It is now auto-expanded, an unmatched pattern is reported, and a run
  where EVERY pattern matched nothing refuses. The repeatable-flag parse is
  pinned here too: it was reported broken and is not.
* I-109 — a 14-of-882 ingest printed `Total files: 14 (868 skipped)` and looked
  like a healthy one. The summary now carries the denominator plus a per-reason
  census, and a collapsed admission ratio warns loudly.
* I-115 — an extensionless generated symbol index (`tags`, 20.7 MB in the
  reported engagement) was admitted as first-class reviewable source.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_client import StubClient

from assess.commands import code_ingest
from assess.lib.code_snapshot import RootedSourceTree


def _args(repo: Path, **overrides) -> SimpleNamespace:
    base = dict(
        repo_path=str(repo),
        name=None,
        language=None,
        default_language_for_unknown=None,
        repo_key=None,
        include_minified=False,
        include_skipped=False,
        include_path=[],
        policy_preset="application",
        max_included_skipped_bytes=code_ingest.DEFAULT_MAX_INCLUDED_SKIPPED_BYTES,
        skipped_manifest=None,
        dry_run=True,
        engagement_dir=None,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _admitted(repo: Path, args) -> list[str]:
    with RootedSourceTree(repo) as tree:
        return sorted(code_ingest._admitted_source_paths(tree, args, repo / ".nonexistent"))


def _excluded(repo: Path, args) -> dict[str, str]:
    with RootedSourceTree(repo) as tree:
        return {
            str(record["path"]): str(record["reason"])
            for record in code_ingest._collect_excluded_records(
                tree, args, repo / ".nonexistent"
            )
            if record.get("kind") != "directory"
        }


def _engagement(tmp_path: Path) -> str:
    eng = tmp_path / "engagement"
    eng.mkdir(parents=True, exist_ok=True)
    (eng / "scope.json").write_text('{"hosts": []}\n', encoding="utf-8")
    return str(eng)


def _package_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "dist").mkdir()
    (repo / "node_modules" / "left-pad").mkdir(parents=True)
    (repo / "src" / "app.js").write_text("export const a = 1;\n", encoding="utf-8")
    (repo / "dist" / "bundle.js").write_text("var a=1;\n", encoding="utf-8")
    (repo / "node_modules" / "left-pad" / "index.js").write_text("x\n", encoding="utf-8")
    return repo


# --- I-115: generated symbol indexes are not source -------------------------


@pytest.mark.parametrize(
    "basename", ["tags", "TAGS", "cscope.out", "GPATH", "GTAGS", "ID"]
)
def test_generated_symbol_indexes_are_skipped_by_basename(basename):
    assert code_ingest._skip_file_reason(basename, basename) == (
        f"skipped_basename:{basename}"
    )


def test_tags_is_excluded_from_source_and_re_admissible_by_include_path(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "tags").write_text("!_TAG_FILE_FORMAT\t2\n" * 100, encoding="utf-8")

    assert _admitted(repo, _args(repo)) == ["src/app.py"]
    assert _excluded(repo, _args(repo))["tags"] == "skipped_basename:tags"
    assert "tags" in _admitted(repo, _args(repo, include_path=["tags"]))


def test_large_ordinary_source_is_admitted_and_predicates_stay_symmetric(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "small.py").write_text("x = 1\n", encoding="utf-8")
    huge = repo / "huge.py"
    with huge.open("wb") as handle:
        handle.seek(6 * 1024 * 1024 - 1)
        handle.write(b"\n")
    args = _args(repo)

    assert _admitted(repo, args) == ["huge.py", "small.py"]
    assert "huge.py" not in _excluded(repo, args)

    # The admitted/excluded predicates partition the tree; a disagreement makes
    # _verify_source_inventory raise on every run.
    with RootedSourceTree(repo) as tree:
        bindings = {}
        for rel_path in code_ingest._admitted_source_paths(tree, args, repo / ".none"):
            captured = tree.capture(rel_path, retain_spool=False)
            bindings[rel_path] = (captured.sha256, captured.size, captured.executable)
        excluded = code_ingest._collect_excluded_records(tree, args, repo / ".none")
        code_ingest._verify_source_inventory(tree, args, repo / ".none", bindings, excluded)


def test_ordinary_source_size_cap_is_not_a_supported_cli_option():
    parser = argparse.ArgumentParser()
    code_ingest.register(parser.add_subparsers(dest="cmd"))

    with pytest.raises(SystemExit) as excinfo:
        parser.parse_args(["code-ingest", "/repo", "--max-source-file-bytes", "1"])

    assert excinfo.value.code == 2


# --- I-109: policy preset + census honesty ----------------------------------


def test_package_preset_admits_dist_and_still_excludes_node_modules(tmp_path):
    repo = _package_repo(tmp_path)

    assert _admitted(repo, _args(repo)) == ["src/app.js"]
    assert _admitted(repo, _args(repo, policy_preset="package")) == [
        "dist/bundle.js",
        "src/app.js",
    ]
    excluded = _excluded(repo, _args(repo, policy_preset="package"))
    assert excluded["node_modules/left-pad/index.js"] == "skipped_dir:node_modules"


def test_summary_census_carries_the_denominator_and_per_reason_counts(capsys):
    records = [
        {"path": "dist", "kind": "directory", "reason": "skipped_dir:dist"},
        *[
            {"path": f"dist/{i}.js", "kind": "file", "reason": "skipped_dir:dist"}
            for i in range(8)
        ],
        {"path": "logo.svg", "kind": "file", "reason": "skipped_extension:.svg"},
    ]
    census = code_ingest._skip_reason_census(records)
    assert census == [("skipped_dir:dist", 8), ("skipped_extension:.svg", 1)]

    code_ingest._print_skip_census(census, 2, sys.stdout)
    out = capsys.readouterr().out
    assert "Admitted files: 2 of 11 total (9 skipped)" in out
    assert "skipped skipped_dir:dist: 8" in out


def test_collapsed_admission_ratio_warns_with_the_dominant_reason(capsys):
    census = [("skipped_dir:dist", 860), ("skipped_extension:.svg", 8)]
    code_ingest._warn_on_collapsed_admission(census, 14)
    err = capsys.readouterr().err
    assert "admitted 14 of 882 files (1.6%)" in err
    assert "skipped_dir:dist: 860" in err
    # A shipped bundle is usually minified too, so one re-run must admit both.
    assert "--policy-preset package --include-minified" in err


def test_a_healthy_ratio_stays_silent(capsys):
    code_ingest._warn_on_collapsed_admission([("skipped_dir:dist", 200)], 900)
    assert capsys.readouterr().err == ""


# --- I-108: --include-path is a glob, and says so ---------------------------


def test_repeatable_include_path_parses_in_both_flag_orderings():
    """Regression pin for the reported-but-unreproducible argparse claim."""
    parser = argparse.ArgumentParser()
    code_ingest.register(parser.add_subparsers(dest="cmd"))

    trailing = parser.parse_args(["code-ingest", "/repo", "--include-path", "a/dist", "--include-path", "b/dist"])
    leading = parser.parse_args(["code-ingest", "--include-path", "a/dist", "--include-path", "b/dist", "/repo"])
    assert trailing.include_path == ["a/dist", "b/dist"] == leading.include_path
    assert trailing.repo_path == leading.repo_path == "/repo"


def test_bare_directory_include_path_is_expanded_and_admits_its_files(tmp_path, capsys):
    repo = _package_repo(tmp_path)
    args = _args(repo, include_path=["dist"])

    code_ingest._expand_directory_include_patterns(str(repo), args)

    assert args.include_path == ["dist/**"]
    assert "expanded to 'dist/**'" in capsys.readouterr().err
    assert "dist/bundle.js" in _admitted(repo, args)


def test_a_pattern_with_metacharacters_is_never_rewritten(tmp_path):
    repo = _package_repo(tmp_path)
    args = _args(repo, include_path=["dist/*.js", "src"])

    code_ingest._expand_directory_include_patterns(str(repo), args)

    assert args.include_path == ["dist/*.js", "src/**"]


def test_a_size_capped_include_is_not_reported_as_a_glob_mistake(tmp_path, capsys):
    repo = _package_repo(tmp_path)
    (repo / "dist" / "huge.js").write_text("var pad=1;\n" * 2000, encoding="utf-8")
    args = _args(repo, include_path=["dist/huge.js"], max_included_skipped_bytes=100)

    with RootedSourceTree(repo) as tree:
        records = code_ingest._collect_excluded_records(tree, args, repo / ".none")
    capped = code_ingest._size_capped_include_patterns(records)
    assert capped == {"dist/huge.js"}

    # It still refuses — nothing asked for was ingested — but names the real cause.
    assert code_ingest._report_unmatched_include_patterns(set(), capped, args) is True
    err = capsys.readouterr().err
    assert "exceeds --max-included-skipped-bytes" in err
    assert "matched 0 files" not in err
    assert "no --include-path pattern admitted a single file" in err


def test_each_size_capped_include_is_named_on_stderr_with_the_flag_that_admits_it(
    tmp_path, capsys
):
    repo = _package_repo(tmp_path)
    (repo / "dist" / "huge.js").write_text("var pad=1;\n" * 2000, encoding="utf-8")
    size = (repo / "dist" / "huge.js").stat().st_size

    class _Client(StubClient):
        def post(self, path, payload):
            return {"added": [], "unchanged": []}

    original = code_ingest.AssessmentClient
    code_ingest.AssessmentClient = _Client
    try:
        code_ingest.run(
            _args(
                repo,
                include_path=["dist/**"],
                max_included_skipped_bytes=100,
                engagement_dir=_engagement(tmp_path),
            )
        )
    finally:
        code_ingest.AssessmentClient = original

    err = capsys.readouterr().err
    assert "WARN code-ingest: 1 explicitly included file was not ingested" in err
    assert f"dist/huge.js ({size:,} bytes, requested by include_path:dist/**)" in err
    assert f"--max-included-skipped-bytes {size}" in err


def test_every_pattern_matching_nothing_refuses_the_run(tmp_path, capsys):
    repo = _package_repo(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        code_ingest.run(
            _args(
                repo,
                include_path=["**/nothing-here/**"],
                engagement_dir=_engagement(tmp_path),
            )
        )
    assert excinfo.value.code == 1

    err = capsys.readouterr().err
    assert "--include-path '**/nothing-here/**' matched 0 files" in err
    assert "no --include-path pattern admitted a single file" in err


def test_one_matching_pattern_keeps_the_run_alive_but_still_warns(tmp_path, capsys):
    repo = _package_repo(tmp_path)

    posted: dict[str, object] = {}

    class _Client(StubClient):
        def post(self, path, payload):
            posted["path"] = path
            posted["files"] = payload["files"]
            return {"added": [], "unchanged": []}

    original = code_ingest.AssessmentClient
    code_ingest.AssessmentClient = _Client
    try:
        code_ingest.run(
            _args(
                repo,
                include_path=["dist/**", "**/nothing-here/**"],
                engagement_dir=_engagement(tmp_path),
            )
        )
    finally:
        code_ingest.AssessmentClient = original

    err = capsys.readouterr().err
    assert "--include-path '**/nothing-here/**' matched 0 files" in err
    assert "no --include-path pattern admitted a single file" not in err
    # A dry run reports the same census a real run does.
    assert "Admitted files: 2 of 3 total (1 skipped)" in err
    assert posted["path"] == "code/repos/refresh/preview"
    assert {str(row["file_path"]) for row in posted["files"]} == {
        "dist/bundle.js",
        "src/app.js",
    }


# --- churn rankings must not name files the ingest skipped ------------------


def test_churn_rankings_cover_only_the_files_this_generation_analyzes():
    """Found trialing a real ingest: seven of the ten "highest-churn" files were
    ones the same run had just listed as skipped — a minified stylesheet, three
    font SVGs, two lockfiles. `git log` reports every path in the window, so raw
    churn is not a statement about reviewable source, and presenting it as the
    concentration of change points the operator at build output.
    """
    churn = {
        "src/app.py": 40,
        "themes/site.min.css": 17886,
        "build/package-lock.json": 5626,
        "deleted/gone.py": 300,
    }
    files = [{"file_path": "src/app.py"}, {"file_path": "src/quiet.py"}]

    analyzed, excluded = code_ingest._analyzed_churn(churn, files)

    assert analyzed == {"src/app.py": 40}
    # Three dropped: two skipped artifacts and one path absent from this
    # generation. The count is returned so the caller can report the omission
    # rather than silently showing a shorter list.
    assert excluded == 3


def test_analyzed_churn_reports_zero_excluded_when_every_path_is_analyzed():
    churn = {"src/app.py": 5, "src/other.py": 2}
    files = [{"file_path": "src/app.py"}, {"file_path": "src/other.py"}]

    analyzed, excluded = code_ingest._analyzed_churn(churn, files)

    assert analyzed == churn
    assert excluded == 0


def test_analyzed_churn_is_empty_when_only_skipped_artifacts_churned():
    """The honest answer is "no analyzed file changed", not a truncated list."""
    analyzed, excluded = code_ingest._analyzed_churn(
        {"build/bundle.min.js": 900}, [{"file_path": "src/app.py"}]
    )

    assert analyzed == {}
    assert excluded == 1


# --- code-index refuses the snapshot dir and says what to pass --------------


def test_code_index_refusal_names_the_source_subdirectory(tmp_path):
    """Found trialing a real engagement: the `structural_index_stale` blocker
    prints `code-index build <snapshot-path> --repo-id N`, and the snapshot
    directory is the obvious thing to substitute — but the index binds to the
    sealed `source/` tree inside it. The refusal must carry the fix, not just
    restate the rule."""
    from assess.commands import code_index

    snapshot = tmp_path / "abc123"
    snapshot.mkdir()

    with pytest.raises(ValueError) as excinfo:
        code_index._load_snapshot(snapshot)

    message = str(excinfo.value)
    assert f"{snapshot}/source" in message


def test_admitted_dockerfile_reference_to_excluded_build_tree_is_warned():
    warnings = code_ingest._excluded_build_reference_warnings(
        {"Dockerfile": b"FROM node:22\nCOPY build/package.json /app/\n"},
        [{"path": "build", "kind": "directory", "reason": "skipped_dir:build"}],
        {"Dockerfile"},
    )
    assert warnings == [
        "Dockerfile references excluded build/package.json (skipped_dir:build)"
    ]


def test_admitted_dockerfile_json_copy_reference_to_excluded_build_tree_is_warned():
    warnings = code_ingest._excluded_build_reference_warnings(
        {"Dockerfile": b'COPY ["build/package.json", "/app/"]\n'},
        [{"path": "build", "kind": "directory", "reason": "skipped_dir:build"}],
        {"Dockerfile"},
    )
    assert warnings == [
        "Dockerfile references excluded build/package.json (skipped_dir:build)"
    ]


def test_dockerfile_multistage_copy_does_not_warn_on_local_exclusion():
    warnings = code_ingest._excluded_build_reference_warnings(
        {"Dockerfile": b"COPY --from=builder build/package.json /app/\n"},
        [{"path": "build", "kind": "directory", "reason": "skipped_dir:build"}],
        {"Dockerfile"},
    )
    assert warnings == []


def test_admitted_theme_manifest_warns_on_missing_relative_shipped_asset():
    warnings = code_ingest._excluded_build_reference_warnings(
        {"themes/login/theme.properties": b"styles=css/app.min.css\nscripts=js/app.min.js\n"},
        [{"path": "build", "kind": "directory", "reason": "skipped_dir:build"}],
        {"themes/login/theme.properties", "themes/login/js/app.min.js"},
    )
    assert warnings == [
        "themes/login/theme.properties references missing relative asset "
        "themes/login/css/app.min.css (absent from sealed snapshot)",
    ]


# --- AJ1: one ingest flag could refuse a whole repository at index time ----


def test_default_language_for_unknown_is_canonicalized_before_it_is_stamped():
    from assess.lib.code_languages import canonical_backend_language

    assert code_ingest._validated_default_language("C++") == "cpp"
    assert canonical_backend_language("cpp") == "cpp"
    assert code_ingest._validated_default_language("  python ") == "python"
    assert code_ingest._validated_default_language(None) is None
    assert code_ingest._validated_default_language("") is None


@pytest.mark.parametrize("value", ["not-a-language", "prisma-schema", "C#++"])
def test_an_unknown_default_language_refuses_the_ingest_up_front(value, capsys):
    """Stamping it would make the very next code-index build refuse the repo."""
    with pytest.raises(SystemExit) as excinfo:
        code_ingest._validated_default_language(value)

    assert excinfo.value.code == 1
    err = capsys.readouterr().err
    assert "--default-language-for-unknown" in err
    assert value in err
    # The refusal must be actionable: name what IS accepted.
    assert "python" in err


def test_the_ingest_run_refuses_the_bad_flag_before_touching_the_repository(
    tmp_path, capsys
):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")

    with pytest.raises(SystemExit) as excinfo:
        code_ingest.run(_args(repo, default_language_for_unknown="not-a-language"))

    assert excinfo.value.code == 1
    assert "--default-language-for-unknown" in capsys.readouterr().err


# --- D4: `code-ingest list` is parsed as a repository path -----------------


def test_code_ingest_help_names_the_repository_listing_route(capsys):
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    code_ingest.register(subparsers)

    with pytest.raises(SystemExit):
        parser.parse_args(["code-ingest", "--help"])

    help_text = capsys.readouterr().out
    assert "vigil assess fetch code/repos" in help_text
    assert "no subcommands" in help_text


def test_a_subcommand_shaped_argument_is_told_where_the_listing_lives(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        code_ingest.run(_args(Path("list")))

    assert excinfo.value.code == 1
    err = capsys.readouterr().err
    assert "Repository path not found" in err
    assert "takes a repository path, not a subcommand" in err
    assert "vigil assess fetch code/repos" in err


def test_a_real_directory_named_list_is_still_ingested_as_a_path(tmp_path, monkeypatch):
    """The hint must never shadow a repository that is actually called `list`."""
    (tmp_path / "list" / "src").mkdir(parents=True)
    (tmp_path / "list" / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert "src/a.py" in _admitted(tmp_path / "list", _args(Path("list")))


def test_a_missing_path_with_separators_gets_no_subcommand_hint(tmp_path, capsys):
    with pytest.raises(SystemExit) as excinfo:
        code_ingest.run(_args(tmp_path / "missing" / "repo"))

    assert excinfo.value.code == 1
    err = capsys.readouterr().err
    assert "Repository path not found" in err
    assert "not a subcommand" not in err
