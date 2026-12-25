"""`code-ingest` keeps package-manager vendor trees and minified bundles out of analysis.

Third-party code copied into a tree and compiled bundles carry most of a
repository's sink volume and none of its authored logic. Each rule below keeps
the bytes accountable: an excluded file is still fingerprinted in the
authenticated exclusion inventory, the admitted and excluded predicates still
partition the tree exactly, and an explicit include re-admits it.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from assess.commands import code_ingest
from assess.lib.code_snapshot import RootedSourceTree
from _fake_client import StubClient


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
        exclude_path=[],
        policy_preset="application",
        max_included_skipped_bytes=code_ingest.DEFAULT_MAX_INCLUDED_SKIPPED_BYTES,
        skipped_manifest=None,
        dry_run=True,
        engagement_dir=None,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _write(root: Path, rel: str, data: str | bytes) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")


def _admitted(repo: Path, args) -> list[str]:
    with RootedSourceTree(repo) as tree:
        return sorted(code_ingest._admitted_source_paths(tree, args, repo / ".none"))


def _records(repo: Path, args) -> list[dict[str, object]]:
    with RootedSourceTree(repo) as tree:
        return code_ingest._collect_excluded_records(tree, args, repo / ".none")


def _excluded(repo: Path, args) -> dict[str, str]:
    return {
        str(record["path"]): str(record["reason"])
        for record in _records(repo, args)
        if record.get("kind") != "directory"
    }


def _assert_partition_verifies(repo: Path, args) -> None:
    """The admitted/excluded predicates must partition the tree exactly."""
    with RootedSourceTree(repo) as tree:
        bindings = {}
        for rel_path in code_ingest._admitted_source_paths(tree, args, repo / ".none"):
            captured = tree.capture(rel_path, retain_spool=False)
            bindings[rel_path] = (captured.sha256, captured.size, captured.executable)
        excluded = code_ingest._collect_excluded_records(tree, args, repo / ".none")
        code_ingest._verify_source_inventory(tree, args, repo / ".none", bindings, excluded)


def _minified_js(size: int = 40_000) -> str:
    body = "var a=function(b){return b+1};" * (size // 31)
    return f"/*! Acme Player v4.1.0 | (c) Acme Corp */\n{body}\n//# sourceMappingURL=player.js.map\n"


# --- archive-named directories ----------------------------------------------


def test_archive_named_directories_are_first_party(tmp_path):
    """Nothing in a `<name>-main/` or `<name>-master/` directory's name or root
    files tells the project's own code from a downloaded copy of someone else's;
    `--exclude-path` leaves a real copy out."""
    repo = tmp_path / "repo"
    _write(repo, "admin-main/VERSION", "2.1.0\n")
    _write(repo, "admin-main/index.php", "<?php echo 'admin';\n")
    _write(repo, "shop-master/LICENSE", "Proprietary\n")
    _write(repo, "shop-master/cart.php", "<?php echo 'cart';\n")
    _write(repo, "portal-main/composer.json", json.dumps({"name": "acme/portal"}) + "\n")
    _write(repo, "portal-main/login.php", "<?php echo 'login';\n")

    args = _args(repo)

    assert _admitted(repo, args) == [
        "admin-main/VERSION", "admin-main/index.php",
        "portal-main/composer.json", "portal-main/login.php",
        "shop-master/LICENSE", "shop-master/cart.php",
    ]
    assert _excluded(repo, args) == {}
    _assert_partition_verifies(repo, args)

    args = _args(repo, exclude_path=["shop-master"])
    assert "shop-master/cart.php" not in _admitted(repo, args)
    assert _excluded(repo, args)["shop-master/cart.php"] == "exclude_path:shop-master"
    _assert_partition_verifies(repo, args)


def test_an_ordinary_skipped_directory_record_keeps_its_existing_shape(tmp_path):
    """Exclusion records feed the review-identity digest; an unaffected repo's
    records must not change shape, or every re-ingest advances its generation."""
    repo = tmp_path / "repo"
    _write(repo, "src/app.js", "export const a = 1;\n")
    _write(repo, "node_modules/left-pad/index.js", "module.exports = 1;\n")

    directory = next(
        record for record in _records(repo, _args(repo)) if record["kind"] == "directory"
    )

    assert directory == {
        "path": "node_modules",
        "kind": "directory",
        "reason": "skipped_dir:node_modules",
    }


# --- vendor/ casing ----------------------------------------------------------


@pytest.mark.parametrize("dirname", ["vendor", "Vendor"])
@pytest.mark.parametrize("marker", [
    "autoload.php", "modules.txt", "composer/installed.json", "bundle/ruby/3.3.0/gems.rb",
    "vendor.json", "github.com/acme/log/log.go", "golang.org/x/net/html.go", "gopkg.in/yaml.v3/yaml.go",
])
def test_a_vendor_dir_with_package_manager_contents_is_skipped_in_any_case(
    tmp_path, dirname, marker
):
    repo = tmp_path / "repo"
    _write(repo, f"{dirname}/{marker}", "<?php return 1;\n")
    _write(repo, f"{dirname}/acme/jwt/src/JWT.php", "<?php class JWT {}\n")
    _write(repo, "src/Coverage/Report.cs", "class Report {}\n")
    _write(repo, "src/Build/Step.cs", "class Step {}\n")

    args = _args(repo)

    assert _admitted(repo, args) == ["src/Build/Step.cs", "src/Coverage/Report.cs"]
    assert _excluded(repo, args) == {
        f"{dirname}/{marker}": "skipped_dir:vendor",
        f"{dirname}/acme/jwt/src/JWT.php": "skipped_dir:vendor",
    }
    _assert_partition_verifies(repo, args)


def test_a_vendor_or_env_dir_without_tool_output_is_first_party(tmp_path):
    """Hand-copied libraries under `vendor/` and per-environment settings under
    `env/` are code the application runs; only what Composer, Go, Bundler or a
    Python virtualenv writes there is someone else's."""
    repo = tmp_path / "repo"
    _write(repo, "vendor/acme/billing/src/Charge.php", "<?php class Charge {}\n")
    _write(repo, "env/production.php", "<?php return ['debug' => false];\n")
    _write(repo, "config/Env/staging.php", "<?php return [];\n")
    _write(repo, "env/bin/deploy.sh", "#!/bin/sh\n")
    _write(repo, "tools/env/pyvenv.cfg", "home = /usr/bin\n")
    _write(repo, "tools/env/lib/site.py", "import os\n")
    _write(repo, "legacy/env/bin/activate", "# virtualenv\n")
    _write(repo, "legacy/env/lib/site.py", "import os\n")
    _write(repo, "win/env/Scripts/activate", "# virtualenv\n")
    _write(repo, "win/env/Lib/site.py", "import os\n")
    _write(repo, "src/Vendor/Bundle/Controller/AdminController.php", "<?php class AdminController {}\n")
    _write(repo, "src/Vendor/Composer/Installer.php", "<?php class Installer {}\n")

    args = _args(repo)

    assert _admitted(repo, args) == [
        "config/Env/staging.php",
        "env/bin/deploy.sh",
        "env/production.php",
        "src/Vendor/Bundle/Controller/AdminController.php",
        "src/Vendor/Composer/Installer.php",
        "vendor/acme/billing/src/Charge.php",
    ]
    assert _excluded(repo, args) == {
        "legacy/env/bin/activate": "skipped_dir:env",
        "legacy/env/lib/site.py": "skipped_dir:env",
        "tools/env/lib/site.py": "skipped_dir:env",
        "tools/env/pyvenv.cfg": "skipped_dir:env",
        "win/env/Lib/site.py": "skipped_dir:env",
        "win/env/Scripts/activate": "skipped_dir:env",
    }
    _assert_partition_verifies(repo, args)


class _CaseFoldingTree:
    """A tree whose lookups ignore case, as APFS and NTFS do, listing exact names."""

    def __init__(self, listings: dict[str, list[str]]) -> None:
        self.listings = listings

    def walk(self, start: str = ""):
        yield SimpleNamespace(
            relative_dir=start, directories=self.listings.get(start, []),
            regular_files=[], other_entries=[],
        )

    def stat_entry(self, raw: str):
        return Path("/").stat()


def test_a_tool_marker_matches_only_its_exact_name_on_a_case_folding_filesystem():
    tree = _CaseFoldingTree({"src/Vendor": ["Bundle", "Composer"], "vendor": ["composer"]})
    policy = code_ingest._SkipPolicy(tree, _args(Path("/")))

    assert policy.tool_output_reason("src/Vendor") is None
    assert policy.tool_output_reason("vendor") == "skipped_dir:vendor"


def test_a_first_party_vendor_domain_directory_is_admitted(tmp_path):
    """`Vendor` is a business entity in marketplace and procurement code; only
    the package manager's own directory, spelled `vendor`, is skipped by name."""
    repo = tmp_path / "repo"
    _write(repo, "composer.json", json.dumps({"name": "acme/market"}) + "\n")
    _write(repo, "src/Controller/Vendor/VendorController.php", "<?php class VendorController {}\n")
    _write(repo, "src/Entity/Vendor.php", "<?php class Vendor {}\n")
    _write(repo, "vendor/autoload.php", "<?php\n")

    args = _args(repo)

    assert _admitted(repo, args) == [
        "composer.json", "src/Controller/Vendor/VendorController.php", "src/Entity/Vendor.php",
    ]
    assert _excluded(repo, args) == {"vendor/autoload.php": "skipped_dir:vendor"}
    _assert_partition_verifies(repo, args)


@pytest.mark.parametrize("marker", [
    # Composer installs each package at `vendor/<vendor>/<package>/`, so every
    # installed package carries its own manifest even in a tree that gitignored
    # the generated `autoload.php` and `composer/`.
    "acme/jwt/composer.json",
    # The same installed root, one level below the directory that holds it.
    "acme/jwt/vendor/autoload.php",
    # Bundler's gem cache and its older `vendor/gems/` install layout.
    "cache/acme-1.0.0.gem",
    "gems/acme-1.0.0/acme.gemspec",
])
def test_a_vendor_dir_is_skipped_by_tool_output_below_its_root(tmp_path, marker):
    """What a package manager writes under `vendor/` is not always at its root.

    Reading only the immediate children admits a fully installed Composer or
    Bundler tree as first-party source, which then carries most of the
    repository's sink volume into the review.
    """
    repo = tmp_path / "repo"
    _write(repo, f"vendor/{marker}", "x\n")
    _write(repo, "vendor/acme/jwt/src/JWT.php", "<?php class JWT {}\n")
    _write(repo, "src/App.php", "<?php class App {}\n")

    args = _args(repo)

    assert _admitted(repo, args) == ["src/App.php"]
    assert _excluded(repo, args) == {
        f"vendor/{marker}": "skipped_dir:vendor",
        "vendor/acme/jwt/src/JWT.php": "skipped_dir:vendor",
    }
    _assert_partition_verifies(repo, args)


@pytest.mark.parametrize("host", [
    "google.golang.org", "cloud.google.com", "go.opentelemetry.io",
    "k8s.io", "sigs.k8s.io", "go.uber.org", "gitlab.com", "bitbucket.org",
])
def test_a_go_vendor_tree_is_skipped_whatever_host_serves_the_module(tmp_path, host):
    """A Go module path can start at any domain, so the host is matched by its
    shape; `google.golang.org` is not a sub-name of `golang.org`."""
    repo = tmp_path / "repo"
    _write(repo, f"vendor/{host}/acme/log/log.go", "package log\n")
    _write(repo, "main.go", "package main\n")

    args = _args(repo)

    assert _admitted(repo, args) == ["main.go"]
    assert _excluded(repo, args) == {f"vendor/{host}/acme/log/log.go": "skipped_dir:vendor"}
    _assert_partition_verifies(repo, args)


@pytest.mark.parametrize("marker", [
    "conda-meta/history",
    "lib/python3.12/site-packages/acme/__init__.py",
    "Lib/site-packages/acme/__init__.py",
])
def test_an_env_dir_is_skipped_by_the_library_root_it_keeps(tmp_path, marker):
    """A committed virtualenv or conda environment whose `bin/` and `pyvenv.cfg`
    were left out still carries the installed libraries."""
    repo = tmp_path / "repo"
    _write(repo, f"env/{marker}", "x = 1\n")
    _write(repo, "app.py", "import os\n")

    args = _args(repo)

    assert _admitted(repo, args) == ["app.py"]
    assert _excluded(repo, args) == {f"env/{marker}": "skipped_dir:env"}
    _assert_partition_verifies(repo, args)


def test_a_dotted_directory_name_alone_does_not_skip_a_vendor_dir(tmp_path):
    """A module host is an import path with Go source beneath it. A hand-copied
    front-end library has a dot in its name and nothing else in common, and one
    such directory must not condemn everything beside it."""
    repo = tmp_path / "repo"
    _write(repo, "vendor/jquery.ui/jquery-ui.js", "(function () { return 1; }());\n")
    _write(repo, "vendor/acme/billing/src/Charge.php", "<?php class Charge {}\n")
    _write(repo, "src/App.php", "<?php class App {}\n")

    args = _args(repo)

    assert _admitted(repo, args) == [
        "src/App.php",
        "vendor/acme/billing/src/Charge.php",
        "vendor/jquery.ui/jquery-ui.js",
    ]
    assert _excluded(repo, args) == {}
    _assert_partition_verifies(repo, args)


# --- hashed chunks and .phps -------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["main.3f2a1b9c.chunk.js", "2.a1b2c3d4.chunk.js", "main.0d1e2f3a4b5c6d7e.chunk.css"],
)
def test_a_hashed_chunk_is_a_bundle(name):
    assert code_ingest._skip_file_reason(f"Content/app/{name}", name) == "minified_or_bundle"


@pytest.mark.parametrize("name", ["vendors.chunk.js", "chunk.js", "app.chunked.js"])
def test_an_unhashed_chunk_name_is_not_a_bundle_by_name(name):
    assert code_ingest._skip_file_reason(f"src/{name}", name) is None


def test_a_hashed_chunk_is_re_admitted_by_include_minified(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, "Content/app/main.3f2a1b9c.chunk.js", "console.log(1);\n")

    assert _admitted(repo, _args(repo)) == []
    assert _admitted(repo, _args(repo, include_minified=True)) == [
        "Content/app/main.3f2a1b9c.chunk.js"
    ]
    record = next(r for r in _records(repo, _args(repo)) if r["kind"] == "file")
    assert record["source_map_candidate"] == "Content/app/main.3f2a1b9c.chunk.js.map"


def test_a_chunk_include_pattern_descends_a_build_directory(tmp_path):
    args = _args(tmp_path, include_path=["*.chunk.js"])

    assert code_ingest._should_descend_skipped_dir("web/build", "build", args) is True


def test_a_php_source_display_copy_is_skipped_and_re_admissible(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, "pages/report.phps", "<?php echo $_GET['id'];\n")

    assert _excluded(repo, _args(repo)) == {"pages/report.phps": "skipped_extension:.phps"}
    assert _admitted(repo, _args(repo, include_skipped=True)) == ["pages/report.phps"]


# --- content-based minification ----------------------------------------------


def test_an_unsuffixed_minified_library_is_excluded_by_its_line_shape(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, "Content/player/acme-player.js", _minified_js())
    _write(repo, "src/app.js", "export function run() {\n  return 1;\n}\n")

    args = _args(repo)

    assert _admitted(repo, args) == ["src/app.js"]
    assert _excluded(repo, args) == {"Content/player/acme-player.js": "minified_or_bundle"}
    _assert_partition_verifies(repo, args)


def test_a_minified_library_with_a_long_licence_banner_is_still_minified(tmp_path):
    repo = tmp_path / "repo"
    banner = "".join(f"/*! Acme Player licence line {number} */\n" for number in range(30))
    _write(repo, "Content/player/acme-player.js", banner + _minified_js(200_000))

    assert _admitted(repo, _args(repo)) == []


def test_minified_content_is_re_admitted_by_include_minified(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, "Content/player/acme-player.js", _minified_js())

    args = _args(repo, include_minified=True)

    assert _admitted(repo, args) == ["Content/player/acme-player.js"]
    _assert_partition_verifies(repo, args)


def test_include_minified_re_admits_a_shipped_bundle_of_any_size(tmp_path):
    """A recovered bundle repository routinely holds multi-megabyte chunks,
    whether a name rule (.min.*, .bundle.*, hashed chunks) or the line shape
    skipped them. The included-skipped size cap bounds other skipped artifacts;
    it must not turn `--include-minified` into a partial remedy.
    """
    repo = tmp_path / "repo"
    _write(repo, "bundles/acme-console.js", _minified_js(64_000))
    _write(repo, "vendor-dist/acme.min.js", _minified_js(64_000))
    _write(repo, "static/vendor.bundle.js", _minified_js(64_000))

    args = _args(repo, include_minified=True, max_included_skipped_bytes=16_000)

    assert _admitted(repo, args) == [
        "bundles/acme-console.js",
        "static/vendor.bundle.js",
        "vendor-dist/acme.min.js",
    ]
    assert _excluded(repo, args) == {}
    _assert_partition_verifies(repo, args)


def test_an_include_path_names_a_minified_bundle_of_any_size(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, "vendor-dist/acme.min.js", _minified_js(64_000))

    args = _args(
        repo, include_path=["vendor-dist/acme.min.js"], max_included_skipped_bytes=16_000
    )

    assert _admitted(repo, args) == ["vendor-dist/acme.min.js"]
    _assert_partition_verifies(repo, args)


def test_a_stylesheet_with_one_embedded_image_line_is_first_party_source(tmp_path):
    repo = tmp_path / "repo"
    rules = "".join(f".acme-rule-{n} {{ color: #{n:06x}; }}\n" for n in range(300))
    data_uri = ".logo { background: url(data:image/png;base64," + "A" * 100_000 + "); }\n"
    _write(repo, "static/site.css", rules + data_uri + rules)

    assert _admitted(repo, _args(repo)) == ["static/site.css"]


def test_a_small_one_line_script_is_not_called_minified(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, "src/flags.js", "window.ACME_FLAGS={" + ",".join(f'"f{n}":1' for n in range(200)) + "};\n")

    assert _admitted(repo, _args(repo)) == ["src/flags.js"]


@pytest.mark.parametrize("ending", ["\r", "\r\n", "\n"], ids=["cr", "crlf", "lf"])
@pytest.mark.parametrize("name", ["src/app.js", "src/app.mjs", "src/app.cjs", "src/app.css"])
def test_source_is_not_minified_whatever_its_line_endings(tmp_path, name, ending):
    repo = tmp_path / "repo"
    _write(repo, name, "".join(f"function f{n}(a) {{ return a + {n}; }}{ending}" for n in range(400)).encode())

    assert _admitted(repo, _args(repo)) == [name]


def test_a_crlf_split_across_reads_ends_one_line():
    shape = code_ingest._LineShape()
    for chunk in (b"x" * 300 + b"\r", b"\n" + b"y" * 300 + b"\r", b"\n"):
        shape.feed(chunk)

    assert (shape.lines, shape.line_bytes) == (2, 600)


def test_line_shape_applies_only_to_javascript_and_css(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, "data/fixture.py", "X = '" + "a" * 60_000 + "'\n")

    assert _admitted(repo, _args(repo)) == ["data/fixture.py"]


# --- ingest summary ------------------------------------------------------------


class _FakeClient(StubClient):
    def post(self, endpoint: str, payload: dict, **_options):
        if endpoint == "code/repos/refresh/preview":
            return {"repo_key": payload["repo_key"], "files": len(payload["files"])}
        if endpoint == "code/repos/refresh/start":
            return {"repo_id": 7, "refresh_token": "refresh-7"}
        if endpoint == "code/repos/7/refresh/files":
            return {"staged": len(payload["files"])}
        if endpoint == "code/repos/7/refresh/commit":
            return {
                "repo_id": 7,
                "repo_generation": 1,
                "repo_role": "analysis",
                "identical_content_repos": [],
                "source_manifest_digest": "d" * 64,
                "retired": 0,
            }
        if endpoint == "code/repos/7/lsp-config":
            return {
                "id": 7,
                "active_generation": payload["repo_generation"],
                "source_manifest_digest": payload["source_manifest_digest"],
                "lsp_config": payload["lsp_config"],
            }
        raise AssertionError(f"Unexpected endpoint: {endpoint}")


def _offline_ingest(monkeypatch, tmp_path) -> tuple[Path, Path]:
    repo = tmp_path / "acme reports"
    _write(repo, "app.py", "print('ok')\n")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    monkeypatch.setattr(code_ingest, "AssessmentClient", _FakeClient)
    monkeypatch.setattr(
        code_ingest,
        "load_config",
        lambda *_args: SimpleNamespace(
            base_url="http://example.test", engagement_key="eng", engagement_dir=str(engagement)
        ),
    )
    monkeypatch.setattr(
        code_ingest,
        "_setup_ctags",
        lambda *_args, **kwargs: {"available": False, **kwargs},
    )
    return repo, engagement


def test_the_ingest_summary_prints_repo_id_and_the_follow_up_commands(
    monkeypatch, tmp_path, capsys
):
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)

    code_ingest.run(_args(repo, name="acme-reports", dry_run=False, engagement_dir=str(engagement)))

    out = capsys.readouterr().out
    assert re.search(r"^Repository: acme-reports \(id: 7\)$", out, re.M)
    assert re.search(r"^repo_id: 7$", out, re.M)
    sealed = re.search(r"^Sealed source: (.+)$", out, re.M).group(1)
    quoted = code_ingest.shlex.quote(sealed)
    assert f"vigil assess code-index build --repo-id 7 {quoted}" in out
    assert "vigil assess code-index sync --repo-id 7" in out



def test_the_ingest_warns_when_the_commit_names_an_identical_repository(
    monkeypatch, tmp_path, capsys
):
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)

    class _DuplicateClient(_FakeClient):
        def post(self, endpoint: str, payload: dict, **options):
            result = super().post(endpoint, payload, **options)
            if endpoint == "code/repos/7/refresh/commit":
                result["identical_content_repos"] = [
                    {"repo_id": 3, "repo_key": "acme-reports-original", "repo_role": "analysis"}
                ]
            return result

    monkeypatch.setattr(code_ingest, "AssessmentClient", _DuplicateClient)
    code_ingest.run(_args(repo, name="acme-reports", dry_run=False, engagement_dir=str(engagement)))

    err = capsys.readouterr().err
    assert "WARN code-ingest: repo 7 holds the same file hashes as repo 3" in err
    assert "--role reference" in err


def test_the_ingest_summary_prints_bytes_beside_loc(monkeypatch, tmp_path, capsys):
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)

    code_ingest.run(_args(repo, name="acme-reports", dry_run=False, engagement_dir=str(engagement)))

    out = capsys.readouterr().out
    assert re.search(r"^Total LOC: 1 \(12 bytes captured\)$", out, re.M)
    assert "Long-line files" not in out


def test_the_ingest_summary_names_long_line_files(monkeypatch, tmp_path, capsys):
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)
    _write(repo, "acme_data.py", "BLOB = '" + "a" * 20_000 + "'\n")

    code_ingest.run(_args(repo, name="acme-reports", dry_run=False, engagement_dir=str(engagement)))

    out = capsys.readouterr().out
    hint = re.search(r"^Long-line files: (.+)$", out, re.M)
    assert hint is not None
    assert hint.group(1).startswith("1 admitted file averages over 200 bytes per line")
    assert "acme_data.py (20,010 bytes, 1 line)" in hint.group(1)
    assert "manifest.json" in hint.group(1)


def test_the_next_steps_name_the_classify_map_step(monkeypatch, tmp_path, capsys):
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)
    (engagement / "scope.json").write_text(
        json.dumps({"engagement_type": "code", "current_phase": "ingest"}), encoding="utf-8"
    )

    code_ingest.run(_args(repo, name="acme-reports", dry_run=False, engagement_dir=str(engagement)))

    next_block = capsys.readouterr().out.split("\nNext:\n", 1)[1]
    commands = [line.strip() for line in next_block.splitlines() if line.strip()]
    assert commands[2] == "vigil assess code-coverage --require-transition-ready classify-map"
    assert commands[3] == "vigil assess transition-phase classify-map"
    assert "code-architect" in commands[4]
    doc = re.search(r"agent/phases/\S+\.md", commands[4]).group(0)
    assert (Path(code_ingest.__file__).resolve().parents[3].parent / doc).is_file()


def test_the_next_steps_skip_the_transition_once_past_ingest(monkeypatch, tmp_path, capsys):
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)
    (engagement / "scope.json").write_text(
        json.dumps({"engagement_type": "code", "current_phase": "hunt"}), encoding="utf-8"
    )

    code_ingest.run(_args(repo, name="acme-reports", dry_run=False, engagement_dir=str(engagement)))

    next_block = capsys.readouterr().out.split("\nNext:\n", 1)[1]
    assert "transition-phase" not in next_block
    assert "already in hunt" in next_block
    assert "vigil assess code-coverage --require-transition-ready hunt" in next_block

def test_a_dry_run_previews_without_follow_up_commands(monkeypatch, tmp_path, capsys):
    """A preview seals nothing, so there is no repo_id or sealed path to index."""
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)

    code_ingest.run(_args(
        repo, name="acme-reports", dry_run=True, as_json=True, engagement_dir=str(engagement),
    ))

    # With --json, stdout is exactly the backend preview document.
    preview = json.loads(capsys.readouterr().out)
    assert preview["files"] == 1


# --- vendor-named admission warning ------------------------------------------


def test_a_vendor_dir_that_holds_most_of_the_admitted_set_is_named(
    monkeypatch, tmp_path, capsys
):
    """A hand-copied `vendor/` carries nothing a package manager wrote, so it is
    ingested as first-party source and every file in it is hashed, sealed,
    parsed and given a backend row. The collapsed-admission warning covers only
    the opposite failure — a policy that discarded the repository — so a
    third-party tree reviewed as the operator's own code needs its own line."""
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)
    for number in range(40):
        _write(repo, f"vendor/phpmailer/class.part{number}.php", f"<?php class P{number} {{}}\n")
    _write(repo, "src/App.php", "<?php class App {}\n")

    code_ingest.run(_args(repo, name="acme-reports", dry_run=True, engagement_dir=str(engagement)))

    err = capsys.readouterr().err
    assert "vendor/ holds 40 of 42 admitted files (95.2%)" in err
    assert "--exclude-path 'vendor'" in err


def test_an_explicitly_included_vendor_dir_is_not_warned_about(
    monkeypatch, tmp_path, capsys
):
    """`--include-path` is the operator saying they want those bytes reviewed."""
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)
    _write(repo, "vendor/autoload.php", "<?php\n")
    for number in range(40):
        _write(repo, f"vendor/acme/jwt/src/Part{number}.php", f"<?php class P{number} {{}}\n")

    code_ingest.run(
        _args(
            repo, name="acme-reports", dry_run=True,
            engagement_dir=str(engagement), include_path=["vendor/**"],
        )
    )

    assert "admitted files" not in capsys.readouterr().err


def test_a_first_party_vendor_module_a_fraction_of_the_tree_is_not_warned_about(
    monkeypatch, tmp_path, capsys
):
    """A marketplace's `src/Vendor/` is ordinary application code, and a warning
    on every repository that has one trains the operator to stop reading."""
    repo, engagement = _offline_ingest(monkeypatch, tmp_path)
    for number in range(10):
        _write(repo, f"src/Vendor/Part{number}.php", f"<?php class P{number} {{}}\n")
    for number in range(60):
        _write(repo, f"src/Order/Part{number}.php", f"<?php class O{number} {{}}\n")

    code_ingest.run(_args(repo, name="acme-reports", dry_run=True, engagement_dir=str(engagement)))

    assert "admitted files" not in capsys.readouterr().err
