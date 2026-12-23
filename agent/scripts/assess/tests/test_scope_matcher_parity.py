"""Every scope matcher that cannot import the canonical parser reads entries as it does.

`vigil_cli.scope_entries` owns what a scope entry means. Two consumers run where
that module cannot be imported: the probe skeleton `scaffold-probe` writes (it
runs inside the runtime container, stdlib only) and the hook helper
`agent/scripts/lib/scope.sh`. Each carries its own reading, pinned here against
the canonical classifier and matcher over one table of entries and hosts: an
entry the canonical parser rejects matches nothing, and an accepted entry
matches exactly the hosts the canonical matcher admits.
"""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
from pathlib import Path

import pytest

from assess.lib import scope as scope_lib
from vigil_cli.scope_entries import canonicalize_scope_entry, classify_scope_entry

_SCRIPTS = Path(scope_lib.__file__).resolve().parents[2]
_REPO = _SCRIPTS.parents[1]

ENTRIES = [
    "*",
    "staging*",
    "*.example*.com",
    "*.example.com/x",
    "example.com/admin",
    "*.com",
    "foo*.com",
    "*te_st*.example.com",
    "*test*..example.com",
    "https://*test*.example.com/",
    "*.example.com",
    "**.example.com",
    "*.EXAMPLE.com.",
    "*test*.example.com",
    "*TEST**.example.com",
    "api-*.example.com",
    "api.*.example.com",
    "app.example.com",
    "APP.Example.COM.",
    "app.example.com:8443",
    "https://app.example.com/x",
    "http://legacy.example.com",
    "ftp://app.example.com",
    "10.0.0.0/24",
    "10.0.0.5",
]

HOSTS = [
    "example.com",
    "app.example.com",
    "legacy.example.com",
    "a.exampleevil.example.com",
    "staging.evil.example.org",
    "staging",
    "anything.example.org",
    "evil.example.net",
    "foo-test-bar.example.com",
    "qa.test.example.com",
    "test.example.com",
    "api-v2.example.com",
    "api.eu.example.com",
    "foo_bar.example.com",
    "10.0.0.5",
    "10.0.1.5",
]


def _canonical(entry: str, host: str) -> bool:
    classified = classify_scope_entry(entry)
    return classified is not None and scope_lib.entry_matches_host(classified, host)


def _probe_namespace() -> dict:
    spec = importlib.util.spec_from_file_location(
        "scaffold_probe_parity", _SCRIPTS / "assess" / "commands" / "scaffold_probe.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    namespace: dict = {"__name__": "scaffolded_probe"}
    exec(compile(module._render_template(name="p", purpose="x"), "<probe>", "exec"), namespace)  # noqa: S102
    return namespace


def test_the_scaffolded_probe_reads_every_entry_as_the_canonical_matcher() -> None:
    covers = _probe_namespace()["_entry_covers"]

    mismatches = [
        (entry, host, covers(entry, host))
        for entry in ENTRIES
        for host in HOSTS
        if covers(entry, host) is not _canonical(entry, host)
    ]

    assert mismatches == []


def _shell_admits(host: str, entry: str) -> bool:
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; host_in_scope "$2" "$3"', "_", str(_SCRIPTS / "lib" / "scope.sh"), host, entry],
        check=False,
    )
    return result.returncode == 0


def test_the_hook_scope_helper_reads_every_host_shape_as_the_canonical_matcher() -> None:
    # The helper matches host names; an in-scope CIDR admits no host name there,
    # so CIDR entries may only ever match less.
    mismatches = []
    for entry in ENTRIES:
        for host in HOSTS:
            shell, canonical = _shell_admits(host, entry), _canonical(entry, host)
            if shell is canonical:
                continue
            classified = classify_scope_entry(entry)
            if classified is not None and classified["entry_kind"] == "cidr" and not shell:
                continue
            mismatches.append((entry, host, shell))

    assert mismatches == []


def _raw_curl_tagged(tmp_path: Path, scope: dict, command: str) -> bool:
    (tmp_path / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; command_hits_in_scope_target_with_raw_curl "$2" "$3"',
            "_",
            str(_SCRIPTS / "lib" / "scope.sh"),
            str(tmp_path),
            command,
        ],
        check=False,
    )
    return result.returncode == 0


@pytest.mark.parametrize(
    "command,tagged",
    [
        ("curl https://app.example.com/", True),
        ("curl https://foo-test-bar.example.com/", False),
        ("curl https://legacy.example.com/", False),
    ],
)
def test_the_raw_curl_check_applies_out_of_scope_like_host_admitted(
    tmp_path: Path, command: str, tagged: bool
) -> None:
    scope = {"hosts": ["*.example.com"], "out_of_scope": ["*test*.example.com", "https://legacy.example.com/"]}

    assert _raw_curl_tagged(tmp_path, scope, command) is tagged
    host = scope_lib.host_from_token(command.split()[1])
    assert scope_lib.host_admitted(
        host, scope_lib.scope_entries(scope), scope_lib.out_of_scope_entries(scope)
    ) is tagged


def test_the_hook_scope_helper_lists_out_of_scope_entries(tmp_path: Path) -> None:
    (tmp_path / "scope.json").write_text(
        json.dumps({"hosts": ["*.example.com"], "out_of_scope": ["legacy.example.com"]}), encoding="utf-8"
    )
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; out_of_scope_entries "$2"', "_", str(_SCRIPTS / "lib" / "scope.sh"), str(tmp_path)],
        check=True,
        capture_output=True,
        text=True,
    )

    assert result.stdout.split() == ["legacy.example.com"]


def _coverage_admission():
    spec = importlib.util.spec_from_file_location(
        "scope_admission_parity",
        _REPO / "orchestrator" / "backend" / "app" / "services" / "scope_admission.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    "host,admitted",
    [
        ("foo_bar.acme.example", True),
        ("_dmarc.acme.example", True),
        ("foo_bar.denied.acme.example", False),
        ("foo_bar.other.example", False),
    ],
)
def test_an_underscore_host_reads_the_same_in_the_oracle_the_crawl_fence_and_coverage(
    host: str, admitted: bool
) -> None:
    scope = {"hosts": ["*.acme.example"], "out_of_scope": ["*.denied.acme.example"]}

    oracle = scope_lib.host_admitted(
        host, scope_lib.scope_entries(scope), scope_lib.out_of_scope_entries(scope)
    )
    argv = scope_lib.crawl_fence(scope).argv
    url = f"https://{host}/"
    fence = bool(re.search(argv[argv.index("-cs") + 1], url)) and not re.search(
        argv[argv.index("-cos") + 1], url
    )
    coverage = _coverage_admission().coverage_admitted_host(host, scope["hosts"], scope["out_of_scope"])

    assert (oracle, fence, coverage) == (admitted, admitted, admitted)


@pytest.mark.parametrize("raw", ["**.example.com", "***.example.com", "*.example.com"])
def test_a_wildcard_means_the_same_however_its_stars_were_written(raw: str) -> None:
    stored = canonicalize_scope_entry(raw)
    first, reread = classify_scope_entry(raw), classify_scope_entry(stored)

    assert stored == "*.example.com"
    assert first is not None and reread is not None
    assert first["entry_kind"] == reread["entry_kind"] == "wildcard"
    assert scope_lib.entry_matches_host(first, "example.com")


def test_loading_scope_names_the_engagement_in_the_unsupported_entry_notice(tmp_path, capsys) -> None:
    engagement = tmp_path / "acme-web-20261223"
    engagement.mkdir()
    (engagement / "scope.json").write_text(
        json.dumps({"hosts": ["*.example.com"], "out_of_scope": ["qa*"]}), encoding="utf-8"
    )

    scope = scope_lib.load_scope(str(engagement), persist_migration=False)
    assert scope_lib.out_of_scope_entries(scope) == []

    err = capsys.readouterr().err
    assert "vigil engagement remove-oos acme-web-20261223 'qa*'" in err
    assert "<key>" not in err
