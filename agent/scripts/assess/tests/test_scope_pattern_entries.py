"""Mid-label wildcard scope entries (`*test*.example.com`) are a first-class kind.

Bug-bounty programs carve staging and test estates out with patterns whose `*`
sits inside a label. Every scope consumer reads them through the one canonical
classifier and matcher, so the oracle, the recon filter and the coverage
ledger answer the same question; `*` matches any run of hostname characters,
dots included, and never reaches into the literal suffix after the last `*`.
An entry no shape accepts is named on stderr when scope is loaded instead of
being dropped unseen.
"""
from __future__ import annotations

import pytest

from assess.lib import scope as scope_lib
from vigil_cli.scope_entries import (
    ACCEPTED_SCOPE_SHAPES,
    ScopeEntryError,
    canonicalize_scope_entry,
    classify_scope_entry,
)

SCOPE = {"hosts": ["*.example.com"], "out_of_scope": ["*test*.example.com"]}


@pytest.mark.parametrize(
    "host,admitted",
    [
        ("app.example.com", True),
        ("example.com", True),
        ("foo-test-bar.example.com", False),
        ("footest1.example.com", False),
        ("test.example.com", False),
        ("a.b.test.example.com", False),
        ("test.a.example.com", False),
        ("attest.example.com", False),
        ("tes-t.example.com", True),
    ],
)
def test_the_scope_oracle_honours_a_mid_label_carve_out(host: str, admitted: bool) -> None:
    verdict = scope_lib.target_admission(SCOPE, host)

    assert verdict["admitted"] is admitted
    if not admitted:
        assert verdict["deny_entry"] == "*test*.example.com"
        assert verdict["deny_entry_kind"] == "pattern"


def test_the_recon_filter_drops_hosts_a_mid_label_carve_out_covers() -> None:
    kept, summary = scope_lib.filter_recon_targets(
        SCOPE,
        ["app.example.com", "foo-test-bar.example.com", "https://qa.test.example.com/x"],
    )

    assert kept == ["app.example.com"]
    assert summary["dropped_count"] == 2


def test_an_in_scope_pattern_matches_like_the_same_carve_out() -> None:
    allow_scope = {"hosts": ["*api*.example.com"]}
    deny_scope = {"hosts": ["*.example.com"], "out_of_scope": ["*api*.example.com"]}

    for host in ("api.example.com", "foo-api.example.com", "eu.api-gw.example.com", "www.example.com", "example.com"):
        allowed = scope_lib.target_admission(allow_scope, host)["admitted"]
        denied = not scope_lib.target_admission(deny_scope, host)["admitted"]
        assert allowed is denied, host


@pytest.mark.parametrize(
    "raw,canonical",
    [
        ("*test*.example.com", "*test*.example.com"),
        ("*TEST**.Example.COM.", "*test*.example.com"),
        ("api-*.example.co.uk", "api-*.example.co.uk"),
        ("*.*.example.com", "*.*.example.com"),
        ("api.*.example.com", "api.*.example.com"),
        ("foo*bar.example.com", "foo*bar.example.com"),
    ],
)
def test_a_pattern_canonicalizes_to_one_stored_form(raw: str, canonical: str) -> None:
    assert canonicalize_scope_entry(raw) == canonical
    entry = classify_scope_entry(raw)
    assert entry is not None and entry["entry_kind"] == "pattern"


@pytest.mark.parametrize(
    "raw",
    [
        "*test*",
        "*",
        "*.example*.com",
        "foo*.com",
        "*test*.10.0",
        "*te_st*.example.com",
        "*test*.example.com/admin",
        "https://*test*.example.com/",
        "*test*..example.com",
    ],
)
def test_an_unclassifiable_shape_is_refused_naming_the_accepted_shapes(raw: str) -> None:
    with pytest.raises(ScopeEntryError) as exc:
        canonicalize_scope_entry(raw)
    assert ACCEPTED_SCOPE_SHAPES in str(exc.value)
    assert classify_scope_entry(raw) is None


def test_a_stored_unclassifiable_entry_is_named_when_scope_loads(capsys) -> None:
    scope = {"hosts": ["*.example.com", "app.exa mple.com"], "out_of_scope": ["staging*"]}

    assert [entry["scope_entry"] for entry in scope_lib.scope_entries(scope)] == ["*.example.com"]
    assert scope_lib.out_of_scope_entries(scope) == []

    err = capsys.readouterr().err
    assert "'staging*'" in err and "out_of_scope" in err and "remove-oos" in err
    assert "'app.exa mple.com'" in err


@pytest.mark.parametrize(
    "host,pattern,expected",
    [
        ("foo-api.example.com", "*api*.example.com", True),
        ("eu.api-gw.example.com", "*api*.example.com", True),
        ("www.example.com", "*api*.example.com", False),
        ("api.example.com.evil.example", "*api*.example.com", False),
        ("staging.evil.example", "staging*", False),
    ],
)
def test_the_hook_scope_helper_matches_patterns_like_the_canonical_matcher(
    host: str, pattern: str, expected: bool
) -> None:
    import subprocess
    from pathlib import Path

    helper = Path(scope_lib.__file__).resolve().parents[2] / "lib" / "scope.sh"
    result = subprocess.run(
        ["bash", "-c", 'source "$1"; host_in_scope "$2" "$3"', "_", str(helper), host, pattern],
        check=False,
    )
    assert (result.returncode == 0) is expected
    canonical = classify_scope_entry(pattern)
    assert (canonical is not None and scope_lib.entry_matches_host(canonical, host)) is expected


def test_hosts_a_pattern_root_matches_join_the_discovered_inventory(tmp_path) -> None:
    import json

    scope_path = tmp_path / "scope.json"
    scope_path.write_text(
        json.dumps({"hosts": ["*api*.example.com"], "out_of_scope": ["*test*.example.com"]}),
        encoding="utf-8",
    )
    scope_lib.record_discovered_hosts(
        str(tmp_path), ["foo-api.example.com", "api-test.example.com", "www.example.com"]
    )

    assert json.loads(scope_path.read_text(encoding="utf-8"))["discovered_hosts"] == [
        "foo-api.example.com"
    ]
