"""The CLI's generic coverage families are the ones the backend treats as generic.

`record-probe` warns on these families and its contract says how such an item
is closed; the depth ledger skips the same set when it counts classes, so the
two vocabularies must not drift.
"""
from __future__ import annotations


def test_cli_generic_coverage_families_match_the_depth_ledger():
    import importlib

    from assess.lib import vuln_taxonomy

    # The package re-exports a function under the module's name.
    depth_ledger = importlib.import_module("app.services.state_manager.depth_ledger")

    assert vuln_taxonomy.GENERIC_COVERAGE_FAMILIES == depth_ledger._GENERIC_FAMILIES
