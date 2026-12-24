"""The CLI's malformed-path classification mirrors the backend artifact index.

Agent code cannot import the backend package, so `finding record` / `update` /
`verify` warn about a pattern, list or prose ``evidence_ref`` through
``assess.lib.evidence_ref.malformed_path_problem``, a hand-written mirror of
``artifact_index.malformed_path_problem``, which refuses such a path at
registration when nothing exists there. A shape that drifts either warns about a
path the backend registers or stays silent about one it refuses.
"""
from __future__ import annotations

import pytest

from app.services.artifact_index import malformed_path_problem as backend_problem
from assess.lib.evidence_ref import malformed_path_problem as cli_problem


@pytest.mark.parametrize(
    "path",
    [
        "",
        "   ",
        "notes/acme-proof.md",
        "scans/acme.example/response.txt",
        "scans/*.json",
        "scans/acme-?.json",
        "scans/[id].tsx",
        "scans/acme]x.txt",
        "notes/{a,b}.md",
        "notes/a}.md",
        "notes/<slug>-debate.md",
        "notes/a>b.md",
        "notes/a.md, notes/b.md",
        "notes/a.md,notes/b.md",
        "notes/a.md - verified the guard",
        "notes/a-b.md",
        "notes/a -b.md",
        "  scans/*.json  ",
        "notes/{a,b} - both.md",
    ],
)
def test_cli_and_backend_classify_each_shape_identically(path: str) -> None:
    assert cli_problem(path) == backend_problem(path)
