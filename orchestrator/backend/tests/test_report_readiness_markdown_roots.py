"""A cited markdown path resolves from every root an engagement's router names.

The engagement directory is only the run-artifact root; prompts, rules and
references resolve through the application root and its agent root. A note
that cites a methodology file it was told to read is not missing evidence, and
an advisory that cannot find a file says which roots it searched and whether
the citation was a qualified path at all.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app.config import settings
from tests.test_artifact_resume_api import (
    BASE,
    ENGAGEMENT_KEY,
    _register_note,
    _seed_finding,
    _write_engagement,
)

_MISSING = "missing_cited_markdown_artifact"


@pytest.fixture
def application_root(tmp_path):
    application = tmp_path / "acme-application"
    agent = application / "agent"
    for relative in (
        "rules/hunting.md",
        "references/code-vuln-patterns/open-redirect.md",
        "shared-constraints.md",
    ):
        path = agent / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# Acme methodology\n", encoding="utf-8")
    originals = (settings.application_dir, settings.agent_source_dir)
    object.__setattr__(settings, "application_dir", application)
    object.__setattr__(settings, "agent_source_dir", agent)
    try:
        yield application
    finally:
        object.__setattr__(settings, "application_dir", originals[0])
        object.__setattr__(settings, "agent_source_dir", originals[1])


def test_markdown_citations_resolve_from_the_application_roots(
    client, isolate_settings, application_root: Path
) -> None:
    eng = _write_engagement(isolate_settings["engagements_dir"])
    assert client.get(f"/engagements/{ENGAGEMENT_KEY}").status_code == 200
    _seed_finding(client, eng)
    inventory = eng / "scans" / "acme-run" / "10-INVENTORY.md"
    inventory.parent.mkdir(parents=True, exist_ok=True)
    inventory.write_text("# Inventory\n", encoding="utf-8")
    _register_note(client, "scans/acme-run/10-INVENTORY.md", related_finding_slug="VA-047")
    (eng / "notes").mkdir(exist_ok=True)
    (eng / "notes" / "hunt.md").write_text(
        "Arms follow `agent/rules/hunting.md`, `hunting.md`, `shared-constraints.md`,\n"
        "`references/code-vuln-patterns/open-redirect.md` and\n"
        "`code-vuln-patterns/open-redirect.md`.\n"
        "Still owed: `agent/references/code-vuln-patterns/business-logic.md`,\n"
        "`10-INVENTORY.md` and `widgets/issues/refactoring.md`.\n"
        "Templates, not citations: `versions/NNNN/submission.md`, `<slug>-rederivation.md`,\n"
        "{slug}-notes.md and `drafts/XXX/summary.md`.\n",
        encoding="utf-8",
    )
    _register_note(client, "notes/hunt.md", related_finding_slug="VA-047")

    readiness = client.get(f"{BASE}/report-readiness")
    assert readiness.status_code == 200, readiness.text
    advisories = {
        row["path"]: row for row in readiness.json()["advisories"] if row["kind"] == _MISSING
    }
    assert sorted(advisories) == [
        "10-INVENTORY.md",
        "agent/references/code-vuln-patterns/business-logic.md",
        "widgets/issues/refactoring.md",
    ]
    searched = [str(eng.resolve()), str(application_root.resolve()), str((application_root / "agent").resolve())]
    for advisory in advisories.values():
        assert advisory["searched_roots"] == searched
        assert advisory["cited_by"] == ["notes/hunt.md"]
        assert str(application_root.resolve()) in advisory["detail"]

    wrong_path = advisories["agent/references/code-vuln-patterns/business-logic.md"]
    assert wrong_path["citation_form"] == "path"
    assert wrong_path["registered_candidates"] == []

    bare = advisories["10-INVENTORY.md"]
    assert bare["citation_form"] == "bare_name"
    assert bare["registered_candidates"] == ["scans/acme-run/10-INVENTORY.md"]
    assert "absent on disk" not in bare["detail"]

    partial = advisories["widgets/issues/refactoring.md"]
    assert partial["citation_form"] == "partial_path"
    assert "absent on disk" not in partial["detail"]


def test_a_shell_variable_prefixed_path_is_a_template_not_a_citation():
    """`$ENGAGEMENT_DIR/report.md` (the form prompts teach) names a path through a
    variable, so its tail is not a partial-path citation; `${VAR}/x.md` neither."""
    from app.services.state_manager.report_readiness import _note_markdown_citations

    text = "Write `$ENGAGEMENT_DIR/report.md`, then `${ENGAGEMENT_DIR}/notes/a.md`; see `notes/real.md`"
    assert _note_markdown_citations(text) == ("notes/real.md",)
