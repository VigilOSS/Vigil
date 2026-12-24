"""`vigil assess list-skills` / `list-references`: routing text is never cut silently.

Skill descriptions are the routing layer an agent picks a skill by, and the table
caps the DESCRIPTION column. These tests drive the real parsers and assert that a
filtered read matches and prints the full text, and that a capped table says how
many descriptions it cut and how to read them whole.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from assess.commands import list_references, list_skills

_LONG_TAIL = "NOT for deciding whether a browser is needed at all"
_LONG_DESCRIPTION = (
    "Use when a dispatch drives a real browser against an Acme login page; "
    + _LONG_TAIL
)


def _write_skill(root: Path, name: str, description: str, vuln_class: str = "") -> None:
    skill = root / "skills" / name
    skill.mkdir(parents=True)
    lines = ["---", f"name: {name}", f"description: {description}"]
    if vuln_class:
        lines.append(f"vuln_class: {vuln_class}")
    lines += ["---", "", f"# {name}", ""]
    (skill / "SKILL.md").write_text("\n".join(lines), encoding="utf-8")


@pytest.fixture
def skills_dir(tmp_path: Path) -> Path:
    _write_skill(tmp_path, "browser-automation", _LONG_DESCRIPTION)
    _write_skill(tmp_path, "idor-testing", "Use when objects are addressed by id.", "idor, bola")
    _write_skill(tmp_path, "sqli-testing", "Use when input reaches a query.", "sqli")
    return tmp_path / "skills"


def _run(module, argv: list[str], capsys) -> str:
    parser = argparse.ArgumentParser()
    module.register(parser.add_subparsers(dest="command"))
    module.run(parser.parse_args(argv))
    return capsys.readouterr().out


def test_grep_matches_text_past_the_table_cap_and_prints_it_whole(skills_dir, capsys):
    out = _run(list_skills, ["list-skills", "--skills-dir", str(skills_dir), "--grep", "whether a BROWSER"], capsys)

    assert "browser-automation" in out
    assert _LONG_DESCRIPTION in out
    assert "idor-testing" not in out


def test_grep_matches_vuln_class(skills_dir, capsys):
    out = _run(list_skills, ["list-skills", "--skills-dir", str(skills_dir), "--grep", "bola"], capsys)

    assert "idor-testing" in out
    assert "sqli-testing" not in out


def test_grep_filters_json_rows(skills_dir, capsys):
    out = _run(list_skills, ["list-skills", "--skills-dir", str(skills_dir), "--grep", "sqli", "--json"], capsys)

    assert [row["name"] for row in json.loads(out)] == ["sqli-testing"]


def test_grep_with_no_match_says_so(skills_dir, capsys):
    out = _run(list_skills, ["list-skills", "--skills-dir", str(skills_dir), "--grep", "acme-nothing"], capsys)

    assert "no skills match" in out
    assert "acme-nothing" in out


def test_capped_table_counts_cut_descriptions_and_names_full_reads(skills_dir, capsys):
    out = _run(list_skills, ["list-skills", "--skills-dir", str(skills_dir)], capsys)

    assert _LONG_TAIL not in out
    footer = out.strip().splitlines()[-1]
    assert "1 of 3 descriptions" in footer
    assert "--json" in footer and "--grep" in footer


def test_uncut_table_prints_no_footer(tmp_path, capsys):
    _write_skill(tmp_path, "sqli-testing", "Use when input reaches a query.", "sqli")

    out = _run(list_skills, ["list-skills", "--skills-dir", str(tmp_path / "skills")], capsys)

    assert "--grep" not in out


def _write_reference(root: Path, rel: str, description: str) -> None:
    path = root / "references" / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"---\ndescription: {description}\n---\n\n# ref\n", encoding="utf-8")


def test_list_references_counts_cut_descriptions_and_grep_prints_them_whole(tmp_path, capsys):
    _write_reference(tmp_path, "tools/acme-tool.md", _LONG_DESCRIPTION)
    _write_reference(tmp_path, "tools/short.md", "Short cheatsheet.")
    refs = str(tmp_path / "references")

    table = _run(list_references, ["list-references", "--refs-dir", refs], capsys)
    assert _LONG_TAIL not in table
    assert "1 of 2 descriptions" in table.strip().splitlines()[-1]

    filtered = _run(list_references, ["list-references", "--refs-dir", refs, "--grep", "browser is needed"], capsys)
    assert _LONG_DESCRIPTION in filtered
    assert "short" not in filtered.split("PATH", 1)[1]
