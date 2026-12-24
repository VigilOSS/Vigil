"""The packet does not tell a no-skills role to pick skills and write a handoff.

`agent start` renders a skills block into every dispatch packet. With skills
named it emits one read-and-follow order and a path line per skill; with none it
falls back to telling the specialist to self-select and to record the loaded
names in its handoff.

That fallback is wrong for the two roles the skills requirement exempts, and for
`blind-reviewer` it is wrong in the way that matters: the blind packet reviewer loads
nothing by design, makes no tool calls, and does not write the handoff -- the
operator does. A packet that tells it to self-select skills and record them
contradicts its own role prompt, which is the same defect as the one that made
`agent/skills/blind-triage/SKILL.md` name a skill the reviewer must not read.

These drive the real renderer, so the packet text stays in step with the exempt
set rather than being asserted twice.
"""
from __future__ import annotations

from assess.commands.agent import _dispatch_skill_lines


def test_the_blind_reviewer_is_not_told_to_self_select_or_record_skills() -> None:
    rendered = "\n".join(_dispatch_skill_lines(None, role="blind-reviewer"))

    assert "self-selected" not in rendered, rendered
    assert "record the loaded skill names" not in rendered, rendered
    # It still says something about skills, rather than leaving a silent gap
    # where every other role has a block.
    assert "skills:" in rendered, rendered


def test_a_specialist_that_omitted_skills_is_still_told_to_record_them() -> None:
    # The fallback is load-bearing for every role that does load context: the
    # dispatch row is the only audit of which skill a specialist actually used.
    rendered = "\n".join(_dispatch_skill_lines(None, role="code-vuln-hunter"))

    assert "self-selected" in rendered
    assert "record the loaded skill names" in rendered


def test_a_named_skill_still_renders_its_mandatory_read() -> None:
    lines = _dispatch_skill_lines("okta-investigation", role="investigator")
    assert lines[0].startswith("skills (read and follow each before beginning work")
    assert lines[1:] == ["  - okta-investigation: agent/skills/okta-investigation/SKILL.md"]


def test_an_attack_skill_line_names_the_technique_its_vuln_class_credits() -> None:
    from assess.lib import vuln_taxonomy

    defaults = vuln_taxonomy.skill_default_techniques()
    lines = _dispatch_skill_lines("deserialization-testing", role="vulnerability-analyst")
    [line] = [line for line in lines if "deserialization-testing" in line]
    for technique in defaults["deserialization-testing"]:
        assert technique in line
    assert "--technique" in line


def test_a_multi_class_skill_line_names_every_technique_it_credits() -> None:
    from assess.lib import vuln_taxonomy

    defaults = vuln_taxonomy.skill_default_techniques()
    [skill] = [name for name, techniques in sorted(defaults.items()) if len(techniques) > 1][:1]
    [line] = [line for line in _dispatch_skill_lines(skill, role="vulnerability-analyst") if skill in line]
    for technique in defaults[skill]:
        assert technique in line
