# ADR 0050 — Blind-triage currency follows the rubric version

- Status: Accepted
- Date: 2026-12-24
- Amends: [ADR 0045](0045-report-writer-deliverables-pass-independent-qc.md), whose rule that a
  verdict stays current only while every packet input matches is narrowed for the rubric input.

## Context

`vigil assess export triage-packet` embeds the blind-triage skill
(`agent/skills/blind-triage/SKILL.md`) verbatim as the packet's verdict rubric and records its
SHA-256 under `inputs.verdict_rubric`. Final submission export and its readiness check treat a
`blind_triage_verdict` of `Accept@P<n>` as current only while the exported package still
matches its packet: body, platform, platform fields, recipient guidance, attachments, program
brief and rubric.

The rubric comparison used those bytes. The skill file also carries routing text, examples,
command lines and wording that do not change what a reviewer accepts. Any edit to it, including
a typo fix or a reworded paragraph shipped in a release, made every recorded Accept stale. Each
affected finding then needed a new packet and a fresh blind reviewer although nothing a verdict
depends on had changed. Repeated re-review of unchanged submissions spends the independent
reviewer on churn and teaches operators to treat the blocker as noise.

## Decision

1. **The rubric carries a version.** The skill's frontmatter declares `rubric_version`, a
   positive integer. `export triage-packet` records it in the packet as
   `inputs.verdict_rubric.rubric_version`, beside the rubric digest, and refuses to build a
   packet when the installed rubric declares no valid version.

2. **Currency compares versions.** A blind-triage verdict on a packet that records
   `rubric_version` stays current while the installed rubric declares the same version. A
   different version raises `blind_triage_rubric_changed`; an installed rubric with no valid
   version raises `blind_triage_rubric_unreadable`. Both name the fix. Every other packet input
   is still compared by digest.

3. **Substantive rubric edits bump the version.** An edit that could change a verdict (the
   acceptance bar, a disqualifying condition, the severity rule, the verdict vocabulary or what
   the reviewer is told to read) increments `rubric_version` in the same change. Edits that
   cannot change a verdict leave it alone.

4. **Packets from before the version existed keep the byte comparison.** A packet without
   `rubric_version` is current only while the installed rubric's bytes match the recorded
   digest, applied as before only to verdicts that name their reviewer dispatch. Recorded
   Accepts are neither invalidated nor silently upgraded by this change.

## Consequences

- Wording, routing and example edits to the blind-triage skill no longer force re-review of
  submissions whose content did not change.
- Packets built before the version existed still compare the skill's bytes, so any byte edit to
  the skill, including the release that introduced `rubric_version`, makes their Accepts stale.
  Those findings need one new packet and review; the packets built after it carry the version.
- Currency now depends on the maintainer bumping the version for substantive edits. A
  substantive edit shipped without a bump leaves earlier Accepts current under a changed bar.
  Reviewers of a change to the skill check the bump the same way they check the content.
- The backend (`submission_versions.py`) and the packet builder (`export_triage_packet.py`)
  parse the version with the same rule; a packet and the gate cannot disagree about which
  version a review used.

## Alternatives considered

- **Keep the byte comparison.** Rejected: it invalidates verdicts on edits that cannot change
  them, which is the churn described above.
- **Digest only a delimited rubric section of the skill.** Rejected: it still breaks on
  formatting edits inside that section, and a substantive edit outside the markers would be
  missed silently, while a version is an explicit, reviewable statement.
- **Move the rubric to a separate file.** Rejected for now: the skill and the rubric are read
  together by the reviewer, and splitting them does not remove the need to decide which edits
  are substantive.

## Relationship to other decisions

- Amends ADR 0045: the packet-currency rule stands for every input except the rubric, which is
  compared by version under decision 2.
- ADR 0025 keeps final external communications versioned and immutable; this decision changes
  only when an existing review covers a new export, not what an export records.
