# ADR 0050 — Blind-triage currency follows the rubric version

- Status: Accepted
- Date: 2026-12-24
- Relates to: [ADR 0045](0045-report-writer-deliverables-pass-independent-qc.md)

## Context

`vigil assess export triage-packet` embeds the blind-triage skill
(`agent/skills/blind-triage/SKILL.md`) verbatim as the packet's verdict rubric and records its
SHA-256 under `inputs.verdict_rubric`. Final submission export and its readiness check treat a
`blind_triage_verdict` of `Accept@P<n>` as current only while the exported package still
matches its packet: body, platform, platform fields, recipient guidance, attachments, program
brief and rubric.

The skill file also carries routing text, examples, command lines and wording that do not change
what a reviewer accepts. Compared by bytes, any edit to it, including a typo fix or a reworded
paragraph shipped in a release, would make every recorded Accept stale, and each affected finding
would need a new packet and a fresh blind reviewer although nothing a verdict depends on changed.
Repeated re-review of unchanged submissions spends the independent reviewer on churn and teaches
operators to treat the blocker as noise.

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

4. **A packet without a version keeps the byte comparison.** A packet that records no
   `rubric_version` is current only while the installed rubric's bytes match the recorded
   digest, and that comparison applies only to verdicts that name their reviewer dispatch. A
   recorded Accept is neither invalidated nor silently upgraded to a version it was not reviewed
   under.

## Consequences

- Wording, routing and example edits to the blind-triage skill do not force re-review of
  submissions whose content did not change.
- A packet without a version compares the skill's bytes, so any byte edit to the skill makes an
  Accept that names its reviewer dispatch stale; one new packet and review carry the version
  from then on.
- Currency depends on the maintainer bumping the version for substantive edits. A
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

- ADR 0045 binds blind triage and submission QC to a packet; every packet input except the
  rubric is compared by digest, and submission QC does not compare the rubric at all.
- ADR 0025 keeps final external communications versioned and immutable; this decision changes
  only when an existing review covers a new export, not what an export records.
