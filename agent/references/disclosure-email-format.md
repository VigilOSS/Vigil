---
description: "Email disclosure format for vendor security teams: structure, rules, anti-patterns"
skill: report-generation
category: Disclosure & Reporting Formats
---

# Security Disclosure Email Format

The plaintext format for an email disclosure to a project or vendor security contact
(`security@project.example`, a project security mailing list), written to
`$ENGAGEMENT_DIR/submissions/<slug>/disclosure.txt`. Use it when the operator requests an email
disclosure for a confirmed finding with end-to-end proof; a standalone writeup uses
`export submission --platform direct` instead.

## Structure

These sections, in this order. The bracketed counts are ceilings, not targets.

```
Subject: <technical summary under 80 characters — omit severity, CVE and hype>

Hi <security-team>,

<2-4 sentence summary. What the bug is, where it is, what an attacker gets.
State non-default configuration, architecture or access prerequisites up front.>


AFFECTED CODE
=============

  <file>:<line> — quote the vulnerable code or describe the operation.
  2-space indentation for code excerpts; number multiple locations.


ROOT CAUSE
==========

  <Why the bug exists, not what it does: missing check, unsigned
  arithmetic, omitted guard, incomplete fix for a prior CVE.
  1 paragraph, 3-6 sentences max.>


IMPACT
======

  <What the attacker gains, the attack vector (remote clone, local
  repo, CI pipeline), and prerequisites stated honestly. Multiple
  impact contexts (local vs CI/CD vs hosted platform) get one line each.>


REPRODUCTION
============

  <Numbered steps: the PoC command, what the victim does, what to
  observe, with exact output where it proves the finding. With a
  control test, show it first to prove the boundary exists, then the
  bypass.>


SUGGESTED FIX
=============

  <Concrete fix with code, referencing existing patterns where they
  apply ("apply the same check from file.c:123 to file.c:456").>


CVSS
====

  <Complete CVSS v3.1 or v4.0 base vector — score (SEVERITY)
  - AV:X  -- one-line justification for each factor>

AFFECTED VERSIONS
=================

  <"all versions with feature X", "since commit abc123", or
  "version 2.30+".>

PoC attached (<filename>).

Credit: <name> - <email>
```

## Rules

Apply `agent/rules/reporting.md`. Keep causal controls. Omit ruled-out variants, probe counts,
telemetry, and commentary telling the recipient how to interpret the finding.

Write one self-contained plaintext email per root cause. For related sub-issues, insert a numbered
“TWO SUB-ISSUES” (or appropriate count) section after the summary. Give each its file:line,
affected code, and root cause. Share Impact, Reproduction, and Suggested Fix across them.

Keep single-finding emails under 120 lines and multi-issue emails under 150. Use two-space code
indentation and plain text throughout. Attach the PoC as supplementary material and always end
with the credit line shown above.

## Example

- `agent/references/examples/disclosure-email-fast-import.txt` — multi-sub-issue security gate bypass
  with a control test and CI/CD attack-vector framing
