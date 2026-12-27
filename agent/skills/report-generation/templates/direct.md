---
description: "Direct/vendor submission scaffold: Bugcrowd-style structure minus platform-only fields"
skill: report-generation
category: Disclosure & Reporting Formats
---

# Direct Submission Template

Use `vigil assess export submission <slug> --platform direct` for a standalone vendor document.
For plaintext email use `agent/references/disclosure-email-format.md`.
Follow `agent/references/submission-format.md` for shared fields and layout. Direct submissions
omit VRT and have no required CWE field. Cite a CWE in prose when useful.

Render with `--draft` to locate missing fields marked `[NEEDS: ...]`. Correct them in the
finding. See `vigil assess contract export submission` for final export requirements.

## Scaffold

```
**Title:** [Bug Class] in [exact component] allows [attacker role] to [impact]

**Severity:** [CRITICAL/HIGH/MEDIUM/LOW]

**CVSS:** [complete CVSS v3.1 or v4.0 base vector] ([score])

---

### Summary
### Steps to Reproduce
### Evidence
### Attack Scenario   (optional)
### Impact
### Remediation
```

Section content and ceilings: submission-format.md "Structure", "Steps to Reproduce vs Evidence",
"Attack Scenario vs Impact", and "Section budgets".

## Direct-specific notes

- **Company-facing tone.** Some vendors receiving a direct report have never handled one, so keep
  the summary self-contained: name the product, not just the endpoint.
- **Severity uses the finding's own Critical/High/Medium/Low label**; there is no program priority
  scale to map onto.
- **PoC script:** stage it as `submissions/<slug>/poc.<ext>` and hand it to the vendor with the
  writeup (submission-format.md "PoC block"); write `details.run` / `details.pass_if` so the header
  lines survive re-render.
- **Researcher contact line** (`**Researcher:** [name] — [email]`), only when the vendor's intake does
  not already capture the researcher (a portal ticket or cover email often does). The default render
  has no field for it, so it arrives through an operator-selected `--body`; the gate does not check it.

## Worked example

`agent/references/examples/submission-direct-sql-injection-login.md`
