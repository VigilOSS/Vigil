---
name: phase-qc
description: Low-context per-PHASE completeness critic the operator runs at each phase / wind-down boundary (before declaring a surface done, lifting an account deferral, or generating a report). Reasons AGAINST the coverage ledger + the lanes' handoffs + the findings list (it does NOT recompute coverage) and emits a STRUCTURED, ADVISORY miss-list — the coverage / depth / grading / chain / waf-blind judgment misses a binary gate cannot catch. Extends blind-triage from per-finding to per-phase.
origin: Vigil
---

# Phase QC — per-phase completeness critic (advisory miss-list)

## When to Activate

Run this at every **phase / wind-down boundary**, before you treat the phase's
work as done:

- before declaring a **surface or target's fan-out done** (the Phase-4
  closed-surface re-audit moment),
- before **lifting an account / coverage deferral** (un-deferring an objective,
  or leaning on a `deferred` / `not_applicable` resolution as if it were closed),
- before **generating a report** (the Definition-of-Done wind-down).

It does for a whole phase's coverage, grading and chains what `agent/skills/blind-triage/SKILL.md`
does for one submission: blind-triage runs on each Medium-or-above finding, and phase-qc runs once
at the boundary.

## What it is — and what it deliberately is NOT

- **Advisory, never blocking.** The operator acts on the miss-list. The blocking gates stay
  `check-phase-readiness` / `transition-phase` and blind-triage's recorded verdict.
- **Reasons against the ledger; never recomputes it.** `vigil assess coverage` is the measured
  baseline (route counts, `real_app?`, the host's verdict, coverage state,
  `needs_browser_reprobe`). When phase-qc and the ledger disagree on a raw count, the ledger wins,
  and the fix is to re-probe so the ledger moves.
- **Catches judgment, not checkboxes.** Leave "does a verdict row exist?" or "is the
  variant-rotation dispatch present?" to the gate. phase-qc catches what binary passes can't see:
  only the obvious endpoints were hit; a P4 that is a P2 if true; a finding filed as account-gated
  where the gate self-mints accounts; a clean verdict that came off a WAF challenge page.

## Inputs (low-context — bounded projections, never transcripts)

phase-qc is cheap by design. Feed it ONLY these three compact projections — not the
phase's full dispatch transcripts:

1. **The coverage ledger (the baseline):** `vigil assess coverage --json` — per
   in-scope host: `route_count`, `real_app?`, `dedicated_lane?`, the host's verdict,
   coverage-state, and the `needs_browser_reprobe` flag. A `discovery_incomplete` host has no route
   recorded as live or dead: unmeasured, not dead, so a miss when it is a named or high-value asset. A real-application host is cleared by a
   finding on it verified `confirmed`, `downgraded`, `false_positive` or `blocked`; by a
   tested-clean verdict (`vigil assess host-verdict record --host <host> --probe-run-id <id> …
   --reason … --agent-id …`, citing the probe runs); or, for a host not tested, by a
   `coverage_deferral`. An unverified finding does not clear it.
2. **The lanes' handoffs:** enumerate the phase's dispatches with `vigil assess agent
   list` (filter by phase / role), then `vigil assess agent render-handoff <agent-id>`
   for each — the bounded blob (summary, coverage gaps, next steps), NOT the transcript.
3. **The findings list:** `vigil assess fetch findings --paginate` (every finding) or a filtered
   `vigil assess finding list` (every match)
   — slug, severity, status, `canonical_location`, and the `details` story (evidence /
   impact / cvss_vector).

## Recon/Collect Stage-Completion Audit

For `recon` and `collect`, run the stage-completion audit before the
judgment-question pass. Those are the phases with an expected-stage checklist;
other phases have no `stage_audit` block, so absence of that block is not a
clean stage verdict. Apply the judgment questions below at every phase boundary.

```bash
vigil assess check-phase-readiness --phase recon --by-host  # use collect at that boundary
```

A stage flagged `timed_out`, `partial` or never run is a coverage gap, not a verdict: a
`timed_out` nuclei sweep over 500 hosts says nothing about the hosts it never reached. Re-run a
stage that is still worth running (raise `--timeout` or scope the list down). For one skipped on
purpose, record the `coverage_deferral` the output prints: `engagement_wide: true` with
`deferred_stages` for a pipeline stage, or `host` with `deferred_objectives` for one host's
objective. The audit then reports the stage as deferred. Done when every flagged stage has a clean
run or a deferral on record. The transitions out of recon and collect print these gaps as their
`open_stage_gaps` advisory, and the transitions out of recon, collect and consume-test print the
per-scope-entry gaps as `scope_stage_gaps`.

In `recon` and `collect`, a stage silently absent from the ledger is a gap the
five judgment questions cannot see. The stage audit catches that pipeline gap;
it does not generalize to phases without an expected-stage checklist.

## Procedure

For each in-scope host/surface (from the ledger) and each finding (from the list),
ask the five judgment questions below and emit a miss row whenever the answer
reveals a gap. Then hand the miss-list back to the operator. After the operator acts,
re-check the rows that were open: the boundary is clean when each miss is fixed, its
re-dispatch has resolved it, or it is a recorded deferral with a reason. The transition
edge's `phase_exit_review` advisory says whether the review owes a separate read-only
dispatch or an inline pass.

Before a report, also read the working notes (`notes/*.md` and the engagement-root notes the team
wrote) and each lane's handoff summary for a finding nobody recorded. A candidate that exists only
as prose has no ledger row, so no gate sees it; emit it as a `coverage` miss whose redispatch is
`vigil assess finding record` (or a verifier lane when it still needs proof).

### The miss-list schema (one row per miss)

| field | meaning |
|---|---|
| `host_or_surface` | the host, surface, or finding slug the miss is about |
| `expected` | what a thorough phase should have produced here |
| `observed` | what the ledger / handoff / finding actually shows |
| `miss_kind` | one of `coverage` / `depth` / `grading` / `chain` / `waf-blind` |
| `suggested_redispatch` | the concrete next dispatch — role + skill + objective (or "re-grade via FP/severity gate", "record deferral with reason") |

Emit it as a markdown table or as a JSON array of those objects. Keep `expected`
/ `observed` to one line each — this is a critic's punch-list, not a report.

### The five miss kinds (the judgment each catches)

- **`coverage`** — a host/surface the phase left without a *sound* verdict, beyond
  what the ledger's binary state already makes obvious. The ledger already flags
  `uncovered` real-app hosts; phase-qc adds the layer the count cannot see: a host
  the ledger calls `covered` on one verdict but whose **distinct surfaces** (a second
  app on another path, an API root, an admin panel) never got a lane; or a surface
  resolved `deferred` / `not_applicable` **on a timer** rather than because it was
  genuinely dead (the dead-vs-unfinished judgment). *Signal:* ledger row + dispatch
  list + the surface's resolution reason. (NOT "is `route_count` ≥ threshold" — that
  is the gate's job.)
- **`depth`** — *only the obvious endpoints were hit.* The host has a verdict, but
  the lane that produced it ran one shallow pass — a single vuln-class, the homepage
  and a couple of obvious routes — then closed. Premature closure on an app-like
  surface. *Signal:* the handoff's own coverage-gaps / next-steps naming untested
  variants or surfaces; a thin probe footprint against a high `route_count`; a
  `covered` host whose lane touched far fewer routes than the ledger counts.
  Two concrete depth misses belong here rather than becoming new taxonomy:
  a route marked covered after probing only the wrong HTTP method (for example,
  GET against a state-changing POST/PUT handler), and an ambient cookie/session-authenticated
  browser action closed without testing the applicable CSRF defense (token or
  Origin/Referer enforcement). Bearer-header APIs do not inherit this obligation.
  *Redispatch:* re-open with a real campaign — the matching vuln-class skill at
  `item-iterating` / `hypothesis-driven` depth, not another quick tick.
- **`grading`** — *this P4 is, impact-if-true, a P2* and *account-gated but the gate
  self-mints.* A finding's recorded severity rests on a preconditions/impact judgment
  that is wrong: a low rating that assumes an auth gate which actually **self-mints**
  (anyone can self-register → the precondition is free → effectively unauthenticated →
  higher band); an "impact-if-true" never proven up to the claimed band; an inflated
  `S:C` / `I:H` with no real object crossing the boundary. *Signal:* the finding's
  severity vs. its proven evidence, run through the C1–C7 FP & severity gate.
  *Redispatch:* re-grade via `agent/references/finding-fp-and-severity-gate.md`, or a
  `vulnerability-analyst` review-mode pass to prove or kill the impact-if-true.
- **`chain`** — A→B primitives left **unsynthesized** across the phase's lanes. Two
  findings/handoffs that compose into something bigger (info-leak + open-redirect,
  SSRF + token-leak, IDOR + impersonation, auth-bypass + IDOR) but no lane connected
  them. *Signal:* read the lanes' handoffs *together* and look across them — the
  single-lane view structurally cannot see this. *Redispatch:* an `exploit-developer`
  chain-construction pass over the pair (the Exploit→Report mandatory pass / the
  system-level synthesis step).
- **`waf-blind`** — *a verdict came from a WAF challenge page.* A verdict — positive
  **or** "clean / no findings", a tested-clean host verdict included — that rests on an edge / challenge / CDN / soft-error
  page instead of the real origin response. The ledger's `needs_browser_reprobe` flag
  is the binary signal; phase-qc also catches the case the flag misses: a non-browser
  "no findings" lane verdict on a WAF host the WAF may have been lying to. *Signal:*
  ledger `needs_browser_reprobe` + WAF tier + the lane's probe method. *Redispatch:*
  re-probe via `agent/skills/browser-semantic-analysis/SKILL.md` and re-judge against
  the real response.

## Disposition

Each miss is one of: **re-dispatched** (the operator fires the `suggested_redispatch`),
**fixed in place** (a re-grade / a recorded `false_positive` / a corrected `details`
story), or **deferred with a stated reason** — record the deferral so it is audited,
not invisible: a deferred host objective as `coverage_deferral`, a depth gap as `depth_deferral`
(payload shapes: Recon/Collect Stage-Completion Audit above and `vigil assess contract agent decision`).
A miss that is silently dropped is the failure mode this skill exists to prevent.

## Cross-references

- `agent/phases/phase-4-consume-test.md` "Dead vs unfinished" and "Depth Doctrine — Per-Domain VA
  Fan-Out": where `coverage` and `depth` misses come from.
- Operator core "Mandatory Phase-Exit Passes" and Phase-4 "System-level synthesis": where `chain`
  misses come from.
