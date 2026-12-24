# ADR 0009 — Operator orchestrates, specialists originate hypotheses

- Status: Accepted
- Date: 2026-06-29

## Context

A recurring degradation across engagements: the **operator** tells dispatched
**specialists** exactly which vulnerabilities, checks or payloads to run, instead of operating the
engagement (phases, rules, dispatch pass-off and follow-up, continuity, recording) and letting
specialists hunt. Two harms follow:

1. **Depth is capped at the operator's imagination.** The specialist tests what it was told, so the
   sibling, variant and adjacent-class bugs the on-surface expert would have found are never generated.
2. **Specialists become checklist-followers.** A role framed as "validate this named candidate" stops
   originating hypotheses.

This is a prompt-contract problem, not a missing capability.

### Research basis

- **Orchestrator/worker division of labor** (Anthropic multi-agent research system; orchestration
  literature): the lead owns decomposition, boundaries, outcome, and output shape; the worker owns the
  exploration trajectory. Pushing method detail up to the orchestrator defeats the context-window
  division that is the point of delegation.
- **Anchoring bias in LLMs** (arXiv 2412.06593, 2511.05766): an authoritative in-prompt "expert" cue
  narrows the model's reasoning and *suppresses* hypothesis diversity, and the effect is **not**
  correctable by also telling the model to think for itself. The operator is the most authoritative
  voice in a specialist's context, so an operator-named vuln is a hard anchor — the fix must *remove*
  the anchor, not add a "but also explore" caveat.
- **Under-specification → duplication** (Anthropic): vague dispatches cause workers to redo each
  other's work. The cure is more *boundary and coverage context*, not more *method prescription*. This
  is why the operator's cross-dispatch coverage view is kept and protected.
- **Persona/objective framing** (role-prompting and prompt-design literature): autonomous expert
  behavior comes from priming an expert identity, goal and constraints while withholding the solution.

## Decision

The operator supplies **what / where / rules / what's covered**; the specialist supplies
**how / which weakness**.

- **The dispatch objective is open.** An operator dispatch names the surface and the outcome wanted
  ("hunt this API surface for access-control weaknesses; prove any attacker outcome you find"), never a
  pre-named bug or payload. Methodological restraints (no enumeration, app-handed data only, a technique
  cage) are not dispatch constraints; only hard ROE binds a dispatch (ADR 0034).
- **Coverage travels as continuity, not as an order.** The dispatch carries which surfaces, classes and
  identities already have a verdict, stated as coverage rather than a payload order.
- **Specialists originate.** Specialist roles are framed as the primary hunter on their surface: a class
  named in a dispatch is one starting lead, not the boundary of the work. The shared mindset rule says
  the same to every specialist that loads it.
- **The code track follows the same line.** A code dispatch carries the file batch, its product surface
  and entry chains, the hard ROE and an open objective; the backend's `applicable_vuln_classes` floor
  carries coverage, CWE pattern references are offered as a directory to load from rather than a
  pre-selected list, and guidance hypotheses come only after the unconstrained broad pass.

### Where it lives

- `agent/operator-core.md` — the Core Loop's dispatch constraints (hard ROE only, an open objective),
  the dispatch packet's "Open objective" and "Coverage and prior work" items, and the Specialist
  Dispatch Contract.
- `agent/operator-core-code.md` — the code track's open-objective rule and the
  `applicable_vuln_classes` coverage floor.
- `agent/rules/adversarial-mindset.md` — the specialist ownership preamble.
- `agent/agents/*.md` — role openings, such as `vulnerability-analyst`'s "Discovery assignments".
- `agent/phases/phase-4-consume-test.md` — the open-objective `exploit-developer` fan-out.

## Guardrails (what the operator still injects)

These operator injections are context and continuity, not security analysis, and the specialist cannot
reconstruct them:

1. **Cross-dispatch coverage** — what surfaces, classes and identities already have a recorded verdict
   and what is untouched (the anti-duplication boundary), stated as coverage, not a payload order.
2. **Cross-surface and cross-lane chain seams** — "lane A found an auth bypass, lane B an IDOR on a
   sibling host — look at the chain". Synthesis only the operator sees; the operator's highest-value
   direction.
3. **Engagement rules, ROE, rate budget, scope, auth state, OOB availability, cleanup.**
4. **Phase gates, hand-off pass-forward, dispatch mode, skill selection, model and reasoning** — the
   engagement-running machinery the operator owns.
5. **A genuinely actionable lead already in hand** (for example, recon surfaced default credentials) —
   handing over a finding in hand is not pre-deciding the hypothesis space.

## Consequences

- Specialist depth is not bounded by the operator's hypothesis; siblings, variants and adjacent classes
  are generated on the surface where the relevant assumptions are visible.
- The operator's identity centers on orchestration and continuity.
- The contract lives in prompt sources; generated wrappers are re-rendered after edits and the render
  check is the mechanical coupling. No automated test pins the wording.

## Alternatives considered

- **Add "think for yourself" to specialists without changing the operator contract.** Rejected: the
  anchoring research shows an explicit "ignore the anchor" instruction does not undo the anchor; the
  operator-named bug would still dominate.
- **Remove operator direction entirely.** Rejected: under-specification causes worker duplication; the
  operator's coverage, chain and rules context is irreplaceable and is retained.
- **Keep the open objective only for `exploit-developer`.** Rejected: every hunting role needs it, or the
  others become validators of the operator's guesses.
