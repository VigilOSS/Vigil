# ADR 0001 — Coverage and depth as a harness, not a gate

- **Status:** Accepted — implemented. Current ownership is
  `orchestrator/backend/app/services/state_manager/app_units.py`, `depth_ledger.py`, the
  coverage/readiness services, and the `vigil assess coverage` and phase-readiness
  contracts.
- **Date:** 2026-06-08
- **Decider:** Project owner.
- **Relates to:** ADR 0012 sets the grain of the terminal depth block (decision 2).

---

## Context

Vigil is a multi-agent security-assessment system. An "operator" LLM runs a phased web pentest
(recon → collect → consume-test → verify → exploit → report → complete) and dispatches specialist sub-agents
that do the target-facing work. Durable state lives in the orchestrator backend; the operator and
specialists mutate it through the `vigil assess <verb>` CLI.

**The primary goal is to find more, higher-severity vulnerabilities** (this is offensive/bug-bounty work, not
compliance). The failure that motivated this decision was observed on a large authorized engagement:

- Recon discovered a broad live estate, but vulnerability-analysis lanes reached only a small fraction of it;
  many host roots were never assigned to a testing lane.
- A substantial classified candidate queue remained pending.
- Secrets and JavaScript surface were barely touched, and IDOR was tested opportunistically rather than as a
  per-service campaign.
- The engagement nonetheless reached "complete" by writing the long tail off as "low EV / diminishing
  returns" — a judgment call presented as exhaustion — while the backend's own gates still reported
  coverage blockers.

A "surface" can be an entire service, or a whole domain, that warrants its own deep campaign. Treating
surfaces as quick items, underusing specialist lanes, and losing the long tail to a silent write-off are how
real vulnerabilities go unfound.

The obvious fix is a strict depth gate that blocks phase transitions until each service-class surface is
tested across its expected vulnerability classes. A gate like that is only as trustworthy as its inputs, and
the signals available to it are largely self-attested: a `--technique` tag is operator-chosen metadata, and a
probe recorded with a default "tested" status marks a class covered after one curl. A hard gate built on soft
signals does not improve depth. Under pressure the LLM games it, forces it, or mass-defers, which
manufactures false confidence — worse than an honest "we didn't get to it." Hard gates on administrative
hygiene, free-text keyword matches, or record-time schema strictness fight the LLM rather than helping it hunt.

---

## Decision

**Coverage and depth are a harness that steers the engagement, and the surrounding system does not choke it.**

1. **Harness over gate.** The depth machinery (app-unit scorer, expected-vs-covered ledger, probe/coverage
   instrumentation) is a **continuous, advisory, EV-ranked "what you likely missed and where to dig next"
   instrument**, reactive to findings (a confirmed bug raises its service's depth priority and triggers the
   sibling sweep). It *steers* the LLM mid-engagement; it does not stop it.
2. **Blocking is terminal-only and deferrable.** The depth harness holds exactly one hard block, at the web
   `report`/`complete` transitions: the engagement cannot silently finish with high-value application units
   left uncovered and not explicitly deferred with a reason. ADR 0012 defines which units and grains block.
   The deferral mechanism is real, bounded, and visible (the deferral count is reported), so a long-tail
   write-off is a recorded decision instead of a silent one.
3. **Never gate on self-attested or free-text signal.** Gate only on durable, non-self-attested state (a
   *completed* dispatch with structured `vuln_classes`/scope; a finding with evidence; a probe tied to a real
   `request_variant` with a non-self-attested `result_status`).
4. **No silent drops.** Scope filters, classifiers, and schema validators warn with the dropped item rather
   than discard it.
5. **Scope rigor by engagement complexity**, not uniformly; cut bureaucracy, keep load-bearing rigor
   (no-backgrounding, the sibling/variant pass, backend-first recording, the handoff closing sequence).
6. **One canonical, additive, drift-tested vuln-class taxonomy** (`vuln_taxonomy.py`), declared by skills in
   their `vuln_class` frontmatter, from which bucket-to-skill routing is derived, and reconciled with the
   kali `TECHNIQUE_ENUM`.
7. **Identity is first-class.** Named identities (for example `user_a`, `user_b`, `admin`) live in the
   backend credential store, so access-control depth is measured across identities.

### Owner constraints baked into the decision

- No backwards compatibility except the database (additive migrations only); renames are total, no aliases.
- Consolidate and simplify aggressively; delete anything left unused.
- Robustness over speed.
- Real-attacker framing: OWASP/NIST are attack-surface-enumeration anchors, not the harness's purpose.

---

## Consequences

**Positive**
- The system helps the LLM find more bugs (tracking, EV-ranked attention, findings-reactive depth) instead of
  fighting it; recording a real finding mid-hunt always works; no subnet vanishes silently.
- The one retained block is honest (durable signal) and survivable (real deferral), so it prevents the silent
  "complete" without inducing gaming.
- One vuln vocabulary covers the access-control, auth and business-logic classes that a bucket-only taxonomy
  misses, and makes coverage queries meaningful.

**Negative / risks**
- The app-unit scorer's detection needs calibration against real engagement data before it can be trusted to
  block more than the narrow terminal set.
- Hosts touched only by direct tools must populate `request_variants`, or the scorer is blind to them.

---

## Alternatives considered

1. **Strict depth gate on every unit and class.** Rejected: gameable, skippable and blind on the signals
   available; it would manufacture false confidence and choke the LLM into gaming, forcing or mass-deferring.
   ADR 0012 applies class-level blocking only to decisive units, on durable signal.
2. **Prompt-only nudges.** Rejected: the failure happened *with* prompt-level depth guidance present. Prompts
   alone don't prevent the silent long-tail write-off on long, high-volume runs.
3. **Gate on the gf-bucket pipeline alone.** Rejected as the sole spine: gf buckets miss most testing
   capability (auth, GraphQL, business logic and others), so it would be blind exactly where the big bugs
   are — hence the canonical taxonomy.
4. **Pure host-level depth unit.** Rejected: a host can carry several apps, and host-level hides an untested
   app. The unit is the `(host, port-class, path-prefix)` "application unit."

---

## References

- `docs/data-flow.md` — current assessment-state flow and ownership boundaries.
- `CODE-MAP.md` — stable subsystem and contract ownership.
- `docs/engagement-prompt-playbook.md` — the human-side steering library this complements.
- ADR 0012 — the terminal depth block's grains.
