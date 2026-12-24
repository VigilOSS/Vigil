# ADR 0012 — Coverage grain is a calibration, not a principle: selective load-bearing depth for decisive units

- Status: Accepted — implemented in `depth_ledger.py` (`terminal_depth_block`),
  `transition_phase.py` (`_depth_backstop_blockers`), `check_phase_readiness.py`, and the
  header capture in `ingest_endpoints.py` and `proxy_addon.py`
- Date: 2026-07-05

## Context

ADR 0001 forbids gating on self-attested or free-text signal and keeps one terminal depth
block. How coarse that block is does not follow from the first rule. The trust question is
which signals may be load-bearing; the grain question is how much of the already-durable
signal a block reads.

The depth ledger computes a **per-class** signal for every application unit,
`signal_classes_uncovered`: the classes a unit's own gf-typed coverage items flagged that
still lack a class-specific covering probe. It is derived from exactly the state the
family-level block already trusts: a real `request_variant`, a coverage item's structured
`attack_family`, and a probe's whitelisted `result_status ∈ {tested, signal}`. It is no
more self-attested than `attack_family`; the two are tied to the same rows.

A family-only block has a single-class blind spot: one probe for a sibling class (an
`ssti` probe) marks the whole `injection` family covered while a `sqli`-typed coverage
item was never answered. An obligation that applies only at the terminal edge also has to
be visible before that edge, or it arrives as a surprise.

## Decision

**Keep ADR 0001's rule against self-attested gating and ADR 0011's rejection of per-route
obligations. Make the per-class signal load-bearing, narrowly, for decisive units only.**

1. **Two grains, one block.** The terminal depth block (`terminal_depth_block`, feeding
   `transition_phase.py`'s `_depth_backstop_blockers`) emits blockers of two grains from
   the same call, both only for units that are decisive or high-confidence
   `deep_required`:
   - `depth_unsatisfied_units` (`block_grain="family"`): the unit is depth-unsatisfied,
     undeferred and **untouched** for a `BLOCK_HIGH` family. A touched but unsatisfied
     unit is a warning, not a block.
   - `depth_uncovered_classes` (`block_grain="class"`): the unit's
     `signal_classes_uncovered`, restricted to classes in a `BLOCK_HIGH` family
     (`access-control`, `auth`, `injection`, `ssrf`, `file`), is non-empty. It fires
     **independently of `touched` and family `depth_satisfied`**, so it can block a unit
     that looks family-satisfied or merely touched, and it names the uncovered classes.

   Both are `severity="block"` on the same terminal edge, cleared by covering the class or
   family, by a `depth_deferral` naming it, or by `--force`. A force override is recorded
   as a `forced_transition_override` decision; a supplied `--reason` is retained, and an
   override without one is recorded as having none. Every other unit (not decisive, not
   high-confidence) never reaches either grain and is surfaced as a warning.
2. **The existing guards hold for both grains.** "Covered" requires a whitelisted
   `result_status` (`tested`/`signal`) or an evidence-bearing coverage item;
   `status="completed"` alone never counts. `BLOCK_WARN` families (`disclosure`,
   `client-side`, `business-logic`, `protocol`) never enter the hard set alone.
   `depth_deferral` (with reason) and `--force` are the escape valves.
3. **No per-route obligations.** Route count may classify a host as a real application for
   the separate host-verdict closeout (ADR 0011), but it never creates one coverage
   obligation per route. This decision operates per class, on signal already proven
   durable, at the narrowest useful scope.
4. **Headers: captured, still no per-name coverage items.** `header_schema` is populated
   on the endpoint-ingest and proxy paths from the headers those paths already hold, so the
   ledger's CORS (`client-side`) and proxy (`protocol`) presence triggers fire across the
   full ingest breadth. Both families are `BLOCK_WARN`, so this widens advisory
   completeness, not the hard block. No per-header-name coverage item is emitted and the
   coverage-item natural key is unchanged; per-name header evidence stays on
   `assessment_probe_runs.input_slot`, the advisory grid, like every other input
   (`docs/data-flow.md` §7).
5. **Legibility.** `check-phase-readiness --phase report` previews the would-block set and
   the depth ledger, and `signal_classes_uncovered` renders in the default text, not only
   in `--json`. The posture is a *deferred-terminal* obligation, continuously visible from
   phase 4 on, not an advisory that silently turns terminal at the exit.
6. **Exact enforcement boundary.** The depth backstop is web-only and is enforced by
   `vigil assess transition-phase report` and `vigil assess transition-phase complete`; a
   forward jump that crosses those terminal phases runs the same preconditions. An ongoing
   engagement may preview the obligations without being stopped until it requests terminal
   progression. The depth backstop is not consulted by HTML report export or by
   per-finding submission export. Those surfaces keep their own readiness and proof
   contracts, including ADR 0011's host-verdict requirement for final web report export.
   Code engagements use a separate code-readiness/completion gate, and unresolved durable
   code debt cannot be forced through `transition-phase --track code complete`.

Widening the *scope* of an already-trusted signal is a calibration; trusting a *new,
softer* signal would break the principle ADR 0001 defends, and this decision does not do
that. The shape is the same one ADR 0010 uses for attribution: narrow a hard consequence to
where the signal is durable and the stakes are highest, and leave the rest of the harness
advisory.

## Coverage state is operator-injectable; hypotheses are not

ADR 0009 draws a line between what the operator may put in a specialist dispatch and what
it must not: coverage and continuity context (what is covered, what is untouched) is a kept
operator injection; the security hypothesis (which weakness, which payload) is not, because
it anchors the specialist and suppresses hypothesis diversity.

Per-input and per-identity **coverage state** (which class is uncovered, on which unit, for
which identity) is always operator-injectable; it is the same kind of continuity fact at a
finer grain. Per-input **hypotheses** (which payload or technique to try against that
input) stay the specialist's to originate. The class grain is built entirely from coverage
state: it tells the operator, and at the terminal edge the transition gate, *what* is still
uncovered, never *how* to cover it.

## Consequences

- A decisive unit that only got a shallow, sibling-class probe does not read as
  family-satisfied or "touched, so it's fine": it blocks under `depth_uncovered_classes`,
  with the uncovered classes named and the deferral stated.
- Non-decisive units keep the coarse family-level harness ADR 0001 designed for the
  general case.
- Headers reach the ledger on the two highest-volume ingest paths without reopening the
  coverage-item grain (`docs/data-flow.md` §7 still holds for the write layer).
- The harness is legible end to end: no operator-facing doc needs to say "it doesn't block
  you" about a signal that, for some units, does.

## Alternatives considered

1. **Make every family a class-level hard block.** Rejected: it reintroduces the gameable,
   always-red-backlog failure mode ADR 0001 rejected, at finer grain and for every unit
   instead of the highest-stakes ones.
2. **Describe the terminal block as advisory and leave the grain alone.** Rejected: a
   wording change leaves the discontinuity intact for decisive units (advisory and visible
   in phase, load-bearing and invisible at the terminal edge). The fix is the class grain
   plus the preview, together.
3. **Make headers first-class per name (coverage items keyed on `slot:name`).** Rejected:
   out of scope per the coarse-coverage-item invariant (`docs/data-flow.md` §7); reversing
   that is a separate, sign-off-gated decision.

## Relationship to other items

- **ADR 0001**: keeps its rule against self-attested gating; sets the grain of its one
  terminal depth block — coarse by default, class-level for decisive units on `BLOCK_HIGH`
  classes.
- **ADR 0011**: route count can classify a real-application host, but coverage depth
  operates per class on durable signal rather than requiring every route to be tested.
- **ADR 0009**: coverage state, including per-class and per-identity state, is
  operator-injectable; hypotheses are not.
- See `docs/data-flow.md` §4–§8 for the current data-flow picture.
