# ADR 0049 — A host tested clean records a host verdict

- Status: Accepted — implemented in `state_manager/host_verdicts.py`, `POST /host-verdicts`
  and `vigil assess host-verdict`
- Date: 2026-12-23

## Context

ADR 0011 requires every in-scope real-application web host to carry an outcome at the
terminal web report transition and final web report export. A host that was tested and
yielded nothing has no finding to verify. Without a record of its own, the agent either
fabricates a false-positive finding for a bug nobody suspected or records a
coverage-completeness deferral, which reads as an accepted gap. Probe runs are the
evidence that a host was tested, so the clean record should cite them.

## Decision

1. **A tested-clean host verdict is a durable record.** `assessment_host_verdicts` stores a
   `tested_clean` verdict for one host, the probe run ids it cites (at least one), a reason,
   the recording agent and timestamps. `vigil assess host-verdict record --host <host>
   --probe-run-id <id> [--probe-run-id <id> ...] --reason <text> --agent-id <id>` writes it
   (`POST /host-verdicts`); `vigil assess host-verdict list [--host <host>] [--json]` reads
   it.

2. **The backend validates the cited evidence.** Every probe run must exist in the
   engagement, target exactly that host (its stored `target_host`, or the host of the
   request variant or service it is anchored to; a subdomain is a different host), and have
   reached the application. A probe with `result_status` `blocked` or `error`, a probe whose
   command run did not complete successfully, and a probe whose command run a
   `waf_challenge` egress decision names are refused. The refusal names each offending
   probe run and why, and nothing is written.

3. **The same rules apply on every read.** Records are append-only, and readiness checks
   the cited probe runs again: a verdict whose probe run was later re-recorded as blocked
   stops clearing its host, and the report blocker names it.

## Consequences

- A host tested clean is cleared by its own evidence (ADR 0011 lists it among the records
  that clear a host).
- One trivial probe run on a host can back a verdict. The backend confirms that the run
  exists, hit that host and reached the application; how thorough the testing was is the
  recording agent's stated reason, which the operator and report QC read.

## Alternatives considered

- **Count any covering probe run on the host automatically.** Rejected: it clears hosts
  nobody looked at as a whole, and a single auto-emitted scan row would settle a broad
  application. A verdict is an explicit claim that cites its evidence.
- **Record clean hosts as deferrals with a structured flag.** Rejected: a deferral is the
  accepted-gap valve, and overloading it keeps the two meanings indistinguishable.

## Relationship to other decisions

- ADR 0011 owns the closeout obligation, the real-application classification and the full
  list of records that clear a host.
- Keeps ADR 0001's rule against gating on self-attested signal: a verdict counts only with
  probe runs the backend validates.
