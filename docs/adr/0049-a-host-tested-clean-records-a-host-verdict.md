# ADR 0049 — A host tested clean records a host verdict

- Status: Accepted
- Date: 2026-12-23
- Amends: [ADR 0011](0011-web-host-verdict-completeness-and-path-guidance.md), whose list of
  records that settle a real-application host at closeout this decision replaces.

## Context

ADR 0011 requires every in-scope real-application web host to carry an outcome at the
terminal web report transition and final web report export. It named three outcomes: a
finding that records the host's positive verdict, an evidence-backed negative recorded as a
false-positive finding, or a coverage-completeness deferral.

Report readiness implemented that list loosely in one place and too narrowly in another:

- Any non-merged finding on the host cleared it, before any verification or severity
  check. An unreviewed draft `info` finding settled a host, so the obligation could be met
  without anyone deciding anything about the host, and the blocker text claimed more than
  the code checked.
- A host that was tested and yielded nothing had no record of its own. Probe runs, which
  are the evidence that a host was tested, were ignored. The agent either fabricated a
  false-positive finding for a bug nobody suspected or recorded a completeness deferral,
  which reads as an accepted gap. Most deferral reasons in recorded engagements described
  hosts that had been tested clean.
- Prompts defined a host "negative" as probe evidence (a completed run with a positive
  control), while the gate counted only findings.

The classification half of ADR 0011 (six recorded routes, or a path that looks like an API,
authentication or GraphQL surface) matches path tokens as substrings, so `/authors` matches
`/auth`. Switching to whole-segment matching was considered and rejected: it drops real
surfaces such as `/authentication`, `/oauth2`, `/apiv2` and `/signin-oidc`, narrowing
coverage for convenience.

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
   probe run and why, and nothing is written. Records are append-only and the same rules are
   applied again on every read: a verdict whose probe run was later re-recorded as blocked
   stops clearing its host, and the report blocker names it.

3. **Three records clear a real-application host at closeout.**
   - A finding on the host whose verification is final (`confirmed`, `downgraded`,
     `false_positive`) or `blocked` (ADR 0035: an attempt that cannot start without missing
     access is a recorded outcome). An unreviewed, disputed or parked finding does not clear
     its host; the blocker names its slug.
   - A `tested_clean` host verdict whose cited probe runs still back it.
   - A coverage-completeness deferral for the host or the engagement. It records that the
     host was not tested, and the blocker offers it only for that case.

   A false-positive finding remains the clean record for a specific suspected bug; the host
   verdict is the clean record for the host.

4. **Classification stays a superset and says what fired.** The route-count rule and the
   path-token lists are unchanged. The `uncovered_high_route_hosts` blocker carries
   `classified_by`: the route count and threshold, or the token (or suffix) and the first
   path it matched. Its text names the host's unverified finding slugs, any host verdict
   that no longer clears it, and the commands that clear it. The CLI coverage ledger
   (`vigil assess coverage`) applies the same clearing rule and names the same token.

## Consequences

- A host can no longer be settled by an unreviewed draft finding. Engagements that relied
  on that see the host blocked again, with the slug to verify named.
- A host tested clean is cleared by its own evidence instead of a fabricated finding or a
  deferral that misreports it as untested, so a deferral again means "not tested".
- One trivial probe run on a host can back a verdict. The backend confirms that the run
  exists, hit that host and reached the application; how thorough the testing was is the
  recording agent's stated reason, which the operator and report QC read.
- A host classified by a broad token (such as `/authors` matching `/auth`) still needs an
  outcome. The blocker shows which token and path classified it, and a short probe plus a
  host verdict settles it.

## Alternatives considered

- **Count any covering probe run on the host automatically.** Rejected: it clears hosts
  nobody looked at as a whole, and a single auto-emitted scan row would settle a broad
  application. A verdict is an explicit claim that cites its evidence.
- **Keep counting every finding.** Rejected: it is the shortcut that let the obligation be
  met without a decision.
- **Segment-match the path tokens.** Rejected: it narrows classification coverage (see
  Context).
- **Record clean hosts as deferrals with a structured flag.** Rejected: a deferral is the
  accepted-gap valve, and overloading it keeps the two meanings indistinguishable in
  readiness and in the dashboard.

## Relationship to other decisions

- Amends ADR 0011: the host-level closeout obligation and route-count classification stand;
  the list of clearing records is replaced by decision 3.
- Keeps ADR 0001's rule against gating on self-attested signal: a verdict counts only with
  probe runs the backend validates, and a verification status, not a finding's existence,
  is what clears a host.
- ADR 0035 defines the `blocked` verification status counted in decision 3.
