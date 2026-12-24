# ADR 0011 — Web host-verdict completeness and path guidance

- Status: Accepted — implemented in report readiness (`uncovered_high_route_hosts`,
  `coverage.web_uncovered_high_route_hosts`) and the CLI coverage ledger
- Date: 2026-06-30

## Context

A route inventory is useful evidence that a host is an application, but the number of
recorded routes is not a trustworthy measure of how many tests were required or
completed. Treating every route as an independent coverage obligation would reward
mechanical bookkeeping instead of deep investigation. The durable question at
closeout is narrower: did the engagement reach a reasoned outcome for every
in-scope host that has enough application signal to matter?

That outcome has to be a decision someone made about the host. The mere existence of a
finding on the host is not one: an unreviewed draft `info` finding records no decision.
A host that was tested and yielded nothing needs a record of its own, distinct from an
accepted gap.

`scope.json.off_limits_paths` is also useful to the human operator as authored ROE
context. It is not a sound execution boundary: deriving admission decisions from
argv or intercepted paths produces incomplete, surprising enforcement and can hide
the traffic and evidence the operator needs to understand.

## Decision

### Route count classifies a real application; it does not create per-route work

A web host is classified as a real application when it has at least six distinct
recorded routes, or when any recorded route exposes an API, authentication, or
GraphQL surface. The path tokens are matched as substrings, so the classification is a
deliberate superset (`/authors` matches `/auth`): whole-segment matching would drop real
surfaces such as `/authentication`, `/oauth2`, `/api.json` and `/signin-oidc`. The route
count is only this classification signal. It does not require every route to be tested,
assign one work item per route, or prove that a host is covered.

### Every in-scope real-application host carries a recorded outcome at closeout

While work is in progress, the classification and missing-host-verdict state are
dashboard and readiness context. At the terminal web report transition and final
web report export, every in-scope real-application host must be cleared by one of:

- a finding on the host whose verification is final (`confirmed`, `downgraded`,
  `false_positive`) or `blocked` (ADR 0035: an attempt that cannot start without missing
  access is a recorded outcome). An unreviewed, disputed or parked finding does not clear
  its host;
- a `tested_clean` host verdict whose cited probe runs still back it (ADR 0049); or
- a coverage-completeness deferral with a reason, for the host or the engagement. It
  records that the host was not tested, and the blocker offers it only for that case.

A false-positive finding is the clean record for a specific suspected bug; the host
verdict is the clean record for the host.

The `uncovered_high_route_hosts` blocker carries `classified_by`: the route count and
threshold, or the token (or suffix) and the first path it matched. Its text names the
host's unverified finding slugs, any host verdict that no longer clears it, and the
commands that clear it. The CLI coverage ledger (`vigil assess coverage`) applies the same
clearing rule and names the same token.

This is a host-level closeout obligation, not a route-count coverage gate. Code and
blue engagements do not inherit it merely because they contain route-like data.

### `off_limits_paths` remains visible human ROE guidance

Vigil preserves and displays operator-authored `off_limits_paths`, but does not
block, rewrite, or suppress commands or proxied requests from that field. It also
does not derive crawler exclusions from it. Operators may still supply explicit
crawler exclusions when that is the intended execution instruction.

## Consequences

- Broad applications cannot disappear from a web report without a recorded
  outcome, but agents are not forced into shallow per-route bookkeeping.
- A small API, authentication service, or GraphQL endpoint still receives a host
  verdict obligation even below the six-route threshold.
- A host cannot be settled by an unreviewed draft finding; the blocker names the slug to
  verify.
- A host tested clean is cleared by its own evidence instead of a fabricated finding or a
  deferral that misreports it as untested, so a deferral means "not tested".
- A host classified by a broad token still needs an outcome. The blocker shows which token
  and path classified it, and a short probe plus a host verdict settles it.
- Path ROE remains visible without pretending argv or proxy inspection is a
  complete authorization boundary.

## Alternatives considered

- **Require a result for every recorded route.** Rejected because route discovery
  cardinality is noisy and gameable, and route-by-route accounting can suppress
  deeper hypothesis-driven work.
- **Leave real-application hosts entirely advisory at closeout.** Rejected because
  an application host with no finding, negative, or deferral has no durable
  outcome and can silently disappear from the final report.
- **Count any finding on the host.** Rejected: it lets the obligation be met without a
  decision.
- **Segment-match the path tokens.** Rejected: it narrows classification coverage.
- **Record clean hosts as deferrals with a structured flag.** Rejected: a deferral is the
  accepted-gap valve, and overloading it keeps the two meanings indistinguishable in
  readiness and in the dashboard.
- **Enforce `off_limits_paths` by parsing commands or proxy traffic.** Rejected
  because those observations are incomplete and would turn human guidance into a
  misleading execution boundary.

## Relationship to other decisions

- Keeps ADR 0001's distinction between coverage guidance and trustworthy terminal
  obligations, and its rule against gating on self-attested signal: a verification
  status, not a finding's existence, clears a host.
- ADR 0012 adds a separate web terminal-transition depth backstop for decisive app
  units; it does not convert route totals into per-route coverage requirements.
- ADR 0049 defines the `tested_clean` host verdict and the evidence it must cite.
