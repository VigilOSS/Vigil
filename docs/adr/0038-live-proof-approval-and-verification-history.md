# ADR 0038 — Live proof approval and verification history

- Status: Accepted — implemented
- Relates to: [ADR 0036](0036-targeted-proof-does-not-create-a-web-campaign.md),
  [ADR 0039](0039-one-change-policy-decides-finding-verdict-effects.md),
  [ADR 0048](0048-webauthn-confirms-exact-live-proof-approvals.md)
- Date: 2026-10-19

## Context

Proof work (ADR 0036) needs live authority that is precise about what was approved. If
approval posture were part of the work binding, a policy change would make an otherwise
unchanged task stale; if exact-work approval and `full_send` were not ordered, revocation
would be ambiguous. Finding edits after proof also need to be judged without erasing the
history of completed proof.

## Decision

Keep source, claim, parking transition, route, objective and admitted scope in the work binding.
Approval posture is not part of it: evaluate live authority separately on every
claim/progress/attachment, and ignore approval posture when comparing older bindings that
recorded it; retain historical events unchanged.

For web work, an exact-work revoke denies authority under every policy until exact-work
re-approval. A stop follows successor preparations of the same finding and route, including
a stop recorded on a stale predecessor after the successor was prepared. Only a later approval
of that successor lifts its stop; approval on an older context cannot grant successor authority.
An exact approval permits the current task. Initial work may use applicable `full_send`;
re-preparation requires a fresh exact approval even under `full_send`. Candidate selection does
not authorize parked proof. Code-local work requires no live approval.

Preparation events retain predecessor work IDs and prior decisions. The response exposes
`approval_renewal_required` and `approval_revocation_work_id` from durable history. Existing
rows derive these states without rewriting their events. Stale work can always be revoked;
current context is required to grant approval.

The operator obtains approval once per work item and records actor plus the human's answer, or a revocation
reason. One answer may name several work IDs and be recorded for each. Specialists check current
recorded authority without another human conversation.
This is an audit assertion, not authenticated human identity. Revocation blocks authorized
progress; canonical execution controls are still needed to stop an active command.

Keep terminal proof-work history. Derive a separate renewed-verification obligation
(`reverification_required`) when a material edit invalidates prior runtime-backed verification;
the work item reads as stale while its lifecycle history stays intact. Which edits keep a
verdict, need claim review or invalidate it is decided by the single change policy of
ADR 0039, including same-verifier reproduction enrichment, which is attributed by dispatch
identity resolved against canonical proof producers and may append steps and runs as exact
prefixes. A receipt supports one verdict.

## Consequences

Approval changes retain current context and ownership; approval-specific blockage can be
cleared without clearing an unrelated blocker. Existing evidence remains attributable after
revocation or invalidation. Recovery still requires terminal execution, including continuation
descendants and ambiguous operator executions, rather than a timeout or forced release.
Ambiguous execution belongs to the interval from claim through finish, resolution, or release;
unrelated operator work started afterward cannot block another proof forever. Directly
attributed execution of current or historical owners and descendants still blocks recovery
regardless of timestamps. The terminal second remains conservatively included because event
timestamps have second precision.
