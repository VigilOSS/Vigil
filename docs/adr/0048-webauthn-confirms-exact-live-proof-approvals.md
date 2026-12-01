# ADR 0048 — WebAuthn confirms exact live proof approvals

- Status: Accepted
- Date: 2026-12-01

## Context

ADR 0038 records an operator's stated approval for a specific live proof. A caller with access
to the API can write that assertion. Operators who need a separate confirmation can register
a WebAuthn credential and require its signature before Vigil grants live proof authority.

## Decision

Offer protected approval as a service-level setting. Enroll a locally verified authenticator
from a trusted operator terminal and pin its credential ID and public key in the backend's
deployment configuration. The live API has no enrollment or replacement path. Open the
approval UI at the exact configured public origin, using HTTPS or HTTP on `localhost`.

A challenge binds the credential to the requested engagement, work ID, current plan and scope,
and approval history. It expires and is usable once. The backend checks the exact origin, RP ID,
signature and user verification before it records approval. Consume the challenge and record the
approval together. A changed plan, revocation, or new credential pin requires a fresh confirmation.
The audit records the credential fingerprint and that user verification succeeded.

Protected mode requires a verified approval for every web proof work item. Applicable
`full_send` policy and text-only approvals still govern proof work in standard mode. Code-local
work and revocation keep their existing rules. Revocation controls further authorized progress.
Active processes use the existing stop controls.

## Trust boundary

Protect the backend service configuration, executable, deployment identity and database from
writes by the agent principal. The authenticator and the operator's approval browser belong to
the operator. A same-user installation can protect the approval API against forged text
assertions. Strong protection against a local agent that can edit the service or its database
requires running the service and agent under different principals with separate file access.

This decision covers approval for an exact proof item. General engagement policy, execution
isolation and network boundaries have their own owners.

[ADR 0038](0038-live-proof-approval-and-verification-history.md) ·
[Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/)
