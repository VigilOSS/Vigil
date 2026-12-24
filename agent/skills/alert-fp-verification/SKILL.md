---
name: alert-fp-verification
description: L3 five-check verification protocol for blue alerts — symmetric evidence bar, structured counter-checks, evidence adjudication of escalated checks, and the shared seven-value verification status
origin: Vigil
---

# Alert FP Verification (L3)

This is the production-critical skill for blue mode. It owns the verification
decision for every alert the L2 investigator hands up. The five checks here
are the blue translation of `agent/skills/code-finding-verification/SKILL.md`
(red mode's five-check); the symmetry rule and shared `verification_status`
vocabulary are identical, and the evidence sources are telemetry instead of source code.

## When to Activate

- Verifier dispatch on a finding with `verification_status=unreviewed` that
  the L2 platform investigator has populated with `evidence_refs`,
  `details.timeline`, and a coverage-gaps list.
- Pre-containment gate — every finding `≥ high` that the L4 ir-lead is
  about to propose containment on must be `confirmed` first. The verifier
  is the only role that can write a verification decision.
- Reopening of a previously dispositioned finding when new evidence
  contradicts the prior verdict (the `finding update --status draft` lifecycle transition
  routes through this skill again).

This skill is for L3 verification only. Initial triage belongs to L1's
`alert-triage`; investigation belongs to L2's platform skill (e.g.,
`google-workspaces`). The verifier is independent of both — the
investigator's annotations are inputs, never trusted on their own.

## Always-active references

- `agent/rules/triage.md` — disposition vocabulary (rule 3), symmetric
  evidence bar (rule 4), legitimate-actor hypotheses (rule 15), severity ↔
  technique alignment (rule 16).
- `agent/shared-constraints-blue.md` — tenant scope, read-only by default,
  artifact chain of custody, UTC, dispatch handoff conventions,
  resume-brief hydration.
- `agent/rules/ir-evidence.md` — attribution gates (named explicitly in
  Checks 1 and 4), multi-signal corroboration definitions, confidence
  labels.
- The tenant ref(s) named in `scope.json:tenant_reference_paths[]` — the
  customer's documented identities, schedules, change tickets, on-call
  calendar, vendor maintenance windows, and known-benign register that
  Check 5's devil's advocate searches against.
- `agent/skills/code-finding-verification/SKILL.md` — the owning definition
  of the five-check protocol. Skim it when in doubt about the rigor of a
  Check 1 or Check 4 evidence citation — the standard is identical, only
  the data source differs.

## Tools

- `vigil assess resume-brief --finding <slug>` — hydrate the finding's full
  history before the first check runs. The verifier never re-pulls
  evidence the investigator already registered; it cross-reads the
  registered artifacts.
- `vigil assess artifact get <id>` — pull the registered artifact by ID and
  read its content (raw log JSON, timeline markdown, IOC dump). Always
  resolve evidence by artifact ID; never by local path. A local path is
  not citable across dispatches.
- `vigil assess artifact search --q "<query>"` — locate corroborating
  artifacts in the engagement's artifact index — sibling pulls in the
  same actor's session, prior verifications of the same actor, change
  tickets, on-call calendar exports.
- `vigil assess host-exec --tool <gam|gcloud|az|splunk|jq|python3|...>` —
  when the verifier needs to **cross-source pull** an additional
  telemetry stream the investigator did not (e.g., the investigator
  pulled `login` audit but did not pull `token` audit, and Check 4
  reproduction needs the token feed). Every cross-source pull lands in
  the audit pipeline with the same envelope as the investigator's pulls:
  `--technique` (a MITRE ATT&CK id, or an IR tag such as `CORRELATION` or
  `AUDIT-PULL`; host-exec refuses anything else in a blue engagement),
  `--intent`, `--phase verify`, `--scope-host <tenant>`.
- `vigil assess finding verify <slug> --status <status> --agent-id <your-dispatch-agent-id>`
  — record the shared verification status, attributed to this dispatch.
  Terminal decisions cite proof receipts from one completed independent verifier
  run; `false_positive` additionally supplies a completed structured
  counter-check.
- `vigil assess log` — one closing activity entry per dispatch (see
  Closing Sequence). Per-check outcomes live in the verification
  payload's `details.checks[]`, and every pull is already a host-exec
  row in `vigil assess command-run list`.
- `vigil assess artifact register` — register devil's-advocate research
  notes and any new evidence the verifier pulled with `kind=ir_evidence`.
- `vigil assess agent handoff --agent-id <agent-id> --from-json <path>` — close the verifier
  dispatch with top-level `coverage_gaps` and, under `extras`, `disposition`
  and `evidence_refs`.

## Methodology — Five-Check Protocol

### Preamble

The four-outcome vocabulary (PASS, KILL, DOWNGRADE, ESCALATE) and the evidence-symmetry
bar behind it are owned by `agent/skills/code-finding-verification/SKILL.md`'s
"Methodology — Five-Check Protocol" section — read it once for the rigor bar, then apply
the same discipline here against telemetry instead of source code. PASS closes toward
`confirmed`, KILL closes toward `false_positive`, DOWNGRADE narrows severity, and an
ESCALATE goes to "Evidence Adjudication" below. "Symmetric Evidence Rule" states how
the five checks resolve to one of the shared verification statuses.

Each check below keeps the code-mode check's name and evidence discipline; only the
evidence source and platform vocabulary change — telemetry and tenant-ref citations
in place of source-code citations.

### Check 1: Reachability from external entry

Was the actor on a network/identity path that could reach the alleged
target at the alleged time?

**Process:**

1. Get the actor and the UTC window from the L1 triage handoff
   (`vigil assess agent render-handoff <l1-agent-id>`); the activity window is
   also on `vigil assess log --metadata-inline`. On the finding itself the
   observed principal lives in `details.iocs`, an identity row goes through
   `vigil assess intel record`, and the window is `details.network_window_utc`.
2. From the investigator's registered artifacts, locate the sign-in
   evidence for that actor during that window. Standard sources:
   - GWS Admin Reports `login` feed
   - M365 Entra `signinLogs`
   - Okta System Log `user.session.start`
   - AWS CloudTrail `ConsoleLogin` / `AssumeRole` / token-issued events
   - VPN concentrator / Zero-Trust gateway logs
   - Conditional Access / device-trust gate logs
3. Cross-reference the sign-in IP against:
   - The user's 30-day ASN baseline (the L2 investigator should have
     pulled this; if missing, flag as a coverage gap and ESCALATE — do
     not assume).
   - The customer's documented egress IP ranges in the tenant ref.
   - Threat-intel IP reputation (lazy — confirm via
     `ioc-enrichment` skill if the IP is fresh).
4. Verify the session continuity — did the same session token that
   produced the alleged action also produce a sign-in? Or did the
   action ride a stolen refresh token whose origin session is missing
   from the feed?

**Decision:**

- **PASS (verified-direction):** cite the sign-in artifact ID, the
  session token used, the source IP, and a one-sentence statement
  positioning the IP relative to the user's baseline ("outside 30-day
  ASN baseline; user's prior 90 days are all AS-15169 / US-CA"). Naming
  the sign-in alone is insufficient — the IP/baseline relationship is
  the load-bearing field.
- **KILL (FP-direction):** cite the sign-in artifact ID AND a
  citation that explains the IP as legitimate — VPN exit node listed
  in tenant ref's allowlist, customer's documented satellite office
  in same time window, conditional-access policy that exempts the
  IP range with the named admin justification. The counter-evidence
  must be at the same rigor as the original alert: an artifact ID
  and a tenant-ref section, not a hunch.
- **DOWNGRADE:** sign-in is from an unfamiliar IP but corroborating
  evidence narrows the adversarial primitive (e.g., the user was
  traveling, but the action still used a session not tied to the
  travel device). Severity drops; finding remains `unreviewed`-shaped
  until Checks 2-5 land.
- **ESCALATE:** the sign-in evidence is incomplete or contradictory —
  the investigator pulled `login` but not `token`, the IP geo is
  ambiguous (commercial VPN exit serving both legitimate and abusive
  traffic), the session continuity question cannot be answered from
  the registered artifacts alone. Record the specific ambiguity in
  the check's `details.checks[]` entry (see Evidence Adjudication).

**Recorded as** a `details.checks[]` entry, e.g. `{"check": 1, "result": "PASS",
"evidence_ref": <artifact-id>, "rationale": "matched actor <email> sign-in at <UTC>;
IP <a.b.c.d> outside 30d ASN baseline"}` (see "Activity Log Convention").

### Check 2: Detection-control corroboration (upstream guards)

Would another detection control have also fired for the same actor /
target / time window? Silence here is informative but not determinative.

**Process:**

1. Enumerate the customer's deployed detection-control stack from the
   tenant ref. Typical layers:
   - SIEM rules (the originating control)
   - EDR (CrowdStrike Falcon, Defender for Endpoint, SentinelOne)
   - Proxy / SWG (Zscaler, Netskope, Umbrella)
   - DNS (Umbrella DNS, internal RPZ)
   - IdP risk engine (Entra Identity Protection, Okta ThreatInsight)
   - DLP (Microsoft Purview, Google DLP, Symantec)
   - CASB (MCAS / Defender for Cloud Apps, Netskope CASB)
2. For each layer, check whether a corroborating event exists in the
   investigator's registered artifacts. If not registered, run a
   targeted cross-source pull via `vigil assess host-exec` and register
   the new artifact.
3. Specifically ask:
   - Did the IdP risk engine flag the same sign-in as anomalous?
   - Did the EDR see process activity from the same user at the same
     time (a localhost click on a phishing link should produce both
     browser process telemetry and the IdP sign-in)?
   - Did the proxy see DNS / HTTP egress to the IOC the SIEM alerted
     on?

**Decision:**

- **PASS:** cite at least one independent detection control that fired
  on the same actor / target / window with its artifact ID. The
  corroborating event need not be the same severity — a `low` IdP
  risk signal corroborates the SIEM `high` cleanly. Independence
  matters: two SIEM rules feeding off the same audit feed are NOT
  independent corroboration; SIEM + EDR on the same actor IS.
- **KILL:** cite **explicit absence** in a control that *would have*
  fired had the activity been adversarial — e.g., the EDR is deployed
  on the user's only device and would log any browser-initiated
  cookie theft, the EDR was healthy during the window, and the EDR
  produced no events for that user. The kill citation includes:
  artifact ID showing the EDR was healthy (heartbeat / sensor-status
  artifact), the windowed query against the EDR feed, and a
  tenant-ref note documenting the deployment coverage. Silence in a
  control that does NOT cover the relevant surface (e.g., EDR not
  installed on mobile devices, action came from mobile) is not KILL
  evidence.
- **DOWNGRADE:** corroborating signals exist but at narrower scope
  than the original alert claimed.
- **ESCALATE:** the corroborating control's coverage is contested
  (was the EDR truly healthy for that window? was the proxy in
  monitor-only mode for that user?).

**Silence-is-evidence rule:** silence in a control is only KILL
evidence when the verifier can cite the control's coverage of the
specific surface AND its health during the window. Bare "the EDR was
quiet" is not KILL; "the EDR sensor on host MAC-12345 reported
heartbeat every 60s during the alleged window and produced zero
process or network events for user joe.smith — coverage attested by
tenant ref §3.2" IS.

### Check 3: Build configuration / tenant config gating

Is the alleged technique enabled in the deployed baseline? Many alleged
techniques are infeasible because the customer's tenant config gates them
off (no public OAuth grants, no external forwarding, no IAM key creation
outside a privileged role, conditional access blocks all non-corporate
devices).

**Process:**

1. Read the tenant ref's "Tenant config baseline" section for the
   platform in question.
2. Look up the specific config that governs the alleged technique:
   - GWS: OAuth client allowlist, external forwarding policy,
     workspace-wide trust settings, DWD-authorized SAs.
   - M365 / Entra: Conditional Access policies, application
     consent settings, External ID guest settings, mailbox external
     forwarding policy, role assignments.
   - AWS: SCPs, IAM permission boundaries, organization-level
     trust policies, key creation guardrails.
   - Okta: Authentication policies, App-level enrollment, sign-on
     factor requirements, network zones.
3. Pull a fresh dump of the relevant config via
   `vigil assess host-exec` if the tenant ref is older than 7 days OR
   if the alert is `critical`.
4. Verify whether the alleged technique would succeed given the
   current config. Three categories:
   - **Enabled by default + deployed in this tenant** → technique is
     feasible at the tenant-config layer.
   - **Disabled or gated** → technique is infeasible at the
     tenant-config layer; alert evidence must explain how the gate
     was bypassed (or the alert is misclassified).
   - **Conditional** (e.g., gated for most users, exempted for a
     named admin group) → check whether the alert's actor is in the
     exempt group.

**Decision:**

- **PASS:** cite the config dump (artifact ID) showing the technique
  is feasible for this actor on this tenant, OR the tenant ref's
  "baseline" section attesting the same. The verifier-side rigor
  bar is: a config line + a date the config was last verified +
  the actor's relationship to the gating policy.
- **KILL:** cite the config that gates the technique off AND the
  verification that the gate covers this actor. E.g., "Conditional
  Access policy `CA-021` (artifact <id>) requires compliant device
  for all SharePoint sessions; the alerted sign-in used a session
  on a managed device confirmed by Intune (artifact <id>) — the
  external-cookie-theft technique the rule fired on is gated off
  for this actor."
- **DOWNGRADE:** the gate exists but is partial — applies to some
  paths and not others (e.g., CA gates browser sessions but not
  legacy authentication). Severity drops by one tier; finding
  remains live for Checks 4 and 5.
- **ESCALATE:** the config's coverage of the alleged technique is
  contested (vendor docs disagree with tenant config, the policy was
  changed mid-window, the actor was moved between groups during the
  alleged session).

### Check 4: Exploitation feasibility — Reproduce-or-Constraint

The most evidentially demanding check. Two acceptable PASS-direction
outcomes; one acceptable KILL-direction outcome.

**Process — choose A or B:**

**(A) Reproduce the alert pattern in another evidence source.** The
investigator's primary feed showed the event; reproduction means a
sibling feed re-derives the same actor / target / time-window claim
independently.

Standard reproduction shapes:

- The sign-in in `login` is followed within the same session by a
  token-grant in `token`, a mailbox-rule add in `gmail`, or an
  admin-action in `admin` (GWS).
- The Entra `signinLogs` event lines up with a Defender for Cloud
  Apps activity for the same user in the same window (M365).
- The CloudTrail `ConsoleLogin` lines up with a subsequent `iam:CreateAccessKey`
  by the same principal session (AWS).
- A SIEM correlation rule fired across two independent feeds for the
  same actor in the same window.

The reproduction is registered as a new artifact (`kind=evidence`,
`finding=<slug>`) with the cross-source query embedded.

**(B) Prove a specific constraint prevents the alleged exploit
trajectory.** Name the constraint and demonstrate the attacker
cannot route around it.

Standard constraint shapes:

- The alleged token-grant required user-consent-prompt visibility on
  a device the user did not have access to during the window
  (registered Intune device list + sign-in device fingerprint
  artifact).
- The alleged data-exfiltration required a Drive scope the user's
  OAuth grants did not include (registered token-feed dump).
- The alleged IAM access-key creation required a role assumption
  the user's permission boundary blocked (registered IAM policy
  dump + simulate-principal-policy artifact).

For constraints, the verifier must enumerate and rule out at least
two bypass routes:

- Encoding / canonicalization mismatches (different audit feeds may
  log different field representations of the same event).
- Pre-condition mutation (TOCTOU on the checked policy state — was
  the policy in effect at the alleged moment, or was it changed
  shortly before).
- Alternative input channels (legacy authentication path, mobile
  app, API token path the gating policy does not cover).
- Chained primitives that satisfy the constraint's precondition
  under attacker control.

**Decision:**

- **PASS (reproduce):** cite the reproduction artifact ID, the
  cross-source query, the matched fields (actor, time, session
  token or IP), and a one-sentence reproduction statement.
- **PASS (constraint absent):** cite that no constraint blocks
  the alleged trajectory AND list the specific constraints you
  considered and excluded (so the next reader knows the check
  was discharged, not skipped).
- **KILL:** cite the constraint AND the two enumerated bypass
  routes that are each closed by specific evidence. "Mitigation
  exists" is not KILL; "mitigation exists AND these N routes
  around it are each closed by [specific evidence]" is.
- **DOWNGRADE:** reproduction is partial (the sibling feed shows
  related but narrower activity — e.g., the sign-in is corroborated
  but the alleged exfil action is not). Severity drops.
- **ESCALATE:** reproduction attempted but the cross-source pull
  returned ambiguous data (e.g., the `token` feed has a 4-minute
  delay against `login`, and the alleged action straddles the
  edge).

### Check 5: Devil's advocate (Trail of Bits FP-check methodology, mandatory)

Assume the finding is wrong. Test the legitimate-actor explanations the
evidence makes plausible for this alert, and try to support each with
same-bar evidence. The list is a search guide, not a quota: an MDM-job
hypothesis on an AWS access-key alert is noise. Check 5 is done when every
hypothesis the evidence leaves open has a `devils_advocate[]` entry with
its counter-evidence and outcome.

**Common legitimate-actor hypotheses and where to look (`triage.md` rule 15):**

- **Delegated mailbox owner** — the alleged actor is the mailbox
  delegate, reading a shared inbox from their own device. Search:
  Gmail delegate-list pull for the target mailbox; cross-reference
  to actor.
- **MDM scheduled job** — the alleged OAuth re-auth was driven by
  the device's MDM enforcement. Search: Intune / Jamf /
  Workspace MDM policy pull for the device; check whether the
  policy schedules re-auth during the window.
- **Shared NAT / remote office** — the alleged unfamiliar IP is a
  shared egress for a satellite location. Search: tenant ref's
  documented egress IP ranges; corporate IT's network inventory.
- **Internal red team exercise** — the alleged adversarial activity
  is an authorized purple-team or red-team test. Search: the
  customer's red-team calendar (on-call / change-ticket system);
  out-of-band confirm with the security manager.
- **Vendor maintenance window** — Microsoft, Google, or Okta ran
  routine ops that produced telemetry resembling adversarial
  activity. Search: vendor status pages, customer comms with
  vendor support, the vendor's documented maintenance schedule.
- **Traveling user** — the alleged unfamiliar IP is the user's
  hotel, airport, or mobile network. Search: HR travel-approval
  records; user's calendar; out-of-band confirm with the user.
- **Conditional access policy change** — a recent CA / Okta sign-on
  policy edit altered the user's login pattern, and the SIEM rule
  is still calibrated to the prior baseline. Search: tenant config
  change history; CA policy version artifact.

**Rigor requirement:** A DA
counter-argument must meet the same evidence bar as the original
finding. The investigator provided MITRE technique, actor + target +
time, evidence_refs from registered artifacts, and a confidence
rationale. Your counter-argument must be equally specific: the exact
register entry, the exact change ticket, the exact maintenance
window URL, the exact delegate-list entry, the exact travel-approval
record. Circumstantial evidence — "this looks like routine vendor
activity" — is not sufficient to false-positive.

**Outcome:**

- **PASS (survives):** cite each hypothesis you tested, the evidence
  you inspected for it, and why it fails. Silence across the
  hypotheses is not survival — an untested plausible hypothesis is
  undischarged. Good: "considered delegated-mailbox: ruled out per
  Gmail delegate list artifact <id>; considered red-team: ruled out
  per change-ticket artifact <id>". Bad: "no benign explanation
  found".
- **KILL (DA succeeds with same-bar evidence):** record the
  hypothesis, the cited evidence (artifact IDs + tenant-ref sections
  + change-ticket numbers), and the explanation of why this
  legitimate-actor explanation accounts for every piece of the
  alert's evidence.
- **DOWNGRADE:** a partial hypothesis explains part of the alert's
  evidence (the unfamiliar IP is the user's travel network) but
  not all (the post-sign-in mailbox-rule add is not explained).
  Severity drops; finding remains live.
- **ESCALATE:** counter-argument is plausible but rests on
  assumptions — the user has not yet confirmed travel, the change
  ticket exists but for a different scope.

## Symmetric Evidence Rule (callout)

> A finding survives only if Checks 1-4 each produce PASS or DOWNGRADE
> evidence and Check 5's counter-arguments are rebutted with
> same-bar counter-evidence.
>
> A finding flips to `false_positive` only if at least one check produces
> KILL evidence at the original-finding rigor bar, AND no other check
> contradicts the kill with comparable evidence.
>
> Disposition by elimination is forbidden. "I could not find evidence to
> support the finding" is not KILL; it is ESCALATE pending the missing
> evidence pull. "I could not find a benign explanation" is not PASS; it
> is ESCALATE pending the devil's-advocate work.

The rule is symmetric: PASS evidence and KILL evidence have the same
rigor bar. The verifier does NOT get to discharge a check by inertia in
either direction.

## Verification Status — shared seven-value contract

The vocabulary is `agent/rules/triage.md` rule 3; `vigil assess contract "finding verify"`
is the authority for the live enum. What each status needs here:

| Status | Meaning | Evidence required |
|-------------|---------|-------------------|
| `unreviewed` | No independent verifier decision yet | Lifecycle default; never a completed L3 outcome |
| `confirmed` | Adversarial activity reproduced or cross-source corroborated | Check 1-4 PASS (or PASS-with-DOWNGRADE); Check 5 survives with cited disproof attempts; healthy independent proof receipts |
| `false_positive` | Benign explanation cited at finding's rigor bar | At least one check KILL with same-bar counter-evidence; no contradicting evidence in other checks; completed structured counter-check and healthy proof receipts |
| `downgraded` | Adversarial primitive confirmed but narrower impact than rule's claim | At least one check DOWNGRADE; remaining checks PASS or DOWNGRADE; severity reduced; `details.severity_rationale` updated |
| `disputed` | Evidence ambiguous; held for the operator to re-dispatch or escalate externally (vendor, on-call, legal) | At least one check ESCALATE that adjudication could not resolve; the evidence on each side and the settling proof recorded (see Evidence Adjudication) |
| `pending_runtime_proof` | Material runtime uncertainty remains | Name the exact proof required in `--next-test-file` (confirming and falsifying observations; `vigil assess contract finding verify`); do not claim a terminal decision |
| `blocked` | Required check could not run | Record the missing precondition in `details.block_reason` |

Forbidden vocabulary: `partially_verified`, `pending`, `unknown`,
`under_review`, `verified`, `escalated`, `confirmed-but`, or anything not in the
seven-value list. There is one stored field and no blue-specific shadow vocabulary.

### Recording decisions — CLI templates

`confirmed`:

```bash
vigil assess finding verify <slug> \
  --status confirmed \
  --agent-id <your-dispatch-agent-id> \
  --reason "Five-check complete: Checks 1-4 PASS, Check 5 survives" \
  --proof-receipt-id <proof-receipt-id-1> \
  --proof-receipt-id <proof-receipt-id-2> \
  --confirm-check-file confirm-check.json \
  --details-inline '{
    "checks": [
      {"check": 1, "result": "PASS", "evidence_ref": <id-1>},
      {"check": 2, "result": "PASS", "evidence_ref": <id-2>},
      {"check": 3, "result": "PASS", "evidence_ref": <id-2>},
      {"check": 4, "result": "PASS", "evidence_ref": <id-3>},
      {"check": 5, "result": "PASS", "evidence_ref": <id-3>}
    ],
    "evidence_refs": [<id-1>, <id-2>, <id-3>],
    "mitre_techniques": ["T1078.004", "T1114.003"],
    "confidence": "high",
    "severity_rationale": "Three independent telemetry streams corroborate; legitimate-actor hypotheses ruled out per artifact <id-3>"
  }'
```

`false_positive`:

```bash
vigil assess finding verify <slug> --status false_positive \
  --agent-id <your-dispatch-agent-id> \
  --reason "DA hypothesis confirmed: delegated mailbox owner" \
  --counter-check-file counter-check.json \
  --details-inline '{
    "kill_reason": "Check 2 KILL: the actor is the mailbox delegate per the delegate list in artifact <id-delegate-list>, so the access is authorized",
    "kill_check": 2,
    "evidence_refs": [<id-delegate-list>, <id-tenant-ref>],
    "devils_advocate": [
      {"hypothesis": "delegated_mailbox_owner", "counter_evidence_ref": <id-delegate-list>, "outcome": "holds"}
    ]
  }'
```

Record the rationale in `details.kill_reason` and, when a numbered verification check (1-5)
produced the kill, its number in `details.kill_check` (optional); without a kill_reason the backend
stores your `--reason`. Each `devils_advocate[]` entry records its `outcome`: `ruled_out` (cited
evidence disproves the benign explanation), `holds` (same-bar evidence supports it, as here), or
`unresolved` (neither, which makes the status `disputed`). When the structured
counter-check cannot be completed at all, `disputed` is the cheap withdrawal — only `--reason` is
required, and it survives a later sweep the same way `false_positive` does.

`counter-check.json` contains `method`, `expected_result`, `observed_result`,
`falsified_claim`, `completed: true`, and `proof_receipt_ids`. If the check is
incomplete, record `blocked` or `pending_runtime_proof` instead.
`confirm-check.json` for `confirmed` or `downgraded` contains `method`,
`attempted_falsification`, `expected_result`, `observed_result`, `completed: true`,
and `proof_receipt_ids` cited by that decision. Record the actual observation.

`downgraded`:

```bash
vigil assess finding verify <slug> \
  --status downgraded \
  --agent-id <your-dispatch-agent-id> \
  --new-severity medium \
  --reason "Check 4 DOWNGRADE: reproduction confirms sign-in anomaly but not exfil action" \
  --proof-receipt-id <proof-receipt-id-1> \
  --confirm-check-file confirm-check.json \
  --details-inline '{
    "severity_rationale": "Sign-in from unfamiliar IP confirmed (Check 1 PASS) but no subsequent OAuth grant or mailbox-rule activity in session (Check 4 DOWNGRADE)",
    "mitre_techniques": ["T1078.004"],
    "checks": [
      {"check": 1, "result": "PASS", "evidence_ref": <id-1>},
      {"check": 4, "result": "DOWNGRADE", "evidence_ref": <id-2>, "rationale": "no OAuth grant or mailbox rule in the session window"}
    ]
  }'
```

`--new-severity medium` is what records the new band, and the transition record keeps the band it
came from, so neither belongs in `details`. `mitre_techniques` and `severity_rationale` ride the
same write so severity and technique stay aligned (`triage.md` rule 16) without a later edit.

`disputed`:

```bash
vigil assess finding verify <slug> \
  --status disputed \
  --agent-id <your-dispatch-agent-id> \
  --reason "Check 5 ESCALATE: travel-approval ticket exists but covers different window" \
  --details-inline '{
    "checks": [
      {"check": 5, "result": "ESCALATE", "evidence_ref": <id-ticket>, "rationale": "Travel-approval window ends 2026-05-22T17:00Z; alert sign-in at 2026-05-22T22:14Z, 5h after ticket end"}
    ],
    "devils_advocate": [
      {"hypothesis": "traveling_user", "counter_evidence_ref": <id-ticket>, "outcome": "unresolved",
       "for": "Sign-in IP outside ASN baseline; post-signin mailbox rule unexplained (artifact <id-rule>)",
       "against": "Ticket #4521 covers 2026-05-15 to 2026-05-22; sign-in IP geo-resolves to the listed destination city"}
    ],
    "required_followup": ["Out-of-band confirmation of the user's return time on 2026-05-22"]
  }'
```

## Evidence Adjudication

An ESCALATE means the registered evidence fits neither PASS nor KILL. Argue both sides from it:
FOR (the investigator's evidence and the checks that passed) and AGAINST (the hypothesis or
contradicting observation, and the assumption it rests on). Group observations that share a
premise, feed or assumption into one evidence group, so two rules reading the same audit feed count
once. Decide from the strongest complete proof, never from how many reviewers lean one way. When a
targeted cross-source pull can close the gap, run it and decide again.

When no side closes the check, record `disputed` (template above). The operator reads that record and
decides whether to re-dispatch a verifier, obtain an out-of-band confirmation, or escalate externally.
The record is done when it names the contested check, the strongest evidence on each side by
artifact id, the assumption each side rests on, and the pull or confirmation that would settle it
(`details.required_followup`). "Evidence ambiguous" alone settles nothing; "ticket #4521 ends
2026-05-22T17:00Z, sign-in at 22:14Z; needs the user's confirmed return time" tells the operator
exactly what to get.

## Activity Log Convention

Per-check outcomes are recorded once, in the verification payload's
`details.checks[]` (`check`, `result`, `evidence_ref`, `rationale`), including
checks that PASS quickly; the report-writer renders the per-finding
verification narrative from there. Every pull is already a host-exec row in
`vigil assess command-run list`. The dispatch writes one closing activity entry
(Closing Sequence step 4), whose metadata the role's closing verbs in
`agent/agents/incident-verifier.md` define. Activity full-text search covers
title, action, result and body, not metadata, so put the finding slug and
disposition in the title.

## Closing Sequence

Before the dispatch ends, the decision, its evidence and the handoff are all recorded; resume-brief,
the artifact chain of custody and the report read each of them.

1. **Align severity and MITRE in the decision itself** (`triage.md` rule 16). If the verified
   impact no longer matches `details.mitre_techniques` (for example downgraded from `critical` to
   `medium` while the list still reads `T1486` ransomware), put the corrected `mitre_techniques` and
   `severity_rationale` in the verify write's `--details-inline` and re-band with `--new-severity`.
   Editing after the verdict costs more: a `finding update` that changes a `details` key on a
   confirmed or downgraded finding raises claim review (report readiness
   `finding_claim_review_pending`), which only a verifier dispatch that neither authored nor edited
   the finding can clear, and `finding update --severity` resets the verdict to `unreviewed`.
2. **Record the decision** via `finding verify --status <verification-status> --agent-id
   <your-dispatch-agent-id>`. Supply independent proof receipts for terminal decisions and a
   completed structured counter-check for `false_positive`.
3. **Register devil's-advocate research notes** if Check 5 produced
   substantive notes (delegate-list dump, change-ticket export,
   on-call-calendar slice). Register as
   `kind=ir_evidence`, `--finding <slug>`.
4. **Record the closing activity entry** (metadata per the role's closing verbs):

   ```bash
   vigil assess log <agent-id> \
     "Verification closed: <finding-slug> → <disposition>" \
     "Five-check complete; <N> PASS, <M> KILL, <K> DOWNGRADE, <L> ESCALATE" \
     "Disposition: <confirmed|false_positive|downgraded|disputed>" \
     --actor-kind agent --metadata-inline '{"tier":"L3","finding_slug":"<slug>","disposition":"<status>","confidence":"<low|medium|high>"}'
   ```

5. **Emit the handoff JSON** with top-level `coverage_gaps` (open items
   the verifier could not close, as `{area, reason, recommended_followup}`
   objects) and, under `extras`, `disposition`, `evidence_refs` (artifact
   IDs, NEVER local paths), `mitre_techniques`,
   `tenant_ref_paths_consulted`, and a one-paragraph
   `cross_platform_correlation_notes` if `scope.json.platforms` has
   more than one entry. `agent handoff` refuses an unregistered
   `agent_id` and prints the stored row.

## Common Failure Modes

- **Leaving a check out of `details.checks[]`.** The report renders the
  verification narrative from it; a check missing there reads as a check
  never run.
- **Writing a second vocabulary into `details.disposition`.** The shared
  `verification_status` field is the only lifecycle truth; narrative may explain
  the decision but must not shadow it with `verified` or `escalated` aliases.
- **Using prose as false-positive proof.** A KILL requires a completed structured
  counter-check and its proof receipts, not a prose substring.
- **Citing local file paths in `evidence_refs`.** Always artifact IDs.
  A local path cannot survive resume hydration in the next dispatch.
- **Disposing by elimination.** "Couldn't find evidence" is not KILL.
  "Couldn't find a benign explanation" is not PASS. Both are ESCALATE
  pending the missing pull.
- **Deciding a real ESCALATE by lean.** An ambiguous check does not
  become PASS or KILL on the verifier's judgment alone; it is
  `disputed`, with the evidence on each side and the settling proof
  named, so the operator can act on it.

## Reference Block

- `agent/skills/code-finding-verification/SKILL.md` — the "Methodology —
  Five-Check Protocol" section this skill's five checks translate to
  blue evidence sources and disposition vocabulary.
- `agent/rules/triage.md` — disposition vocabulary (rule 3), symmetric
  evidence bar (rule 4), legitimate-actor hypotheses (rule 15), severity
  ↔ technique alignment (rule 16).
- `agent/shared-constraints-blue.md` — dispatch handoff conventions,
  resume hydration, artifact chain of custody, audit pipeline.
- `agent/rules/ir-evidence.md` — attribution gates, multi-signal
  corroboration definitions, confidence labels on attribution claims.
- `agent/skills/alert-triage/SKILL.md` — the L1 skill that produced
  the draft finding; the verifier reads the L1 handoff's mechanical-FP
  outcome and L2 handoff's evidence_refs as inputs.
- `agent/skills/ioc-enrichment/SKILL.md` — support skill the verifier
  invokes when an IP, hash, or domain in the evidence needs
  reputation lookup before Check 1 or Check 2 lands.
- `agent/skills/incident-containment/SKILL.md` — downstream L4 skill;
  which findings reach it is the Eligibility rule in
  `agent/agents/ir-lead.md`.
- `tenant-references/<customer>-<tenant-suffix>.md` — the tenant
  ref whose Known-benign register, documented egress, and configured
  policies the five checks read against.
