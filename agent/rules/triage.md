# Triage Rules

These rules are always active on every blue dispatch. They are intentionally compact
but strict: breaking them lowers finding quality and corrupts the audit trail the
verifier and report-writer rely on.

The triage rule is outcome-first: a `confirmed` finding requires concrete reproduction
or cross-source corroboration of the alleged adversarial activity; a `false_positive`
disposition requires cited benign-pattern evidence at the same rigor bar. Theoretical
alerts (the rule fired, but the activity was not reproduced and no cross-source signal
corroborates it) stay `unreviewed` or become `disputed`. No mechanical false-positive proposal without a
cited tenant-ref pattern. 30-day default look-back, measured from the earliest
plausible trigger — not from "when the user noticed." UTC throughout; convert to
local only when writing narrative for a human reader.

## 1. Outcome before theory

A `confirmed` finding requires concrete reproduction of the alleged adversarial
activity, OR cross-source corroboration in at least one independent telemetry stream
that re-derives the same actor / target / time-window claim. Examples of acceptable
verification evidence:

- The same actor IP + session token observed on a sibling action in another feed
  (sign-in followed by token-grant followed by mailbox-rule add)
- A re-pull of the platform audit that re-derives the alert's event from raw log
  with full citation (`source_file`, `timestamp`, `actor`, `eventName`)
- A second control (EDR / proxy / DNS) that fired on the same actor in the same window

Theoretical findings — where the rule fired but no reproduction, no cross-source
corroboration, and no benign-pattern evidence is available — stay `verification_status=
unreviewed` or become `disputed`. Do not mark a finding `confirmed` because the rule "looks
right" or because the actor "is suspicious." See `agent/rules/ir-evidence.md` for
the attribution gate.

## 2. Severity follows MITRE impact, not the alert source's severity hint

The alert source's `severity_hint` is advisory only. Severity on the finding is set
from the MITRE technique and the proved impact, not the SIEM rule's authored label.
Before any impact is proved (L1), map the impact the alert claims through this table and
say in `details.severity_rationale` that it is the claimed impact; L2 resets severity to
the proved impact in either direction, and L3 finalizes it.

| Severity | Required impact evidence |
|----------|--------------------------|
| `critical` | Confirmed credential theft + active session use, confirmed data exfiltration, ransomware encryption in progress, attacker writes to production data store, golden-ticket / forged SAML token in use |
| `high` | Confirmed account takeover, persistence established (mailbox rule, forwarding, OAuth grant, scheduled task), confirmed lateral movement, reconnaissance from inside a tenant identity |
| `medium` | Suspicious authentication anomaly with corroboration but no confirmed action, MFA bypass attempt that did not succeed, scoped-down credential misuse |
| `low` | Single-signal anomaly that passes one IR-evidence gate but not two; defense-in-depth misconfiguration discovered during investigation |
| `info` | Tenant-ref-documented benign pattern; investigation produced no adversarial signal |

If the MITRE technique you assign is detection-only (no impact verb in the tactic — e.g.
`T1078` "Valid Accounts" without a chained `T1114` "Email Collection" or `T1567`
"Exfiltration"), severity cannot be `critical` without a separate chained-impact
finding linked from `details.chain_required=true`.

## 3. Verification-status vocabulary — seven values, no others

`verification_status` is transitioned by the L3 `incident-verifier` only. The exact vocabulary:

- `unreviewed` — lifecycle default; no independent verifier decision yet
- `confirmed` — adversarial activity reproduced or cross-source corroborated, with
  cited evidence
- `false_positive` — benign explanation cited from the tenant ref's known-benign
  register OR derived during investigation with the same evidence bar as a verified
  finding
- `downgraded` — adversarial primitive confirmed but proved impact is narrower than
  the rule's original claim (e.g., rule fired on "credential theft" but evidence
  only supports "failed credential probe")
- `disputed` — evidence ambiguous or conflicting; held with the evidence on each
  side and the proof that would settle it (`alert-fp-verification` "Evidence
  Adjudication"), for the operator to re-dispatch or escalate externally (vendor,
  on-call, legal)
- `pending_runtime_proof` — source/invariant evidence is promising but material runtime
  uncertainty remains
- `blocked` — the required counter-check could not run; record the missing precondition

`vigil assess contract "finding verify"` prints the live enum and which of its
values are transition targets — that contract, not this list, is the authority.
`vigil blue verify --disposition` takes its own input words (`verified`, `escalated`)
and stores the canonical status they map to (`confirmed`, `disputed`). Everywhere
else — `finding verify --status`, `details.disposition`, handoff `extras.disposition`,
activity metadata — write the contract's values only: `finding verify` refuses any
other value, and free-text fields carrying one (`verified`, `partially_verified`,
`pending`, `under_review`) break downstream queries.

## 4. Symmetric evidence bar — verify and FP are the same cost

The five-check protocol (`agent/skills/code-finding-verification/SKILL.md`, which
`alert-fp-verification` translates to telemetry) states the rule: *"absence of
counter-evidence is not PASS evidence, and plausibility of counter-evidence is not
KILL evidence."*

Translated for blue: **absence of counter-evidence is not enough to verify, and
plausibility of a benign explanation is not enough to false-positive.** A
`false_positive` status requires the same citation rigor as a `confirmed`
status — cite the tenant-ref pattern, the change ticket, the on-call calendar
entry, the VPN/MDM log, or the user's confirmation. A vague "this looks like normal
admin behavior" is not a false_positive; it is `disputed` until a citation lands.

## 5. No mechanical false-positive proposal without a cited tenant-ref pattern

L1 may propose a mechanical `false_positive` only when the alert matches a pattern
already documented in the tenant ref's known-benign register (the "Known benign
patterns" section of the tenant ref listed in the dispatch's `tenant_reference_paths[]`).
L1 never records the status itself: the finding stays `unreviewed` and the L3
`incident-verifier` confirms the structured counter-check before `false_positive`
lands (§3). The proposal must cite:

- The tenant-ref path and section header
- The exact pattern that matched
- The fields in the alert that match the pattern (actor, IP range, time window,
  user-agent, action type)

Anything not on the register escalates to L2 with the platform skill named — even
if it "looks routine." First-time observation of a benign pattern is not
mechanical-proposal material; it is a candidate for the tenant ref's known-benign register, which the
operator updates after verifier confirmation.

## 6. 30-day default look-back from earliest plausible trigger

Initial-access events routinely precede user-visible symptoms by 7–30 days. The
default audit window is **T-30d from the earliest plausible trigger**, not from
"when the user reported the alert." Extend on boundary: if anomalous events cluster
near the 30-day edge, push to T-60d before declaring the look-back complete.

Trigger sources in priority order:
1. The earliest log event the alert cites
2. The earliest related event in the same actor's session timeline
3. The earliest related event in the same target's session timeline
4. The user-reported observation time — the latest the compromise can have started,
   so it anchors the window only when none of the above exists

A short look-back is how the initial-access event gets missed and the attack chain
gets reconstructed without its entry point.

## 7. UTC throughout

All log queries, audit pulls, timeline entries, finding `details.timeline` rows,
and `activity_entries` timestamps are written in UTC. Convert to local time only
when rendering narrative for a human reader (the final report's executive
summary, the operator's screen-side status). Mixing zones mid-investigation drops
events and turns a 5-minute phishing-to-login window into a phantom gap.

ISO-8601 with explicit `Z` suffix or `+00:00` offset is the only acceptable
timestamp format in evidence files, `assessment_findings.details_json`, command
`--intent` strings, and JSON payloads.

## 8. Cross-tenant artifacts never enter the engagement evidence tree

Artifacts that surface during a pull but belong to a different tenant (different
customer, different platform, different look-back window) do not enter this
engagement's `ir/reports/` or `ir/evidence/`. If a cross-tenant indicator is
investigation-relevant (the same IP hit two customers), record it as `intel-note`
with the cross-tenant claim flagged and a scope-boundary note that does not copy
raw cross-tenant log rows into this engagement.

## 9. Confidence labels on every finding and every activity entry

Every finding and every `activity_entries` row linked to a finding carries an
explicit `low | medium | high` confidence with a one-line rationale. The operator
adjudicates labels on findings it reviews, so the definitions live here rather
than in a specialist-only layer:

| Label | Meaning | Required corroboration |
|-------|---------|------------------------|
| `high` | Attribution verified; legitimate-actor hypothesis excluded | All three IR-evidence gates pass (`agent/rules/ir-evidence.md` §1: IP outside baseline + corroborating anomaly + user confirmed not them), or two gates plus reproduction or an independent cross-source signal |
| `medium` | Strong signals; one gate incomplete | Two of the three gates pass — e.g. IP outside baseline + corroborating anomaly, user not yet asked |
| `low` | Single signal, ambiguous corroboration, or not attributable yet | One gate at most — unfamiliar IP only, timing suggestive but no second control fired, IP null, or the actor could plausibly be legitimate |

This is the one confidence scale for blue work: `details.confidence`,
`metadata.confidence`, handoff `confidence`, and the confidence tag on attribution
claims in evidence files and reports (`agent/rules/ir-evidence.md` §9) all use it.

The rationale is one sentence naming what makes this `high` vs `medium` vs `low`.
"Looks suspicious" is not a rationale; "IP outside user's 30-day ASN baseline +
impossible-travel from previous session 3h prior" is. On a finding it goes in
`details.severity_rationale` — the finding schema has no `confidence_rationale` key, and
`finding record` / `finding verify` refuse one; on an activity entry it is
`metadata.confidence_rationale`.

The write mechanics a specialist needs — `details.confidence` vs
`metadata.confidence`, the `--metadata-inline` field, the `metadata_json.*`
columns the platform skills read back, and the verifier's rejection of an
unlabeled finding — are in `agent/shared-constraints-blue.md` §8, which every
blue specialist loads.

## 10. Smallest probe that answers the question

Prefer the smallest log slice that closes the open question. If you already know
the actor, target, and time window from the alert payload, pull that exact slice —
do not dump tenant-wide windows looking for context.

Examples:
- "Did this user sign in from 198.51.100.42 between 2030-01-02T00:00Z and
  2030-01-03T14:30Z?" — pull `login` for that user over that window, not the entire
  domain's `login` feed
- "Was this OAuth token also used against Drive?" — pull `token` for that
  `actor.email` filtered to the token's `client_id`, not all token events
- "Is this IP in the user's baseline?" — pull the user's 30-day login history and
  build the ASN/region histogram, not the tenant-wide IP allowlist

Wider pulls are warranted when (a) the actor/target/window is ambiguous or (b) a
sibling event search is required by `agent/rules/ir-evidence.md` rule 15
(platform-specific event routing). Document the widening with one line in the
evidence file.

## 11. MITRE techniques on every finding

Every blue finding carries `details.mitre_techniques` as an array of MITRE
ATT&CK technique IDs:

```json
"details": {
  "mitre_techniques": ["T1078.004", "T1114.001"],
  ...
}
```

Use sub-technique IDs (`T1078.004` "Cloud Accounts") when the parent technique
has them. `mitre_techniques` is what the verifier uses for the severity↔technique
alignment audit (rule 16) and what report-writer uses for the executive summary's
ATT&CK matrix.

`defect_family` is left null for blue findings — that field carries red-shaped
CWE-style vocabulary and does not apply to IR findings.

## 12. Tenant-ref first — missing tenant ref halts the dispatch

Before any platform CLI command runs (GAM, gcloud, az, splunk, crowdstrike,
defender, etc.), load every tenant ref path injected in the dispatch. A missing
tenant ref halts the dispatch with a `blocked` handoff naming the path — an
improvised platform call has no tool config, admin identity, DWD scopes, or
known-benign register behind it. The pre-command confirm checklist and the full
list of what a tenant ref carries are in `agent/shared-constraints-blue.md` §1.

## 13. Resume-brief before continuation

`agent/rules/resume.md` (in your Load First) owns the hydration rule, its
scoped-variant flags, and the skip consequences. The blue-specific part: a
continuation of an existing finding investigation runs
`vigil assess resume-brief --finding <finding-slug-or-alias>` before dispatching
specialists or proposing containment, so a prior verifier handoff's kill
rationale is not re-litigated against the same finding.

## 14. Cross-source correlation on multi-platform incidents

Multi-platform incidents (phishing → GWS → Okta, AWS IAM abuse → GWS Drive
exfiltration) require a timeline in the L2 handoff that correlates events across
both platforms by:

- Shared identity (email, SAML NameID, OIDC sub)
- Shared time window (UTC, sub-minute precision when available)
- Shared IP or shared session token

The verifier flags a missing cross-source timeline as a `coverage_gaps` entry on
the handoff — incomplete correlation blocks `confirmed` status on the
multi-platform finding.

## 15. Verify tests the plausible legitimate-actor explanations

`incident-verifier` assumes the finding is wrong and tests the legitimate-actor
explanations the evidence makes plausible for this alert. The list below is where to
look, not a quota: an MDM-job hypothesis on an AWS access-key alert is noise.

- Delegated mailbox owner reading shared inbox
- MDM scheduled job triggering OAuth re-auth
- Shared NAT egress for a remote office
- Internal red team exercise on the same window
- Vendor maintenance window (Microsoft / Google / Okta routine ops)
- Traveling user on hotel / airport / mobile network
- Conditional-access policy change that altered the user's login pattern

Verify is done when every hypothesis the evidence leaves open has a
`details.devils_advocate[]` entry with its counter-evidence and an outcome
(`ruled_out`, `holds`, `unresolved`); silence across them is not survival. The
counter-argument requires the **same evidence bar** as the finding itself (rule 4). A
hypothesis with no citation is not enough to false-positive — it is only enough to set
`verification_status=disputed`.

## 16. Severity ↔ technique alignment audit before report

Before any report-writer dispatch, read every finding with `vigil assess fetch findings --paginate` and verify
each finding's `severity` matches its `details.mitre_techniques` and
proved impact:

- A finding whose only MITRE technique is detection-only (e.g., `T1078` "Valid
  Accounts" without a chained `T1114` / `T1567` / `T1490`) cannot be `critical`
  without a separately recorded chained-impact finding
- A finding marked `confirmed` with `high` severity must cite evidence that
  satisfies rule 2's `high` impact criteria
- A finding marked `false_positive` retains its original severity field and links
  a completed structured counter-check plus its proof receipts; severity is no longer
  the load-bearing field once the decision lands

The verifier aligns these in its verdict write: `mitre_techniques` and
`severity_rationale` go in `finding verify --details-inline` and a re-band rides
`--new-severity`, so one attested write carries both. A mismatch found later on a
verified finding goes back to a verifier dispatch. Editing it with `finding update`
moves the verdict's footing: a changed `details` key on a confirmed or downgraded
finding raises claim review (report readiness `finding_claim_review_pending`), which
only a verifier dispatch that neither authored nor edited the finding can clear, and
`--severity` resets the verdict to `unreviewed`. A dispatch that edits a finding
passes `--agent-id` so independent review excludes it; `vigil assess contract
"finding update"` prints each field's verdict effect. A finding whose severity
contradicts its technique makes the report look unverified to the client.

## 17. Stale-text scrub before publishing

Before report-writer dispatch, make each active finding's `summary` and `details`
prose match current state. `vigil assess check-phase-readiness --phase report` lists
`prose_predates_claim_change`: reportable findings whose prose was written before
their severity, location or merge last changed, with the axes that moved. Reread each
with `finding get` and rewrite with `finding update <slug> --summary …` or
`--details-inline`, which marks the prose current (on a confirmed or downgraded
finding that rewrite raises claim review, rule 16). Still read each report-bound
summary against current fields, since prose like "pending verifier review" on a
finding with a disposition is invisible to the advisory and ends up in the incident
report verbatim. Procedure: `agent/skills/report-generation/SKILL.md` "Stale-text
scrub".

## 18. Containment proposals are specific — target, action, rollback

Every containment proposal (recorded via `vigil blue propose-contain` from L4
`ir-lead`) must specify:

- **Target** — the exact account / host / IOC affected (e.g.,
  `user@acme-corp.example`, `MAC-12345`, IP `192.0.2.10`, OAuth client_id
  `8675309-abc.apps.googleusercontent.com`)
- **Action verb** — the exact compound verb from the per-layer catalog in
  `agent/skills/incident-containment/SKILL.md` (e.g., `revoke_session`,
  `disable_account`, `isolate_host`, `block_ioc`, `reset_credential`)
- **Rollback plan** — the exact reverse command and the conditions under which
  rollback is appropriate (e.g., "if user confirms legitimate session by
  out-of-band channel within 30m, re-enable via `gam user <email> suspended off`")

`vigil blue propose-contain` validates only `--blast-radius`; it stores the action,
target and rollback as given. Specificity is the operator's approval bar: a vague
proposal ("lock down the user," "investigate the host," "contain the incident")
records, then gets rejected at approval. Operator approval is per-action and
per-target — a broad "contain the BEC" approval is not specific enough to
execute.

## 19. Never DELETE evidence — mark scratch, not remove

Even `false_positive` findings keep their artifacts. The artifact index is the
chain-of-custody record; deletion breaks audit. When an artifact turns out to be
investigation-irrelevant or supports a benign pattern:

```bash
vigil assess artifact mark-scratch <artifact-id>
```

Marking scratch keeps the artifact in the backend (SHA-256 preserved, FTS preview
suppressed) but excludes it from resume briefs and report rendering. Never
`rm` raw IR pulls from `ir/reports/` and never `rm -rf` a finding's evidence
directory. False-positive disposition is not a license to destroy evidence.

## 20. Phase exit: transition-phase checks part of each DoD

`vigil assess transition-phase <next>` refuses a blue edge on the gaps it checks
and prints each one with its fix:

- **→ triage:** tenant refs declared in `scope.json` (a listed file missing on disk
  is advisory); an `alert_intake` artifact and its `alert_intake` activity row
- **→ investigate:** at least one finding recorded; a completed L1 dispatch
- **→ verify:** no finding still `draft`; every active finding has a linked
  artifact; a completed L2 dispatch (missing `details.mitre_techniques` is
  advisory)
- **→ respond:** no active finding still `unreviewed`; a completed L3 dispatch
- **→ report:** containment closure for every `confirmed` high/critical finding: a
  recorded containment, a `containment_proof` artifact, or a `no_containment_required`
  log row, which clears the findings it names (a row naming none counts only when
  exactly one confirmed high/critical finding is in scope). Open findings with no
  review verdict are named as an advisory, never a block
- **→ complete:** a registered `report.md` (`ir_evidence`) or closeout
  (`ir_closeout`) artifact; every finding in a terminal workflow status

The rest of each phase's Definition of Done — returned handoffs for every
dispatch, per-phase finding fields (timeline, coverage gaps, cited dispositions),
producer linkage on artifacts, a clean resume-brief — is yours to confirm before
transitioning. Resolve what it prints; an override is `--force --reason "<why>"`,
recorded as a `forced_transition_override` decision naming each blocker.

## 21. Writing discipline (anti-slop)

This governs any text a blue specialist or the report-writer puts in a finding,
handoff, evidence file, or customer-facing report. `agent/rules/reporting.md`
owns it platform-agnostically — hedge phrases (§1), the filler / transition /
voice / meta-commentary tables (§11), active voice (§12), specific remediation
(§14), load-bearing sentences (§15), internal-only content (§17 and §19),
root-cause consolidation (§18), and the AI-tell list (§20). Where `reporting.md`
sits in your LOAD-ON-FIRST-USE list rather than your MANDATORY one, authoring
any of that text is its trigger — load it then. Below is only what blue adds;
`agent/skills/report-generation/templates/blue.md` reproduces the operative
banned-phrase blocks at the top of the file for use while writing.

### Hedging is a status claim, not a style choice

A hedge in a blue finding is a `verification_status` claim in disguise: where
certainty is missing the status is `disputed` or `unreviewed`, never a hedged
`confirmed`. Beyond reporting.md §1's list, these read as hedges in IR prose:

- `may have` · `might be` · `appears to` · `it seems that`
- `it is possible that` · `there is a chance`
- `could indicate` · `could be consistent with`

Preferred pattern: `<actor> performed <action verb> on <target> at <UTC>,
observed via <evidence_ref>.`

### Blue additions to reporting.md's banned lists

- **Filler openers** beyond §11: `This finding documents...` · `The
  investigation identified...` · `Analysis revealed...`. Short transitions that
  carry meaning (`The same session also`, `A second feed confirms`) are fine.
- **Generic remediation** beyond §14: `Improve detection coverage` · `Enhance
  MFA posture` · `Review and update conditional access policies` · `Implement
  principle of least privilege` · `Increase awareness training`.
- **AI tells** beyond §20: a rule-out catalog phrased as control status
  (`Defender-positive: nothing detected`); a persona where an adversary class
  belongs (criminal, APT, insider, opportunistic) plus its starting access;
  restating a listed MITRE technique in prose (`This finding is categorized as
  T1078.004`). Take §20's prose discipline, not its severity mapping — its CVSS,
  VRT and CWE header rules govern red external submissions, and
  `agent/skills/report-generation/templates/blue.md` bans that vocabulary in a
  blue report outright.
- **Internal content** beyond §17: engagement keys, jj change IDs, blue finding
  slugs (`F-001`), and specialist role names (`alert-triage-specialist`,
  `incident-verifier`, `ir-lead`). Speak in role terms (`the L2 investigation`)
  or active voice (`we determined`).
- **Padding** beyond §15: background paragraphs explaining what M365 / AWS /
  Okta / EDR / SIEM *is*.

### Blue-specific requirements

- **Remediation carries an owner and a date.** Beyond §14's control-and-fix
  bar, every blue recommendation names the control that failed AND its
  location, the exact fix (setting / command / policy change), the owner team,
  and a due date (UTC) — the tenant's own team executes it, so an unowned,
  undated line does not get done. Example: `Reduce session-token lifetime to 60
  min (currently 24h) — Entra Sign-In Frequency policy ID <id> — Identity team,
  by 2026-06-19.`
- **Name a subject even when the actor is unknown.** `An unknown principal from
  ASN 12345 replayed...` — passive voice hides whether attribution was
  attempted, which is exactly what an IR reader is judging.
- **Impact opens with what the adversary gained or what was at risk**, at the
  UTC it happened.
- **One root cause, one finding** (§18) applied to chained IR activity: a
  compromised admin account producing both a mailbox rule and an OAuth grant is
  one finding with both impacts listed under it, not two findings.

### Length discipline

- **Internal IR notes are unbounded** — verbosity is acceptable for L2/L3
  investigation handoffs, evidence files, and resume-brief inputs. Pack the
  detail; the verifier and report-writer need it.
- **Customer-facing reports enforce ceilings** defined in
  `agent/skills/report-generation/templates/blue.md` §"Section limits (HARD)" —
  not reporting.md §10, which governs the red internal `report.md`. If a
  section needs more space, split the finding or move detail to an artifact.

---

## Reference Block

- `agent/rules/ir-evidence.md` — attribution gates, multi-signal corroboration,
  confidence labels on attribution claims, evidence-file conventions, platform-
  specific event routing surprises. Chain-of-custody specifics for raw audit
  data live there.
- `agent/skills/alert-fp-verification/SKILL.md` — the five-check protocol
  (Reachability / Detection-control corroboration / Config gating / Reproduction /
  Devil's advocate) and the Evidence Adjudication that ends in a `disputed`
  verification status when no side closes a check.
- `agent/shared-constraints-blue.md` — cross-cutting blue constraints: tenant
  scope and the missing-tenant-ref halt, read-only-by-default and the
  propose/approve/execute WRITE path, artifact-index chain of custody, host-exec
  audit pipeline, confidence labels (§8), dispatch handoff conventions, and the
  blue `finding record` contract.
- `agent/rules/adversarial-mindset.md` — cross-mode generative rule; the lens
  through which alerts get re-read after the audit pulls land.
- `agent/rules/reporting.md` — platform-agnostic reporting discipline; banned
  hedge phrases, section length limits, severity discipline that applies to
  blue incident reports the same way it applies to red engagement reports.
- `agent/rules/resume.md` — universal resume hydration; `vigil assess resume-brief`
  before any continuation, scoped variants by finding / agent / since.
