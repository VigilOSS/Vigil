---
name: alert-triage
description: L1 alert normalization, MITRE-aligned severity recompute, mechanical-FP screening against the tenant ref's known-benign register, and dispatch handoff drafting for the L2 platform specialist
origin: Vigil
---

# Alert Triage (L1)

## When to Activate

- First contact with a pasted alert body that the operator has just landed in
  `scope.json:alert_metadata`.
- A SIEM / SOAR rule fired and you are deciding whether the alert dispatches
  to an L2 platform investigator or proposes a mechanical false-positive to L3 against the tenant ref's
  known-benign register.
- The operator asks "what is this alert, who is it about, what severity, what
  platform, what does L2 need to know?" — that is the L1 question this skill
  answers in one cycle without running any platform CLI.

L1 does not investigate: no audit-feed pulls, log slices, baselines, or
reproduction — those belong to the L2 platform specialist this skill hands off
to. L1 reads `scope.json`, the alert body, and the named tenant refs; drafts a
finding; and emits a dispatch handoff. The one exception is a bounded identifier lookup the operator authored into the dispatch's
rate budget (for example the Alert Center alert behind a pasted Alert Center summary, or the Gmail
internal id for a `Message-ID`): run exactly those read-only lookups through
`vigil assess host-exec --phase triage --technique TRIAGE-FETCH`, register their output, and stop.
With `--no-target-traffic` (the default L1 dispatch) or anything outside the authored lookups,
name the missing identifier in `coverage_gaps` for L2.

## Always-active references

Every L1 dispatch loads these before the first command runs. Skipping any of
them produces malformed handoffs and severity hints that downstream
specialists have to correct under stress.

- `agent/rules/triage.md` — disposition vocabulary, severity ↔ MITRE
  alignment, look-back window, symmetric evidence bar, mandatory mechanical-
  FP citation form.
- `agent/shared-constraints-blue.md` — authorization scope, read-only by
  default, artifact chain of custody, UTC discipline, dispatch handoff
  schema, resume hydration, echo-banner prohibition.
- `agent/rules/ir-evidence.md` — attribution gate; what counts as a
  cross-source corroborating signal for severity rationale.
- The tenant ref(s) named in `scope.json:tenant_reference_paths[]` — the
  customer-specific "known benign patterns" register, the documented admin
  identities, the expected schedules, and the platform-specific common
  patterns. If the tenant ref is missing, halt and return a `blocked`
  handoff naming the missing path (`triage.md` rule 12).

## Tools

L1 is `vigil assess`-only apart from the operator-authored identifier lookups
described above. Platform CLIs for anything else (GAM, gcloud, Splunk, Defender
pulls) are L2 verbs.

- `vigil assess resume-brief` — hydrate engagement state before the first
  classification. Always run this first on continuation; on a fresh
  engagement it returns an empty brief but still records the dispatch
  intent.
- `vigil assess finding record <agent-name> <finding-json> --agent-id <your-agent_id>` — draft the
  finding skeleton with severity, MITRE techniques, actor, target, time
  window, platform.
- `vigil assess finding record ...` — record every alert as
  `verification_status=unreviewed`; L3 owns the independent verification
  transition even for a mechanical pattern match.
- `vigil assess artifact search --kind alert_intake` — confirm the operator
  registered the raw alert intake artifact so the chain of custody survives audit.
- `vigil assess log` — record the triage decision (dispatched or
  false-positive proposed) in `activity_entries` with the actor/target/platform fields
  pulled out so FTS can find them later.
- `vigil assess agent handoff --agent-id <agent-id> --from-json <path>` — close the L1 dispatch
  with a handoff JSON that names the downstream skill, tenant refs
  consulted, mechanical-FP screen result, and confidence on the
  classification.

Forbidden from L1: `vigil assess host-exec` beyond the authored identifier
lookups (telemetry pulls are L2 territory), `vigil assess kali` (red-only), any
platform CLI invocation outside `host-exec`, any `vigil blue propose-contain` /
containment proposal.

## Methodology

### Step 1 — Read the alert from `scope.json`

The alert body lands in `scope.json:alert_metadata` as either:

- `alert_metadata.raw_body` — the pasted text exactly as the SIEM emitted it
- `alert_metadata.parsed` — the operator's pre-parsed fields (rule name,
  actor, target, time, source-signal hint, severity hint)

If both are present, treat `parsed` as the convenience extract and
`raw_body` as the source of truth. If only `raw_body` is present, parse the
fields yourself before the classification step. Do NOT modify
`alert_metadata` in place — it is a read-only record of what the operator
received.

A copy of the raw alert text is written to
`$ENGAGEMENT_DIR/ir/alerts/<external_id>.txt` (where `<external_id>` is the
SIEM rule ID, alert UUID, or a short slug the operator assigned), and
registered as an artifact in Step 7's closing sequence.

### Step 2 — Normalize the alert fields

Pull these out of the alert body into a small JSON the rest of the steps
consume:

| Field | Example | Notes |
|-------|---------|-------|
| `actor` | `user@acme.example`, `okta-user-00uabc`, `arn:aws:iam::123456:user/joe`, `MAC-12345` | Email address OR identity provider ID. If both are present, prefer the canonical IdP identifier and keep the email in `actor_aliases[]`. |
| `target` | account email, host ID, IOC (IP, domain, hash), AWS resource ARN | What the actor allegedly acted against. May be the same as `actor` (e.g., self-grant of OAuth scope). |
| `action` | `signin_anomaly`, `oauth_grant`, `mailbox_rule_add`, `iam_access_key_create`, `host_isolation_triggered` | The verb that fired the rule. Use the platform's native event name when available; otherwise normalize to one of the IR-tag verbs. |
| `time_window_utc` | `["2026-05-17T03:22:14Z", "2026-05-17T03:24:58Z"]` | UTC ISO-8601, ALWAYS. Convert from any timezone the SIEM emitted before storing. The earliest plausible trigger anchors the look-back window (rule 6). |
| `source_signal` | rule name + rule ID + severity hint + detection control name | Whatever the alert source emitted as its rule identity. Preserves provenance for the verifier's Check 2. |

Write this normalization into the finding's `details` as one `alert_normalized`
object so downstream agents (verifier, report-writer) read the same parse you
did. The fields above live inside it; on the finding itself the observed
principals go in `details.iocs`, the window in `details.network_window_utc`,
and the rule identity in `details.source_signal`.

### Step 3 — Classify

Three classifications happen in this step. They feed the dispatch decision
and the severity field on the draft finding.

**Platform classification** — one of:

| Tag | Examples |
|-----|----------|
| `gws` | Google Workspace Admin Reports, Alert Center, Gmail audit, OAuth grants on Workspace tenant |
| `m365` | Microsoft 365 / Entra ID sign-in logs, Defender for O365, Exchange transport rules, SharePoint audit |
| `aws` | CloudTrail, GuardDuty, IAM, Macie, Security Hub |
| `okta` | Okta System Log, MFA factor changes, session events |
| `edr` | CrowdStrike / Defender for Endpoint / SentinelOne / Carbon Black host telemetry |
| `network` | Firewall / proxy / IDS / DNS / VPN telemetry |
| `other` | Anything not in the above set — set `confidence=low` and route to operator for manual L2 selection |

The dispatch decision in Step 6 reads this tag. If the platform is `other`,
the dispatch handoff is `blocked` with `next_steps` naming the platform the
operator needs to add.

**Severity classification** — recomputed from MITRE impact per
`agent/rules/triage.md` rule 2's severity table, NOT from the SIEM's
authored `severity_hint`. L1 rarely has reproduction evidence yet, so the
recomputed severity is the **ceiling** the L2 investigator will refine.
Record it with a rationale sentence in `details.severity_rationale`.

**MITRE techniques** — best-effort list of MITRE ATT&CK technique IDs the
alert pattern suggests, preferring the sub-technique over the parent when
one exists (e.g. `T1078.004` "Cloud Accounts" for a cloud sign-in anomaly,
`T1114.003` "Email Forwarding Rule" for a mailbox-rule alert). Load the
tenant ref for platform-specific mapping conventions where documented. The
verifier confirms the list during the five-check; L1's job is to seed it
well.

`triage.md` rule 11 forbids leaving `details.mitre_techniques` empty;
"unclassified" is `T1078` (Valid Accounts) as a fallback, never the empty
array.

### Step 4 — Mechanical-FP screen

Walk the tenant ref's "Known benign patterns" section and look for an
**exact-match** pattern against the alert. The bar is intentionally narrow
— the operator builds the register from prior verifier confirmations, so a
register entry already carries the rigor of a previous five-check pass.

**A match counts only when ALL of these hold:**

1. The register entry is tagged `mechanical: true`. Register entries
   tagged `manual_review: true` (or any tag other than `mechanical`) escalate
   to L2 even if the pattern matches — they exist precisely because a human
   needs to confirm them each time.
2. The actor in the alert matches an **explicit identity** named in the
   register (e.g., `vendor-sync@acme.example`). Wildcard identities
   (`*@acme.example`) in the register do NOT satisfy the match
   condition — the register author flagged them with a wildcard because the
   pattern is too broad for a mechanical false-positive proposal.
3. The action verb in the alert matches the register entry's `action_verb`
   exactly. "Similar" actions (e.g., `oauth_grant` vs `oauth_token_refresh`)
   do not match.
4. The time pattern in the alert matches the register entry's documented
   schedule. "Approximately during business hours" is NOT a documented
   schedule; "every Tuesday 02:00 UTC ± 5 minutes" IS. Mismatched-by-day,
   mismatched-by-hour-of-day, or mismatched-by-month-end-vs-mid-month all
   escalate.
5. The alert's severity hint did not escalate since the register entry was
   last updated. If the SIEM bumped the rule severity from `medium` to
   `high` after the register entry landed, treat the register entry as
   stale and escalate — the verifier needs to refresh it.

If all five hold, record a mechanical `false_positive` proposal for L3 review:

```bash
vigil assess finding record alert-triage-specialist <finding-json> --agent-id <your-agent_id>
```

Keep `verification_status=unreviewed`. Put the exact tenant-ref citation and
matched fields in the finding details and handoff so the independently dispatched
L3 verifier can run and record the structured counter-check. L1 prose is never
terminal proof.

Anything not satisfying all five conditions proceeds to Step 5 — **even if
it looks routine**. First-time observation of a benign pattern is NOT
false-positive proposal material; it is a candidate for the operator to add to the
register after the verifier confirms it.

### Step 5 — Draft the finding skeleton

`vigil assess contract finding record` owns the payload — every required top-level
field, the supported `details` keys, and the validation the write applies. A template copied into a skill drifts from the
schema and the write is then refused.

```bash
vigil assess contract finding record
vigil assess finding record alert-triage-specialist /tmp/finding.json --agent-id <your-agent_id>
```

L1 writes `workflow_status: "draft"` (L2 promotes it to `active`) and
`verification_status: "unreviewed"`, and recomputes `severity` from Step 3 instead of
copying the alert's `severity_hint`.

The blue-specific `details` keys this skill fills:

| `details` key | Value |
|---|---|
| `platform` | `gws|m365|aws|okta|edr|network|other` |
| `alert_normalized` | the full Step 2 normalization, including its `actor` / `target` / `action` / `time_window_utc` fields |
| `alert_external_id` | SIEM alert UUID, or the operator-assigned slug |
| `source_signal` | `{rule_name, rule_id, detection_control, severity_hint}` |
| `tenant_ref_paths_consulted` | the tenant refs this dispatch actually loaded |
| `iocs` | the Step 2 actor and target, plus any IP / domain / hash / URL the alert carried |
| `network_window_utc` | the Step 2 `time_window_utc` pair |
| `mitre_techniques` | the L1 guess; L2 confirms and L3 verifies |
| `confidence` | `low` at L1 (see below) |
| `severity_rationale` | one sentence on why this severity rather than the SIEM's, and what holds confidence at its stated level |

Capture the returned finding slug for the handoff (Step 6) and the activity
entry (Step 7).

Confidence at L1 is almost always `low` — L1 has not pulled audit data,
has not corroborated cross-source, and has not reproduced the alert. The
exceptions are: (a) the alert payload itself contains corroboration (e.g., the
SIEM bundled two independent rule fires), in which case `medium` is
defensible; (b) the alert's actor or target is already named in a prior
`confirmed` finding on this engagement, in which case `medium` is again
defensible with a citation. `high` confidence at L1 is never correct —
that label is the verifier's to grant.

### Step 6 — Pick the downstream skill

Map the platform tag from Step 3 to a skill name:

| Platform tag | Skill (status) |
|--------------|----------------|
| `gws` | `google-workspaces` (dispatchable; reference template: `_template-gws.md`) |
| `m365` | `m365-signin-investigation` (dispatchable; requires tenant ref with conditional-access / sign-in policy snapshot) |
| `aws` | `aws-cloudtrail-investigation` (dispatchable; requires tenant ref with account inventory + privileged-role list) |
| `okta` | `okta-investigation` (dispatchable; requires tenant ref with policy / factor enrollment snapshot) |
| `edr` | `edr-alert-triage` (dispatchable; requires tenant ref with EDR product fingerprint + known-quiet host register) |
| `network` | `network-threat-hunt` (dispatchable; requires tenant ref with netflow source inventory + egress allowlist) |
| phishing pattern observed in alert body | `phishing-triage` (dispatchable; requires tenant ref with mail-gateway product + DMARC/SPF/DKIM posture) |
| `other` | no skill — dispatch is `blocked` |

All platform investigation skills are now built and dispatchable. The hard
prerequisite for L2 is a populated tenant ref at
`tenant-references/<customer>-<suffix>.md` — without it, the L2
specialist has no policy / inventory / known-quiet baseline to read against
and degrades to a blind pull. If the tenant ref is missing or stale, L1's
handoff should still name the target skill so the operator's queue records
the gap; bootstrap the ref via `vigil blue tenant init --customer <slug> --platform <supported-platform>` before re-dispatching. `other` is not a
tenant-init platform; if the operator onboards it as `generic`, use that
platform and its tenant ref, otherwise keep the L2 dispatch blocked.

### Step 7 — Closing sequence

Run all four in order:

1. **Confirm the raw alert intake artifact exists:**

   ```bash
   vigil assess artifact search --kind alert_intake --limit 10
   ```

   Raw alert recording is operator-owned and happens before L1 dispatch via
   `vigil blue alert record --body-file <path>`. If no `alert_intake` artifact
   exists, return a `blocked` handoff naming the missing intake record instead
   of re-registering the raw alert yourself.

2. **Record the triage activity entry:**

   ```bash
   vigil assess log \
     <runtime-agent-id> \
     "Triaged alert <alert_external_id> as <platform>/<severity>" \
     "Read alert body; normalized fields; classified platform=<x> severity=<y> mitre=<list>; mechanical-FP screen: <hit|miss>" \
     "Dispatched to <downstream-skill>" \
     --actor-kind agent \
     --metadata-file /tmp/alert-triage-metadata.json
   ```

   The JSON object passed through `--metadata-file` and stored in
   `metadata_json` carries:

   - `tier: L1`
   - `alert_external_id: <id>`
   - `platform: <tag>`
   - `disposition: dispatched | false-positive-proposed`
   - `mechanical_fp_checked: true | false`
   - `confidence: low | medium | high`
   - `mitre_techniques: [...]`

3. **Emit the dispatch handoff JSON** (see Handoff Template below) and
   record it:

   ```bash
   vigil assess agent handoff --agent-id <agent-id> --from-json /tmp/handoff-<agent-id>.json
   ```

4. **One-screen TSV summary** to stdout for the operator (see Output
   Format below).

## Mechanical-FP Bar — citation requirements

The five-condition mechanical-FP screen is Step 4 above; this section adds
the citation discipline the L3 counter-check must retain once all five
conditions hold.

The register entry citation must include:

- `tenant_ref_path` — full repo path
- `tenant_ref_section` — exact section header
- `pattern_id` — the register's per-entry slug (if the register has slugs;
  otherwise the section header)
- `matched_fields` — actor/action_verb/time_pattern/source_signal that the
  alert produced and the register expected

A vague claim like "matches vendor sync pattern" is not citation. The
verifier rejects it on intake and reopens the finding.

## Handoff Template

```json
{
  "agent_id": "<runtime-agent-id from dispatch banner>",
  "agent_role": "alert-triage-specialist",
  "phase": "triage",
  "summary": "<what fired, against whom, in which UTC window, the recomputed severity, and the mechanical-FP outcome>",
  "confidence": "low",
  "handoff_status": "ready",
  "finding_slugs": ["<from Step 5>"],
  "recommended_next_agent": "investigator",
  "coverage_gaps": [],
  "next_steps": [
    {"action": "Pull the Admin Reports login feed for the actor over time_window_utc +/- 30d", "target": "<actor>", "recommended_agent": "investigator", "rationale": "L1 is single-signal; the baseline decides whether this sign-in is anomalous"},
    {"action": "Cross-check the sign-in IP against the user's 30-day ASN baseline", "target": "<actor>", "recommended_agent": "investigator", "rationale": "an in-baseline ASN downgrades the alert"},
    {"action": "Search for sibling OAuth-grant / mailbox-rule events in the same actor session", "target": "<actor>", "recommended_agent": "investigator", "rationale": "a second signal in the window is what lifts confidence above low"}
  ],
  "extras": {
    "skill_to_load": "google-workspaces",
    "platform": "gws",
    "alert_external_id": "<from Step 2>",
    "actor": "<from Step 2>",
    "target": "<from Step 2>",
    "time_window_utc": ["<start>", "<end>"],
    "mitre_techniques": ["T1078.004", "T1098.001"],
    "severity": "high",
    "confidence_rationale": "Single-signal; L1 has no audit pull yet.",
    "mechanical_fp_checked": true,
    "mechanical_fp_outcome": "miss",
    "tenant_ref_paths_consulted": ["tenant-references/acme-workspace.md"],
    "evidence_refs": [<artifact-id-of-alert-intake>],
    "cross_platform_correlation_notes": "",
    "rationale": "<one paragraph: why dispatch to this skill, what L2 should look for first>"
  }
}
```

For a mechanical false-positive proposal, the handoff still goes out — but the shape
changes:

```json
{
  "agent_id": "<runtime-agent-id from dispatch banner>",
  "agent_role": "alert-triage-specialist",
  "phase": "triage",
  "summary": "Mechanical false-positive proposal: all five screen conditions hold against tenant-ref pattern <pattern-id>; L3 owns the structured counter-check.",
  "confidence": "low",
  "handoff_status": "ready",
  "finding_slugs": ["<proposed-fp slug>"],
  "recommended_next_agent": "incident-verifier",
  "coverage_gaps": [],
  "extras": {
    "skill_to_load": "alert-fp-verification",
    "disposition": "false_positive_proposed",
    "rationale": "Mechanical FP proposal — matches tenant-ref pattern <pattern-id>",
    "mechanical_fp_checked": true,
    "mechanical_fp_outcome": "hit",
    "tenant_ref_paths_consulted": ["tenant-references/acme-workspace.md"],
    "evidence_refs": [<artifact-id>]
  }
}
```

`handoff_status` is `blocked` when:

- The tenant ref for the classified platform is missing from
  `scope.json:tenant_reference_paths[]`
- The platform tag is `other` and no skill mapping exists
- The alert body is malformed beyond Step 2's ability to normalize
  (missing actor, missing target, missing timestamp)

A `blocked` handoff names the exact blocker in `next_steps` and does NOT
draft a finding skeleton — the operator resolves the block first.

## Output Format

One-screen TSV summary printed to stdout after the handoff lands. The
operator skims this between dispatches; everything below the TSV is the
durable backend record.

```
alert_id        actor                       target                      severity  platform  mitre               downstream_skill        disposition
ALERT-12345     joe@acme.example       joe@acme.example       high      gws       T1078.004,T1098.001 google-workspaces       dispatched
ALERT-12346     vendor@acme.example    drive.googleapis.com        info      gws       T1078.004           alert-fp-verification   fp-proposed
```

Columns:

- `alert_id` — `alert_external_id` from Step 2
- `actor` — Step 2 actor field (truncate to 28 chars + `...`)
- `target` — Step 2 target field (truncate to 28 chars + `...`)
- `severity` — Step 3 recomputed severity
- `platform` — Step 3 platform tag
- `mitre` — comma-separated MITRE technique IDs
- `downstream_skill` — Step 6 skill name
- `disposition` — `dispatched | false-positive-proposed | blocked`

Do NOT echo the Runtime Identity banner above this TSV. The banner is
already at the top of the dispatch prompt; re-emitting it wastes context.

## Common Failure Modes

- **Severity inherited from SIEM hint.** Recompute every time. The SIEM's
  `severity_hint` is advisory only (`triage.md` rule 2). A SIEM marked
  `high` does not mean the L1 finding is `high`.
- **Auto-close on a `manual_review: true` register entry.** Read the
  register tag, not just the section header. Many "Known benign patterns"
  sections mix mechanical and manual-review entries; the tag is the
  discriminator.
- **Wildcard identity passed as mechanical match.** A register entry with
  `actor: "*@acme.example"` is NOT mechanical-eligible — it is a
  pattern the operator wrote for L2 to filter against, not for L1 to
  propose a false-positive on.
- **`mitre_techniques: []`** on the draft finding. Empty is forbidden by
  `triage.md` rule 11. Use `T1078` as the unclassified fallback.
- **Skipping the alert-intake artifact check.** Without the registered
  artifact, the L2 verifier cannot cite "the alert as originally pasted"
  in its five-check. Block and ask the operator to record intake before L1 proceeds.
- **Echoing the runtime identity banner in the response.** Forbidden by
  `shared-constraints-blue.md`. The handoff JSON carries identity; the
  markdown response is reflection.

## Reference Block

- `agent/rules/triage.md` — disposition vocabulary (rule 3), severity
  recompute (rule 2), mechanical-FP citation (rule 5), 30-day look-back
  (rule 6), MITRE on every finding (rule 11), tenant-ref-first (rule 12).
- `agent/shared-constraints-blue.md` — authorization, read-only,
  artifact chain of custody, UTC, dispatch handoff schema.
- `agent/skills/alert-fp-verification/SKILL.md` — what the L3 verifier
  expects to see in the L2 handoff that the L1 handoff hands forward.
- `agent/skills/case-dispatching/SKILL.md` — coordination patterns this
  skill mirrors (signal → skill trigger, batch routing, completion).
- `agent/skills/google-workspaces/SKILL.md` — the L2 specialist's playbook
  for `platform=gws` dispatches.
- `tenant-references/<customer>-<tenant-suffix>.md` — the tenant ref
  whose "Known benign patterns" register the mechanical-FP screen reads.
