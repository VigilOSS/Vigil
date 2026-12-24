---
description: Scaffold tenant reference for alert investigations on a tenant or platform without a dedicated template
---

# <CUSTOMER> — Generic Tenant Reference

> **USE THIS AS A SCAFFOLD — DO NOT DISPATCH AGAINST IT AS-IS.**
>
> Produced by `vigil blue tenant init --customer <slug> --platform generic`,
> which writes `<slug>-generic.md` into the private workspace's
> tenant-references directory (`tenant-references/` in a default workspace;
> the command prints the path; `scope.json` `tenant_reference_paths[]` is
> authoritative).
>
> Before this file is loaded into a real engagement:
>
> 1. Replace every `<PLACEHOLDER>` (search for `<`).
> 2. Populate the "Known benign patterns" register.
> 3. Document which consoles and CLIs are approved for read-only IR pulls.

Operator context for alert investigations on a tenant or platform that does
not yet have a dedicated template. Use this to capture the minimum facts that
L1, L2, L3, and L4 need without inventing platform-specific command shapes.

---

## Tenant Identity

| Field | Value |
|---|---|
| Organization name | `<CUSTOMER>` |
| Primary platform / product | `<platform-name>` |
| Tenant / account id | `<tenant-id>` |
| Primary domains | `<domains>` |
| Admin secondary email | `<admin-recovery-email>` |
| Org phone | `<+E.164-org-phone>` |

---

## Tool Configuration

| Tool / console | Access path | Auth principal | Notes |
|---|---|---|---|
| `<console-or-cli>` | `<url-or-command>` | `<principal>` | `<read-only scope / retention / limits>` |

Every tenant-facing command must run through `vigil assess host-exec` with
`--tool`, `--intent`, `--technique`, and `--phase`. Do not paste API keys,
tokens, secrets, or raw credential material into this file.

---

## Scope Reality

| Capability | Status | Notes |
|---|---|---|
| Read alerts | `<verified / not assigned>` | `<which API/table>` |
| Read audit events | `<verified / not assigned>` | `<retention>` |
| Read identity / asset context | `<verified / not assigned>` | `<source of truth>` |
| Execute containment writes | `not granted by default` | Propose through L4; operator executes approved action separately. |

---

## Known Benign Patterns

The L1 `alert-triage-specialist` reads this table to decide whether an alert
may be proposed as a mechanical false positive for L3 review instead of going
to L2. Schema is fixed — do not rename columns.

| pattern_id | actor | action_verb | time_pattern | source_signal | mechanical | last_reviewed | rationale |
|---|---|---|---|---|---|---|---|
| `<pattern-id>` | `<explicit identity>` | `<platform-native event name>` | `<concrete schedule>` | `<alert rule identity>` | `false` | `<YYYY-MM-DD>` | `<why benign; artifact / ticket / owner; promoting finding slug>` |

- `pattern_id` — short kebab-case slug, unique within this file.
- `actor` — explicit identity; wildcards are not mechanical-eligible.
- `action_verb` — the platform's native event name, matched exactly.
- `time_pattern` — concrete schedule; "approximately business hours" is not one.
- `mechanical` — `true` when L1 may propose a false positive for L3 review
  on an exact match; L1 never records the status (`agent/rules/triage.md` §5).
- `last_reviewed` — UTC date (`YYYY-MM-DD`) the entry was last confirmed.

Promote rows from L3-verified `false_positive` findings only.

---

## Escalation Contacts

| Role | Contact | Hours | Notes |
|---|---|---|---|
| Incident commander | `<name / alias>` | `<coverage>` | `<handoff channel>` |
| Platform owner | `<name / alias>` | `<coverage>` | `<approval path>` |

---

## Change Log

| Date | Change | Owner |
|---|---|---|
| `<YYYY-MM-DD>` | `<tenant-ref initialized>` | `<operator>` |
