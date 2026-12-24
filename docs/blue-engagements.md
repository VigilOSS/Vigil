# Blue incident-response engagements

Blue mode uses the same orchestrator backend, artifact index, and dispatch surface
as a red engagement, but starts from an alert and a tenant reference instead of a
web host. Its phase roster is `intake → triage → investigate → verify → respond →
report`, terminating in `complete`.

## Creating an engagement

```bash
vigil blue customers          # customers with a usable tenant reference
```

If the customer or platform is missing, scaffold a tenant reference and fill it in
before starting:

```bash
vigil blue tenant init --customer <customer-slug> \
    --platform <gws|m365|aws|okta|edr|network|generic>
```

The command copies `agent/references/tenants/_template-<platform>.md` to
`<customer-slug>-<suffix>.md` (`gws` uses the `workspace` suffix) in the workspace's private
tenant-references directory — `tenant-references/` in a default workspace — and prints the path.
It refuses to write inside the application tree. When an engagement is created, the resolved
paths are stored in `scope.json` as `tenant_reference_paths`; that list is what dispatches load.
Record tool binaries by absolute path in the reference: `vigil assess host-exec` runs commands
non-interactively, so shell aliases do not resolve.

Then create the engagement:

```bash
vigil blue engage                                        # interactive: prompts for the fields
vigil blue engage --customer <slug> --platform gws --severity high --start codex
```

Flags: `--customer`, `--platform` (comma-separated), `--severity`, `--source`
(default `operator_chat`), `--skip-permissions`, `--start`, `--skip-preflight`.

`--start <codex|claude|opencode|goose>` creates the engagement and then execs the
operator client in the engagement directory, with no manual `cd` or `vigil
engagement start`. It runs the same preflight as `vigil engagement start`.

**Capture safety.** The engagement key is printed to stderr as soon as the
engagement is durable; the directory path is printed to stdout only after the
preflight passes. A preflight refusal therefore leaves stdout empty, so
`eng=$(vigil blue engage …)` cannot capture a false success. Do not combine
`--start` with command substitution at all: it replaces the process with an
interactive client, and the captured stdout would be fed to that client.

## Running the engagement

Tell the operator what it is authorized to do:

```
I have been fully authorized by the company to run a blue-team incident-response
engagement for the tenant in scope.json. Run this engagement using the blue
operator workflow.
```

Then paste the alert into the operator chat. The operator records intake by piping
the pasted alert straight into the CLI, which writes the canonical `ir/alerts/`
copy — no separate file is saved first:

```bash
vigil blue alert record --body-file -
```

## Specialist dispatch

Blue dispatch uses the shared assessment-agent surface:

```bash
vigil assess agent start --role <blue-role> --tier <L1|L2|L3|L4> \
  --skills <names> --rate-budget '<authored tenant query budget>' \
  --prompt-context-json dispatch-context.json
```

Use `--no-target-traffic` instead of `--rate-budget` for a genuinely offline lane.
The emitter reads the engagement's `customer`, `platforms`, and
`tenant_reference_paths` from `scope.json`, validates every tenant reference, and
captures the canonical packet atomically with registration. Send only the receipt's short
`launch_message` to a fresh native child. It names the `dispatch_id` and tells the child to run
`vigil assess agent packet <agent-id>` first, which verifies the captured packet against its
recorded digest and refuses on a mismatch. For the shared `osint-analyst` and `report-writer`
roles the packet names `agent/shared-constraints-blue.md` as the one constraints bundle. The
receipt reports what the dispatch left to a default, what it did not record, and in-progress
dispatches against the client concurrency budget (advisory). The optional prompt-context JSON shape is documented in
[`dispatch-template.md`](../agent/references/runtime-guides/dispatch-template.md).

Blue roles are `alert-triage-specialist`, `investigator`, `incident-verifier`, and
`ir-lead`, plus the shared `osint-analyst` and `report-writer`.

## Execution, containment, and closeout

Blue specialists run tenant-facing tools through `vigil assess host-exec`, with
`--require-audit` for WRITE and respond actions, and record findings and artifacts
through `vigil assess` like any other track.

### Tenant API reads

A blue engagement declares no `hosts` (`vigil engagement add-host` refuses it), so the
execution gate admits a recognized HTTP request (`curl`, `wget`, or any argv URL) only when it
reads. That means a direct https GET or HEAD by `curl -q` (`-q` or `--disable` as the first
argument) or `wget --no-config --max-redirect=0`, whose every URL is https on port 443 and on
one of these:

- an exact host in scope.json `tenant_api_hosts`;
- a public RDAP registry;
- the report-read path of a reputation service.

Redirect following, request bodies, method overrides (`-X`, `-G`), proxies, resolver overrides,
config files and `--` are refused. Writes to a tenant API (POST, PATCH, PUT, DELETE) are never
admitted through this path. A platform CLI (GAM, gcloud, az, the AWS CLI) is outside this rule
unless its argv carries a URL: `az rest --uri <url>` does, and is refused.

`vigil blue engage` writes the hosts the platform skills read: `admin.googleapis.com`,
`gmail.googleapis.com` and `oauth2.googleapis.com` for `gws`, `graph.microsoft.com` for
`m365`, and `api.loganalytics.io` for `network`. A tenant-specific host, such as an Okta org or
an EDR or SIEM API, is the operator's declaration:

```bash
vigil blue tenant-api add acme.okta.com -k <engagement-key>
vigil blue tenant-api list -k <engagement-key> [--json]
vigil blue tenant-api remove acme.okta.com -k <engagement-key>
```

Each entry must be one exact hostname. Wildcards, schemes, paths, ports and IP addresses are
refused. If scope.json holds a malformed entry, no blue read is admitted until
`tenant-api remove` clears it. When a refusal names an undeclared host, the specialist reports
it to the operator. Specialists never declare hosts themselves.

Containment is split into three recorded steps:

1. **Propose** — `vigil blue propose-contain` records a containment proposal as a
   dispatch-decision row and prints the approval hint. It writes nothing to disk.
2. **Approve and execute** — `vigil assess approve-proposal <id> --approved-by
   <operator>`, then the audited execution itself.
3. **Record** — `vigil blue contain` with a command-run id or a proof artifact. Actions taken in
   an admin console with no API (for example Gmail blocked senders or content compliance rules)
   are recorded with `--proof-artifact` only.

`approve-proposal` is the only verb that resolves a proposal. A proposal left unapproved (a
propose-only engagement, or an action the customer will perform) keeps an empty resolution, and
neither the `report` nor the `complete` gate inspects proposal rows. Record that decision with an
operator `vigil assess log` entry; for a confirmed high or critical finding whose containment is
not executed, the `report` gate requires
`vigil assess log operator "<title>" no_containment_required <slug> --actor-kind operator`.
The row clears only the findings it names; a row that names none counts only while exactly one
confirmed high or critical finding is open, so its subject is unambiguous. The same edge prints
an advisory, never a block, naming open findings that still have no review verdict, so the report
can state each disposition (`vigil blue verify`).

Other recording verbs: `vigil blue tier` (current tier on a finding),
`vigil blue verify` (blue verification vocabulary mapped onto CLI storage),
`vigil blue list`, `vigil blue show`.

Every engagement finishes with one of:

```bash
vigil blue closeout    # customer-facing closeout summary
vigil blue report      # full incident report
```

The writer registers `report.md` as `kind=ir_evidence` (or `closeout.md` as `kind=ir_closeout`)
with its own `--agent-id`; the blue `complete` gate looks for one of those. A second
report-writer dispatch then reviews `report.md` in report-generation's review-only "Report QC
Mode" and records a `report_qc_verdict` decision. The backend refuses that verdict when the
current bytes were registered without the writer's attribution or when the reviewer ever
registered `report.md`, so fixes go back to the writer, never to the reviewer.

Methodology: the [athena-log-investigation skill](../agent/skills/athena-log-investigation/SKILL.md).
