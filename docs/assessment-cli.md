# Assessment CLI reference

`vigil assess` is the assessment surface. Most of it is **agent-facing**: the
operator prompt and the specialist roles call these verbs to record and read
canonical engagement state. This page is the reference for that surface, plus the
handful of verbs an operator drives by hand.

`vigil assess` delegates to `agent/scripts/assess.py`, a `uv run --script`
entrypoint with inline `tree-sitter` dependencies, so the first invocation
installs the bundled parser packages automatically. No separate
`pip install tree-sitter ...` step is required, but `uv` must be on `PATH`.

Run `vigil assess --help`, or `vigil assess <verb> --help`, for the full flag set
on any verb.

## Reading a verb's contract

```bash
vigil assess contract <verb> [<action>|<type>] [--field <name>]... [--notes] [--examples] [--track <track>]...
```

`vigil assess contract <verb>` prints the compact view of what the verb accepts:
its usage lines, the fields an author writes (one line each: type, `required` or the
helper default, the enum, an object's keys), and one example. Its second line counts
what the view leaves out and names the flag that prints it:

- `--field <name>` prints everything the contract says about one field or flag: the
  schema description and nested keys, its helper default, and the notes and common
  mistakes that name it. A flag may be named without its dashes (`--field skip-reason`);
  a bare leaf name finds its dotted path (`--field evidence` is `details.evidence`).
- `--notes` prints the notes, common mistakes, helper defaults, phase and goal tags.
- `--examples` prints every example.
- `--track <track>` picks the tracks whose fields the view shows. Only the blue IR fields
  (`x-vigil-extension: blue/v1`, such as the blue `details` keys of `finding record`) are
  track-bound; every other field shows on every track, because the backend accepts them all.
  Without the flag the view uses the tracks the bound engagement's `scope.json` declares, and
  every track when no engagement is bound or its `scope.json` cannot be read (the header says
  which file and why).

A verb that documents several actions resolves each one on its own:
`vigil assess contract code-dispatch done` prints only `done`'s usage, fields and
example, and the notes that name `done` or no action. `vigil assess contract
code-dispatch` lists the actions, including those with contracts of their own, and an
unknown name inside a family (`kali nmapscan`) lists that family's contracts. A refused
`finding record` payload prints the errors with the `--field` sections of the fields they
name, not the whole contract; an unknown key with no did-you-mean also prints its parent's
compact line, which lists every key the parent allows.

---

## Filtering JSON reads

`fetch`, `resume-brief`, `operator-checkpoint show`, and `intel list` accept
`--jq <filter>` when `jq` is installed on the host. The flag filters the same
response as `--json` after any requested paging, with the result on stdout and
warnings and errors on stderr. If you use an external parser, pipe stdout only
and leave stderr separate (`2>&1` merges the streams and can break parsing).

```bash
vigil assess resume-brief --jq '.engagement.track_state'
vigil assess operator-checkpoint show --jq '.checkpoints[0].checkpoint_version'
```

## Resuming an engagement

```bash
vigil assess resume-brief [--finding <slug>] [--q <text>] [--agent-id <id>] \
                          [--since <iso>] [--max-age-hours N] [--json] [--jq <filter>]
```

One bounded JSON + markdown operating picture: your current operator checkpoint,
finding queues, a recent-decisions ledger, surface and work-buffer rollups, stale
dispatches, handoff gaps, dispatches with no attributed activity since registration,
the newest dispatch and handoff rows, command-history
matches, indexed artifacts, and an intel section. A capped list prints
`… showing N of M` and the command that returns the complete list; read the M before
assuming the list is complete. `--all-cells` prints every input cell.

The JSON includes `operator_checkpoint`, `recent_decisions_count`,
`dispatches.recent_dispatches_count`, and `dispatches.latest_handoffs_count`. Each
count is the total represented by its corresponding capped list after any
applicable query filter, not merely the number of rows rendered.

`resume-brief` is a **read**. It observes abandoned command runs, jobs, and owned
host processes without writing, and when it finds any it prints a WARN naming the
reconciling command:

```bash
vigil assess kali sweep-orphans --scope all
```

The full resume contract is in [`agent/rules/resume.md`](../agent/rules/resume.md).

### Operator checkpoints

```bash
vigil assess operator-checkpoint record --intent "what I was about to do and why" \
    [--finding <slug>] [--agent-id <id>]
vigil assess operator-checkpoint show --all
```

A checkpoint stores only **references** to rows the backend already holds —
unknown finding, agent, command-run, or artifact ids refuse the write and name
them. `--intent` is the single free-text field, recorded and rendered as
**UNVERIFIED operator intent**, never as a finding and never as evidence.

It is append-only. Correct a wrong checkpoint by recording a new one; the
superseded entry stays readable. Displayed checkpoint numbers and supersede
pointers use the per-engagement `checkpoint_version`, so `show --all` resolves
them within the current engagement.

---

## The artifact index

```bash
vigil assess artifact search|get|register|refresh|mark-scratch
```

An engagement-local file index. Register a heavy raw file explicitly:

```bash
vigil assess artifact register <path> [--finding <slug>] [--agent-id <id>] [--command-run-id <n>]
```

The backend computes SHA-256 and links the file to a finding, chain, surface,
request variant, or command run.

**Registering many files.** Pass every path to one call rather than looping a
call per file:

```bash
vigil assess artifact register notes/a.md notes/b.md scans/c.json --kind note
vigil assess artifact register --paths-file scans/new-artifacts.txt --kind scan
```

`--paths-file` reads a newline-delimited list, and `-` reads that list from
stdin. Two or more paths register in one request (chunked at 500); a single path
takes the original single-path route unchanged. Every path gets its own outcome,
so a path the backend refuses costs only itself, and the shared flags apply to
every path in the call — group paths that share attribution. The accounting sums
exactly (`requested = registered + failed + unknown + not_attempted`), each
non-registered path prints its own reason, and the exit status is non-zero unless
every path registered.

`--json` follows the same split: one path prints the artifact row itself, and two
or more print the accounting envelope with the rows under `artifacts`. A scripted
consumer that may pass either count has to branch on that — and a `--paths-file`
holding exactly one line takes the single-path route.

**What gets indexed.** Ordinary registered text is hashed and indexed in full,
with a 4 KiB preview. Verified command-output rows are different: they index the
retention owner's bounded 16 KiB sample and report `index_status=partial` when
that sample is shorter than the retained output. A miss in a partial row does not
prove the full output lacks the text.

**Scratch.** `mark-scratch <path-or-id>` dismisses a registered note as scratch,
so `check-phase-readiness --phase report` stops flagging it. This is the escape
valve for operator or specialist working notes that are not durable engagement
memory. The corresponding `unlinked_markdown_note` signal is an **advisory**, not
a blocker: report readiness stays `true` and the exit code is unchanged. It is
printed loudly, with the exact `mark-scratch` fix in its detail line.

---

## Run accounting and proof

`vigil assess proof-work list` separates parked runtime obligations from
`reverification_required` after a prior runtime verdict is invalidated. Prepare an explicit
route, record missing human approval per work item and preparation, then claim before native launch.
One human answer may name several work IDs; record it against each. Re-preparation requires
a fresh answer, including under `full_send`. A specialist uses the recorded approval without
asking the human again. The claim packet
carries the selected skills, route, authorized phase and mandatory role loads. Only
`launch_required: true` launches a worker; retrying a claim inspects existing ownership.
Use `proof-work approve <id> --human-confirmation <text>` or
`proof-work revoke <id> --reason <text>` for audited operator decisions. Revoke overrides
`full_send` and remains effective across re-preparation for the same finding and route until
a later exact-work approval. Stale work can still be revoked. Recovery never infers that an old worker is dead.

`finding update --agent-id <dispatch-id>` attributes the editor separately from the original
author. Write reproduction details before verification. The same canonical verifier can make
additive, evidence-preserving reproduction enrichments (existing steps and runs remain intact); a claim change needs fresh review and
receipts remain single-use. Consult `vigil assess contract finding update` for exact fields.

```bash
vigil assess proof-run start|begin|finish|list|get
vigil assess run-audit sources|source-read|obligation|candidate|tool-signal|discovery-pass|code-receipt|compare
```

Shared run accounting for the code, web, and blue tracks. In outline:

- A scan run starts **queued**, recording the exact target plus the
  source-generation and exclusion identity it will work against, then moves to
  **running**.
- The trusted source-read command streams inventoried bytes and records the exact
  ranges it delivered.
- Typed sanitizer, crash, and OOB signals create deterministic candidates.
- Discovery passes retain attributed workflow evidence without claiming the model
  understood anything. A code scan cannot complete until its latest pass records
  an evidence-backed terminal frontier outcome.
- Exact generation-bound variant and fuzz receipts resolve their matching
  obligations only when a healthy artifact proof matches the receipt's evidence
  path and digest — the receipt cannot vouch for itself.
- Importing a source inventory makes each included source a hard read
  obligation. Only complete observed byte coverage closes it, or, on a proof run,
  `run-audit obligation release` by the run's producer dispatch with a reason.
  The run reports `unread_sources` and `released_sources` in its counts.
- A proof run's requested completion is refused while hard debt is open or proof
  is missing. The refusal names unread sources first, and the run stays running
  until the debt is cleared or the run is finished as **`partial`**.
- A scan run's requested completion with open debt is sealed as **`partial`**,
  and `proof-run finish` warns on stderr that the scan ended partial.

The orchestrator's Runs tab shows the same lifecycle, provenance, evidence health,
paged work records, and deterministic baseline comparisons, with every recorded
value rendered verbatim.

---

## Exporting a submission

```bash
vigil assess export submission <slug> --platform <bugcrowd|hackerone|direct>
vigil assess export submission --recover
```

Renders the finding-backed `submission.md`. In final mode it creates a staged,
hash-verified immutable version through the backend.

Attachments are opt-in via repeatable `--attachment-id`. With none, the exact
Markdown is preserved; with selected registered, hash-valid artifacts, the export
produces a deterministic ZIP and a manifest.

Without `--agent-id`, the render is attributed to the one in-progress `report-writer` dispatch
scoped to the finding; several candidates are refused as ambiguous, and none means the render is
the operator's. `artifact register --kind report` attributes `report.md` the same way.
The attribution reads dispatch state, not the caller: a specialist's shell carries no dispatch
identity, so a render the operator runs while exactly one `report-writer` dispatch is in scope is
credited to that writer. Render as the operator before dispatching the writer or after closing it.

`--recover` reconciles interrupted exports, retains the caller surface in the
activity ledger, and consumes every bounded failed-version and orphan-diagnostic
page.

The orchestrator's Submissions view offers the same review, attachment, export,
recovery, version history, and download workflow for humans. It starts from the
files the latest blind-triage packet reviewed, or else the latest version's files,
and checks readiness for the exact selection before export. The attachment picker
offers the finding's and the engagement's registered files, never the submission
workspace's own internal files. **Neither path changes external submission status
or sends anything to a platform.**

---

## Closing dispatches

```bash
vigil assess agent close <agent-id>
vigil assess agent reconcile-stale [--dry-run] [--max-age-hours N]
```

`close` closes an in-progress dispatch whose handoff is `ready` or `blocked`, and
records a `dispatch_closed_from_handoff` decision row. First observe the native return and
confirm owned execution is terminal: run `vigil assess kali sweep-orphans`, inspect
`vigil assess command-run list` and proof runs/jobs, and wait for or stop active execution.
For proof work, also run `vigil assess proof-work reconcile <id>`.

If the returned worker left no final handoff, use:

```bash
vigil assess agent close <agent-id> --status failed --reason "<observed return and execution state>"
```

This records a blocked operator recovery handoff without losing checkpoint evidence, closes
the dispatch as failed, and allows ordinary `agent continue`. Proof ownership instead requires
release and a fresh claim after execution has ended. A timestamp alone is never evidence of return.

A dispatch whose agent_id holds a character no URL path segment can carry (such as `/`) is
unreachable by agent id in a URL; new ids like that are refused. `agent close '<agent_id>'` still
finds such a row by listing, and close hints name it by its quoted agent id or by numeric id:
`vigil assess agent close --dispatch-id <n>` consumes a ready or blocked handoff like any close,
and `--status failed --reason "<observed state>"` records an observed return. That observed
return writes no recovery handoff and records the reason on a `dispatch_closed_by_id` decision row.

`reconcile-stale` lists in-progress dispatches older than the threshold and closes
the ones whose handoff is `ready`/`blocked`. It always prints every candidate with
`closed=true|false` and a `skip_reason`.

Blue and code dispatch both go through the same surface:

```bash
vigil assess agent start --role <role> --tier <L1|L2|L3|L4> \
  --skills <names> --rate-budget '<authored tenant query budget>' \
  --prompt-context-json dispatch-context.json
```

Use `--no-target-traffic` instead of `--rate-budget` for a genuinely offline lane.
`--dispatch-mode` outside the iteration modes the role prompt describes prints a warning and
launches anyway; `swarm` applies to any role.
The mixed-role specialists (`exploit-developer`, `source-analyzer`) require
`--assessment-mode code|web`.
For a blue engagement the emitter reads `customer`, `platforms`, and
`tenant_reference_paths` from `scope.json`, validates every tenant reference, and
captures the canonical packet atomically with registration. Send only the receipt's short
`launch_message` to a fresh native child. It names the `dispatch_id` and tells the child to run
`vigil assess agent packet <agent-id>` first, which checks the captured packet and standing brief
against their recorded digests, prints the verified bytes, and refuses on any mismatch.

The receipt also reports what the dispatch left to a default (`defaults`, such as a role-default
dispatch mode, a stamped breadth or lens, or self-selected skills), what it did not record
(`not_recorded`), and `concurrency`: in-progress dispatches against the client budget, an advisory
that never refuses. `--dry-run` prints the same facts and the rendered packet without recording
anything.
The optional prompt-context JSON shape is documented in
[`dispatch-template.md`](../agent/references/runtime-guides/dispatch-template.md).

---

## Discovery and recording verbs

| Group | Verbs |
|---|---|
| Discovery | `recon`, `recon-status`, `dns-discovery`, `web-discovery`, `js-mining`, `gau`, `arjun-select`, `arjun-sweep` |
| HTTP | `http`, `post`, `fetch`, `resolve`, `scaffold-probe`, `classify-payload`, `anomaly-score` |
| Recording | `record-probe`, `record-surface`, `record-chain`, `record-reply`, `host-verdict`, `emit-event`, `log`, `block-technique`, `list-blocked-techniques` |
| State | `coverage`, `work-buffer`, `command-run`, `scope`, `app-unit`, `contract`, `fixture`, `finding`, `chain`, `intel`, `exploit` |
| Phases | `transition-phase`, `check-phase-readiness` |
| Discovery of docs | `list-skills`, `list-references`, `list-commands`, `list-mindsets`, `prompt-census` |
| Blue | `host-exec`, `approve-proposal` |
| Code track | `code-ingest`, `code-index`, `code-carry`, `code-history`, `code-coverage`, `code-record`, `code-dispatch`, `code-size-summary`, `code-snapshot-repair`, `code-sourcemap-extract`, `fuzz` |
| Runtime tools | `kali` (see below), `egress-check` |

`vigil assess code-dispatch list|fetch ... [--path-prefix PATH]... [--path-glob GLOB]...`
scopes the listing or the claim to a source subtree on the backend; each flag repeats.
A prefix matches whole path segments and is case-sensitive.
`vigil assess code-coverage --by-path [--depth N] [--path-prefix PATH]... [--json]` breaks
coverage down by directory. See
[code-analysis.md](code-analysis.md#working-one-part-of-a-repository).

`vigil assess fetch code/files/skip-accounting --paginate` previews current reasoned skips
and the accounting state of each file.

`vigil assess finding corroborate <slug> --dispatch <agent_id> [--reason TEXT]` records that a
recorded dispatch, other than the finding's author or an editor, independently re-derived an
existing finding. It is a retirable, audited `corroborated_by` link and never changes the
verification status. `vigil assess chain list [--json]` lists recorded attack chains with their
finding steps and how many steps are verified.

`vigil assess host-verdict record --host <host> --probe-run-id <id> [--probe-run-id <id> ...]
--reason <text> --agent-id <id>` records that a web host was tested and yielded nothing. The
backend refuses it, naming each probe run, unless every cited probe run is in the engagement,
targets exactly that host, and reached the application (not `blocked` or `error`, not a failed
or WAF-challenged command run). The verdict clears the host's report-readiness blocker while
its probe runs still back it; `vigil assess host-verdict list [--host <host>] [--json]` shows
each verdict and whether it still clears.

`vigil assess check-phase-readiness --phase consume-test` also accepts `consume`
or `consume_test` as input aliases. Its JSON response always returns the canonical
`phase: "consume-test"` value. Every phase previews `transition-phase <phase>`: the
blockers and advisories that edge raises print under `transition_preview`, and the exit
code is 1 when that transition would refuse or a read the command needs fails. On
`--phase report` (and `complete`) report-readiness blockers, depth blockers included,
exit 1. The per-scope-entry stage gate, the recon/collect stage audit and unresolved
surfaces are advisory on every edge before `report`, so they exit 0 unless
`vigil assess check-phase-readiness --strict` turns any open advisory item into a
non-zero exit; `vigil assess check-phase-readiness --strict-deep` independently gates
unsatisfied deep-required app units. Neither flag changes the terminal
report/complete transition gate.

`vigil assess fixture observe` records rotation-safe IDs from a JSON response in
a local manifest; `vigil assess fixture resolve` reads a concrete
`<fixture>.<field>` back for a PoC. See
[`dynamic-fixture-identity.md`](dynamic-fixture-identity.md).

### Kali tool verbs

`vigil assess kali <tool>` runs a tool inside the shared runtime container via
`docker exec`:

`alterx`, `arjun`, `asnmap`, `bbot`, `browser`, `cero`, `dalfox`, `dnsx`, `exec`,
`ffuf`, `gau`, `gf`, `httpx`, `katana`, `nikto`, `nmap-scan`, `nuclei`, `puredns`,
`robots`, `sqlmap`, `subfinder`, `tlsx`, `tool-help`, `wafw00f`, `whatweb`, plus
`sweep`, `sweep-orphans` and `stop`.

A target-facing verb runs with `--timeout 300` unless you pass another wall-clock budget;
keep a blocking call at 600 seconds or less. `vigil assess kali stop <run>` stops one
running synchronous run, named by command-run id or run UUID, and its recorder finalizes
the row as `killed`. A cut output view names how many bytes it left out, the file that keeps
the whole output, and the read that returns any range
(`vigil assess command-run get <id> --live --offset N --max-bytes M`).

Long-running scans go through the `dtach` job supervisor so workers survive
operator session exit:

```bash
vigil assess kali job start|status|tail|list|stop
```

`kali job start --timeout <seconds>` is a hard deadline: the job is stopped and reads
`failed` when it elapses. `kali job tail --offset N --max-bytes M` reads any byte range of
the job's output.

---

## Agent-facing top-level commands

These `vigil` verbs are called by agents during an engagement rather than driven
by an operator:

| Command | Purpose |
|---|---|
| `vigil oob mint` | Mint a unique OAST nonce callback URL and record a probe row. |
| `vigil oob poll --client <name>` | Parse the interactsh log and correlate callbacks to recorded probes; classifies each callback's source (`source_class` in `--json`): an HTTP source is the client the relay edge forwarded, a private/loopback/link-local HTTP source is tagged likely self-resolution, and a DNS hit through the relay is `relay_hop` (true source unknown). |
| `vigil auth quarantine --identity <name>` | Quarantine a specific stored identity. |
| `vigil auth keepalive --anchor-cookie <name>` | Fire one read-only authed GET per identity per interval to defeat an enterprise **idle** timeout, teeing a LIVE/DEAD verdict to a log. Anchor cookie names are engagement-specific and required. |
| `vigil email <mailbox>` | Read recent messages from a local Mail.app mailbox — primarily to retrieve a short-lived email-verification code during authenticated testing. |
| `vigil use <key>` | Set the persisted engagement for global services and non-`assess` verbs. (`vigil assess` binds to its launched session, CWD, or an explicit flag instead.) |
