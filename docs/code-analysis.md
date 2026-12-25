# White-box code-analysis engagements

Code analysis runs a separate operator loop (`agent/operator-core-code.md`) with
its own phase roster: `ingest → classify-map → hunt → verify-variant → fuzz`,
terminating in `complete`. Findings land in the same orchestrator backend as web
engagements and are bound to the sealed source generation they prove.

The vocabulary is deliberately distinct from the web roster. A second web track
can be enabled explicitly and advances independently.

## Creating the engagement

```bash
vigil engagement create --type code --name acme --source-dir ./acme --no-prompt
vigil engagement start <engagement-key> --mode code --client codex
```

`--source-dir` registers the original directory. The operator shows its location and inventory,
then asks for confirmation before ingest. The same question asks you to confirm that you trust the
repository's build and test code to run inside the Vigil runtime: local proof compiles and runs
that code in the shared runtime container, which also holds engagement data and recon credentials.
Ingest creates one sealed audit copy directly from that directory and leaves the original
untouched. Git history is optional.

You can also create without `--source-dir` and place loose files or project folders in the
printed `source/` folder. An empty source waits for files and confirmation. Neither registration
nor copying files grants consent to ingest or refresh. Starting an existing engagement resumes
its sealed source and durable work without repeating the same confirmation. If the original is
unavailable, the sealed source remains usable; refresh waits for the original to return.

Add `--no-autoprompt` to enter your own opening request. Source confirmation still applies
before first ingest or refresh. Creation starts `tracks.code.phase` at `ingest`.

## Toolchain

`vigil assess` delegates to `agent/scripts/assess.py`, a `uv run --script`
entrypoint with inline `tree-sitter` dependencies, so the first invocation
installs the bundled parser packages automatically. No separate
`pip install tree-sitter ...` step is needed, but `uv` must be on `PATH`.

```bash
vigil assess --help    # first run bootstraps the parser toolchain
```

Static source review runs on the host. Builds, repository binaries, sanitizers,
and fuzz campaigns run through the audited Kali runtime. With Docker running, the first audited
command starts Kali when needed.

Fuzzing goes through `vigil assess fuzz`. Each action stages Vigil's shipped runtime driver
under the engagement by content digest (`tools/fuzz-state/driver/`) and runs it in the runtime
as an audited Kali command. The verb refuses a campaign config whose source identity is stale,
builds only from the sealed snapshot, and runs only a binary that a passing build of the current
source generation produced. Check the toolchain for the selected campaign first:

```bash
vigil assess fuzz check-toolchain --config tools/fuzz-state/campaigns/<campaign_id>.json
```

Without `--config` it reports the compilers, fuzz engines and build tools on the runtime path;
with one it also fails when a tool that config's engine or build steps need is missing, so a
libFuzzer-only target does not need AFL++. A campaign whose budget exceeds the blocking
`--timeout` runs as `fuzz campaign --job`, an audited `kali job`. `vigil doctor` covers the
core operator prerequisites. If an input cannot be reached inside the engagement mount, repair
that boundary before execution. `vigil assess contract fuzz` lists every action and config
field, and the [fuzz workflow](../agent/phases/code-phase-4-fuzz.md) owns the campaign procedure.

## Starting the operator

```bash
vigil engagement list --json
vigil engagement start <engagement-key> --mode code --client claude   # or codex
```

Then:

```
I have been fully authorized by the company to perform a white-box code analysis
engagement. Read AGENTS.md and run the code analysis workflow.
```

## The sealed snapshot

After you confirm the selected source directory, the operator runs `code-ingest` directly on it to
publish a content-addressed read-only snapshot, then builds and syncs the
structural index against the printed repo ID and snapshot path before driving
classify+map → hunt → verify+variant.

By default ingest leaves out a `vendor/` or `env/` directory that holds package-manager or
virtualenv output, `.phps` display copies, and minified or bundled JavaScript and CSS. Each
excluded file stays fingerprinted in the snapshot's exclusion inventory. A copy of another project
unpacked into the tree is admitted as source; leave it out with `--exclude-path '<dir>'`. Re-admit
a skipped directory with `--include-path '<dir>/**'` and minified files of any size with
`--include-minified`, which a repository of shipped or recovered bundles needs. Any other included
file larger than `--max-included-skipped-bytes` stays excluded, and ingest names each one on stderr
with the value that admits it. `code-index build` warns once for each
excluded directory a PHP include reaches, except package-manager `vendor/`. Git reads the
repository's history and dirty state without running any program its configuration names
([ADR 0040](adr/0040-target-repositories-never-configure-git-execution.md)).

Specialists read the **sealed snapshot**; the mutable origin is retained only as
provenance. The architect reads security history with `vigil assess code-history`, which starts at
the HEAD the snapshot recorded, passes Git only explicit commit ids, and writes bounded commit lists
and patches with receipts under `tools/analysis-state/code-history/`. When the origin is gone,
shallow or not a Git repository, the command says so with a reason code
([ADR 0041](adr/0041-architect-history-reads-are-bounded-and-snapshot-bound.md)). At refresh commit, the backend independently validates the
engagement-owned manifest, the real source bytes, the staged inventory, and the
declared counts before recording the snapshot as `verified`. An API caller cannot
grant that trust state by supplying the label alone.

A sealed manifest names its source tree relative to itself, so an engagement directory can be
moved or cloned and its snapshots still validate and refresh. A snapshot sealed under an earlier
location can carry that absolute path instead; it keeps working while the path names the same
snapshot, and `vigil assess code-snapshot-repair` rewrites it to the relative form in place,
recording each rewrite under `tools/analysis-state/`. Run it with `--dry-run` first, and while no
`code-ingest` is running. Two repairs of the same snapshot never run at once: the second is
refused and can be retried. If a repair is interrupted, readers report the snapshot as
mid-repair; run `code-snapshot-repair` again to restore it.

The backend keeps each snapshot's path as it was recorded, and reads name the copy under the
engagement's current location, so a moved or cloned engagement still points at its own
snapshot; a recorded path that differs stays readable as `recorded_repo_path`. `code-index
build` and `code-index sync` bind only a snapshot that sits under this engagement.

## Refreshing the source

To review a newer revision, update the original directory yourself, for example with `git pull`
or by replacing the files in the manual `source/` folder; Vigil never fetches. Then tell the
operator. It shows the path and inventory, asks the same confirmation, previews the change with
`code-ingest --dry-run`, and publishes a new source generation. Older snapshots stay on disk as
history.

A new generation makes earlier review non-current
([ADR 0026](adr/0026-sealed-source-generations-own-current-code-truth.md)). Once the new
structural index is synced, `vigil assess code-carry` keeps the review of every file whose bytes,
path, review identity (slot types and language), review anchors, cited callables and obligations
are unchanged
([ADR 0051](adr/0051-byte-identical-review-carries-across-source-generations.md)). Carried review
counts toward coverage and the phase gates, and coverage output and the Code tab label it with the
generation it came from. A tier or context-tag change made before the carry applies to the
carried review as it would to any reviewed file: depth-floor triggers are raised for a higher
floor or a newly required family and retired for a lower floor or a family no longer required. A carried review that recorded a finding counts once that finding is
rebound or verified again; until then the file is listed as owed with the step that clears it.
Every other file is refused with one reason and owes a new review, so the architect classifies
only those files and hunters review only them. The threat model carries once every changed, new
and renamed file is classified and none of the files that moved is critical. Proofs, variant
checks and fuzz campaigns are never carried. A generation replaced before Vigil recorded its
structural index and the per-file tier and review-identity stamps, or one replaced without ever
syncing its structural index, carries no review (`index_unrecorded`), and without the tier stamps
no threat model.

Findings bound to the earlier generation read `stale` with a reason. When the cited code is
unchanged, an independent verifier's source observation rebinds the finding (`finding rebind`): it
keeps its verdict and still needs any proof it needed before. Every other stale finding is
verified again.

A refresh waits while hunters hold analysis leases. A different Git checkout of a repository the
engagement already holds is refused until the operator names the existing repository
(`--repo-key`) or asks for a separate one (`--new-repo`). A reference ingest is not refused, and
a checkout that lacks the recorded commit (a shallow clone) is not recognised, so name
`--repo-key` there.

## Phase gating

Two independent signals steer the track.

**Structural and lifecycle readiness is the hard gate.** It covers current
snapshot, index, and threat-model identity plus phase-specific completion:

```bash
vigil assess code-coverage --require-transition-ready <classify-map|hunt|verify-variant|fuzz|complete>
```

**Review quality is advisory steering**, not permission to cross a phase boundary:

```bash
vigil assess code-coverage --cwe-matrix
vigil assess code-coverage --require-gate-pass   # optional strict quality-remediation exit signal
```

Each blocker names a sample of the files, findings or queue items it counts, how many it left
out, and the read that lists them all. Source-identity, current-structural-metadata, and
unreviewed-structural-debt blockers cannot be forced. Ordinary phase-completion blockers may be
crossed only with:

```bash
vigil assess transition-phase <target> --force --reason "<why>"
```

which records a `forced_transition_override` decision naming each blocker. A completed code
track asserts zero durable debt, so `complete` cannot be forced past coverage or readiness
debt; there `--force` opens only the deliverable QC blockers (blind triage, submission QC and
report QC). `--require-transition-ready` marks each blocker that cannot be forced. A weak
quality score should trigger more focused review; `--require-transition-ready` remains the
read-only authority for the target phase's actual blocker set. A successful transition prints
a `Next:` block: the phase tracker, the phase doc to run, the counts, and how to preview the
following edge.

## Re-classifying a reviewed file

A file's review identity is its slot types and its language. Changing either on a reviewed
file reopens the review: the review, its receipts and the depth-floor triggers it raised on the
file are superseded and stay readable, and a fresh attempt is queued. A role change is metadata
and changes nothing else. Variant-check receipts bind the file's bytes, path, language and slot
types, so a tier or role change leaves them current.

A tier or context-tag change reopens nothing. Vigil recomputes what the file owes against the
review on record. On a critical or high file, each family the change makes owed at the depth
floor that the review left below it becomes a pending depth-floor trigger. A pending or queued
trigger the change no longer owes is superseded with its reason (`family_no_longer_required` or
`tier_floor_lowered`), and coverage counts it under `trigger_summary.depth_floor_retired`.
`code-coverage` and code readiness also name those files in `depth_floor_retired_files`, with
each file's current tier, the retired families and reasons, and the read that lists every
retired trigger; it never blocks. While a directed `requeue-triggers` attempt is pending, a
lower floor is measured against the review that attempt suspended. An unclaimed
`requeue-triggers` attempt left with nothing to carry is withdrawn, and the retired triggers it
carried stay retired. Moving a skip-closed file to critical, high or medium does reopen it,
because those tiers cannot be skipped.

A classification that leaves out `role`, `slot_types` or `context_tags` keeps the stored value
and names it in the output. `code-record classify` prints each file's obligation change and
writes it to a `code-record classify` activity entry that names who classified: the dispatch
`--agent-id` names, or the operator. On a large pass it prints a sample, the number left out and
the read that lists them all.

## Inspecting skip accounting

```bash
vigil assess fetch code/files/skip-accounting --paginate
```

Use `'code/files/skip-accounting?repo_id=<id>'` to inspect one analysis repository.
The preview lists current skip classifications with a recorded standard reason and the
latest attempt's queue item and status. `accounted` means the current file satisfies
existing accounting rules. `unqueued` means it has no current attempt.
`needs_closeout` identifies an unclaimed initial attempt, `leased` identifies held or
processing work, and `review_required` covers explicit follow-ups and other attempts
that need inspection. The read does not write classifications, closeouts, or leases.

## Working one part of a repository

`code-dispatch list` and `code-dispatch fetch` accept `--path-prefix <dir>` and
`--path-glob <pattern>`, so a lane can page or claim one subtree:

```bash
vigil assess code-dispatch list --path-prefix src/billing --ids-only > billing-ids.json
vigil assess code-dispatch fetch 10 <agent-id> --path-prefix src/auth --path-prefix src/session
```

A prefix matches whole path segments and is case-sensitive, so `src/auth` covers
`src/auth/login.py` but not `src/auth_extra/`. A glob uses the same case-sensitive
fnmatch rules as `code-dispatch queue`. Repeat a flag to accept several values; every
other filter still applies. The backend applies the scope inside the claim, so `fetch`
never leases a row outside it.

To see which directories hold critical and high files without a successful review, break
coverage down by path:

```bash
vigil assess code-coverage --by-path                               # depth 2, most uncovered first
vigil assess code-coverage --by-path --depth 3 --path-prefix src/billing --json
```

Each row groups an analysis repository's files by their first `--depth` directory
segments and shows files, lines of code, analyzed critical and high files, the same
analysis-status buckets as the summary, unreviewed structural debt, and accounted
skips. The rows add up to the summary totals, and the debt column adds up to the
structural debt that readiness blocks on. Reference repositories never appear.

Each row also counts review depth: `DEEP` files have a successful current review from a
reanalysis, a `deep-manual` dispatch or a `hunt_scope: deep` packet, and `CHWIDE` critical and
high files were reviewed by wide passes only. The `code-coverage` summary and `--cwe-matrix`
add a depth advisory naming critical and high files with signal or findings that have only wide
passes. Depth points at where to review further; it never enters coverage or a gate.

Effort numbers never refuse a closeout. On a critical or high file, each family a closeout leaves
below its tier's effort floor (or does not name, which records it at effort 0) becomes a pending
`depth_floor` trigger, and code readiness lists them as the `depth_floor_triggers` blocker.
`code-dispatch requeue-triggers` sends a directed pass that settles a trigger once it reaches the
floor; `code-dispatch resolve-triggers` records why another pass would not move one
(`reviewed_at_sufficient_depth` when the file was read at depth and the recorded effort understates it).
A family the closeout marks `not_applicable` never raises a trigger and settles one, whatever a
receipt scored for it; on a critical or high file the entry must carry notes saying why, and the
trigger keeps them. A below-floor family no depth-floor trigger names (a close recorded before
they existed, or a file classified critical/high after its review) is listed as
`untriggered_depth_shortfalls` on the coverage gate and code readiness (grouped by tier and family,
with sample paths; `code-coverage --cwe-matrix` lists every row), and it does not block.
A directed attempt sent by mistake is taken back with `code-dispatch withdraw <ids> --reason`
while no lane has claimed it; its triggers return to pending.

A file whose code runs only in the browser is classified with the `client-bundle` context tag: it
owes the browser families (web-app-injection, open-redirect, prototype-pollution,
secrets-exposure and injection) and lists the server-only ones as optional. A family a current
`vuln_family_exclusion` decision rules out for the engagement is owed by no file; claims list it
with the ruling.
A source-review receipt's `cwe_coverage` is held to the closeout's rules, because the harness
merges both into one effort per family: a canonical family named once, an effort from 0 to 100, and a
confidence of high, medium or low. One refusal names every problem.

A file counts as analyzed once it has a successful review. The `code-coverage` gate
also lists, in `uncovered_high_risk_files`, analyzed critical and high files whose
receipts leave a function or `<top-level>` segment unproven, unless a finding is
linked to the file or every applicable family is marked not applicable. Readiness for
`verify-variant`, `fuzz` and `complete` reports those files as the
`structural_coverage_unresolved` blocker. A successful review also clears a file whose structural
index is degraded, unsupported or a truncated artifact from structural debt; the default
`code-coverage` view still counts those files under "Reviewed Over Structural Debt", and
`vigil assess fetch 'code/files?structural_debt=reviewed'` lists them.

The default `code-coverage` view prints one line per analysis repository with its admitted, queued,
finished and reviewed files, so a repository that was ingested but never queued or hunted shows
without knowing its id. An analysis repository whose file hashes match another analysis repository's
is a byte-identical copy that owes its review a second time: ingest warns about it and the
per-repository line names the other copy. Re-ingest the copy nobody is reviewing with
`--role reference`; a reference copy owes no review, so neither repository names it afterwards. `vigil assess code-dispatch stats --repo-id <id>` counts one repository's
queue lanes.

## Runtime proof owed

When a verifier accepts the source evidence but cannot run the decisive test, it records
`pending_runtime_proof` with a next test: the hypothesis, the observation that would confirm it,
the observation that would falsify it, and whether the test looks local or live. The operator
prepares proof work from that plan. The route hint is a suggestion and grants no scope or
approval. See [proof work](engagements.md#proof-work-and-continuation).

## ctags

`code-ingest` generates an advisory, generation-bound ctags index under the
engagement's `tools/analysis-state/ctags/` tree. It never writes a `tags` file into
the source repository.

macOS ships BSD ctags, which is limited; `brew install universal-ctags` gives
richer tag data (signatures, kinds, line numbers). Vigil resolves a trusted
executable outside the analyzed repository and indexes only manifest-admitted
files. Without trusted ctags, agents fall back to grep-only cross-references.

## Mid-engagement code analysis

Code analysis can also run alongside web testing when source is discovered during
an engagement — an exposed `.git`, source maps, a backup download. The operator
enables the code track with `vigil engagement add-track <key> code`, asks you to
confirm the source and that you trust its build and test code to run inside the Vigil
runtime, and dispatches code specialists from the current session. A separate
`--mode code` session is optional; each session loads one operator workflow.
