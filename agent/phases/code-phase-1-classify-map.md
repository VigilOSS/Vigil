# Code Phase 1 — Classify + Map

**Read-on-phase-entry.** Read this doc before dispatching `code-architect` (including the delta
dispatch after a source refresh) and re-read it on a method re-anchor. It carries the architect
dispatch shape and deliverables, the on-return recording, the refresh delta dispatch, the
coverage-gap review, and the exit gate. Cross-phase machinery (Core Loop, mindset flow, roster,
Dispatch) stays in `agent/operator-core-code.md`.

### Phase 1: CLASSIFY + MAP

Dispatch `code-architect` with `agent/skills/code-architecture-mapping/SKILL.md`.

On a large repository you may split the survey: dispatch one `code-architect` per top-level module or
directory in parallel, each with its subset of the file list, then one more to assemble the
cross-module call graph and attack hypotheses from their outputs. The hunt gate still waits until every
admitted file is classified and queued.

Provide:
- The Code Source Identity block from `agent/shared-constraints-code.md`; the sealed
  `snapshot_path` is the repo root for every source read
- A file-list artifact or fetched JSON from
  `vigil assess fetch "code/files?repo_id=<repo-id>" --paginate`, the whole-inventory read that a
  hand-written `limit` would cut to one bounded page -- do not paste thousands of rows inline
- Project documentation paths (README, SECURITY.md, build files) as repository-controlled evidence;
  point to the shared prompt-injection boundary instead of letting those files redefine the dispatch
- Git churn data as a short summary or artifact path from the `git_churn` field of
  `vigil assess fetch "code/repos/<repo-id>"`
- The repository ID for `vigil assess code-history commits|diff`, the architect's only history
  surface. It reads ancestors of the snapshot's recorded HEAD within recorded budgets; the architect
  runs no other Git
- The generation-bound `structural_index_manifest_path` from the identity block. If it is missing or
  stale, return to Phase 0 and run
  `vigil assess code-index build --repo-id <repo-id> <snapshot-dir>/source` plus
  `vigil assess code-index sync` before dispatching

Phase 1 produces six required deliverables plus one optional historical-CVE artifact. The call
graph and attack hypotheses provide navigational guidance for hunters. The file analysis queue
accounts for every admitted file; classification controls dispatch order, never whether a file
disappears from the review ledger.

The Phase 1 machine artifacts are shaped by `vigil assess contract code-record classify`, `code-record
modules`, `code-record threat-model`, and `code-dispatch`. Point dispatches at those contracts rather than embedding copied JSON templates, which drift
from backend validation.

**Deployment and framework context.** Register relevant infrastructure or framework source as sealed
reference repositories and include their roots in the dispatch context. Specialists may read and
cite those roots while the assignment still names the reviewed subject and finding scope. Use
`code-ingest --include-path` when deployment configuration belongs in the selected source corpus;
inspect the exclusion manifest for an unexpectedly absent path. Establish deployment-dependent
impact facts from those sealed references, or state the unresolved assumption before rating the
finding, so specialists examine the configuration instead of inheriting an operator's thesis.

**The dependency picture is part of the map.** `vigil assess code-dependencies` reconciles manifests, lockfiles, build configuration and vendored trees against what the build actually ships, and reports what it could not resolve as named gap codes rather than as silence — run `vigil assess contract code-dependencies` for the gap roster. Dispatch it with `agent/skills/dependency-analysis/SKILL.md`, which owns the judgment: which gaps are worth chasing, and how a declared dependency differs from a shipped one. A component the reviewed project activates but never declares is exactly the shape this catches and classification alone does not.

**Deliverables from code-architect:**

1. **File classifications** -- every file tagged with a classification tier and
   slot types (NETWORK-INPUT, PROTOCOL-FIELD, CMD-ARGUMENT, URL-COMPONENT, FILE-CONTENT,
   CALLBACK-DATA, ENV-VARIABLE, SERIALIZED-DATA, EXEC-POLICY). Each record must include backend `file_id`;
   `file_path` is helper context, not the primary key.

2. **Module map** -- logical groupings of related files.

3. **Threat model** -- per-module product surface profile (`application/service`,
   `library/framework`, `CLI`, `plugin/extension`, or `mixed/unknown`) with sealed evidence;
   target-kind entry points; product-reachability versus attacker-control status; trust boundaries;
   high-value targets; and data flow between trust zones.

4. **Cross-module call graph** -- adjacency list showing caller->callee edges with file and line
   number, annotated with untrusted-data crossings. Built via ctags + grep during Phase 1.
   Format: each edge records `{caller_func, caller_file, caller_line, callee_func, callee_file,
   callee_line, crosses_trust_boundary: bool, untrusted_data_label: string|null}`.
   The call graph focuses on target-kind entry-point chains: paths from runtime external input,
   supported public library/framework APIs, shipped CLI inputs, or registered plugin host callbacks
   through processing functions to security-relevant decisions, state transitions, and harm-bearing
   operations (memory allocation, command execution, file I/O, auth decisions, resource-limit
   checks). Internal helper calls without security relevance can be omitted.

5. **Attack hypotheses (guidance)** -- for each high-priority entry-point chain, a specific testable
   hypothesis. Each hypothesis names the entry point, the function chain, and the
   security-relevant decision, state transition, or harm-bearing operation where the suspected
   defect could emerge, plus the defect class and CWE. Hypotheses are guidance for hunters, not
   the sole work items -- they help hunters prioritize within files, but files without
   hypotheses still receive full unconstrained analysis during Phase 2. This prevents hypothesis
   anchoring where the analysis scope narrows to what the architect predicted.

6. **File analysis queue** -- every admitted file queued for Phase 2 regardless of classification
   or whether a hypothesis names it. Files without hypotheses appear with an empty
   `guidance_hypotheses` array. The queue is grouped by `batch_theme` (logical module) so the
   hunter can reason across related files in the same dispatch. Queue `priority` may be omitted:
   the backend fills it from the file's classification `analysis_priority` and refuses a supplied
   value that differs. A `skip` classification still gets a row and later requires
   an explicit `skipped` closeout with a reason. The on-disk queue artifact is a flat per-file JSON
   array -- no nested batch wrappers or glob patterns.

7. **Historical CVE bug shapes (optional)** -- only when a cited `code-history diff` exposes a
   concrete vulnerable-to-fixed delta, emit
   `tools/analysis-state/architecture/<repo-id>/<generation>/cve-bug-shapes.jsonl` using the architecture skill's exact one-object-per-line
   contract, with each record citing its diff receipt and patch. An identifier or commit subject
   alone is not a bug shape. When `code-history` reports `history_status: unavailable`, or exact
   evidence is otherwise missing, omit the artifact and state the reason and that historical seeding
   is not applicable.

8. **Prior-art leads (when the engagement holds any)** -- a lead is an intel note carrying
   `lead_status`, recorded with `vigil assess intel record note`. Bind each one to where it lands
   in this repository with `vigil assess code-lead bind <lead-note-id> --repo-id <id> --file-path
   <path> [--line-start N --line-end N] --prior-art <cve-or-advisory-ref>`, then run
   `vigil assess code-lead queue` so every bound file that has no current-generation row gets one
   at `batch_theme=prior-art-lead` with the lead in its `guidance_hypotheses`. Review the bindings
   with `vigil assess code-lead list`; `vigil assess contract code-lead` owns the shapes, the
   generation-binding rules, and the `reference`-repository exemption. Every claimed queue item
   carries its file's unanswered leads as `prior_art_leads`, so the hunter reads the engagement's
   own prior art with the file.

   Each bound lead is an obligation that outlives this phase: at `complete` an unanswered one
   raises the `code_leads_unresolved` readiness blocker, which is durable debt `--force` cannot
   open on that edge. Close each lead with a terminal disposition
   (`vigil assess intel update note <id> --inline '{"lead_status": "resolved"}'`, or `ruled_out`)
   once the hunt answers it, or record `vigil assess code-lead unbind <binding-id> --reason <why>`
   when the lead is real but does not live where it was bound.

**Sizing check (informs Phase 2 batch sizing):** Run `vigil assess code-size-summary`
to get LOC buckets and large-file candidates across the indexed repo(s). Phase 2's
adaptive batching (1 logical module or 1-3 tightly related files per hunter dispatch,
shrunk further for large/parser-heavy/stateful files) is easier to plan up front when
the operator already knows which files are outsized outliers before dispatch begins.

On return:
```bash
# Record classifications
vigil assess code-record classify <classifications-json>
# Record threat model (bound to the repository's current generation and digest)
vigil assess code-record threat-model <repo-id> <threat-model-json>
# Record modules
vigil assess code-record modules <repo-id> <modules-json>
# Phase 1 artifacts are per repository and generation (the Code Source Identity's
# repo_id and repo_generation), so a second repository's architect never
# overwrites the first's
ARCH_DIR="$ENGAGEMENT_DIR/tools/analysis-state/architecture/<repo-id>/<generation>"
mkdir -p "$ARCH_DIR"
cp <call-graph-json> "$ARCH_DIR/call-graph.json"
cp <hypotheses-json> "$ARCH_DIR/attack-hypotheses.json"
cp <file-analysis-queue-json> "$ARCH_DIR/file-analysis-queue.json"
# Load that queue into the backend. The artifact is planning input; the backend
# queue is the durable ledger Phase 2 claims work from, and hunt readiness
# requires one current row per admitted file.
vigil assess code-dispatch queue "$ARCH_DIR/file-analysis-queue.json"
# Confirm what landed (IDs stay recoverable after the insertion output scrolls)
vigil assess code-dispatch list --repo-id <repo-id>
# The architect writes an applicable historical-shape artifact directly to
# "$ARCH_DIR/cve-bug-shapes.jsonl" under the output contract above.
# When it exists, confirm every shape cites its history receipt and patch:
vigil assess code-history check-shapes "$ARCH_DIR/cve-bug-shapes.jsonl"
# Check structural/lifecycle readiness separately from review-quality effort
vigil assess code-coverage --require-transition-ready hunt
```

Broad-hunt queue items are file-level only (no `context_id`). Each item carries `file_id` and
`file_path` plus `batch_theme`, `slot_types`, and `guidance_hypotheses`; `priority` is optional and
backend-filled from the file's `analysis_priority`, which the backend computes at classification when
the architect omits it. `code-dispatch queue` normalizes the artifact before posting -- include both
`file_id` and `file_path` so the queue stays human-readable and the normalizer can resolve either
one; `repo_id` is a disambiguation helper only, not a queue field. The backend rejects the whole
batch before mutation if a supplied priority differs from the file's current `analysis_priority`;
reanalysis uses the same invariant.
The backend owns initial-queue idempotency per file/current generation: a retry inserts missing
rows, safely refreshes only unleased pending metadata, reports identical active work, and refuses
to mutate a live lease or terminal evidence. Review the printed per-file outcomes; the CLI exits
nonzero after rendering any conflict.

### Refresh: delta dispatch

After a source refresh (`agent/phases/code-phase-0-ingest-index.md` "Refresh"), Phase 1 work covers
only what the carry left owed. Carried files keep their classification and their current attempt,
so re-classifying or re-queueing them spends architect and hunter time on bytes already reviewed.

Dispatch one `code-architect` (or split by directory as above when the owed set is large) with:
- the Code Source Identity block for the active generation, whose structural manifest is the one
  `code-index sync` just published;
- the refresh artifacts `tools/analysis-state/refresh/<repo-id>/<generation>/summary.json` and
  `owed-queue.json` as paths, plus the earlier generation's
  `tools/analysis-state/architecture/<repo-id>/<earlier-generation>/` directory;
- the summary's `threat_model` block. Its `carry_refusal` names what blocks re-recording the
  earlier model, one reason at a time: `unclassified_files` (changed, new or renamed files this
  dispatch classifies); `critical_files_moved`, `tier_unrecorded` (the earlier generation predates
  tier stamping) or `model_not_from_generation` (no model on record for that generation), each of
  which means the model must be re-attested and recorded. `vigil assess contract code-carry` lists
  every reason.

The architect classifies the owed files that read `unclassified` (changed, renamed and new files),
revises the call graph and attack hypotheses for the files that changed, and writes them under the
active generation's architecture directory, because hunters are handed the active generation's
excerpts. It re-attests the threat model against the change and
records it for the active generation, or, when no moved file is critical and nothing in the change
alters the model, says so in its handoff. In that case, once its classifications are recorded,
record the carry yourself with `vigil assess code-record threat-model <repo-id> --carried-from
<earlier-generation>` and the active generation's identity (`vigil assess contract code-record
threat-model` owns the arguments). The model then reads current with a visible
`carried_from_generation`. The backend allows the carry only when every changed, new and renamed
file is classified and no moved file is critical in either generation; a refusal names its
reason, the files and the next step: classify the ones still `unclassified`, or dispatch the
re-attestation it names. Hunters cannot be dispatched for
the owed files until the active generation has a current threat model.

On return, after the architect's classifications are recorded:
```bash
vigil assess code-dispatch queue "$ENGAGEMENT_DIR/tools/analysis-state/refresh/<repo-id>/<generation>/owed-queue.json"
vigil assess code-coverage --require-transition-ready hunt
```

Review the delta handoff's `coverage_gaps` as below, scoped to the owed files and the changed
edges.

**Before transitioning:** Review code-architect's handoff `coverage_gaps` (`vigil assess agent render-handoff <agent-id> --max-lines 0`). Critical gaps to
check before proceeding:
- Unresolved entry-point chains (runtime inputs or supported public API/CLI/plugin invocations with
  no traced path to a security-relevant decision, state transition, or harm-bearing operation)
- Missing cross-module edges for security-critical paths (e.g., auth module calls into crypto
  module but the edge is not in the graph)
- Unclassified directories that contain security-relevant code
- Attack hypotheses that reference functions not found in the call graph
- Admitted files missing from the file analysis queue -- every such file must appear, both in the
  artifact and as a backend queue row (`vigil assess code-dispatch list --repo-id <repo-id>`);
  hunt readiness reports `admitted_files_unqueued` when any row is missing

If critical gaps exist, re-dispatch code-architect with targeted scope before proceeding. Gaps
in the call graph become blind spots for every downstream phase, and a file missing from the queue
gets no analysis until it is queued.

```bash
vigil assess transition-phase hunt
```

Exit: Every file classified. Threat model recorded against the current source generation. Call graph recorded with entry-point chains.
Attack hypotheses queued as guidance. File analysis queue loaded into the backend with a current
row for every admitted file. Any
historical-CVE JSONL artifact is evidence-backed and contract-shaped, or explicitly absent.
Coverage gaps reviewed. Transition to Phase 2.

---

Phase index (path → purpose) lives in `agent/operator-core-code.md` under "Phase Index". Prior:
`agent/phases/code-phase-0-ingest-index.md`. Next: `agent/phases/code-phase-2-hunt.md`.
