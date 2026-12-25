# Code Phase 0 — Ingest + Index

**Read-on-phase-entry.** Read this doc on entering Code Phase 0, on a source refresh in any phase
("Refresh" below), and on a method re-anchor (`agent/operator-core-code.md` Core Loop). It carries
the ingest → index → sync → verify walkthrough, the refresh walkthrough and the exit gate. Phase 0
is operator-mechanical and dispatches no agent.

### Phase 0: INGEST + INDEX

Complete `agent/operator-core-code.md`'s Source confirmation step first. Use the confirmed
original directory returned by `vigil engagement mode --json`, or a project subdirectory
within the manual source folder. Ingest directly; the sealed snapshot is the audit copy.

```bash
# 1. For recovered browser source maps, extract first, review the manifest, then run the
#    separate code-ingest command this prints.
vigil assess code-sourcemap-extract "$ENGAGEMENT_DIR/source-maps/<name>"

# 2. Ingest the confirmed directory (or the printed source-map handoff)
vigil assess code-ingest "<confirmed-source-directory>" --name <project-name> --language <primary-lang>

# 3. Run the build command the ingest summary prints under "Next:"; it carries the repo_id and the
#    "Sealed source:" path that code-index binds to.
vigil assess code-index build --repo-id <repo-id> <sealed-source-path>

# 4. Sync structural metadata to the backend
vigil assess code-index sync --repo-id <repo-id>

# 5. Check the source/index transition contract separately from review-quality warnings
vigil assess code-coverage --require-transition-ready classify-map
```

`code-sourcemap-extract` writes a traversal-safe, content-addressed source tree and a manifest that
accounts for rejected paths, malformed maps, missing content, and duplicate names. Changed maps need
`--refresh`; the extracted tree is the covering representation, not a second copy of the bundle.

**What ingest admits.** `code-ingest` publishes a content-addressed, read-only sealed copy under
`tools/analysis-state/code-snapshots/` (the origin stays provenance, never an analysis root), records
every excluded entry in a manifest, and captures Git HEAD, branch, and dirty state as data without
running anything the repository's config, attributes, or hooks name. The default policy excludes
`vendor/` and `env/` only when they hold package-manager or virtualenv output, plus `.phps`
source-display copies and minified JavaScript/CSS. A copied-in project, or a `vendor/`/`env/`
holding no tool output, is admitted as source; when such a directory is a quarter or more of the
admitted set, the ingest summary names it and the `--exclude-path` that drops it. Re-admit with
`--include-path '<dir>/**'`, `--include-minified`, or `--include-skipped`; `code-index build` warns for
each excluded directory a PHP include reaches. Inspect the exclusion manifest whenever a path you
expected is absent.

Ingest prints the authoritative `repo_id: <id>`, active generation, source-manifest digest, sealed
snapshot path, total LOC with the captured bytes (naming long-line files whose LOC understates their
size), and the exact follow-up commands through the Classify + Map step. The backend assigns each file an
integer `file_id`; read the mapping with `vigil assess fetch "code/files?repo_id=<repo-id>"
--paginate`, since without `--paginate` the route serves one bounded page and later ids read as
missing. An exact reingest reuses the snapshot and generation; an analysis-relevant change creates a
new generation and keeps older snapshots as history ("Refresh" below). A repository that predates the current
snapshot format must be reingested, reindexed, and have its threat model rebound before readiness.

**What the index records.** `code-index build` parses the exact sealed bytes, one resource-limited
child process per file (`--jobs`), falling back to a bounded streaming security scan when a file
crosses the parser boundary. Each per-file artifact holds the function map, `<top-level>` file-scope
segments, entry points, sinks, exports, and call sites, and is marked `complete`, `degraded`, or
`unsupported` with its unavailable or truncated dimensions. The manifest's `path_to_index` map is the
only supported file-to-index lookup; its values are relative to the `structural-index/` root, and
`vigil assess code-index show <path>` prints one file's artifact, status first, after checking it
against the current published index. The
artifact path carries an indexer digest, so rebuilding after a Vigil upgrade writes a new immutable
artifact for sync to publish. `code-index sync` validates every file against the backend
inventory before an all-or-none write. If tree-sitter is unavailable, fix the local `uv` environment
and rerun; never skip structural indexing for a fresh engagement.

The function map and `<top-level>` segments are the hunter's completeness anchor
(`agent/shared-constraints-code.md` §2); sinks, exports, and import targets are advisory navigation,
not a scope limit. An advisory ctags index, when trusted ctags is available, is bound to the same
generation and digest.

```bash
vigil assess transition-phase classify-map
```

Exit: the sealed snapshot is verified and structural metadata is current for every admitted file in
its exact generation. Degraded, unsupported, or truncated artifacts remain visible coverage debt but
do not block Classify + Map or Hunt; route those files through direct sealed-source review in Phase
2, whose durable receipts are a non-overrideable requirement before Verify + Variant. ctags stays
advisory.

### Refresh

A refresh is any re-ingest that creates a new generation of a repository the track already
reviews: a newer revision the human placed in the original directory, or a changed admission
boundary (`--include-path`, `--exclude-path`). The goal is the new generation fully accounted for at
the least re-review: every file whose bytes, path and review anchors are unchanged keeps its review
through carry, and every other file gets a normal attempt. It applies in any phase, after the
human has answered `agent/operator-core-code.md` "Source confirmation".

```bash
# 1. Preview: counted changed, metadata-only, renamed, new and retired sets, plus open leases
#    (--json lists the paths)
vigil assess code-ingest "<confirmed-source-directory>" --name <project-name> --dry-run

# 2. Publish the new generation; the same directory and name refresh the same repository
vigil assess code-ingest "<confirmed-source-directory>" --name <project-name>

# 3. Index the new generation, as the ingest summary prints under "Next:"
vigil assess code-index build --repo-id <repo-id> <sealed-source-path>
vigil assess code-index sync --repo-id <repo-id>

# 4. When "Next:" names code-carry (the earlier generation left terminal attempts):
#    preview the carry, read the summary, then apply it
vigil assess code-carry --repo-id <repo-id> --dry-run
vigil assess code-carry --repo-id <repo-id>
```

- **Drain leases first.** The refresh commit and the carry apply are both refused while the
  repository has `processing` analysis leases, and the dry run warns about them early. Let each
  lane finish, or recover it per `agent/operator-core-code.md` "Queue, leases, and leads": a lease
  claimed against the replaced generation can no longer close, so its work would be lost.
- **Keep one repository per codebase.** When the directory is a different checkout of a
  repository this engagement already holds, ingest refuses and names both choices: `--repo-key
  <existing>` refreshes that repository; `--new-repo` creates a separate one, which owes every file
  again and is right only for a deliberately separate review. A reference ingest (repository role
  `reference`) of the same project is never refused. The check needs the recorded commit in the new checkout; a shallow
  clone passes unchecked, so name `--repo-key <existing>` yourself when you know it is the same
  codebase.
- **Metadata-only files are not reopened.** Churn or CVE-history that moved on identical bytes
  changes ranking only: the file keeps its classification, is not counted as changed, and carry
  judges it like any unchanged file.
- **Read the carry summary before applying.** `kept` files will hold a current attempt labelled
  `carried_from_generation`. `refused` gives each refused file one reason (`by_reason`); each is
  owed a normal attempt. `owed` is every current file with no accounted terminal attempt (new,
  changed, renamed, refused, never queued), each row with its `owed_reason`. A kept file whose
  carried review recorded a finding that still reads stale counts only once that finding is
  current: it is kept (`kept_pending_rebind`) and also owed with `owed_reason:
  finding_not_current`, and its row names the `finding rebind` or `finding verify` that clears it.
  A file whose current attempt is done but does not count (a kept review whose finding was killed,
  merged or linked as a variant) is owed with `owed_reason: reanalysis_required`; its row names
  the `code-dispatch reanalyze` that re-reviews it, and the summary prints those commands beside
  the owed queue. The owed queue leaves both kinds out: it holds only files an initial
  `code-dispatch queue` accepts. `dependents` lists kept files with an import or call edge into a
  changed file: a pointer for a directed re-review where you judge it worthwhile, never an
  obligation. `threat_model.carry_allowed` says whether the earlier model may be re-recorded.
  `stale_planning_artifacts` names the Phase 1 artifacts that exist only for the earlier
  generation. `variants_stale` and `fuzz_stale` count Phase 3 variant checks and Phase 4 fuzz work
  that do not carry and are owed again in their phases. Each set prints a bounded sample and its
  `full_list`; `code-carry --list <set>` pages the rest. `vigil assess contract code-carry` owns
  the summary and set shapes.
- **A repository-wide refusal has a structured cause.** `indexer_changed` means the structural
  indexer differs between the two indexes (a Vigil upgrade), so callable identities cannot be
  matched and nothing carries. `index_unrecorded` means the replaced generation lacks a recorded
  index or a per-file tier or review-identity stamp (`cause: predates_recording`, a generation
  promoted before Vigil recorded them, or `index_never_synced`), so nothing carries from it
  either; without the tier stamps its threat model cannot carry. `boundary_changed` means the admission boundary moved; carry still
  proceeds for every file whose admission did not change.
- **Applying writes the hand-off files.** The apply writes `summary.json` and `owed-queue.json`
  under `tools/analysis-state/refresh/<repo-id>/<generation>/`. Continue with
  `agent/phases/code-phase-1-classify-map.md` "Refresh: delta dispatch", then route stale findings
  per `agent/operator-core-code.md` "Source confirmation".

The refresh is done when `vigil assess code-coverage --require-transition-ready hunt` reports the
active generation's index, threat model, classifications and queue complete. Then continue the
phase the track is in.

---

Phase index (path → purpose) lives in `agent/operator-core-code.md` under "Phase Index". Next: `agent/phases/code-phase-1-classify-map.md`.
