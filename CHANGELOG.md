# Changelog

Notable changes to Vigil. Format follows [Keep a Changelog][keepachangelog];
versioning follows [Semantic Versioning][semver].

Durable design decisions live in [`docs/adr/`](docs/adr/).

## [2.19.2] - 2026-12-27

### Changed

- Submission QC, Blue, alert-triage, incident-verification and remediation prompts are shorter. Report writers
  follow one authoring procedure in the report-generation skill, and submission QC loads only the sections it
  checks against.

## [2.19.1] - 2026-12-26

### Fixed

- After an authored submission, `vigil assess export submission` requires `--body <path>` or
  `--from-finding` on each re-render. The receipt identifies the body source and SHA-256 digest.
- `vigil assess finding link --intel` resolves intel IDs through the engagement API before linking.

## [2.19.0] - 2026-12-24

### Added

- `vigil assess code-carry --repo-id N` carries code review forward after a source refresh. A review of a file
  carries when the file, every file the review cites and every cited function are byte-identical and the file's
  review identity is unchanged; each refused file names one reason. Carried reviews count for coverage and
  readiness and are labelled with their origin generation. `--dry-run` previews, `--list <set>` pages any set,
  and every run writes `summary.json` and `owed-queue.json` under `tools/analysis-state/refresh/`.
- `vigil assess finding rebind <slug>` lets an independent verifier rebind a finding whose cited source is
  unchanged, backed by a `source_observation` receipt on the active generation. Stale findings show why they
  are stale: `cited_source_unchanged`, `cited_source_changed`, `cited_file_removed` or `binding_invalid`.
- `code-record threat-model --carried-from G` re-records an earlier generation's threat model when every moved
  file is classified and none is critical.
- `code-ingest --new-repo` creates a separate repository from a checkout that shares history with an existing one.

### Changed

- `code-ingest --dry-run` prints counted sets (unchanged, changed, metadata-only, renamed, new, retired) and warns
  about open analysis leases; a refresh prints its per-file counts and the `code-carry` next step.
- A churn or CVE-history change on identical bytes updates ranking only and no longer reopens review.
- A refresh that creates a new generation, and a carry apply, are refused while analysis leases are processing.
- `code-ingest` refuses a second checkout of a repository already under analysis and names `--repo-key` or
  `--new-repo`.
- `code-coverage` shows carried reviews beside analyzed ones, and the UI labels carried reviews and stale reasons.
- Proofs, variant receipts and fuzz campaigns never carry; generations refreshed before this version carry nothing.

### Fixed

- A lead binding carried across a rename takes the file's new path.

## [2.18.0] - 2026-12-24

### Added

- `vigil assess agent close --dispatch-id N` closes a dispatch by its numeric id, including rows whose agent id
  cannot appear in a path. The backend refuses new agent ids containing `/`, `\`, `?`, `#`, `%`, whitespace,
  control characters, `.` or `..`.
- `vigil assess coverage --state` filters coverage rows by state, and hosts whose discovery did not finish
  read `discovery_incomplete`.
- `ingest endpoints --method` records a route's verb. Routes ingested without one are stored as `UNKNOWN`
  and upgraded in place when a verb is learned.
- `block-technique --retry-state settled` records a wall that needs no retry.
- `artifact search --linked-finding` filters artifacts by exact finding link. `finding list --json` includes
  links and provenance.
- Specialists keep their role across compaction in Claude Code, Codex, OpenCode and ZCode. Hook claims
  live in `.vigil-hook-claims/` and stale claims are reaped.

### Changed

- Kali runs credit probe coverage only when an HTTP status is recovered; other runs record `attempted`.
- Relayed OOB callbacks are attributed to the origin IP. Run `vigil oob restart` once after updating.
- Artifact links stay stable across re-registration; finding writes register referenced artifacts
  implicitly and report post-commit index failures as advisories.
- Code-track progress, stats and coverage report per repository, list structural debt that was reviewed,
  and say why a file is not yet accounted for. Killing or merging a finding lists the files that lose their
  anchor.
- Variant dispatches are stamped `verify-variant`; a code-variant-hunter without `--finding-slugs` runs `hunt`.
- `record-probe` warns on placeholder path tokens, and kali skips auto coverage rows whose path the shell
  would expand.
- Finding verify checks `evidence_ref` paths, and reply exports print internal-reference advisories.
- The resume brief lists open walls first, counts them, and names dispatches with no activity.
- Interpreter flags before a script (`python -I`, perl, ruby, node) are parsed when resolving a kali target.

### Fixed

- A refused kali finalize no longer stays pending forever; `sweep-orphans` retries and replays finalize
  records and leaves young rows alone.
- Duplicate blocked-technique writes return 409 atomically.
- Handoff writes no longer report a false 409; artifact register and search time out instead of hanging.
- OpenCode `operator-*` variants compact and restore as the operator, not as a specialist.
- Dispatch close hints print commands that work for every agent id.

## [2.17.0] - 2026-12-24

### Added

- `vigil assess agent packet <id>` checks a dispatch's packet and standing brief against the recorded digests
  and refuses on any mismatch. The launch message names the dispatch id and says to run it first.
- `vigil assess kali stop <run>` stops one running kali command and its own process tree, including a
  child that outlives its root.
- `vigil assess fuzz` runs fuzz builds and campaigns through a shipped driver that checks containment, source
  identity, the sealed snapshot and the built binary, so fuzz engineers no longer write that driver themselves.
- `vigil assess code-index show <path>` prints one file's structural index entry.
- `vigil assess work-buffer release <ids> --agent NAME` frees only the claims that agent holds.
- `vigil assess log --replay` records activity rows that a client hook could not deliver. Every client hook
  now spools such rows instead of dropping them, and `vigil client-check` and the resume brief report them.
- `finding record --surface-id` links a finding to the surfaces it covers.
- `agent start --finding-slugs frozen` on a code-variant-hunter freezes the repository's current Phase 2
  root set, read from `code/variant-parents`.

### Changed

- A successful `transition-phase` prints what comes next: the phase tracker, the doc for the new phase, counts,
  a review recommendation and the stage gaps it leaves behind, as advisories.
- `check-phase-readiness` exits non-zero only when `transition-phase` to that phase would refuse, unless
  `--strict`; its preview checks the gate of every phase the move skips.
- `agent start` refuses code-track and lease-bearing dispatches whose phase cannot be resolved, code roles
  without a current threat model, and unknown credential ids. The packet carries role defaults, the constraints
  bundle to load, each skill's technique tag and, for a lane given its fetch JSON, the lease keepalive command;
  receipts carry the defaults applied and a running-agent count.
- A discovered surface blocks the report only when a finding is linked to it. Surfaces that only share a host
  with a finding are listed as an advisory.
- Blue `transition-phase report` names findings with no review verdict as an advisory, and a
  `no_containment_required` row clears only the findings it names (an unnamed row only when one finding is in
  scope).
- Blind-triage verdicts stay current until the rubric version changes. Code `complete` reads blind-triage
  verdicts and no longer flags false-positive findings.
- Code-track readiness blockers list the items they count and the command that clears them. The backend
  computes `analysis_priority` when the architect omits it, and `code-dispatch queue` items may omit
  `priority` (the file's stored value is used). `code-index sync` reports structural indexes built
  by earlier versions as needing a rebuild.
- Kali verbs default `--timeout` to 300 seconds. Kali notes an identical earlier run on the same host without
  refusing it. host-exec refuses an `--intent` longer than 200 characters instead of cutting it, and blue
  engagements validate host-exec technique tags.
- Every cut output says what it left out and how to read the rest: list-skills (`--grep`), list-references,
  the resume brief (`--all-cells`), activity reads, kali job and command-run output, logs and handoff renders.
- After compaction, client hooks verify the operator mode themselves and state which engagement files exist.
  Tool hooks fail open on transient errors; STOP is kept for binding and identity failures. Every client logs
  the same tool set.
- Finding merge, relocate, link and retract take `--agent-id`. Containment and tier details no longer trigger
  claim review. Report readiness notes findings whose prose predates a claim change.
- Prompts describe what the CLI now prints and enforces, and replace step-by-step rituals with goals and a
  done-check. Low-value analyst findings are parked as drafts instead of dropped.

### Fixed

- `fetch activity-entries` no longer claims a page holds every remaining match.
- The dns-discovery stall kill stops only its own run.
- A kali job stopped by its deadline is recorded as timed out.
- `kali tool-help` exits non-zero for a missing binary, and `auth status --probe` usage errors exit non-zero.
- Codex compaction text no longer says no operator mode is selected, and Claude `-c` counts as a resume.
- An unknown CLI action with several near matches names a runnable `--help` command for each.

## [2.16.0] - 2026-12-23

### Added

- `vigil assess host-verdict record` records a web host tested and found clean, citing the probe runs
  that tested it; `host-verdict list` shows them. The backend refuses probe runs from another host and
  blocked, errored or WAF-challenged runs, and a verdict stops counting if a cited run is later recorded
  as blocked.
- Blue engagements can make read-only https GET and HEAD calls to declared tenant API hosts.
  `vigil blue engage` declares the hosts the shipped platform skills use, and
  `vigil blue tenant-api add|list|remove` manages the list. Writes, request bodies, redirects, ports
  other than 443, and proxy, resolver and Alt-Svc flags are refused.

### Changed

- A web host counts as having a verdict when it has a verified finding, a tested-clean host verdict,
  or a completeness deferral. Unverified findings no longer clear a host, and the readiness blocker names
  them, the rule that classified the host, and the command that clears it.
- A WAF-challenged kali probe is recorded as `blocked` and earns no coverage. Only a run whose output
  is one response is labelled a WAF challenge; multi-response runs report the signature without labelling
  the run. A failed process keeps its own non-zero exit code, and the JSON result carries the WAF and
  transport details.
- `kali --phase` accepts code-track phase names and records the audit tag.
- `start-swarm --workers` defaults to covering every item. `code-record fuzz-campaign` takes
  `--agent-id`. Fuzz rationale and triage fields accept line breaks. The CLI sorts slug lists and refuses
  duplicates. `resolve` accepts `-` and `_` spellings. `code-record modules` warns instead of refusing
  except for placeholder names.
- The dispatch packet shows the runtime tier.
- Refusals name the cause and the next step: depth-class blockers list their coverage-item ids,
  code-dispatch and closeout refusals name the release and reclassify commands, and scope refusals in blue
  engagements name `vigil blue tenant-api add`.
- Operator, role, rule, skill and reference prompts agree with each other and with the CLI: one blue
  confidence scale and look-back anchor, transition checks described as the code runs them, Phase 5
  verdict requirements for LOW and INFO findings, `$ENGAGEMENT_DIR` paths, returns that reason instead of
  restating backend rows, and skills that use only tools the runtime image ships.

### Fixed

- `finding merge` no longer reports a concurrent write as a version conflict when no version was given.
- The nuclei sweep runs the info-level technology and exposed-panel templates it names.
- Recording a host verdict refreshes the engagement summary.

## [2.15.0] - 2026-12-23

### Added

- Scope entries accept mid-label wildcard patterns such as `*test*.example.com`, in allow and
  deny lists. Carve-outs are enforced by the scope oracle, recon filters, the crawl fence, the
  proxy, the logging hook, coverage and readiness. Patterns nothing can match are refused.
- `vigil auth import` accepts a Playwright `storageState` file or a JSON cookie array. Identity
  expiry is derived from cookies and the bearer JWT `exp`. `vigil auth list` shows expiry and
  notes, and the resume brief flags an unusable auth store.
- `vigil assess exploit review` lists approved targets and accepts `--json`.
- `vigil assess command-run list --agent-id` filters by agent.
- web-discovery lists hosts that returned a challenge page; gau reports provider errors behind
  an empty result.
- The runtime image ships `websocket-client`, `aiohttp` and `requests` for probe scripts.

### Changed

- `--agent-id` attributes kali exec, `kali job start`, host-exec and record-probe runs.
- Probe rows are recorded per command run, and hosts read from `-l` target files are searchable.
- `kali exec --identity` keeps cookies the command already sets; curl requests with `..` paths
  get `--path-as-is`; the WAF check covers shell-wrapped clients.
- A required header the command already sets is recorded as `already_present`.
- Missing report fields are listed before the first verdict; `finding update`, `record` and
  `relocate` print their verdict effect.
- Readiness blockers carry a count and the command that lists them. The coverage ledger uses
  the backend's deferral state; `coverage-items` accepts `updated_since`.
- `agent start` retries with the same inputs reuse the dispatch; `hunt_scope` is validated and
  an unknown mindset lens warns.
- js-mining reports per-extractor counts and step failures; the nuclei pre-flight estimate
  counts templates; code-ingest reports total bytes and names the classify-map step.
- Docker probes honour `VIGIL_DOCKER_TIMEOUT` (default 20 seconds).
- `vigil oob status` shows frpc errors; `vigil oob restart` exits non-zero when registration is
  unconfirmed; `vigil oob mint` refuses a domain that does not resolve unless
  `--allow-unresolved-domain` is given.

### Fixed

- A failed recon stage always finalizes the run and job, and `recon-status` shows the error.
- Host-routed DNS brute force works on Docker Desktop.
- Receipt reads report `verifier_attribution_issue`, and `block_reason` length is enforced on
  update.

## [2.14.0] - 2026-12-15

### Added

- `vigil blue alert record` parses pasted Google Alert Center text and fills the alert id and
  severity from it; operator flags still take precedence.
- `vigil blue propose-contain --agent-id` records which specialist proposed a containment.
  `vigil blue report` and `closeout` accept `--model`, `--reasoning` and
  `--standing-brief-file`, and `report` also accepts `--agent-id` and `--prompt-context-json`.
- `vigil assess host-exec --agent-id` is accepted as an alias of `--agent-name`.
- Blue engagements without declared hosts can run read-only enrichment requests: https GETs of
  public RDAP registries and existing VirusTotal, AbuseIPDB, OTX, Shodan, urlscan and MaxMind
  reports. Redirects, request bodies, config files, proxy and resolver flags, and anything that
  makes a service fetch or scan the indicator are refused. Proxy environment variables still
  apply.

### Changed

- Specialist launch messages name the role prompt by absolute path.
- `vigil assess log` prints the created activity id. Artifact register, mark-scratch and unlink
  receipts omit the indexed text.
- Unknown prompt-context keys, unmatched API routes and the blue report-QC check explain which
  flag, route or artifact kind to use instead.
- The blue `complete` gate requires the `ir_evidence` artifact at `report.md` itself.
- `vigil blue verify` stores the recorded verification status verbatim in the finding.
- Blue operator, specialist and skill prompts: tenant references live in the private workspace
  and `scope.json` lists them; report QC is review-only and the writer registers `report.md`
  as `ir_evidence`; one investigator runs per platform; GAM Gmail commands need broader scopes
  than a read-only domain-wide delegation grant; Admin Reports calls with gcloud credentials
  need a quota project header and Gmail log windows of at most 30 days.

### Fixed

- The Gmail log event table misread codes 7, 28 and 31 as delivery events; they record a first
  open, an attachment preview and a view.
- `vigil blue contain propose` no longer treats `propose` as a finding name.
- `vigil blue alert record` writes only the alert path to stdout.
- Assessment scripts no longer print package-installer output.

## [2.13.0] - 2026-12-01

### Added

- Code audits can preview skipped files and see which still need closeout. New leases and
  review receipts record the dispatch when Vigil can identify it.
- Engagements can export an HTML findings report with a minimum severity. The export
  includes findings awaiting verification and labels them accordingly.
- Operators can enroll a WebAuthn authenticator and require a user-verified approval for
  individual live web proof requests.

### Changed

- The local API and WebSocket validate request hosts and browser origins.
- The engagement overview distinguishes current, stale, and unavailable data. Activity retry
  keeps the selected filters and existing results visible, and engagement navigation is
  easier to use with a keyboard or on a narrow screen.
- Managed backend logs rotate by size, duplicate missing-folder warnings are suppressed,
  and `vigil doctor` identifies engagement records with missing folders.
- More assessment read commands support `--jq` for filtering JSON output.

## [2.12.0] - 2026-11-18

### Added

- `vigil update` installs the latest release wheel after checking its published SHA256 digest,
  reconciles the workspace, and restarts each running service that is stale: the backend, the
  Kali runtime and the mitmproxy container. `--release` installs a specific release;
  `--no-restart` lists stale services instead of restarting them. A CLI installed from a source
  checkout is not replaced.

## [2.11.0] - 2026-11-17

### Changed

- Vigil supports OpenCode 2.3.0 or newer, before 3.0. Web/code and Blue starts, generated
  `start_opencode.sh` launchers, and assessment and remediation client starts refuse an installed
  version they can read outside that range before any other step; a pre-release counts as earlier than its
  release. Launchers run `opencode --standalone`.
- Vigil's OpenCode plugins record activity in the background, so a tool call no longer waits for
  its row. Each row lands shortly after its call, is dated by when the call finished, and is
  written exactly once, including rows still queued when OpenCode exits or is killed.
- `vigil assess log` accepts `--occurred-at` for when the call finished and honours the root
  `--engagement-dir`. An unusable `--occurred-at` is reported on stderr and the row is still
  recorded at the time it was logged.
- The Activity tab places a row recorded late at its own time, without repeats, and refreshes
  faster on large engagements.
- `vigil` and `vigil assess` helpers start faster from an installed release, and the activity
  hook for Claude Code and Codex runs faster.

### Fixed

- The activity hook records commands and output that begin with `-`.
- The activity API answers an `occurred_at` outside the representable range with a validation
  error instead of a server error.

## [2.10.0] - 2026-11-16

### Changed

- Vigil supports OpenCode 1.18.10 or newer, before 3.0. Every OpenCode start works on OpenCode 2:
  web/code and Blue starts, generated `start_opencode.sh` launchers (which read the installed
  version when they run) and remediation starts run the TUI `--standalone` and select the operator
  through `default_agent`. A forwarded `--model` becomes the session's default and operator model,
  its `#variant` is saved as the TUI's choice for that model, and `--dangerously-skip-permissions`
  becomes `--auto`. `vigil engagement client-check --client opencode` accepts both version formats.
- Vigil's OpenCode plugins load on OpenCode 2: specialists are bound to their dispatch, Vigil's
  hooks run, shell commands keep the full Kali budget, and the `Vigil dispatch binding:` and
  `Vigil dispatch status:` lines reach the operator as a Vigil note before the subagent's result.
- OpenCode specialist roles and OpenCode's built-in `general` and `explore` subagents deny the
  `question` tool, so a subagent cannot stall an unattended run on an unanswered question.
- Engagements keep one copy of the standard OpenCode plugin.
- A web/code OpenCode start that forwards `-c`/`--continue` or `-s`/`--session` reopens that
  conversation without repeating the opening prompt.
- Operator prompts describe OpenCode 2's `subagent` dispatch, whose result arrives later as a
  `<subagent …>` message, and where its `Vigil dispatch binding:` line appears.

### Fixed

- `finding verify` with a CVSS vector given without its `CVSS:3.1/` prefix scores and bands it.
- `kali browser` keeps its printed summary within 32 KiB and names each shortened result and
  where the whole result is.
- The `code-classify` obligation report's full-list command lists only system entries.
- `code-dispatch heartbeat --keepalive` keeps renewing while its dispatch is in progress, and
  report writers are attributed to their running dispatch.
- The dispatch list's `status` filter accepts any spelling of a status and refuses an unknown one.
- `vigil assess` helpers start faster: each call builds only the command it runs.

## [2.9.2] - 2026-11-16

### Fixed

- `vigil engagement start --client opencode` recognises OpenCode 2's `opencode v2.x.y` version
  output, so the launch no longer passes the removed `--agent` flag. The launch warns that
  OpenCode 2 does not load Vigil's OpenCode plugin.

## [2.9.1] - 2026-11-15

### Fixed

- `vigil engagement start --client opencode` launches OpenCode 2: the operator agent and any
  `--model` come from the session config, and the TUI runs standalone so the session's settings
  apply. OpenCode 1 launches are unchanged.

## [2.9.0] - 2026-11-15

### Added

- Every target request carries the program's required headers, or the run is refused. A run
  that sends no target request says so with `--no-target-requests <reason>`, recorded on its
  audit row.
- Submissions, Proof work and Activity open in the shared record view; an Activity entry has
  its own address and `GET /engagements/{key}/activity/{entry_id}` read.
- A fresh runtime downloads the nuclei templates into `/data/nuclei-templates`, kept across
  container recreates; `kali nuclei --update-templates` refreshes them.

### Changed

- OpenCode specialists are bound to their dispatch. A task that ends empty, without a final
  handoff or still holding leases ends with a `Vigil dispatch status:` line naming the close,
  continue and lease commands.
- OpenCode shell commands outlast a full Kali run.
- Browser results print a bounded preview that names what it left out; the full output stays
  in the HAR and DOM files.
- WAF measurements are kept per host, and values that are not hosts are listed instead of
  counted as hosts.
- A relative input path missing from the working directory resolves against the engagement
  directory, and the substitution is named on stderr.
- Refusals name the expected span, callable, root finding or missing entries.
- `code-dispatch heartbeat --keepalive` renews a whole lane's leases from one process and ends
  with its lane: the owner process exits, the dispatch leaves `in_progress`, or
  `--max-lifetime` passes.
- The blind reviewer role is `blind-reviewer`; dispatches recorded under the old name still
  read.
- Generated client trees are rendered by `vigil install` and the release build, not
  committed.

### Fixed

- `--model=<provider>/<model>#<variant>` applies the reasoning variant to OpenCode web, code
  and blue launches.
- OpenCode assessment sessions keep personal Claude Code context out. OpenCode remediation
  sessions show no update prompt and keep the repository's own `CLAUDE.md` and skills.
- Discovered-credential findings get canonical slugs with the recording dispatch's prefix.
- Spec ingest keeps the scheme and port of the origin it resolves relative servers against.
- Findings at different places in one minified bundle are told apart by source anchor or
  function rather than by the shared line.
- Requeue skips a target whose pending triggers its current review already resolved.

## [2.8.0] - 2026-11-15

### Added

- Code track: a critical or high closeout below its depth floor is accepted and raises a
  `depth_floor` trigger per family. `code-dispatch withdraw` takes back an
  unclaimed directed attempt, and superseded triggers stay readable with their reason.
- Code track: architect-recorded `context_tags` set the families a file owes, including
  `client-bundle` for browser-only code. A `vuln_family_exclusion` decision rules a family out
  engagement-wide.
- Sealed code snapshots bind their source relative to the engagement, so a moved or cloned
  engagement still validates them; `code-snapshot-repair` rewrites older absolute bindings.
- Each offensive track starts Claude on its own default model, overridable per track.
  Compaction and resume point every operator mode at the resume rule.
- The operator UI shows leads, engagement files, report QC and WAF measurement state, and
  opens files in the shared record view.
- `finding corroborate` and `chain list`; decisions and classifications record which
  dispatch, or the operator, recorded them.

### Changed

- Prompts are lighter and load references on demand; contracts print a compact view.
- Assess tools and the backend derive missing fields and refuse only contradictions.
- Katana crawls, through `kali katana` and `web-discovery`, are fenced to the hosts
  `scope.json` declares.
- Report-writer deliverables pass independent QC before export.
- OpenCode operators dispatch specialists through the native `task` tool with the registered
  role. Choose the OpenCode reasoning variant with the model at start
  (`--model=<provider>/<model>#<variant>`).

### Fixed

- OpenCode specialist dispatches run unattended without hanging on permission prompts, and
  OpenCode engagements load no personal Claude Code context.
- The missing subfinder key warning appears when the runtime starts, not in every Kali tool
  result.

## [2.7.1] - 2026-11-09

### Added

- Behaviour coverage for the database schema plumbing, the write paths that merge on a
  repeated identity, the published structural record shapes, the run-audit backend row
  validators, the assess command surface and the operator restart manifest.

### Changed

- Repeated assembly, validation and registration logic across the assess CLI, the
  orchestrator backend, the operator CLI and the report UI now runs through one owner each.
  The `vigil` and `vigil assess` command trees, the HTTP contract and the emitted database
  schema are unchanged.

## [2.7.0] - 2026-11-08

### Added

- HTTP requests active for 30 seconds capture all backend thread stacks in the orchestrator
  log. `VIGIL_SLOW_REQUEST_SECONDS` controls this diagnostic; it does not cancel work.
- Exact queue-item and file-path selection reads, including a body-based file lookup for
  long paths, and a count-only finding ledger read support lane-sized packet preparation.

### Fixed

- Assess command preflights read engagement identity without assembling assessment summaries
  and report readiness, keeping routine heartbeats and progress reads inexpensive.
- Summary cache ownership clears after build or publication failures. HTTP summary and
  report readers await shared work without occupying request workers, and cache copying,
  mutation invalidation and WebSocket engagement lookup do not block the event loop.
- Evidence verification and registration have finite byte budgets for changing files.
  Verification hashes before acquiring the finding writer, then reconciles pinned source
  identities and database ownership before commit. Artifact refresh similarly prepares
  file facts before writing, checks unchanged indexes without write locks, and batches
  changed-index reconciliation.
- Code mutations and their activity audits share a commit. Exact completed closeout and
  verification retries recover the recorded result; changed requests, owners, claims or
  source generations retain their conflict checks.
- Transport failures after a mutation starts sending report an uncertain outcome for
  reconciliation. Idle closed connections are replaced before writes, and read retries
  retain their retry behavior.
- Implicit append-only finding notes merge with the latest row under the canonical writer,
  while explicit version and merge-ownership checks stay enforced. Receipt health is projected after commit
  against the captured decision. Cap errors name stored and incoming lengths and the
  rotation command.
- Coverage queries support large file sets without exceeding SQLite's parameter limit.
  A covering module index and per-operation rollups shorten queue writer transactions.
  File-status and aggregate review queries select current queue attempts without repeatedly
  validating their retained history.
- PHP include candidate lookup performs linear deduplication. Citation diagnostics share
  source-path and basename indexes and nearest-path results; readiness avoids spelling
  searches that cannot affect its citation blockers. Compact artifact reads project metadata.
- Validation errors, activity responses and WebSocket notifications encode lone Unicode
  surrogates losslessly, keeping rejection details and stored activity metadata readable.

### Changed

- Dispatch packets show supplied context, common family requirements with exact per-file
  additions, and distinct requested versus reported skills. Lane facts use current backend
  selections and counts rather than engagement-wide inventory reads.
- Code guidance names clean closeout notes, explicit owned scratch cleanup and sealed
  reference-repository reads, including infrastructure facts that bound deployment impact.

## [2.6.0] - 2026-11-08

### Added

- `agent start --standing-brief-file` captures shared engagement context once and puts its
  immutable path and SHA-256 digest in dispatch packets. Continuations reuse the captured
  brief, and handoffs preserve its reference. Keep lane-specific questions in the assignment.
- `code-dispatch list --agent-id` filters queue rows by their assigned dispatch agent before
  pagination.

### Fixed

- Browser notification delivery runs independently of committed HTTP writes, so a slow
  browser cannot hold a heartbeat or closeout response open. Backlogged browsers reconnect
  and refresh durable state.
- Finding lists and report-readiness reads batch proof, snapshot and next-test lookups and
  reuse artifact health checks within a request. Their complete JSON responses serialize
  in request workers so collection rendering does not occupy the shared event loop.
- Orchestrator status checks `/readyz` and distinguishes an unresponsive or unready owned
  process from a running backend. Owned processes remain stoppable and restartable.
- Current source reviews can associate an existing same-repository finding across source
  generations without creating a duplicate. The finding retains its original provenance and
  independent verification obligations ([ADR 0044](docs/adr/0044-current-discovery-can-associate-a-historical-finding.md)).
- Findings without current typed verification receipts report reproduction basis `unknown`,
  preserving the distinction between runtime proof, source observation and absent evidence.
- Native hook activity claims use exclusive file creation so concurrent deliveries remain
  deduplicated on hosts whose `mkdir` reports success to more than one racing caller.

## [2.5.0] - 2026-11-07

After upgrading, re-ingest each code repository, then run `code-index build` and `code-index sync`.
Re-ingesting admits first-party `vendor/`, `env/` and `*-main/`/`*-master/` directories, legacy
PHP extensions and PHP `.tpl` templates, and moves the generation. URL-COMPONENT and NETWORK-INPUT
files owe their new families: run `code-coverage --cwe-matrix`, then reanalyse each file or record
the family `not_applicable`.

### Added

- Twig templates (`.twig`, and `.tpl` with Twig delimiters) index as `twig`: every output is an
  XSS and SSTI hint, `|raw` and `{% autoescape false %}` are `unescaped_output`, and
  `template_from_string` or a non-literal template name is `twig_dynamic_evaluation`.
- PHP sinks for the legacy `mysql_`, `pg_`, `odbc_`, `sqlsrv_`, `mssql_`, `sqlite_`, `oci_`,
  `db2_` and ADOdb query calls, `<?=`, `print_r`, `vprintf` and `die`/`exit` with a message, every
  `mail()`, `parse_str` with one argument, `import_request_variables` and variable-variable
  assignment. `$HTTP_*_VARS` and `$HTTP_RAW_POST_DATA` are request input and `$_ENV` is process
  input. Callback builtins hint their callable, and a literal sink name hints that sink.
- `.php3`, `.php4`, `.pht`, `.phtm` and `.ctp` index as PHP, as do `.tpl` files that open a PHP
  tag and `.engine`/`.profile` files that open one within the first 64 KiB.
- Laravel controller entry points for every named class under an `Http\Controllers` namespace or
  path, including invokable controllers.
- Outbound HTTP hints for Java `openStream` and chained `HttpClient` calls, C# JSON and string
  fetches, and Go `Do` on any client-named or `http.Client`-bound receiver.
- `finding verify --operator-authority --intel-id <id> --reason <text>` records a terminal
  verdict on evidence the operator holds outside the sealed snapshot, with no proof receipt.
  The waiver stamps the finding and the transition, cites a live intel row, and is labelled as
  operator attestation wherever a verdict renders — the finding read, report readiness, the
  exploit-approval queue, the operator frontend, the exported report, `findings.md` and
  `submission.md` — and names the intel row's own type, because intel tables allocate ids
  independently
  ([ADR 0043](docs/adr/0043-operator-authority-records-an-out-of-snapshot-verdict.md)).
- `blue verify --confirm-check-file` reads a confirm check from a file for a `verified` or
  `downgraded` disposition. It is refused on `false_positive`, which is disproved by
  `--counter-check-file` with `--kill-reason` or `--kill-check`.
- Blue-track finding details take their own twenty keys, so `blue tier`, `blue verify` and
  `blue contain` record alert normalization, containment and incident annotations.
- `code-dispatch release` gives up a claimed lane without a close, and `code-dispatch fetch`
  says whether an empty claim means the scope matched no row or only unclaimable ones.
- `vigil doctor` reports Universal Ctags with the other optional host recon tools.
- `code-dispatch list --show-tokens` renders the lease token for a lane that lost its own, and
  `code-dispatch progress` prints the token and the cwe families closeout will require.
- A dispatch packet that omits `authorized_phase` is stamped with the engagement's own track
  phase and told so; one that cannot be resolved is marked as a malformed dispatch, which the
  code role gates stop on. The launch receipt carries the phase.
- `agent render-handoff` reports the phase the lane ran at beside the phase it was authorized
  for, the queue lease it held, and the skills it recorded loading.
- A dispatch packet and `resume-brief` state the backend finding total at dispatch time, and a
  prior state claiming a different count is flagged.

### Changed

- PHP `->exec(`, `->query(` and `->real_query(` hint on every receiver, every `assert(` and
  `hash(` call hints, and PHP function names match in any letter case.
- Per-file structural artifacts are compact JSON with one top-level key or array record per line
  and `call_sites` last. A call site carries `receiver` and `passes_caller_params` only when set.
- Source that is not valid UTF-8 is parsed with replacement; only a UTF-16 or UTF-32 byte order
  mark falls back (ADR 0029).
- Per-family review effort is measured at medium as well as critical and high, and a medium file
  under its threshold is reported in review quality, readiness advisories and the resume brief
  without refusing the coverage gate. Critical and high still refuse it
  ([ADR 0001](docs/adr/0001-coverage-as-harness-not-gate.md)).
- `vendor/` and `env/` are skipped only when they hold package-manager or virtualenv output, found
  anywhere inside them, and ingest names a `vendor/` or `env/` directory that is a quarter or more
  of the admitted set. A PHP include into an excluded directory is reported once per directory.
- A file with no callable or segment owes a whole-file reviewed span unless it is signal-free CSS
  or HTML, and an HTML page or template with an inline script or Blade PHP owes one too.
- A `skipped` close is refused for critical, high and medium files and needs a standard reason.
- URL-COMPONENT files require web-app-injection and path-traversal, NETWORK-INPUT files
  deserialization, and managed NETWORK-INPUT files file-upload. The effort gate names every family
  under its threshold.
- Workflow-family path hints apply to every path the index reads as code.
- A root-cause link defaults to `eliminates_attack_path` for every client — `finding link
  --effect`, the API and the operator UI — which keeps a confirmed verdict; `eliminates_finding`
  raises a claim review on every confirmed finding it touches.
- When a list passes the signal limit, each kind keeps its earliest records in turn.
- `agent done --finding-slugs` and `agent close` merge your slugs into the dispatch row's
  existing list instead of replacing it, so a second write cannot drop the first one's scope.
- Re-classifying a file's role, slot types, classification or language is refused while any
  lease on it is live, as changing its analysis priority already was.
- `agent decision` composes `--payload-json` with the individual flags, and a flag wins over the
  same key in the payload.
- Every paged assessment route is registered with its row ceiling, so `fetch --paginate` walks
  a read to completion instead of stopping at the backend's default page.

### Fixed

- Classification validates duplicate file identities before submitting any batch, and a failed
  dispatch-scope read leaves its finding associations intact for a retry.
- Reanalysis locates queue rows beyond diagnostic page windows. Operator-authority decisions
  keep their current evidence distinct from historical receipts, and readiness accepts their
  attributed severity-band calibration while retaining CVSS arithmetic checks.
- Finding views distinguish current and prior operator authority, including collapsed history.
  Code-verifier preparation reads report readiness for its assigned findings.
- Test HTTP fixtures stop promptly between cases while preserving real transport coverage,
  and the root and assessment CLI CI suites use two workers.
- Every provenance door refuses a caller-authored service stamp. The five keys the service owns
  — the two operator-authority records, the code-snapshot attestation, the superseded snapshot
  and the original canonical location — are refused with the route that writes each one, on the
  record, update, patch, verify and relocate doors alike, and a merge does not carry them onto
  the survivor. A `provenance.command_run_id` must name a run in this engagement.
- A `confirmed` or `downgraded` verdict that lowers a finding's band is refused unless it is
  recorded as `downgraded`, so the band drop leaves a `verified_downgraded` row that a reader
  walking the history can see. A `false_positive` still re-bands as it kills, because a refuted
  finding leaves the report and `finding update --severity` is closed to it.
- `fetch --paginate` refuses a backend that stops advancing instead of paging for ever, and names
  the `?limit=N&offset=M` window to resume from.
- `fetch` says so when a caller's own `?limit=` truncated the response, and names the offset to
  continue from.
- `code-dispatch fetch` and `reanalyze` say when a queue-row lookup stopped before reaching an id,
  instead of reporting the row as absent.
- `code-coverage --inherited-from` narrows by `--path-prefix` and pages with `--limit`/`--offset`,
  as the per-directory view already did.
- `code-ingest` confirms a refresh commit whose response was lost and finishes the post-commit
  steps, and a pooled connection applies each request's read timeout.
- `code-index build` and `sync` publish a file whose artifact fails validation as a degraded
  streaming fallback instead of refusing the repository, and refuse unpublishable names before
  sending them.
- JavaScript callables are never named after an expression's source text, and every callable name
  fits the backend caps, including after disambiguation.
- Index line numbers break only at CR, LF and CRLF, matching the sealed snapshot.
- A line is commentary only when the grammar puts all of its text in comments, so a C dereference,
  a continued operator or PHP after a `?>`-closed comment is read.
- A bare-CR script or stylesheet reads as ordinary source rather than a minified bundle.
- The streaming fallback matches JavaScript `Function(` by its case, so `function(` is not eval.
- PHP sinks on non-ASCII identifiers match on both readers.
- The streaming fallback reads block comments and docblocks as comments, and reads PHP code that
  follows a tag-closed line comment, so a commented-out call is a sink to neither reader and a
  live one is a sink to both.
- A degraded artifact declares a signal dimension unavailable when the fallback measured nothing
  for it, so an empty sink list states that nothing was measured rather than that a file is clean.
- `blue tier`, `blue verify` and `blue contain` complete, sending details the finding vocabulary
  admits.
- A blue specialist handoff is accepted on every lane and tier; role fields now go where the
  handoff contract reads them, under declared roles and with the identity it requires.
- A `false_positive` verdict's required kill annotations are named in every prompt that gives a
  kill invocation.
- A classify pass that fails partway says how many chunks committed, how many rows they
  classified and which submitted items the failing chunk held, and still prints the
  structural-index repair command for any repo an already-committed chunk invalidated.
- `export submission` reads the whole reproduction-rehearsal record, so a rehearsal past the
  first page still counts.
- `engagement start` and `engagement mode` report retained source snapshots from their manifests,
  so the client launches promptly however much source an engagement retains. Sealed
  bytes are still attested where they are read, by `code-index`, `code-index sync`, `code-history`
  and `code-dependencies`.
- `code-dispatch error` and `retry-error` are named where they are needed, so a dispatch that
  cannot reach `complete` has a documented route out.
- A bulk classify request must carry at least one item and no more than the shared bulk-write
  ceiling, so an unchunked caller is refused instead of opening a transaction nobody can wait out.
- A hunter lane dispatched with no queue lease is named as such, and the handoff states that it
  recorded no review receipts, so its files still read as unreviewed in `code-coverage`.
- `agent start --vuln-classes` points at the reference that exists when it refuses a class.
- An unrecognized flag on `intel record` names the flag and points at the row's JSON document and
  its author-supplied fields, instead of printing the whole `vigil assess` verb roster.
- A mistaken action on `finding`, `intel`, `export` or `command-run` names the action it meant —
  `finding show` offers `finding get` — instead of listing every action with no hint.
- `finding link --notes` is accepted alongside `--reason` for the note the link stores.
- `finding update --payload-file` needs `expected_row_version` only when the patch can lose a
  concurrent write. A payload whose only mutation is a notes append commutes, so it may omit one.
- A closeout refused for missing cwe coverage states the required family set and that it comes
  from the file's own classification, role and language — never from the queue item's own slot
  types, which are submission metadata.
- A lease-token refusal names where to read the token back, on every lease-authenticated verb.
- Report readiness raises `finding_details_citation_unresolved` when a free-text `details`
  citation names a path or line the sealed generation does not hold.
- `code-dispatch fetch` and `adopt-lease` write their audit snapshot before anything is printed,
  so a claim the backend has already granted keeps its lease tokens on disk even when the output
  goes to a closed consumer and the command cannot finish.
- `code-dispatch retry-needs-context` records an audit snapshot, as `retry-error` already did,
  so a reconstruction of what ran has no hole where one retry verb's writes went.
- A `vigil assess` command whose reader has gone away exits 141 quietly instead of reporting an
  unrelated status with an interpreter traceback. The refusal that reached stderr still stands
  beside it, and an output failure that is not a departed reader keeps the command's own status.
- A closeout refused for a missing source receipt names the file, the queue item, the disposition
  and the identity it looked for, and says that the preceding `code-record analysis` did not land.
- `code-record analysis` validates the whole submission in one pass: every malformed entry, every
  missing key and every malformed anchor, across every collection and every item of a grouped
  array, and it names a near-miss spelling when the payload carries one.
- `code-dispatch done` refuses an invocation missing required notes or a skip reason before it
  parses the coverage file, and states the skip-reason vocabulary in its help. `--dry-run` renders
  the payload and marks what would be refused instead of refusing.

## [2.4.0] - 2026-11-05

After upgrading, run `vigil assess code-index build` and then `code-index sync` for each code
repository in an existing engagement. Re-ingest a repository with `.inc`, `.phtml`, `.module`,
`.install`, `.theme`, `.php5` or `.php7` files to index them; its generation moves. Re-ingesting
shipped or recovered bundles needs `--include-minified` to keep their file set. Files whose role
label names a transactional, webhook or one-time-code workflow owe their new families at once:
run `code-coverage --cwe-matrix`, then reanalyse each file or record the family `not_applicable`.

### Added

- File scope in every tree-sitter language indexes as `<top-level>` callables, so module-level
  code, PHP pages, Go package variables and C macro bodies report sinks and calls. Each segment
  of file-scope code that runs is reviewed like a function. Declarations, imports, comments and
  literal values open none, nor in PHP do values built from literals and named constants, literal
  `define()` and `class_alias()` calls, direct-access guards and existence-probe blocks.
- Entry points `php_script`, `php_rendered_page`, `php_cli_script`, `go_http_handler`,
  `node_http_server` and `tornado_handler`, and Django, Flask and Tornado route-table rows.
- Request sources `php://input`, `filter_input`, PHP header helpers, Moodle `optional_param` and
  `required_param`, `getRequest()` accessors, Tornado `self` accessors, Node `req.url` and Go
  `r.URL.Path`, `r.Body` and `r.Form`. PHP CLI arguments, `getopt`, `STDIN` and `readline` are
  `process_input`; `$_SERVER['argv']` is both.
- PHP `include`/`require` are `kind: include` import edges with a status resolved against the
  snapshot and its exclusions; include sinks carry the argument and its shape.
- `.inc`, `.phtml`, `.module`, `.install`, `.theme`, `.php5` and `.php7` files index as PHP;
  `.inc`, `.module`, `.install` and `.theme` only when their first lines open a PHP tag.
- PHP sinks for Laravel and WordPress raw SQL, property-held database handles, Laravel, WordPress
  and Guzzle HTTP, file delete/copy/`readfile`/`move_uploaded_file`, backticks, `pcntl_exec`,
  `mail()`'s fifth argument and `extract()`. PHP calls and `new` through a runtime-chosen
  function, method or class are `dynamic_invocation` sinks.
- `code-dispatch list` and `fetch` take repeatable `--path-prefix` and `--path-glob` scopes, and
  `code-coverage --by-path` breaks coverage down by directory.
- Business-logic and request-level race-condition references for code review.
- Finding writes return `verification_effect` and `changed_axes`; `finding merge`, `finding link`
  and finding history show the effect.
- `run-audit obligation release` lets a proof run's producer release an unread or accepted-gap
  source with a reason; runs count `unread_sources` and `released_sources`.
  `proof-run finish --reason` records why a run ended.
- `code-dependencies` on a sealed source reports excluded build output and vendored copies with
  the name and version their root files give.
- The `code-ingest` summary prints `repo_id: <id>` and the exact `code-index build` and
  `code-index sync --repo-id` commands. `code-index sync` prints the build command when the
  index came from a different indexer.
- `vigil assess code-history commits|diff|check-shapes` gives the code architect bounded security
  history from the snapshot's recorded HEAD and checks bug shapes against their cited diffs.
  Commits are read by object id, so replace refs, grafts and commit-graphs never change it.

### Changed

- One change policy decides what each finding write does to a verdict: presentation edits keep
  it, claim wording needs an independent claim review, and technical changes invalidate it.
  `finding merge` keeps the target's severity, CVSS, CWE and verdict and warns when the source
  carries a stronger value. A root-cause link with `--effect eliminates_attack_path` keeps a
  verdict; the default `eliminates_finding` raises a claim review on a verified sibling.
- `finding update --status draft` returns any verdict to unreviewed, and an invalidating edit to a
  false-positive finding is refused until it is reopened.
- A proof run's `completed` request is refused with 409 while blockers remain, naming unread
  sources first. A scan with open debt seals `partial`.
- Review proof covers each `<top-level>` segment by its exact callable ref or a covering span, and
  function counts exclude segments. A file with unscanned function scope, or one that reports an
  entry point, sink or source with no callable or segment, needs a whole-file reviewed span.
- Race-condition and business-logic review is required for files whose role label names a
  transactional or webhook workflow, and rate-limit for OTP, MFA and password-reset roles. Whole
  words of a file's path list these families as advisory `path_suggested_vuln_classes`.
- `code-ingest` skips `vendor/` (in another letter case only when it holds package-manager
  output), forge-archive copies of another project, `.phps` files, content-hashed chunks and
  minified JavaScript/CSS. `--include-path` and `--include-minified` re-admit them.
- `code-index build` parses files in parallel from warm fork servers (`--jobs`, default the usable
  performance cores within any CPU quota, up to 8). Artifacts are identical for every job count,
  and the per-file limit is on that file's own CPU time.
- The structural indexer uses about 80% less CPU per file with identical output.
- PHP symbols are qualified by namespace, enum and anonymous-class methods by their class, and a
  rebuild rebinds receipts to the qualified names. Each name in a `use` declaration is its own
  normalised import, call sites come from the parse tree with `receiver` and `call_kind`, and
  constructors list their promoted parameters.
- PHP `->exec(` and `->query(` are SQL execution except on scheduler, Redis, XPath, GraphQL-client
  and console-test receivers. `extract()` is mass assignment only as the builtin call, `assert()`
  is a sink only with a string or variable argument, `hash()` only with a weak or chosen
  algorithm, and `json_decode` is not deserialization.
- Buffer-overflow and use-after-free apply only to memory-unsafe languages.
- Finding and lead-binding file citations, and trigger targets, must exist in the sealed
  snapshot; refusals name the closest path, and `outside_snapshot: true` marks an external target.
- A code finding verified only from source reports `reproduction_basis: source`; it skips the
  `repro_runs` advisory and export marker, and the HTML report says its cited source backs the
  steps.
- Code-track searches are rooted at the absolute snapshot path, and an empty search counts only
  beside a matching positive control.
- Trusted inputs are advisory with cited reasons, Phase 2C re-reads files with one finding, and a
  relayed correction applies after its cited evidence is re-opened.
- `agent handoff` requires `--agent-id` and refuses a payload written for another dispatch.
  `agent start` rejects unknown prompt-context keys by name, and queue-fetch lane manifests show
  each leased item's scratch directory.

### Fixed

- Security: Git over an ingested repository runs under configuration Vigil writes, so the
  repository's and its submodules' filters, hooks, fsmonitor, signature programs and transports
  never run, and a partial clone never fetches.
- An obligation write cannot close an unread imported source; only a full read or a release does.
  A full read also resolves a deferred, blocked or accepted-gap source.
- A tree-sitter file with no callable publishes as a `complete` artifact, in every language when
  no file-scope code runs (a types module, an enum, a header of macros).
- `code-index build` writes a new index beside the old one when an upgrade changes the indexer,
  and `code-index sync` publishes it. Rebuilding for the same snapshot rebinds its generation:
  unreferenced callables are replaced and receipt-bound callables keep their links when only
  their qualified name changes.
- Go `r.URL.Query()` reads as request input, and `db.Query(` is a SQL sink.
- The security-history scan matches commit messages in any letter case.
- Lease conflicts name the holder and distinguish a mistyped token, a wrong agent id and a
  reclaimed lease; lease commands name the dispatch agent id.
- Requeueing a trigger whose target path is not in the snapshot says so and suggests the closest
  admitted path.
- Merging findings keeps the surviving finding's provenance and snapshot attestation.
- `proof-run start --for-finding` prints the run with its finding associations.
- `source-read record` names the expected path when the supplied one does not match.
- Deeply nested source indexes from the parse tree without a recursion failure.

## [2.3.2] - 2026-11-03

### Fixed

- Docker memory headroom warnings use Rich formatting, explain the runtime memory ceiling and
  shared capacity, and allow startup at every configured memory limit.

## [2.3.1] - 2026-10-31

### Fixed

- `finding get` returns the finding's recorded links and the links other findings hold on it,
  including `variant_of` children and retired history.
- Variant readiness blockers name the exact parent set a covering dispatch must register, which
  is the set dispatch validation and receipt currency enforce.
- `auth list` reports `expired` once a stored expiry passes unless a later probe observed the
  session.
- `proof-receipt create` reports when its run's dispatch cannot cite the evidence, and attribution
  rejections name the carrier, its attribution, and the re-run that recovers it.
- `finding list --root-cause` applies the common filters to siblings, and JSON rows carry
  `created_at`.
- The variant-check resume guidance uses `fetch --paginate` for a complete receipt read.

## [2.3.0] - 2026-10-23

### Added

- Web and code dispatches capture canonical packets and return compact launch receipts with
  content digests; identical registration retries recover the saved assignment.
- Stale variant receipts explain parent-set drift and the next review action.

### Changed

- Handoff summaries accept up to 16,384 characters with saved version and timestamp receipts;
  default context excerpts remain bounded and complete recorded handoffs remain retrievable.
- Specialist instructions load recording examples and conditional procedures when relevant,
  and threat modeling records actors' intended capabilities and their limits before validation.
- Continuations create a single current assignment while preserving prior packet history.

### Fixed

- Explicit finding variant links use one canonical child relationship; independent related
  findings retain root accounting and ambiguous historical links remain reviewable as recorded.
- Variant completion reads derive current receipt evidence without per-file inventory queries.
- Packet diagnostics inspect authored assignment content as well as the registered task.

## [2.2.0] - 2026-10-22

### Added

- Recipient-specific authored disclosure bodies and GitHub private advisory fields share the
  exact-package QA, blind-review, and immutable export workflow.
- CVSS v3.1 and v4.0 base vectors are validated against their matching scores.
- Editing QA records identify the audited package separately from independent blind review.
- Finding-linked artifact changes retain digest and producer history with visible change receipts.
- Initial unreviewed findings can use independently owned, approval-gated proof scheduling.

### Changed

- Reporting instructions concentrate on evidence, exploit preconditions, recipient requirements,
  and the executable closeout workflow.
- Scheduled database backups run hourly and retain four snapshots by default.
- Official engagement starts support concurrent clients while preserving active session contexts.

### Fixed

- Explicit dispatch skill names are validated before registration, and ID-list files accept
  both single and multiple plain IDs consistently.
- Native assessment wrappers include the resolved Docker executable directory.
- Source-build and sanitizer guidance records prerequisites and allocator assumptions; native
  specialist recovery preserves audited ownership and evidence.

## [2.1.2] - 2026-10-22

### Changed

- Interactive engagement startup asks for engagement, client, then operator mode;
  supplied flags skip their corresponding questions.
- Engagement and remediation startup share fzf search and workspace previews, with
  a searchable terminal fallback and shared Rich presentation.

### Fixed

- Starting web or code analysis initializes the selected workflow when needed,
  preserving existing phases, target scope, exploit policy and transition history.

## [2.1.1] - 2026-10-21

### Changed

- Finding review and disclosure packages share identity, status axes and navigation while
  retaining separate work queues. Write-up and evidence are distinct from the rendered package.
- Summary counts distinguish verification work, export readiness and submission eligibility.

### Fixed

- Switching between finding review and disclosure preserves the selected record and section.
- Returning to Submissions restores its loaded queue window and reveals the selected row
  without scrolling the whole page.
- Remediation review diffs handle high-numbered file descriptors while preserving output
  limits, timeouts and approval gates.

## [2.1.0] - 2026-10-21

### Added

- Remediation accepts direct reports with stable numeric case identities and optional external
  references. Reviewed branch finalization and publication intent keep identity changes from
  racing an approved publication.
- Remediation review exposes matched verification evidence, paged evidence and history,
  environment leases, artifact previews and publication receipts. Paired regression runs prove
  the selected fix against disposable baseline and finished source trees.
- Native client projects keep stable per-engagement entrypoints and immutable task contexts.
  Client checks inspect project bindings, release assets and native hook receipts.
- Engagement Files and a unified Activity feed expose artifacts and recorded work alongside
  paged Runs, Coverage, Code and command inventories.

### Changed

- Operator tabs share status labels, filtering, record navigation and deep links. Findings places
  severity and recent changes in a compact header with filters available from one toolbar.
- Submissions groups the queue, document, review, versions and export into one workspace.
- Remediation start and join provide project/case selection and progress feedback. Fresh
  conversations preserve case evidence and history, with consent before stopping active workers.
- Executed local verification can carry across identical code trees while approval and runtime
  evidence remain bound to their reviewed revisions.

### Fixed

- An explicit submission selection wins over the queue's initial automatic selection.
- Remediation case navigation isolates pending requests and drafts; external references remain
  searchable alongside the current case state.
- Native session recovery resolves project identity, and ZCode checks account for supported
  marketplace registration modes.

## [2.0.0] - 2026-10-19

### Added

- Proof work is durable per finding. Operators claim bounded proof tasks before dispatch,
  specialists return findings, negative results, open questions, and recommended next steps, and
  the UI shows ownership and disposition without turning every lead into a finding.
- A `pending_runtime_proof` decision carries a required next test: the hypothesis, what would
  confirm or falsify it, and a local or live route hint. Proof-work entries show a backend-derived
  readiness state so the operator knows what to prepare, approve, claim, or reconcile next.
  A revised next test starts fresh proof work, a merged finding owes none, and a material edit
  that resets a parked finding's verification marks its open work stale. The claimed specialist's
  prompt carries the current next test.
- Release tags build a matched Linux AMD64/ARM64 Kali image, application wheel, and source archive.
  The workflow publishes the image by digest and attaches application artifacts to a draft release.
- OpenCode and ZCode assessment launches prepare mode-specific workspaces, native commands,
  specialist instructions and hook adapters. Native model execution, specialist activity and
  compaction acceptance remain preview limitations for follow-up verification.
- OpenCode can start a native remediation TUI with Vigil's case command. A ZCode preview prepares a
  repository-bound local plugin and context hook; plugin activation, model selection, compaction,
  and resume behavior still require native desktop acceptance on the operator's machine.

### Changed

- Live proof uses audited approval decisions with exact-work revocation taking precedence over
  `full_send`. Specialists use the operator's recorded approval without a second conversation.
- Proof history remains intact when a changed claim needs verification again. Attributed,
  evidence-preserving reproduction enrichment by the same verifier retains its verdict.
- Dispatch packets include route-specific mandatory instructions and selected skills; installed
  instruction fingerprints are distinguished from observed client execution.
- Workspace relocation, backend process ownership, endpoint diagnostics and runtime sizing
  use explicit identity and configuration, with actionable recovery when ownership is uncertain.
- The engagement playbook provides optional Code, Web and cross-track steering prompts.

- Engagement setup uses `vigil engagement create` followed by `vigil engagement start`. Code source
  paths are validated during creation, then confirmed and sealed once before analysis begins.
  That confirmation includes trusting the repository's build and test code to run in the Vigil
  runtime.
- Static code review can start before Docker is available. The Kali runtime starts when an audited
  command needs it, using a matched release image when present or a local source build otherwise.
- `vigil doctor` reports client sessions, Docker daemon access, images, containers, host tools, and
  restart requirements with concrete recovery commands. Orchestrator, runtime, proxy, status, and
  engagement lifecycle commands use the shared terminal formatter while preserving stable piped
  records, and service startup uses bounded waits.
- Code-to-runtime proof stays bounded to the selected claim. A proof task may use a local
  reproduction or an existing live application route without creating a second campaign.
- The README now explains Vigil through its hunting, coverage, proof, and continuation behavior,
  with operational detail moved into the focused documentation.

### Fixed

- Operators can close an observed failed worker return without losing its checkpoint, then
  continue ordinary work. Version checks protect newer handoffs and retries complete interrupted
  closure audit writes.
- Finished proof work bounds ambiguous execution checks to its active interval. Later unrelated
  operator commands do not hold new proof work indefinitely; actual owner execution still blocks it.
- Live-proof stops remain effective across changed preparations, stale work can be revoked, and
  re-preparation requires fresh exact-work approval. Reproduction enrichment preserves prior evidence.
- Local backend start and stop use the managed endpoint independently of a remote client URL.
  Reused PID files get accurate diagnostics, and Linux listener recovery supports IPv4/IPv6 without
  requiring `lsof` while retaining ownership and process identity checks.
- Start and handoff commands run standalone Vigil calls compatible with restrictive client
  allowlists. Dispatch guidance avoids duplicate role loading and names explicit recovery commands.
- Concurrent database initialization keeps schema creation inside the caller's transaction, so
  first-run and upgrade processes cannot interleave partially initialized tables.
- Docker daemon outages leave image and container state explicitly unknown instead of producing
  misleading missing or healthy results, and host-tool setup verifies each installed command is
  visible before reporting success.
- Runtime commands validate the selected image, container identity, and engagement mounts before
  synchronous or detached execution, and recover from a missing runtime without silently using a
  container from another install.
- Upgrade reporting names active clients only when their sessions actually block shared-file
  refresh and explains how to pause work, end the listed session, and resume afterward.
- OOB routing records and poll-channel state follow the configured runtime data directory.
  `vigil install` adopts a recognized same-install record without reallocating its slot, and
  refuses a runtime directory that contains another install's record.
- `agent/.env.example` leaves `VIGIL_RUNTIME_DATA_DIR` unset, so a copied template keeps the
  workspace's runtime data directory, and says to set it per install in `<install>/.env`.

## [1.2.6] - 2026-10-13

### Added

- `vigil remediation session --bind --replace-stopped` hands a case to a new developer conversation
  when the recorded one has stopped. A running conversation is never replaced.

### Changed

- The remediation developer prompt asks for a high-level plan written with the same care as the
  fix, keeps Risks to effects of the change, and releases a shared environment before waiting on
  the owner unless background work still uses it.

### Fixed

- `vigil remediation evidence --command` records the evidence. The option replaced the CLI command,
  so the call exited without recording anything.
- `sync-revision` moves a case's review base forward after a rebase onto a newer base branch, so
  checks and the review diff cover only the case's own changes.

## [1.2.5] - 2026-10-13

### Changed

- The README describes how Vigil hunts, what coverage means, the Fluent Bit results, and the
  design decisions behind the method. Runtime-container detail lives in `docs/operations.md`.
- ADRs 0031–0035 record reproduction, negative results, the verify and exploit gates, one lens per
  dispatch, and how unproven findings are held.
- `CONTRIBUTING.md` gives setup steps, including running the UI dev server.

### Fixed

- Code submission closeout follows the Phase 8 flow, including the repro rehearsal and the
  blind-triage packet that final export requires.
- Blind-triage verdicts in the report-generation skill carry their packet id.
- Phase QC records depth gaps as `depth_deferral`.
- The operator prompt states that only verified findings enter exploit review.
- The code fuzz engineer routes crash reproduction through `kali exec`, and the variant hunter's
  discovery mode records no variant-check receipts.
- Steering-playbook references point at existing sections.

## [1.2.4] - 2026-10-12

### Fixed

- Remediation startup binds Claude's native conversation identity and attaches automatically,
  including when the background host assigns a different session ID.

### Changed

- Remediation startup shows the selected repository, profile, and configured checks.
  Claude reads the profile and explains settings or checks that affect the work.
- First verification plans require explicit evidence requirements appropriate to the case.
- Remediation developers account for required checks before editing; coordinators keep owner
  approvals separate for each case.
- The remediation UI enables plan updates after the developer records the initial plan and
  evidence requirements.

## [1.2.3] - 2026-10-12

### Changed

- Structural indexing reports its phases and sparse activity on stderr at completed-file
  boundaries, including elapsed time and separate processed, indexed, and error counts.
- CLI help describes complete-inventory indexing, supported file-search filters,
  collection reads, work-buffer input, and finding patch requirements.
- Cleanup warnings describe an unconfirmed command exit as unverified cleanup.

### Fixed

- Long code-dispatch table values retain clear column boundaries.
- Truncated handoffs accurately identify omitted artifact and runtime records.

## [1.2.2] - 2026-10-12

### Changed

- The shared Kali runtime defaults to a 2 GiB memory limit and 1 CPU. Larger workloads
  can set explicit limits; existing containers retain their limits until recreated.
- `vigil up` shows concise, aligned startup progress and optional callback setup.
- Resource warnings describe configured limits and available Docker capacity, go to
  stderr, and appear for limited headroom rather than merely having other containers.

### Added

- `vigil up --json` returns one startup result with service states, configured limits,
  and startup errors. Build progress goes to stderr.

## [1.2.1] - 2026-10-11

### Changed

- `vigil engagement create` prints the engagement key and its start command the same way for
  every engagement type.
- README and installation guide rewritten around web and code engagements, with client support
  levels stated per client.

## [1.2.0] - 2026-10-10

### Changed

- Claude `-r`/`--resume` and Codex `resume` requests preserve their native arguments
  and start without an automatic opening message.
- `vigil engagement start --no-autoprompt` opens the client without Vigil's automatic
  opening message and preserves explicitly supplied client messages.
- Database backups are handled by the backend scheduler and database migrations.
- Code engagement creation prepares an empty `source/` folder and prints its location.
  Code sessions open with a source confirmation question; loose files and ordinary project
  folders are supported without Git. Empty source remains waiting until files are supplied.
- `--repo` selects a local repository for remediation only. Scripts creating code engagements
  use a name and populate the printed source folder.
- Code creation shows source setup instead of optional proxy and callback service hints.
  Mode inspection and startup report the current staged-source state.
- The README states which models support web and code engagements, recommends reasoning
  effort and plan sizing, and adds a direct repository install that builds the UI locally.

## [1.1.0] - 2026-10-10

### Changed

- Application releases bundle matched CLI, backend, prompts, schemas, documentation, legal
  files, Docker definitions, and prebuilt frontend/report. Install the GitHub release wheel;
  consumers no longer need Git or Node, or a separately synchronized source tree.
- `vigil install [path]` now initializes or adopts a private workspace in place;
  `vigil up` initializes automatically. Fresh workspaces separate engagements, state,
  tenant references, logs, and caches from application assets. Adoption records existing
  data paths and retains evidence, databases, configuration, custom client files, and old
  copied source without relocating them. Old copied source is no longer executed.
- Application assets and session helpers retain release and content provenance across
  upgrades. Running consumers keep their matched release until explicitly restarted;
  new sessions use the current release and status reports required restarts.
- Official client starts record process birth and release identity. A live session from
  another release blocks refresh of that engagement's shared client files until it ends;
  other engagements can start on the current release. Routine workspace adoption preserves
  generated client files; explicit maintenance flags request repair.

### Fixed

- Application resolution follows the installed release or the imported editable checkout,
  eliminating destination/CWD source discovery and stale offline source-cache fallback.
- `vigil engagement mode` inspects dual tracks without selecting a session, including
  phases, prompt paths, and complete start commands. Selected mode and prompt are nullable,
  and inherited selection applies only to the engagement that bound the session.
- Ambiguous dual-track starts show complete relaunch commands with the selected client.
  Session startup prints workspace, engagement, client, mode, and phase to stderr while
  preserving stdout contracts.

### Added

- Documentation and help distinguish creation type, durable enabled track, and one-client
  session mode. One track selects automatically; two require explicit selection; switching
  modes starts another client process.

### Added

- Repository-context remediation sessions and `/vigil-remediate` route one ticket
  to the current developer conversation or several to separate joinable workers.
- Repository profiles configure source readers, context, Git/JJ workspaces and
  base branches, automatic checks, hook policy, PR guidance, and deployment inputs.
- Case handoffs, explicit verification requirements, shared runtime ownership,
  and served-revision confirmation support native tests and optional browser proof.
- Reviewed PR updates use recorded publication identity and remote leases;
  development workflow requests require owner consent and optional-suite choices.

### Fixed

- Application bundles include the documentation linked by the README. Installed
  remediation smoke tests use the actual workspace adoption path.

## [1.0.0] - 2026-10-09

First public release. Vigil is operator-run offensive-security and incident-response tooling: a
`vigil` CLI, an orchestrator backend that owns durable engagement state, a containerized recon
runtime, and a prompt corpus that drives an agent through an engagement. See the
[README](README.md) for setup and [`docs/adr/`](docs/adr/) for the decisions behind the behavior
described here.

### Breaking

- **`oob.frp_host` and `oob.domain` have no default.** Out-of-band callback handling requires
  operator-provided relay infrastructure. Vigil ships no fallback host, and OOB startup fails with
  the exact `vigil config set` commands needed. Everything else installs and runs without it.
- **Engagement credentials live in the backend, not on disk.** The `engagement_credentials` table
  holds one record per `(engagement, identity)`, managed through `vigil auth`. There is no
  `auth.json` file to read, edit, or back up separately. See the
  [authentication reference](docs/authentication.md).
- **The durable work buffer is a backend table.** `assessment_work_items` replaces the former
  per-engagement `cases.db`, with the same engagement scoping and inline classification applied
  server-side in the ingest transaction. See
  [ADR 0013](docs/adr/0013-work-buffer-folded-into-backend-ledger.md).
- **New engagement scope stops writing legacy repository fields.** Repository intent belongs to the
  engagement manifest and the code-ingest contract. Existing `scope.json` `repos` / `source_repos`
  values stay readable.
- **`--attribution-scope` takes `scope` or `all`.** The `document-origin` value is removed; scope
  routing already covers its stated purpose, and keeping it would preserve the cross-origin
  deconfliction defect it caused.

### Added

- **`vigil engagement start --client pi`** launches Pi with its configured provider/model,
  the engagement operator prompt, and standard Vigil environment. Install repair adds the
  launcher to recognized existing engagements. Pi supports remediation; modes requiring
  specialist dispatch are rejected before launch.
- **`vigil remediation browser`** retains local browser rehearsal evidence using `browse`.
  Claude Code or Codex supplies reasoning through its existing session; no separate model API key.
  Stagehand remains an optional SDK driver with separately configured provider credentials.

- **Claude and Codex now auto-compact at a 510,000-token window.** Claude applies the limit through
  `CLAUDE_CODE_AUTO_COMPACT_WINDOW` and steers the summary through `PreCompact`. Codex renders the
  same contract into `compact_prompt` and runs a `SessionStart(compact)` hook to re-hydrate the
  immediate continuation. Manual and automatic compaction no longer require a follow-up
  `vigil-resume`.
- **`vigil --version`** reports the CLI binary's version (`vigil status` still reports the working
  root's).
- **`vigil doctor --json`**, and `doctor` now exits non-zero on a `FAIL` row or on a missing
  required prerequisite — the Docker CLI, the install root, or the agent tree. It previously
  reported `"ok": true` on a host with no Docker at all, because an absent CLI reads as
  `MISSING` and skips the daemon probe that would have produced a `FAIL`. Optional rows such
  as OOB configuration stay advisory, the gating rows are named on stderr, and `--json` rows
  carry `required`.
- **Operator checkpoints record both track phases.** A `both` engagement advances its web and code
  tracks independently; the checkpoint and the resume brief now report each by name.
- **`vigil assess code-dispatch list`** pages the code-analysis queue read-only, with stable IDs and
  filters for status, repository, classification, theme, and queue mode. `--ids-only` writes the
  ids file `code-dispatch fetch --ids-file` consumes, so exact-ID batching no longer depends on
  scraping insertion output that caps at 200 rows and scrolls away. A page that stopped at the
  limit says so on stderr.
- **`vigil assess fetch --list-routes`** prints the declared catalog of backend read routes, so a
  route no longer has to be guessed. `fetch` still reaches any route the backend serves.
- **`vigil install` says what actually needs restarting.** It used to print the same "restart
  everything" list every time, including after the ordinary install that changes only prompt text
  and needs no restart. The summary is now derived per consumer, with the exact command for each.
- **Reference repositories.** `vigil assess code-ingest --role reference` ingests host or framework
  source for lookup without taking on responsibility for reviewing it. Reference files stay sealed,
  indexed, searchable and citable with full source identity, and are excluded from queue population,
  receipts, variants, fuzz completion and phase readiness. A plugin review no longer has to choose
  between reading the host's code and owning a second large codebase's coverage debt.
- **`vigil assess code-lead`** binds a tracked intel lead to a repository, file and line range, turns
  bound files into analysis queue rows (`code-lead queue`), and reports each lead's obligation and
  staleness state (`code-lead list`). Prior art that was previously a note nobody could act on now
  reaches the queue and shows up in code completeness as `code_leads_unresolved`. A lead's
  disposition is still closed on the note itself, so there is one lead primitive, not two.
- **`vigil assess code-dependencies`** derives what a sealed repository actually ships and what the
  reviewed code reaches, from its own manifests, lockfiles, build configuration and build output.
  Readers cover Maven, Gradle, npm, Go and Python (`requirements*.txt`, `pyproject.toml`,
  `poetry.lock`, `Pipfile.lock`). Composer, Bundler, Cargo, pnpm and `Pipfile` are on the recognized
  roster with no reader, so each is reported as an `unparsed_ecosystem` gap — that ecosystem is present
  and NOT analyzed, which never collapses into "no dependencies here". Container base images are not
  read at all. Every value is an `unverified_*` observation with a named origin (`source_manifest` or
  `build_output`); there is deliberately no vocabulary member that reads as "not shipped", because
  build files do not settle what a built artifact contains. `--structural-index` correlates against
  the import index, and a missing index reports `unverified_reachability_unindexed` rather than
  claiming a component is unreferenced. `--scan-report` correlates an existing Trivy/Grype report
  against the derived picture without letting a scan row change a shipment observation. Paired with
  a new `dependency-analysis` skill rather than stretching the mobile or OSINT skills.
- **Framework registration is recorded separately from surface type.**
  `vigil assess record-surface --framework-registration <kind>` names how a host framework registers
  a plugin — service provider, HTTP endpoint, request interceptor, event listener, template
  override, scheduled task, CLI command, data-model extension, or configuration binding. These are
  architecture facts, orthogonal to security semantics, so the shared cross-engagement surface
  taxonomy is unchanged.
- **`vigil assess agent bind-client-handle`** records which client session a dispatch is actually
  running as, after launch, when the handle exists. Bindings are append-only and superseding, and
  render in `agent list` and the resume brief, so mid-flight messaging no longer depends on a
  hand-maintained mapping the operator keeps in their head.
- **Orphaned analysis leases are visible and recoverable.** `code-dispatch list` reports item-level
  heartbeat age and `--stale-minutes`; `code-dispatch adopt-lease` performs an audited
  compare-and-swap handover that keeps the dead attempt's accumulated receipts and refuses a lease
  that is still live; `code-dispatch progress` reports one item's accumulated state; and
  `code-coverage` lists open leases oldest-first with how long each has been silent and how many
  receipts a reset would discard. `reset-stale` remains, but it is no longer the only option, so
  recovering a died-mid-file dispatch does not mean redoing durable work.
- **FreeMarker templates are structurally indexed.** `.ftl`, `.ftlh` and `.ftlx` now reach language
  detection and a FreeMarker-aware lightweight extraction covering interpolation sites, escape
  directives, output contexts, attribute and form-field positions. The extension decides the
  auto-escaping ambient, because FreeMarker's own output-format-by-extension rule makes `.ftlh`
  HTML and `.ftlx` XML; a bare `.ftl` inherits an application default this repository cannot see,
  so it stays reported as unescaped until a directive says otherwise, and an explicit `<#ftl>`
  header wins over the extension either way. Results are degraded advisory signals by construction
  and never read as proof that a site is safe. `.kts`, `Pipfile`, `Pipfile.lock` and `poetry.lock`
  also reach detection, so they stop landing in the unknown-language bucket that made them invisible
  at ingest.
- **PowerShell is structurally analysed, not merely detected.** `.ps1`, `.psm1` and `.psd1` reached
  language detection but had no extractor, so every one of them fell through to the streaming
  scanner. An extractor now reads `function`, `filter` and `workflow` declarations with either
  signature form PowerShell accepts — a C-style parameter list after the name, or a `param()` block
  as the body's first statement — treats a script-level `param()` as the script's own argument
  surface, and follows `Import-Module`, `using module`/`using namespace` and dot-sourced
  `.ps1`/`.psm1` as import edges, because dot-sourcing is how most PowerShell codebases share
  helpers. Comment-based help (`<# ... #>`) is skipped: its `.EXAMPLE` sections quote the very
  cmdlets the sink table flags, so a documented script was reading as a vulnerable one. One sink
  table — dynamic evaluation, process execution, URL fetch, download-piped-to-execution, hardcoded
  credentials — serves both the structural extractor and the bounded streaming scanner, so the two
  paths cannot report the same file differently.
- **PHP 8 attributes are captured on both index paths.** Attributes are the route and authorization
  table of every modern PHP framework, and `_ENTRY_ANNOTATIONS["php"]` is matched against a
  function's `annotations` — so with them dropped, a controller action could never become an entry
  point. The structural indexer now reads each `attribute_list` verbatim as `#[...]`, and the
  streaming scanner stops reading a leading `#[` as a PHP line comment, which had removed the whole
  line from every detector below it.
- **`vigil doctor` and the engagement preflight check for ripgrep.** The row is advisory
  (`required=False`), like `fzf`: useful, not universally installed, and irrelevant to a web
  engagement. It matters on the code track — `agent/shared-constraints-code.md` ranks `rg` second
  only to the ctags index and uses the ripgrep-only `--type` flag, and the Codex and Goose hunters
  have shell only, so on a host without it every search exits 127, which a specialist reads as "no
  results" rather than "tool missing". That is the failure shape that makes a coverage tool report
  clean coverage of code it never read. Nothing else checked: ripgrep is in no dependency manifest
  and ships only in the runtime image, which code analysis does not use. The row says what is lost
  rather than leaving a bare `MISSING`.
- **Blade templates are structurally indexed.** `.blade.php` resolves to a new `blade` language
  through the first compound-suffix lookup in the language table; `Path.suffix` returns only `.php`,
  so every Laravel view was handed to the PHP grammar, which reads `{{ }}` and `{!! !!}` as inline
  text and reported nothing. The extractor runs the HTML pass for forms, scripts and inline handlers,
  then reads Blade's own constructs: `{!! !!}` is an `unescaped_output` sink, `{{ }}` a
  `template_interpolation` one, `{{-- --}}` is skipped, and `@{{ }}` is excluded because it is
  Blade's escape for a client framework. Each sink records `unverified_escape_observed` or
  `unverified_no_escape_observed` — an observation, never a clearance, because `e()` escapes for HTML
  text and not for an attribute or a script body. `@extends`/`@include*`/`@component`/`@each` build
  the view graph and `@section`/`@yield` export slot names. The backend counts `blade` as
  structurally analyzed, and `.mts`/`.cts` now reach TypeScript.
- **PHP closures, route files and magic methods reach the index.** `_CALLABLE_NODE_TYPES["php"]`
  named anonymous and arrow functions but nothing extracted them, so a
  `Route::get('/x', function () {...})` handler and every line of its body were read by no detector
  at all; and top-level `Route::` / `$app->` / `$router->` in `routes/*.php` never reached the
  entry-point pass, which ran only inside function bodies. Closures now extract under the name of
  whatever binds them, file-scope route patterns are matched with the duplicate suppressed when a
  named handler already covers the line, and eight more magic methods (`__unserialize`, `__serialize`,
  `__sleep`, `__toString`, `__invoke`, `__call`, `__get`, `__set`) register as entry points, because
  an attacker-controlled `unserialize()` lands there and the runtime, not the application, is the
  caller. Request-input detection widened past the superglobals to the request object (`$request->`,
  `Input::`, `Request::`), which is what idiomatic Laravel, Symfony and CodeIgniter write.
- **A file whose index found no callable now reports what it could not measure.** A `routes/web.php`,
  a Blade view or a module-level script parsed cleanly, bounded no scan span, and reported
  `security_sinks: []` — an unmade measurement rendered as a clean negative, which ADR 0015 forbids.
  Such a file now reports `analysis_status: degraded`, `degradation_reason: unscanned_function_scope`
  and `unavailable_dimensions: [call_sites, dataflow, security_sinks]`, adding `entry_points` when it
  found none of those either. A file with no scannable line at all is excluded, because there the
  empty result genuinely is the measurement. Truncation still owns the reason when both apply. The
  backend rejects a tree-sitter file claiming complete function-scoped coverage with zero callables
  but non-zero sinks or entry points, requires a whole-file span to prove manual review of one, and
  stops counting them as "nothing to verify" — which is what let a zero-callable critical file close
  with no review proof at all. `code-coverage`'s structural verification names them per file.
- **LLM and agent API endpoints route to a skill of their own.** A new `llm_api` URL bucket (weight
  40, 20 parameter keys, five path fragments including `/completions`, `/v1/messages` and
  `/embeddings`) maps to `prompt-injection`, and a new `agent/skills/llm-api-testing/SKILL.md` covers
  dialect fingerprinting, system-prompt disclosure, direct and indirect injection, tool-calling
  actions, tenancy boundaries and cost abuse. The taxonomy declared the `ai-ml` family from the
  start, but no bucket mapped to it: `/v1/chat/completions` scored only `25 gf:api-versioning` and a
  bare `?prompt=` scored zero. The skill had to ship with the bucket, because both `ai-ml` classes
  previously resolved to the mobile `ai-ml-on-device-security` skill alone. The bucket is declared
  last in the weight-40 run, so no pre-existing row re-clusters; the classifier revision is stamped
  `2`, so re-score an existing engagement with
  `vigil assess work-buffer reclassify --reclassify-stale`.
- **An `infrastructure` vuln-class family.** `privilege-escalation`, `network-exposure` and
  `supply-chain` were emitted by the Dockerfile and shell extractors with no canonical home, held in
  a test exception so the "no invented class" invariant could stay enforced for everything else.
  Each remap was wrong one level up: `injection` presumes untrusted input reaching an interpreter and
  an `ADD https://…` has none, `access-control` presumes a principal and a routed function and a
  `USER`-less Dockerfile has neither, `debug-exposure` means an HTTP endpoint and `EXPOSE 5432` is a
  declared port. `NETWORK-EXPOSURE` joins the Kali technique enum; the other two are probe-exempt,
  because they are read out of a Dockerfile or CI config and a real breakout is `EXPLOIT-CHAIN`.
- **A finding can be parked as owed a runtime proof.** `finding verify --status
  pending_runtime_proof` marks a source-bound finding whose static evidence holds but whose live PoC
  has not been run. It stays out of exploit candidates — proof owed is not proof — which is exactly
  why it used to be invisible to the phase that would prove it. `vigil assess exploit review` now
  prints a `Runtime proof owed` section beside the candidates, with the attach sequence
  (`proof-run start` → `proof-receipt create` → `finding verify --proof-receipt-id`) and, when any
  owed row is `file:`-bound, the `engagement add-track web` / `add-host` prerequisite — the host
  comes from the program authorization, never from the finding's own target-derived text. Proof
  attaches to the same finding as a receipt: `finding relocate` would reset the marker and drop the
  row out of `finding list --holding`, and `contract finding relocate` now says so.
- **The delivered report renders the recorded attack path, not just its narrative.** Appendix A
  carried each chain's prose only; the `assessment_attack_chain_links` rows existed but never reached
  the export. Steps now render as a numbered list, re-sorted by insertion order because the schema
  carries no step-order column, with each `finding` step linking to that finding's own section by
  severity, report ID and title. Links with any other `relation` render as labelled supporting
  context rather than being dropped, since `relation` and `entity_kind` are free-form text. A step
  whose finding is not in the report is named verbatim, which can only happen in a draft — readiness
  blocks it in a final. Link notes render as plain text, never Markdown (ADR 0018). A chain with no
  recorded links renders exactly as before.
- **`vigil engagement add-host` works on a `code` engagement.** A code engagement may legitimately
  declare the hosts its source talks to (ADR 0021), and declaring a root is the authorization event
  itself (ADR 0018), so it cannot be gated on already having one. It prints a notice that this does
  not activate the web track and names `vigil engagement add-track <key> web` (ADR 0022). `blue` is
  still refused.
- **Contracts say what the caller may actually set.** `vigil assess contract finding update` renders
  the 24 patchable top-level fields; it previously set `details_schema_name`, so the one section a
  patch author needs rendered empty while 15 KB of `details` keys that `finding record` already owns
  rendered in full — and the model forbids extra keys, so a name missing there was a name no agent
  could discover. A new backend test pins the roster to `FindingPatchRequest`. The required-fields
  section now lists only what the author supplies, subtracting the helper defaults: `finding record`
  fills ten of its twelve required names itself, and named `verification_status` as required two
  sections below the default that calls `unreviewed` the only record-time value it accepts.
  `vigil assess contract code-dependencies` documents all 18 gap codes, where a prose note named
  eight.
- **`vigil assess finding record --pending-runtime-proof "<why proof is owed>"`** records a finding
  and parks it at `verification_status=pending_runtime_proof` in one invocation. A new finding always
  opens at `unreviewed` and only `finding verify` may move it, so a code finding whose runtime
  trigger is still owed always cost two calls. The park is that same verify transition through the
  same route, ledger and evidence gates, carrying the record's own author identity and code-snapshot
  binding; only the round trip is gone. A park that fails says the record landed rather than reading
  as a failed record.
- **`vigil assess finding verify --agent-id <dispatch-agent-id>`** names the dispatch performing the
  verification. That id is what the backend resolves into a code finding's stored
  `code_snapshot_attestation`, and verify had no way to carry it at all — so the documented
  invocation stored an attestation naming no dispatch, and every verified code finding read
  `code_snapshot_attestation_status=unattested`: a binding indistinguishable from one copied off
  another finding. It does not rebind the finding's immutable author.
- **`vigil assess proof-run start --for-finding <slug>`** (repeatable) preflights verifier
  independence before the run exists. "The finding's author cannot be its own verifier" was enforced
  only at the final `finding verify` write, by which point the proof run had already executed against
  the target; naming the findings up front turns that into one read and names the author in the
  refusal. The authoritative check is unchanged and still runs at verify.
- **`vigil assess artifact register` takes many paths in one call.** Registration was one path per
  request and the loop was left to the caller: 14,351 hand-written registrations across the corpus,
  62% of them within five seconds of the previous one in the same engagement, and a single
  engagement that registered 3,503 artifacts one at a time. `register` now accepts several
  positional paths, or a newline-delimited list through `--paths-file` (`-` reads stdin), and sends
  them to a new `POST /assessment/artifacts/bulk` in chunks of 500. A single path is untouched —
  same endpoint, same output. Each path is written inside its own SQLite savepoint and reports its
  own outcome, so a path the backend refuses costs only itself instead of discarding the batch, and
  bulk-registered artifacts get the same per-artifact activity row as single ones. The accounting is
  exact rather than reassuring: `requested = registered + failed + unknown + not_attempted`, every
  non-registered path prints its full reason, a chunk whose request itself fails is reported
  `unknown` with the remaining chunks deliberately unsent, and the exit status is non-zero unless
  every path registered.
- **A stated policy for retiring a CLI verb.** Two renames shipped as hard breaks with nothing
  written down about how to do it, and the debris — prose naming a spelling the CLI no longer
  registers, and audit values still minting the old one — was left for whoever tripped over it.
  `AGENTS.md` now carries a "Remove or rename a `vigil assess` verb" recipe: prefer an
  `add_parser(aliases=[...])` alias to a break, record both spellings in this file, move the
  contract surface with the verb, and sweep the strings the CLI *writes* as well as the ones it
  reads. `README.md` says the operator-facing half — where to look up what a command became.
  Both state the same boundary: audit rows, activity entries and agent transcripts keep naming the
  verb that existed when they ran, and no rename rewrites its own history, so a retroactive alias or
  a display-time backfill is never the answer.

- **A continuous source-to-live workflow.** Web and code are independent durable tracks; a
  structural index records stable callable identities and spans; coverage separates facts, advice,
  and blockers. See [ADR 0022](docs/adr/0022-web-and-code-tracks-advance-independently.md).
- **One defect stays one finding across source and live validation.** Live proof enriches the
  source-anchored finding rather than forking a duplicate; materially different behavior is a
  variant. See [ADR 0023](docs/adr/0023-source-and-live-proof-enrich-one-finding.md).
- **Sealed, generation-bound source snapshots.** Analysis binds to the exact snapshot it read.
  Historical analysis is retained as history and is never reused as coverage for a newer
  generation. See [ADR 0026](docs/adr/0026-sealed-source-generations-own-current-code-truth.md).
- **File-level analysis leases.** A lease coordinates writes and recovery. It never limits which
  files a model may read or how far it may trace. See
  [ADR 0027](docs/adr/0027-code-analysis-leases-coordinate-files-not-reasoning.md).
- **Findings carry their own reproduction.** `details.repro_runs` binds each reproduction step to
  the `command-run` id that produced it, so a written repro can be diffed against what actually
  executed. Report readiness blocks on an empty reproduction.
- **Three-layer model identity.** Requested, launcher-effective, and provider-observed model and
  reasoning are separate fields. Disagreement between them is data, not an error to hide. See
  [ADR 0030](docs/adr/0030-model-identity-signals-remain-distinct.md).
- **Bounded structural parsing.** Exact parsers run in a resource-capped child process with typed
  failure outcomes and a complete streaming fallback, so a hostile or oversized file degrades
  visibly instead of taking the run down. See
  [ADR 0029](docs/adr/0029-structural-parsers-are-contained-with-honest-fallback.md).
- **`vigil assess prompt-census` and `vigil assess export triage-packet`.** The census measures
  expected prompt structure and bytes without pinning authored wording. The packet assembles
  canonical inputs into a content-addressed, symlink-safe bundle with a digest manifest.

### Changed

- **Public-release defaults are reproducible and organization-agnostic.** Host recon and auxiliary
  CLI tools use reviewed version pins, installed source fallback resolves the tag matching the
  installed Vigil version instead of pulling a mutable default branch, and examples use reserved
  Acme/example domains. A valid `scope.json` is now always required for candidate ingest; at least
  one host is required unless scope enforcement is explicitly bypassed.
- **Remediation is identified as work in progress.** The README no longer presents that surface as
  a finished peer of the engagement workflows, while its current vendor integration remains
  documented honestly.
- **The README is shorter.** Install detail moves to `docs/installation.md`; creation, start
  preflight, and phase detail move to `docs/engagements.md`; client detail stays in
  `docs/agent-clients.md`. CLI hints that pointed at missing README sections now name the docs
  page.
- **Remediation links use canonical finding IDs.** Cases can link several findings sharing a fix,
  and findings show reciprocal case and deployment state. Case API `finding_ids` replaces
  `linked_finding_engagement_key`/`linked_finding_slug`; CLI `import --finding-id <id>`
  replaces the old `import --finding <slug> --finding-engagement <key>` pair. Direct Vigil
  intake uses `vigil remediation -k <destination> from-finding --finding-engagement <source>
  --finding <slug>` and retains `source_type=finding`. A backed-up atomic migration resolves
  legacy links; unresolved links fail startup. Existing case ledgers and approval digests stay
  intact, while approvals require review against the canonical finding identity set.
- **Remediation shares one repository `PROJECT.md`.** TOML configuration and Markdown
  instructions replace editable engagement JSON. Machine differences use environment overrides;
  project changes invalidate approval. Legacy JSON is an explicit creation-time import.
- **Remediation uses JJ when `.jj` exists.** Case workspaces/bookmarks, review diffs,
  immutable revision evidence, and approved pushes use JJ; Git repositories retain Git.
- **Remediation creation and help are clearer.** The terminal wizard offers remediation
  and collects its local repository; Questionary adds keyboard selection and path completion.
  Non-interactive output remains plain. Command help states prerequisites and results.
- **CI uses fewer runners without dropping checks.** Scheduled placeholder runs are removed;
  backend sync-lint and assess readiness tests run in their owning suites; deterministic eval,
  Ruff, and mypy run as named steps in one job. Backend tests use both hosted-runner vCPUs.
- **Large source ingests have explicit controls and progress.** `code-ingest` accepts
  `--git-status-timeout` and repeatable `--exclude-path`; exclusions remain authenticated in
  the snapshot. Dry-run documents its full hashing cost and reports progress. Refresh commit
  response budgets scale with file count and copied bytes, and ctags receives a bounded file list.
- **New sealed source snapshots use `code-source-manifest/v3`.** Both seal and independent
  attestation derive logical lines and headers from BOM-aware UTF-8/16/32 decoding without
  changing source bytes. Historical v2 snapshots retain their original verification semantics;
  attestation reports all source metadata mismatches together.
- **Structural artifacts advance to `structural-index/v7`.** Build and sync share metadata and
  callable validation and report all offending files before publication. Commented-out JS/TS
  exports no longer contribute export counts. Rebuild and sync after upgrading; historical v6
  artifacts remain unchanged in their original directories.
- **False-positive verification errors identify `details.kill_check` as an integer from 1 to 5.**
- **Offensive engagements now store enabled web and code tracks separately from operator
  sessions.** New creation enables one track; `vigil engagement add-track <key> web|code`
  enables the other. `vigil engagement start` selects one prompt with `--mode web|code`
  when both are enabled. `vigil engagement mode` reports the active selection and prompt.
  `--type both` no longer creates engagements; existing web/code/both scopes remain
  readable, and `repair-tracks` converts a legacy both scope missing its code phase.

- **Bulk artifact registration no longer echoes the files it registered.** `POST
  /assessment/artifacts/bulk` returned each path's full `indexed_text` — the whole file — so
  registering 500 scan outputs answered with a ~100 MB JSON body that `vigil assess artifact
  register --json` printed onto an agent's stdout, text the caller had read off its own disk one
  call earlier. The receipt now carries the same compact row `artifact search` returns:
  `indexed_bytes` and `index_status` still report how much text was indexed and whether indexing
  succeeded, and `artifact get` still returns the text verbatim. Not the masking ADR 0019 forbids —
  no value is rewritten, shortened or shaped; this is that ADR's own "token economy is a budgeting
  concern to solve by not dumping whole identity maps". The single-path route is unchanged.

- **`provenance.code_snapshot` is derived, not transcribed.** For a `file:` finding that authored no
  binding, `finding record` and `finding verify` read the engagement's active repository and bind
  `repo_id` + `repo_generation` + `source_manifest_digest` from it. Nobody copies three values out of
  a Code Source Identity block any more — where a slip read as a stale binding rather than as the
  typo it was — and transcription never attested to anything in the first place; `--agent-id` is what
  the attestation is built from. An authored binding still wins, and the currency gate is untouched: a
  binding that is not the current verified snapshot is refused exactly as before. Derivation stops at
  a finding whose stored binding has gone STALE — `disputed` and `blocked` need no proof receipt, so
  deriving there would let an administrative status change clear the report-readiness stale blocker
  with nobody having re-read the source. A rebind still takes an explicit `--provenance-inline`,
  because that is the claim that you read the new bytes.
  Where several active repositories exist the CLI refuses rather than guess which source was reviewed,
  and `--payload-file` is still sent verbatim.
- **The stale working-root warning fires once, at engagement start.** It used to repeat on every
  `vigil assess` passthrough, which trains an operator to ignore it and says nothing new each time.
  Per-dispatch instruction identity — installed revision plus exact operator and specialist hashes —
  already records staleness durably for every dispatch, so the repetition added noise, not evidence.
- **`total_assigned_input_local_tokens` was redefined under a stable name.** It used to be standing
  prompt tokens plus emitted source tokens; it is now emitted source alone, because a role's
  standing prompt load is authored markdown this workflow does not decide and `vigil assess
  prompt-census` measures it advisorily instead. The calibration baseline therefore moves from
  252,884 to 2,354 — roughly 99% of the old figure was standing prompt prose, not a hundredfold
  efficiency gain. Any baseline compared across this release is comparing two different quantities.
- **A delivered report carries only the fields its template renders.** The exported HTML is the one
  Vigil artifact whose reader is the client rather than the operator, and its data node embedded
  whole SQL rows: `SELECT *` on `assessment_findings` carried `notes`, `provenance`, the raw
  `details` object and the `submission_*` columns into every delivered report, none of which the
  template renders and all of which a reader sees with View Source. Five field rosters in
  `report_export.py` now project each record, and a field is copied verbatim or dropped outright —
  nothing is masked, truncated or reduced to a shape, so this is not the masking ADR 0019 forbids.
  The narrowing lives at the delivery boundary and never inside the projections, which also back
  `GET report-findings` and `vigil assess finding report --json`, where the operator must keep every
  column. `report_readiness` is draft-only for the same reason: a final export cannot be produced
  while blockers stand, and its advisories quote internal QA doubt about the engagement's own
  evidence.
- **Traffic-shaping ROE commands are gated on declared hosts, not engagement type.** Required
  headers, out-of-scope carve-outs and the rate limit now refuse until the engagement declares an
  in-scope host, and accept once it does — so a `web` engagement with no hosts no longer takes them,
  and a `code` engagement that declared one does. The predicate reads `backend_hosts` as well as
  `hosts`, because an Android engagement keeps its live API roots there while `hosts` stays empty for
  the artifact-only surface.
- **An over-long handoff summary fails before the network, not after it.** The backend caps
  `summary` at 2000 characters; the CLI checked nothing, so a specialist authored the whole
  checkpoint, sent it, and learned the cap from an HTTP 422 — 242 rejections, the largest single
  4xx class. `agent handoff --from-json` now measures the summary before the request and refuses
  with the actual character count and a pointer to the structured fields that exist to carry the
  overflow (`coverage_gaps`, `next_steps`, `runtime_issues`). It never truncates or splits the text:
  that would ship content the specialist did not write. The cap itself is unchanged, and the backend
  remains its authority.

- **Sent replies are bound to immutable renderer bytes.** At the sent transition Vigil stores the
  exact reply body, byte length, SHA-256, renderer identity, and reply sequence, and verifies the
  digest on every read. A correction creates a new linked version; drafts stay editable. See
  [ADR 0025](docs/adr/0025-final-external-communications-are-versioned-and-immutable.md).
- **A CVSS score that contradicts its own vector is rejected at write time.** `finding record`,
  `finding update`, and the verify checkpoint all name both values instead of silently
  recomputing. Merge reports the contradiction as a warning rather than stranding two duplicates.
- **`vigil assess kali <verb>` exits non-zero on a terminal failure status.** `failed` is 3,
  `timed_out` 4, `killed` 5, `transport_error` 6 — distinct from Vigil's own 1 and argparse's 2. A
  run that produced output, `waf_challenge` included, still exits 0, and the JSON is always
  emitted in full before the exit.
- **Unavailable measurements are typed, never relabelled clean.** Parser failure, missing provider
  telemetry, and unresolvable identity render as incomplete or `unknown`. See
  [ADR 0015](docs/adr/0015-honest-instruments-distinguish-no-measurement-from-clean.md).
- **Install freshness compares the managed bytes actually copied.** A recorded revision is
  provenance, not proof that unsnapshotted source bytes reached the working root. See
  [ADR 0024](docs/adr/0024-installed-freshness-follows-managed-content.md).
- **CODE-track network access is advisory, not a sandbox.** Ordinary code work keeps normal network
  access; recognized declared-target contact warns and proceeds. Absence of a warning does not
  prove no target was reached. See
  [ADR 0021](docs/adr/0021-code-network-access-is-advisory-not-a-sandbox.md).

### Fixed

- **Release validation now exercises the real frontend, offline report, and PDF paths.** Malformed
  WebSocket events fall back to polling instead of leaving the UI falsely connected; report
  readiness omits unavailable projections instead of fabricating an empty success; non-object
  Goose payloads pass through safely; and `vigil doctor` bounds SQLite integrity scans on large
  local databases.
- **A live command proof can now actually back a terminal verification.** Three defects in the
  runtime-proof path compounded, and between them almost no `vigil assess kali` run could produce a
  healthy proof receipt — a run had to write bytes to BOTH streams and then be followed by a manual
  `artifact refresh`. The audit row is opened *before* the command runs, so the artifact rows for
  its stdout/stderr files were minted while those files did not exist yet and stayed indexed as
  absent; finalize — the first moment the bytes exist and have been hashed — never re-read them, so
  every receipt citing an audited run was born `missing` until someone ran `artifact refresh` by
  hand. Past that, a stream measured at zero bytes records no digest, and the empty digest was read
  as "not measured" rather than as the measurement it is, which left almost every successful run
  permanently `stale` on its empty stderr. And `proof-receipt create` asserted the response echoed
  the requested `evidence_health`, so an honest backend downgrade surfaced as "the write may have
  committed" on a write that had committed correctly. Finalize now indexes the files the run wrote
  (host-exec keeps its own verified-descriptor path), a zero-byte stream is healthy when the
  retained file is also zero bytes and stale when bytes appeared after the fact, and the CLI holds
  only a caller-*declared* health to the echo — reporting a measured downgrade as a WARN naming the
  consequence.
- **`vigil assess contract finding verify` now states the code-snapshot requirement it actually
  has.** The contract described `provenance.code_snapshot` as needed "only when a code verifier
  binds/rebinds", but the backend requires it on *every* verification of a `file:` finding: the
  author's stored binding attests that the author read those bytes and cannot also attest that the
  verifier did. Omitting it is a 400 and the write does not land. The verb now says so, with the
  failure mode and its remedy.

- **A Codex specialist starts from its dispatch message, not the operator's transcript.**
  `agent/.codex/config.toml` now pins `multi_agent_v2 = false`. Codex's default spawn path
  (`multi_agent`) starts a child from the dispatch message alone when `fork_context` is omitted;
  `multi_agent_v2` replaces that field with `fork_turns`, which defaults to `all` — the parent's
  entire history. Vigil passes neither field, so the flag alone decided what a specialist inherited,
  and an operator whose own `~/.codex/config.toml` enabled v2 silently forked the operator
  transcript into every dispatch. That is exactly the anchoring `agent/phases/code-phase-2-hunt.md`
  forbids between the Phase 2A pass and the 2C dispatch that re-derives it independently. Codex
  ships the flag off; pinning it here also overrides a global that turns it on.
- **`vigil assess prompt-census` measures what you think it measures.** It reported a single
  standing-load figure for `exploit-developer` and `source-analyzer`, both of which declare two
  mutually-exclusive constraint bundles and load exactly one — so the number it gave was never any
  real dispatch's load. It now reports one variant per track and leaves the single figure null,
  because a single figure is the bug. Detection is structural (a MANDATORY bullet naming no file of
  its own, followed by sub-bullets that each name one), so it survives a prompt rewrite rather than
  keying off a particular phrasing. The operator cores are measured too, as their own category —
  `agent/operator-core.md` is the largest prompt in the repo and was invisible to the tool that
  exists to size prompts. The output now names the tree it measured and says so on stderr when that
  is not the checkout you are standing in, which is the default whenever `vigil` runs from an
  installed working root.
- **`vigil oob start` refuses an install that never reserved a relay slot**, instead of warning and
  then starting on the shared route. Starting was what created the `frpc.toml` and route marker that
  made the next `vigil install` pin the legacy route rather than allocate — so following the
  warning's own remedy, in the order it gave it, was exactly what stopped the remedy working. The
  refusal is narrow: it fires only when there is no routing record **and** no prior OOB state. An
  install whose callbacks are already live on the shared route is unaffected and still starts, which
  is the population that route exists for. `vigil up` skips OOB in the same case rather than failing
  the whole bring-up.
- **Checkpoint references cannot forge a heading.** `operator-checkpoint show` joined finding slugs,
  dispatch agent ids, command-run ids and artifact ids straight into the render, so a newline inside
  an `agent_id` — which the backend accepts — reached column zero and could impersonate a section in
  a document agents read as instructions. The containment the resume brief already used is now a
  shared helper applied to both, and the same audit closed 29 further rows in the resume brief
  carrying persisted, length-bounded columns. Containment is lossless: every original character is
  preserved and only the rendering indent is inserted, so clean data renders exactly as before.
- **A resolved decision says what was decided.** The resume brief reported `[resolved]` and then
  printed the original payload, never the resolution the backend already carried — so an operator
  rehydrating after compaction knew a question had been settled but not how, and could contradict it.
- **The latest handoff is found before the scan cap, not after.** `latest_handoffs` sorted by
  checkpoint time over a set already limited to 1,000 rows ordered by immutable creation time, so
  past that depth an older specialist that had just checkpointed could not appear in the section
  named "latest". The ordering now happens in the query. No schema or index change was needed, and
  the default ordering every other consumer relies on is untouched.
- **A reference repository can no longer be handed analysis work.** Three paths let it happen:
  the queue-claim query never filtered on `repo_role`, so re-ingesting a repository with
  `--role reference` left its existing pending rows claimable (the role change does not advance
  the generation, by design); `queue_stats` counted those rows, so the "is the queue drained"
  signal the dispatch loop reads could never reach zero once they were excluded from claiming;
  and a metadata refresh reopened file review on a reference repository with no demotion involved
  at all, manufacturing fresh claimable rows. The role is now read live at every claim site rather
  than written onto rows, so promoting a repository back to `analysis` restores its obligations
  with nothing to undo. `code-dispatch list` still shows every row and now carries `repo_role`:
  a listing that silently dropped rows would hide the exact IDs an operator needs, and there is no
  adversary here to hide them from.
- **Dependency reachability is scoped to the module that declared the dependency.** It scanned
  every indexed file in the ecosystem, so in a multi-module repository a dependency declared in
  `a/package.json` but imported only by `b/` was reported as referenced from `a` — and, worse, a
  module with no index of its own was reported `unverified_no_reference_observed` because a
  *different* module happened to have one. That is a negative manufactured from absent evidence,
  which this vocabulary exists to make impossible. A declaration now reaches its own module and
  everything beneath it (an aggregator POM, a workspace root), never a sibling; build-output
  records still search the whole tree, because their bytes are in the artifact regardless of which
  module ships them.
- **A malformed structural-index artifact counts as unindexed, not as unreferenced.** An artifact
  that existed and parsed as JSON but was not an object with an `imports` list — `{}`, a truncated
  write, an older record shape — kept its `complete` status and silently supplied no imports, so
  every component came back `unverified_no_reference_observed`. It now degrades to a gap naming
  what was wrong, like the missing-artifact case beside it. A corrupt *per-file* artifact also no
  longer kills the whole command: that is a hole in one file. An unreadable *manifest* still exits
  non-zero, because an inventory you cannot read means nothing is known about what was indexed.
- **The operator prompt stops pre-explaining gates that already explain themselves.** An operator
  cannot skip a phase-exit gate — `transition-phase` refuses and its refusal carries the reasoning —
  so `agent/operator-core.md` no longer restates the variant-pass, chain-construction, depth,
  intel-closure and severity gates ahead of time, nor the dispatch, handoff and checkpoint semantics
  that `vigil assess contract` renders from the code. Each cut leaves a pointer naming the command
  that teaches it, one hop, not a paraphrase. 4,454 bytes off every operator session. Less than
  hoped: several passages that looked like duplication turned out to be the canonical source that
  other files cite, and the reference guide for dispatch fields explicitly names the operator core
  as its own source of truth.
- **Blue standing prompts stop restating rules they do not own.** `agent/rules/triage.md` and
  `agent/shared-constraints-blue.md` carried duplicate copies of writing discipline, the
  resume-hydration command block, confidence labels, UTC discipline and the reference block — in
  several places character-for-character identical to the file that owns them. Each now points at
  its owner and keeps only the blue-specific delta: `shared-constraints-blue.md` is 3,029 bytes
  smaller and `triage.md` 316 bytes larger, a net 2,713 bytes off the standing load of every blue
  dispatch.
- **The operator prompt no longer misstates the CVSS severity bands.** It gave them as
  `high >= 7.0`, `medium 4.0-6.9`, `low < 4.0` — omitting `critical` and `info` entirely, so an
  operator following it banded a CVSS 9.5 finding as `high`. `report_readiness.py` has always
  computed `critical >= 9.0` and `info >= 0.1`, and its blocker states the expected band per
  finding. The prose also named the wrong verb for correcting a mismatch. Found while removing
  prose that restates what a gate already refuses.
- **A pointer return type no longer hides a whole C function.** `char *copy_name(...)` parses as
  `pointer_declarator(function_declarator(...))`, and the C branch read only the direct children of
  the declarator field — finding neither the name nor the parameters, so the function was dropped
  from the index entirely, and because sinks are attributed by scanning function bodies, every sink
  inside it went with it. The byte-identical `.cpp` indexed correctly the whole time, because the
  C++ branch already walked the declarator chain. `array_declarator` and `parenthesized_declarator`
  are covered on the same walk, and a function returning a function pointer resolves to the
  innermost named declarator. This was the commonest shape of allocation helper, in the most
  memory-unsafe language Vigil supports.
- **PHP's inclusion constructs are `lfi`/`rfi`, not path traversal.** `include`, `require`,
  `include_once` and `require_once` sat in the `file_path` sink kind, which carries
  `path-traversal`. They load and *execute* the named file, so a caller-controlled path is `lfi` —
  and `rfi` wherever `allow_url_include` is on — and those route to a different skill. They are now
  their own `file_inclusion` kind carrying `["lfi", "rfi"]`. The patterns moved verbatim, so the
  audited slice is still 89: `file_path` went from 38 to 34 and `file_inclusion` holds the four. It
  was the coarser answer for the commonest PHP RCE shape there is.
- **A PowerShell file no longer fails the whole structural index.** `code-index` has emitted
  `powershell` for `.ps1`/`.psm1`/`.psd1` since the language table was written, but the backend's
  canonical language set never listed it, so `code-index sync` rejected the entire submission with
  `unsupported structural index language` for any repository containing one. A drift test now
  fails if the agent side can emit a language the backend will not accept. Acceptance was only half
  of it — those files still had no extractor, and reached the streaming scanner rather than a
  structural one; see the PowerShell extractor under Added.
- **Cold image builds no longer die at 20s.** `vigil up` and `vigil install` threaded one bounded
  runner through both fast metadata queries and image builds, so the bound that makes a wedged
  daemon fail fast killed every first-run Kali build and swallowed its progress output.
- **Codex hooks stay live.** Codex gates project-local hooks behind a per-hash trust review;
  declining it started a normal-looking session with Vigil's hooks disabled and no indication
  anywhere in the UI — so the activity log an engagement's audit trail depends on, and the
  session-end receipt, were silently absent. Generated Codex launchers now vouch for the hooks Vigil
  itself wrote.
- **`vigil doctor` checks the Docker daemon**, rather than treating the client binary alone
  as a usable runtime.
- **A relay slot is allocated whenever OOB is configured**, not only by the install that first
  creates the root. Configuring `oob.domain` after installing and re-running `vigil install` now
  reserves a dedicated slot instead of pinning the globally shared legacy route.
- **A quoted-empty provider key (`KEY=""`) reads as unset** in the launch preflight and the
  generated launchers, and a real quoted key no longer exports its quote characters.
- **`vigil up` no longer kills the proxy it just started.** Starting a stopped mitmproxy passed the
  streaming build runner as `start_proxy`'s only runner, and that runner returns empty stdout by
  design — so a current image read back unstamped and was rebuilt, and the post-start `docker ps`
  check saw no container and ended the command claiming the proxy had exited.
- **`vigil oob start` warns when no relay slot was ever reserved**, instead of silently resolving
  the shared 53/8443 route that another install in the same state also resolves. The documented
  setup sequences now include the `vigil install` that reserves the slot.
- **`code-ingest` churn rankings cover analyzed files only.** The "highest-churn files" block
  ranked over full git history, so it listed files the same run had just reported as skipped —
  minified bundles, font assets, lockfiles — and the same contamination reached the `git_churn`
  metadata stored in the backend.
- **`code-index build` repair hints name a usable path.** The `structural_index_stale` blocker
  printed a `<snapshot-path>` placeholder, but the command binds to that snapshot's `source/`
  directory and refused anything else without saying which path it wanted.
- **A blank operator-checkpoint intent is refused.** `--intent "   "` was stored and superseded the
  previous checkpoint, so resume hydration lost the operator's real save-my-place note.
- **Two rebuilds that were never needed are gone.** `vigil install` rewrites every managed file
  regardless of content, and two checks read those fresh timestamps as work: `/readyz` reported
  `restart_required` for a byte-identical backend, and `vigil up` ran a full `npm run build` for a
  byte-identical frontend. Both now compare contents.
- **`root=$(vigil install ~/vigil)` captures only the path.** The post-install summary shared stdout
  with the install root; it now goes to stderr.
- **The OOB "no relay route" notice no longer misinforms.** It told every install, including a fresh
  one, that the root keeps a shared legacy route — state a new root does not have. That sentence now
  appears only for a root actually running OOB on the shared 53/8443 route.
- **CLI output wraps on a terminal without changing what a pipe sees.** Piped output stays one
  record per line, no escape codes, no more bytes than before.
- **A live but unreachable backend is no longer reported as stopped.** Every failed `/readyz` probe
  read as `not-running`, the one verdict the install summary drops entirely — so a wedged or
  slow-to-answer orchestrator could vanish from the summary right after an install replaced the code
  it is running. A refusal, a timeout, and an unreadable answer are now separate, and only local
  process evidence (the pidfile, and the port the probe actually used) can establish `not-running`.
- **The post-install verdict compares against the source it installed from, and its remedies name
  that source.** `vigil install --source X` resolved X, copied its bytes, and then let the freshness
  check rediscover a source through environment, config, the running package, and the current
  directory. With two checkouts on the box the just-installed root could be reported stale against a
  tree it was never installed from. Every consumer that compares against a checkout — the CLI binary
  AND the working root — now receives the one resolved source, and the commands they print are
  pinned to it (`vigil --source X install`, shell-quoted) instead of a bare `vigil install` that
  re-runs the same discovery. An operator who does exactly what the summary says can no longer
  overwrite a just-synchronised working root from the wrong checkout.
- **The clean install summary no longer asserts a cause it did not measure.** It said the install
  had changed only files that are read live; nothing recorded which files the install changed, and a
  backend-source upgrade performed while the backend is stopped reaches the same branch.
- **Backend freshness sees modules imported after startup.** A cross-tree module first imported
  lazily was in neither the startup snapshot nor the declared input set, so a later install could
  replace it on disk while the process kept running the old loaded code — invisibly, for the life of
  the process. A `sys.meta_path` recorder now digests each install-root source file as it is
  imported, so the comparison uses the bytes the import actually read.
- **The correlation wording lint sees negation, not proximity.** Any negation within 60 characters
  cleared the guard, so "should not be overlooked because it correlates callbacks" and "is not
  preferred, but it correlates each hit" both passed while asserting exactly what the contract
  forbids. The negation now has to govern the correlation verb.
- **`/vigil-resume` stops probing optional files with a failing command.** The Codex branch ran
  `ls -l RESUME.md COMPACT.md`, which exits non-zero whenever either optional file is absent — next
  to instructions that make command failure meaningful. It now reports present/absent per file, as
  the Claude branch already did.
- **Structural Coverage Debt scales past a handful of files.** One exact line per degraded,
  unsupported, or truncated file put more metadata than source in front of a specialist on a
  repository with hundreds of unindexed files, and contradicted Phase 2's own compression rule.
  Above 25 files the exact lines move to a generation-bound ledger the dispatch cites by path and
  digest, with counts, an extension breakdown, and security-relevant files still inline.
- **Hunt readiness requires a populated queue.** Phase 1 recorded classifications and copied the
  file-analysis artifact but never loaded the backend queue, and hunt readiness returned before any
  queue accounting — so an operator could enter hunt with every admitted file classified and zero
  queue rows. The artifact is planning input; the backend queue is the durable ledger, and the gate
  no longer conflates them. Phase 1 now loads the queue on return.
- **`code-dispatch requeue-triggers` applies per target and accounts exactly.** One blocked target
  used to roll back every other valid target in the same transaction, and `total` counted trigger
  inputs while the outcome buckets counted target files, so they could not sum. Each target now
  commits inside its own savepoint, blocked targets are reported with reasons and exit nonzero, and
  `input_trigger_count` is separate from `target_count` whose buckets sum exactly.
- **`requeue-triggers` accepts the rows `list-triggers` prints.** It read only `file_path`, so the
  `id`/`target_file_path` objects that `list-triggers` emits became empty selectors the backend
  silently skipped, and a scalar ID raised `AttributeError`. One strict selector model now covers
  both, rejects scalars and selector-less objects before any write, and emits one outcome per input.
- **A requeued file keeps its batch theme.** Trigger requeue defaulted the target to
  `cross-file-trigger` and rewrote pending rows to it, so requeued work vanished from its lane's
  filters. Provenance stays in `queue_mode`, which is now a first-class filter on list and fetch.
- **`artifact register` no longer reports failure after a committed write.** The response validator
  compared the backend's canonical path against the original spelling, so `./tools/a.md` or an
  absolute alias was rejected after a valid committed response — the dangerous
  write-succeeded/report-failed mode. Paths are canonicalized once before the POST, and a response
  that names the canonical artifact without a usable id now reports `committed but response
  invalid` instead of inviting a blind retry.
- **`vigil assess contract` renders enum domains and nested object keys.** Intel contracts listed
  top-level field names only, so the accepted values for fields like `validation_status` and the
  legal keys inside objects like `provenance` were unreadable from the one surface that is supposed
  to be the canonical authoring shape. One schema-aware renderer now covers every schema-backed
  contract, including a populated `reviewed_spans` example that shows `file_id`, not `file_path`.
- **Dispatch model/reasoning warnings stopped drowning real failures.** Three warnings fired per
  dispatch, one of them on every dispatch regardless of input; the caller-fixable case is now one
  warning and the permanent fact is stated once in the `agent start` contract.
- **The code pre-dispatch checklist covers model and reasoning.** They are required by the shared
  operator core and were missing from the code-specific checklist, so the omission surfaced only as
  repeated warnings on the stderr channel that real failures use.
- **Three classifier call sites scored rows with half the classifier disabled.** `ingest_arjun.py`,
  the `work-buffer` retype pass and the `coverage_checks.py` fallback each called the classifier
  without the `url` / `source` / `live_status` context the boost layer and the full-URL regex pass
  need. Arjun-discovered parameters were under-scored by up to 30 and could never reach
  `cloud_metadata` or `object-storage` at all, whose markers live in the URL authority and query; the
  retype pass disagreed with the classification it was replacing.
- **A bare `?query=` no longer clusters as GraphQL.** `query` is a graphql key and outranks `sqli`,
  so `/api/v2/products/search?query=shoes` read as `45 gf:graphql`. The match is now suppressed
  unless something corroborates it — a graphql path fragment, a second unambiguous key
  (`mutation`, `subscription`, `operationName`, `variables`), or a typed graphql body. It is a
  re-rank and not a drop: the row keeps its `sqli` and `xss` matches and becomes `40 gf:sqli`.
- **An image upload no longer clusters as path traversal.** `img_traversal` shares `image`, `photo`,
  `thumb` and `thumbnail` with `upload_fields` and outranks it 35 to 30, so an avatar upload — the
  exact shape the upload shadow exists for — clustered `gf:img_traversal` while the byte-identical
  `file`-keyed row clustered `gf:upload_fields`. Only the cluster pick moves; `img_traversal` stays
  in the reason chain.
- **A PHP session check was detected by a pattern that could never match.** The auth signal was
  `\b\$_SESSION\b`, and the leading `\b` demanded a word character immediately before the sigil,
  which valid PHP never writes — so it matched only `a$_SESSION` and every `$_SESSION` guard read as
  no auth signal at all.
- **`resume-brief` finds every stale dispatch and invents no handoff gaps.** Both scans stopped at
  1,000 rows. The dispatch scan was newest-first, so the cap cut the oldest rows — precisely what
  stale means — and past 1,000 in-progress dispatches the brief reported zero stale while
  `reconcile-stale` flagged them. The handoff map was a top-1,000 page, so a live specialist whose
  handoff sank below the cut was reported as a gap that did not exist: an instrument reporting a
  measurement it never made. Both now read exhaustively in one connection, so the `*_count` totals
  are real, and the displayed lists are ordered oldest-first — the ten longest-overdue dispatches
  rather than the ten that just crossed the threshold.
- **The `code_leads_unresolved` blocker names a command that shows the rows.** Its remediation
  pointed at `code-lead list --lead-status open`, but the blocker counts bindings noted `open` or
  `in_progress` and does not exclude superseded ones, so the narrower read dead-ended the operator on
  a gate that was still firing.
- **A copied reproduction is the request the finding recorded, byte for byte.** Three edits had crept
  between the record and the `curl` a reader pastes. The synthesized command carried curl's own
  `User-Agent` and `Accept`, plus `Content-Type: application/x-www-form-urlencoded` whenever a body
  was attached — three headers the recorded request never sent, each able to change which parser,
  body binder, router or WAF rule the request meets (a GET-with-body parser differential turns on
  whether a `Content-Type` arrives at all). Each is now suppressed with `-H 'Name:'` unless the
  record supplies it, matched case-insensitively and untrimmed, so a recorded ` User-Agent` — the
  leading space IS the smuggling probe — does not travel beside curl's default. The method is
  emitted as recorded rather than upper-cased, because a case-sensitive-routing probe records `get`
  on purpose. And the observed response is emitted with its trailing bytes intact: stripping them
  left a report asserting a whitespace-sensitive differential while deleting the difference, and a
  response body that is nothing but whitespace is now a recorded body rather than an absent one.
  `Host` and `Content-Length` are untouched — curl derives those from the URL and the recorded body,
  so they reproduce the record rather than adding to it.
- **Copy as Markdown carries the two fields that set a finding's severity.** `auth_context` and
  `evidence_type` render in the Full Report and in the frontend drawer but were dropped from the
  copy, so a high-severity claim read as unauthenticated and wire-observed when it may have been
  neither: the reader who copied a finding got a stronger report than the reader who read one. Both
  are labelled and formatted exactly as the report labels them, so the two cannot drift.
- **One verb, one spelling.** Two renames shipped as hard breaks and left call sites naming the
  spelling that went away: `code-record-analysis` is `code-record analysis`, and `list-command-runs`
  is `command-run list`. The analysis-results audit row was still *titled* with the old spelling, so
  the activity table carried two names for one verb and a search for either missed half the history;
  the code-analysis snapshot manifest stamped the same stale value; and a contract note, an export
  docstring and four test docstrings told a reader to run a command that no longer exists. Every one
  of them is on the live spelling. Rows written before this change keep the old title, which is
  correct — they record what actually ran.

- **Terminal verification requires an attributable author.** `finding record` takes `--agent-id`,
  the generated schema admits `provenance.agent_id`, and the backend refuses a missing or invalid
  author. The independence check stands: the author dispatch must differ from the verifier's.
- **Finding filters validate their vocabulary.** An unknown `severity`, `workflow_status`, or
  `verification_status` value answers 400 naming the accepted words, so a typo cannot read as "no
  matching findings" while matching findings sit in the table.
- **A resume inherits only proof it can stand behind.** Run candidates, obligations, and source
  reads share one predicate: only receipts healthy at resume time carry over, an obligation whose
  proof was dropped reopens, and the child's event row names the dropped receipt ids. Parent
  records stay immutable.
- **Documented CLI flags are linted against the live parser.**
  `orchestrator/backend/tests/test_skill_cli_sync.py` resolves every literal `vigil assess`
  invocation in the prompt corpus against the argparse tree, so a documented flag no verb registers
  fails the build instead of dying at argparse exit 2.
- **`vigil oob poll` qualifies a zero-match result.** Marker, DNS, HTTP, and callback-log checks run
  when nothing matched and report `channel_verified`, so a silent channel is distinguishable from a
  target that never called back. The verdict is cached on a cadence and says when it was reused.

### Removed

- **The private code-workflow evaluation suite and generated README website are not part of the public
  source tree.** The evaluation suite is retained in private external storage; the repository keeps only
  deterministic product tests and the canonical `README.md`.
- **Private release-planning artifacts and organization-specific examples are gone.** Completed
  plans were deleted, durable unfinished work moved to GitHub issues, and the repository-level
  `TODO.md` was retired so GitHub is the sole backlog.
- **`vigil update` is gone.** It was a verbatim duplicate of `vigil install` with no behavior of
  its own. Use `vigil install` — it upgrades a working root in place.
- **The `PreToolUse` command-filtering hook is gone.** `scope-check.sh` matched every shell command
  against four destructive shapes. It could not do the job: `rm -rf /tmp/x` was blocked but
  `bash -c "rm -rf /tmp/x"` was not, `git clean -fd` was blocked but `eval`, `sh -c`, `$(echo git)`
  and a `subprocess.run` list all sailed through, and `find . -delete` and `git reset --hard` were
  never covered at all — the same wrapped-shell blind spot that condemned the masking layer in
  ADR 0019. It also cost two silent failures: one spelling of the flags missed four of six orderings,
  and matching an option value as a run of non-space characters disabled the guard entirely for any
  repository path containing a space. A guard that fails silently is worse than none, because it is
  trusted. ADR 0019 records why it is not coming back in that form, and issue #35 scopes what a
  guardrail that acts where commands execute — rather than where they are spelled — would have to
  answer. Activity logging, compaction and session-end hooks are unaffected.
- **Two session commands are gone.** `vigil-escalate-honestly` paraphrased the FP/severity gate a
  session already runs; `vigil-encapsulate-win` told the model to write its own conclusions into
  the shared methodology mid-engagement, which is a human review decision.

- **Credential and secret masking from every operator-facing surface.** The run-audit regex pass and
  its reveal toggle, name-only `auth list --json`, `Bearer (length=40)` projections, proxy-userinfo
  stripping, and cookie/header counts are gone with their constants, helpers, and call sites. See
  [ADR 0019](docs/adr/0019-vigil-does-not-defend-against-its-own-operator.md).
- **The remaining operator-data suppression controls.** HTTP capture no longer exposes a redaction
  profile, proof receipts no longer create transformed derivatives, and artifact registration no
  longer carries a sensitivity switch. Legacy columns remain read-only migration history.
- **The browser `safe-facts-v1` mode and its `--fact` reducer.** Authenticated browser runs keep
  full artifact capture; a screenshot and DOM are frequently the only proof a rendered-JS finding
  has. The flag, its selector grammar, and its validators are deleted rather than deprecated.

### Security

- **Container builds now use allowlisted staging contexts.** Runtime builds can no longer send an
  install root containing `.env`, engagement workspaces, or the orchestrator database to Docker;
  the distributable Compose file consumes CLI-built images rather than reintroducing broad build
  contexts.
- **Local WebSocket and PDF-export boundaries are explicit.** The backend rejects missing or
  foreign WebSocket origins before accepting a connection. PDF export converts target Markdown to
  a sanitized Pandoc AST, renders images and raw HTML as inert evidence, disables Chrome background
  networking, and no longer launches Chrome with `--no-sandbox`.
- **The offline report verifier rejects active external resources.** Resource-bearing HTML tags,
  CSS imports, and non-inline CSS URLs fail the build regardless of attribute order.
- **A target's response body can no longer break out of the evidence block of a delivered report.**
  Every fenced block in the Markdown export and in Copy as Markdown opened with a fixed ` ``` `, and
  CommonMark closes a fenced block at the first line whose fence is at least as long. The content
  inside is target-derived — `evidence_detail`, a recorded `body_excerpt`, `poc_code` — so a response
  body containing a ` ``` ` line escaped the block, and every byte after it became live Markdown in a
  document the operator was about to paste into a submission form: the target writes headings, links
  and plausible report prose beside the operator's own words, and the reader cannot tell which is
  which. That is the untrusted-target-text boundary ([ADR 0018](docs/adr/0018-target-derived-text-is-untrusted-data.md))
  failing in exactly the direction it exists to prevent, in the one Vigil artifact whose reader is
  the client. Nothing is escaped, trimmed or removed to fix it — ADR 0019 rules that out and the
  evidence has to stay byte-exact — the delimiter outgrows the content instead: one backtick longer
  than the longest run present, which by construction no run inside can match.

- **Vigil does not defend against its own operator, by design.** Credentials, tokens, cookies,
  `Authorization` headers, and raw argv render verbatim in the CLI, the API, `--json`, exports, and
  the frontend. This is expected behavior on the operator's own machine and is not a vulnerability.
  See [ADR 0019](docs/adr/0019-vigil-does-not-defend-against-its-own-operator.md) and
  [SECURITY.md](SECURITY.md#operator-data-boundary).
- **Engagement policy remains visible and auditable.** Required scope declarations shape recon,
  attribution, and coverage; tool denylists and exploit-approval policy are enforced without
  claiming that Vigil is a destination firewall. Proof/evidence integrity and the
  untrusted-target-text boundary remain security controls. ADR 0019 may not be cited to weaken
  them.
- **Target-derived text is untrusted data.** Text captured from a target is labelled and delimited
  before an agent reads it, never deleted or rewritten. See
  [ADR 0018](docs/adr/0018-target-derived-text-is-untrusted-data.md).
- **Scope is declarative, not an outbound-request veto.** Vigil requires a canonical host set for
  target-facing web work and uses it for recon shaping, attribution, and coverage accounting. It
  enforces tool denylists and the `exploit_policy` approval gate, but it does not reject a command
  merely because its destination is undeclared. Authorization and destination discipline remain
  the operator's responsibility; see [SECURITY.md](SECURITY.md#authorized-use).
- **Proof integrity is additive.** Artifact digest revalidation, receipt health, immutable producer
  attribution, and terminal-state immutability add information rather than removing it. See
  [ADR 0028](docs/adr/0028-producer-provenance-binds-proof-to-work.md).

### Upgrade notes

There is no supported upgrade path from a pre-1.0 working tree; 1.0.0 is the first release intended
for use outside this repository. Install it fresh:

1. Follow the [README quick start](README.md#quick-start) to install the CLI and workspace.
2. Run `vigil doctor` for host prerequisites and `vigil status` for live service state.
3. Add credentials with `vigil auth` — nothing is read from an `auth.json` on disk.
4. Configure OOB only if you need it: `vigil config set oob.frp_host <host>` and
   `vigil config set oob.domain <domain>` against relay infrastructure you control.
5. Expect operator-owned credentials and evidence to render verbatim. Treat a Vigil screen the way
   you treat a terminal with live credentials in it.

[keepachangelog]: https://keepachangelog.com/en/1.1.0/
[semver]: https://semver.org/spec/v2.0.0.html
