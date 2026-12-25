# ADR 0051 — Byte-identical review carries across source generations

- Status: Accepted — implemented
- Date: 2026-12-24
- Relates to: [ADR 0026](0026-sealed-source-generations-own-current-code-truth.md),
  [ADR 0027](0027-code-analysis-leases-coordinate-files-not-reasoning.md),
  [ADR 0044](0044-current-discovery-can-associate-a-historical-finding.md),
  [ADR 0046](0046-gates-refuse-only-what-the-backend-cannot-supply.md)

## Context

A code engagement reviews a repository for days, and the human often updates the source in that
time. Re-running `code-ingest` on the updated directory promotes a new source generation, and
promotion supersedes every queue row, receipt and trigger of the repository (ADR 0026). Without a
way to keep work, a one-file upstream change drops coverage on every byte-identical file to zero,
the whole repository is owed again, and every finding reads `stale` with nothing to say whether
its cited code moved.

Much of that review still describes the new bytes exactly. Whether it does is decidable from
structured identity the backend already holds: per-generation file inventories with hashes, the
structural callables each receipt cites, trigger endpoints, the indexer digest and each file's
obligation set. None of it needs reading agent prose.

## Decision

The generation boundary of ADR 0026 stays, and so does every currency predicate. Carry creates
new current-generation rows that point back to their origin; nothing of the replaced generation
is rewritten.

1. **Carry is an explicit verb.** Carry runs only through `vigil assess code-carry`, after
   `code-index sync` has published the new generation's structural index. `code-index sync` and
   the `code-ingest` refresh summary print the `code-carry` step when the previous generation has
   terminal attempts (the refresh receipt counts them as `carry_candidates`). Nothing carries automatically, because carry needs the new index and an
   operator who reads what it kept and refused.

2. **Carried work counts, and is labelled.** A carried attempt is a real current-generation
   terminal attempt. It satisfies the coverage gate and phase readiness through the existing
   predicates, which apply to it unchanged: a carried review that recorded a finding counts once
   that finding reads current again. Until then the file is kept but also listed as owed with
   `owed_reason: finding_not_current` and the `finding rebind` or `finding verify` that clears it;
   the owed queue leaves it out, because a queued attempt would not clear it. A kept review
   that cannot count again (its finding was killed, merged or linked as a variant) is owed with
   `owed_reason: reanalysis_required` and the `code-dispatch reanalyze` that supersedes it; the
   owed queue leaves it out too, because an initial queue item conflicts with a done attempt.
   The owed queue holds only files `code-dispatch queue` accepts as initial items. A carried attempt
   owes the depth floor of the file's current tier, recomputed when it is inserted exactly as a
   tier change on a reviewed file does (ADR 0046). Every coverage view labels it with
   `carried_from_generation`, and totals name the carried part as `analyzed_carried`, so carried
   coverage is never read as reviewed in this generation.

3. **The carry predicate is structural.** A previous-generation attempt on a file carries only
   when all of these hold:
   - It was the file's canonical terminal attempt immediately before promotion (a successful
     review, or an accounted skip with its reason), superseded only by the generation
     replacement.
   - The file has the same file id, path, hash and language in both generations, is admitted in
     both, and was not reopened or invalidated by the refresh.
   - The file's review identity (its slot types and language) matches the one stamped when the
     replaced generation ended. A classification that changes either reopens a review within a
     generation; made before the carry, it refuses `reopened` (`cause: review_identity_changed`).
   - Every file anchored by the attempt's receipts (callable references, reviewed spans,
     call-chain anchors, and both endpoints of triggers it raised or resolved) is byte-identical
     and admitted in the new generation.
   - Every callable its receipts cite maps to the new generation's sealed callable registry by
     content identity: file id, file hash, qualified name, start line and end line.
   - The file's current obligation set is covered by the attempt's closeout.
   - The dependency rule (decision 9) passes.

   Each refused file gets exactly one reason from a closed set: `content_changed`, `renamed`,
   `retired`, `reopened`, `not_terminal`, `anchor_changed`, `callable_changed`,
   `index_unrecorded`, `indexer_changed`, `admission_changed`, `obligations_grew` or `dependency_changed`, with the
   offending file or callable named in structured detail. A refused file owes a normal attempt.

   A carried review then owes what the file's tier and context tags changed since the replaced
   generation ended, applied exactly as such a change on a reviewed file is (ADR 0046): a raised
   floor or newly required family raises a pending depth_floor trigger per family below the
   floor, and a lowered floor or a family no longer required (or made optional) retires the
   triggers it no longer owes (`tier_floor_lowered`, `family_no_longer_required`). The tier, the
   review identity and the context tags are stamped on every file when its generation ends.

4. **Renames never carry.** A path change can change routing, imports, includes and
   reachability, so a renamed file is refused `renamed` even when its bytes are identical. Lead
   bindings take the new inventory's path, and every byte-identical comparison also compares
   paths.

5. **Churn and CVE-history metadata only rank.** When `git_churn_score` or `has_past_cve_fix`
   changes on identical bytes, the stored metadata and priority hints update and nothing else:
   no unclassification, no receipt supersession, no new queue row, and the file is not counted
   as changed. Previews and summaries report such files as `metadata_only`. The one-year churn
   window moves with the calendar, so reopening on it would discard review of bytes that never
   changed. A header change still reopens the file's review, because the header is source.

6. **The threat model may carry when every moved file is classified and none is critical.**
   `code-record threat-model --carried-from G` re-records generation G's model for the active
   generation with a visible `carried_from_generation` label. It is allowed only when the model on
   record is generation G's, every file that is changed, new or renamed between G and the active
   generation is classified in the active generation (none `unclassified`), and no changed, new,
   renamed or retired file is classified `critical` in either generation. A refresh resets
   changed and renamed files to `unclassified` and new files start there, so the carry waits for
   the delta classification; otherwise a file that became critical could pass unseen. A moved
   file without a tier stamped when generation G ended cannot be shown not to have been critical,
   so a generation replaced before tier stamping existed never carries its model. Each refusal
   has one reason, judged in this order: `model_not_from_generation` (no model on record, or
   another generation's), `tier_unrecorded`, `critical_files_moved`, `unclassified_files`. It
   names the files (bounded, with the omitted count) and the next step: classify them, or have
   the code-architect re-attest and record a reviewed model.

7. **Findings are told why they are stale, and never rebind automatically.** A stale finding
   carries a structured `code_snapshot_stale_reason`: `cited_source_unchanged`,
   `cited_source_changed`, `cited_file_removed` or `binding_invalid`. The status vocabulary and
   every gate keep their meaning. For `cited_source_unchanged` only, `vigil assess finding
   rebind` moves the finding's code-snapshot binding to the active generation through an
   audited, visible transition. It requires an independent verifier dispatch, under the same
   independence rules as `finding verify`, and a `source_observation` proof receipt from that
   dispatch over the cited file's active-generation bytes. It changes no status, severity or
   claim, and it never makes an earlier proof receipt or proof run read current: anything that
   needed a current proof still needs one. Every other reason takes the full `finding verify`
   re-review.

8. **Refresh and carry wait for leases.** A refresh commit that advances the generation, and a
   carry apply, are refused while the repository has `processing` analysis leases, naming the
   holders and the commands that list and recover them. A lease claimed against the replaced generation can no longer close, so
   committing over it would turn in-flight work into refusals. The refresh dry run reports open
   leases as a warning.

9. **Cross-file families respect dependencies.** A file whose carried receipts cover a
   cross-file vulnerability family is refused `dependency_changed` when the new structural index
   has an import or call edge from it into a changed, renamed or retired file. Which families
   cross files is a closed per-family attribute in the vulnerability taxonomy, never inferred
   from names. An unchanged file with such an edge whose families are file-local carries, and is
   listed in an advisory `dependents` set: a pointer for directed re-review that adds no
   obligation, because import and call edges are imprecise under dynamic dispatch.

10. **Indexer and boundary changes are handled conservatively.** When the structural indexer
    digest differs between the two indexes, callable identities cannot be matched, so nothing
    carries (`indexer_changed`). When the replaced generation has no recorded structural index
    path, or any of its files lacks the tier or review-identity stamp, nothing it rests on can be
    compared, so nothing carries either (`index_unrecorded`, its detail naming what is missing and
    whether the generation predates the recording or was replaced without syncing an index). A
    generation promoted before the release that records these is in that state: after an
    upgrade, review of a generation replaced earlier does not carry, and its files owe a normal
    attempt. When the admission or exclusion boundary changes, carry
    continues for files whose admission did not change; files whose admission changed are
    refused `admission_changed`.

11. **Each apply is recorded.** An apply writes one carry-run row (repository, from and to
    generation, counts, who ran it, when) and one row per judged attempt (`carried` or
    `refused`, reason, detail, origin ids). A second apply for the same repository and generation
    pair returns the recorded run. The CLI writes
    `tools/analysis-state/refresh/<repo_id>/<to_generation>/summary.json` and an
    `owed-queue.json` that lists the owed files a queued attempt clears, in the shape
    `code-dispatch queue` accepts, so the delta architect dispatch and the queue load work from
    the same record. The owed set and the findings are read live on every run; kept, refused and
    dependents are the recorded run's.

12. **Proofs, variant receipts and fuzz work do not carry.** Proof receipts and proof runs bind
    to the generation they observed. Variant-check receipts and fuzz decisions and campaigns are
    reported as stale in the summary and owed again in their phases. Their identity involves
    builds and cross-file searches that this predicate does not model.

13. **A different checkout path does not silently create a second repository.** When
    `code-ingest` derives a new repository key but the source's Git identity, read through the
    trusted Git path from recorded provenance with no network or user configuration, matches an
    existing analysis repository of the engagement, ingest refuses and names `--repo-key
    <existing>` (refresh that repository) and `--new-repo` (create a separate one deliberately).
    A duplicate repository owes every file twice. A `--role reference` ingest is not refused: a
    reference baseline of the same project is a deliberate second repository that owes nothing.
    The check fails open when the recorded commit does not resolve in the new checkout (a shallow
    clone, or commits never pushed from the old one), because nothing then ties the two;
    `--new-repo` has no effect on a source without Git history.

14. **`code-carry` is the one prior-generation read.** `code-carry --dry-run` and `code-carry
    --list <set>` show what would carry and why, using the same predicate as the apply, so the
    preview and the apply cannot disagree.

## Consequences

- An upstream change costs re-review in proportion to what changed: changed, new, renamed and
  refused files, plus any directed passes the operator chooses from `dependents`.
- Coverage, gates and readiness keep reading only the active generation. A carried attempt is an
  active-generation row, so no reader needed a new rule, and an earlier generation's receipt is
  still never evidence on its own.
- Every carried attempt, receipt and trigger names its origin, and every refusal names its reason,
  so an operator or reviewer can trace why a file counts.
- The threat model can stay current across a refresh that touches no critical file, and carries a
  visible label when it does.
- A stale finding says whether its cited code moved. When it did not, rebinding takes an
  independent source observation instead of a full re-verification, and no proof becomes current
  by it.
- Carry is conservative where identity is uncertain: an indexer change, a rename or a moved
  anchor costs re-review rather than risking a carried conclusion about bytes nobody read.
- Generations replaced before this release recorded neither their structural index path nor
  their files' tier and review-identity stamps, so their review and threat model do not carry
  (`index_unrecorded`, and a `tier_unrecorded` threat-model refusal). The generation that is active at the
  upgrade keeps its synced index path and has its tiers stamped when it ends, so a refresh made
  after the upgrade carries from it.

## Alternatives considered

- **Carry automatically at `code-index sync`.** Rejected: carry would happen without an operator
  reading what was kept and refused, and a refresh would change coverage as a side effect of
  indexing.
- **Label carried work but still owe every file.** Rejected: it keeps the full re-hunt cost while
  adding a second coverage number nobody can act on.
- **Carry renames when no cited callable crosses the moved path.** Rejected: path changes
  reachability in ways structural edges do not capture.
- **Re-resolve callables after an indexer upgrade by name and span.** Rejected: an upgraded
  indexer can split, merge or re-span callables, and a match by name would carry a review onto a
  callable boundary it never read.
- **Rebind findings whose cited file is unchanged automatically.** Rejected: an unchanged cited
  file does not prove the claim still holds when code it depends on moved (ADR 0044).

## Relationship to other decisions

- ADR 0026 owns the generation boundary and what promotion supersedes; carry runs after it and
  writes new rows rather than reopening superseded ones.
- ADR 0027 owns leases; decision 8 adds the refresh and carry refusals on processing leases.
- ADR 0044 owns association of historical findings; decision 7 adds the stale reason and the
  rebind path and keeps findings from rebinding automatically.
- ADR 0046 decision 4 owns depth-floor triggers; a carried attempt brings its triggers with it,
  and a cross-file trigger whose endpoints are not both unchanged is raised again as pending.
