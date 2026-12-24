# ADR 0013 — The work buffer lives in the backend ledger: `assessment_work_items`

- Status: Accepted — implemented
- Date: 2026-07-08

## Context

Each engagement keeps a triage and dispatch queue: the classified work items that ingest
produces from crawl, archive, candidate, spec and parameter-discovery output, which
specialists fetch, defer, complete and requeue. The orchestrator backend already holds the
canonical findings, coverage, services, request variants and chains those work items point
at.

A queue kept in a separate per-engagement store has four costs:

1. **Dual write, not one transaction.** Ingest would post the request observation to the
   backend and separately insert a local work item whose backend foreign keys
   (`request_variant_id` / `service_id` / `coverage_item_id`) are filled only after the post
   succeeds. A failure between the two steps leaves the local row unlinked from the state it
   mirrors.
2. **No engagement identity.** A file is a path, not a row: no `engagement_id` foreign key,
   no referential integrity with `assessment_engagements`, and no access for a caller that
   holds only an `AssessmentClient` (HTTP access, no filesystem handle to the engagement
   directory), such as a dispatched subagent.
3. **Redundant CLI surface.** Every queue verb would carry a database path that says nothing
   `--engagement-dir` or cwd resolution does not already say.
4. **File fragility for a long-lived, shared handle.** A long-held proxy connection risks the
   file being checkpointed, vacuumed or replaced underneath it.

SQLite as a storage engine is not the problem; the backend runs on it. The problem is a
second store, engagement-scoped only by convention and outside the backend's transaction
and foreign-key model.

## Decision

**The work buffer is one backend table, `assessment_work_items`. The backend persists a
derived work-item row in the same transaction as the observation and coverage-item writes
that produce it. There is no local work-buffer database.**

1. **One table, engagement-scoped, real foreign keys.** `assessment_work_items`
   (`orchestrator/backend/app/db.py:_create_assessment_work_items_table`) carries an
   `engagement_id` foreign key and the priority, status/type, host and consumption indexes the
   queue reads need. It is accessed only over HTTP through `AssessmentClient`: the
   `/work-items*` routes in `orchestrator/backend/app/api/assessment.py`, served by
   `orchestrator/backend/app/services/state_manager/work_buffer.py`.
2. **Client-side classification, server-side persistence, one transaction.** The gf-style
   classification (`agent/scripts/assess/lib/classify_buckets.py`) stays a client-side shared
   library. Ingest producers compute `priority_score`, `priority_reason`, `cluster_key` and
   `terminal_reason` and ship them as a `work_item` derivation block **inside** the
   `/request-observations[/bulk]` payload. The backend persists the derived row in the same
   transaction as the request-variant, observation and coverage-item writes, so there is no
   second post and no window in which the two can desync. Producers with no observation to
   attach to (parameter-discovery enrichment rows, out-of-scope and egress-blocked skip rows)
   post directly to `/work-items/bulk`, an idempotent upsert.
3. **No database argument.** `vigil assess ingest <kind>` and every `vigil assess
   work-buffer <action>` resolve the engagement from cwd or `--engagement-dir`, like every
   other backend-first verb. The backend owns the table's schema through `init_db()`.
4. **The proxy posts like every other producer.** `agent/scripts/proxy_addon.py` posts the
   request observation to the backend; the server-side derivation produces the work item
   from that post. The proxy writes no local database.

## Consequences

- **One store.** The backend is canonical for the triage and dispatch queue as well as
  findings, coverage, services, request variants and chains. A work item's backend foreign
  keys cannot lag or desync from the observation that produced it.
- **Shorter, uniform CLI.** No queue or ingest invocation carries a database path.
- **HTTP-only callers participate.** A dispatched subagent with only an `AssessmentClient`
  can read and write the work buffer.
- **Classification is independent of storage.** `classify_buckets.py`'s taxonomy, weights and
  `INERT_TYPES` decide what a row says; this decision decides only where it lands.
- **Prompt and doc surfaces** describe one backend ledger, with no local-buffer caveats.

## Alternatives considered

1. **A per-engagement local SQLite file with a backend mirror or sync job.** Rejected: it
   keeps the dual-write desync risk and adds the sync job's own failure mode.
2. **A separate per-engagement file in the backend's data directory.** Rejected: it needs a
   bespoke second connection and locking discipline instead of the backend's
   engagement-scoped table, foreign-key and HTTP machinery, and is still unreachable by an
   HTTP-only caller.
3. **A local store for browser-proxy captures only.** Rejected: the proxy's observation
   already posts to the same `/request-observations` route every other producer uses, and
   the backend's per-transaction derivation handles proxy-originated rows identically.

## Relationship to other items

- `docs/data-flow.md` §1 describes the single store and §8 the single-transaction
  derivation.
- Implemented by `orchestrator/backend/app/db.py:_create_assessment_work_items_table`,
  `orchestrator/backend/app/services/state_manager/work_buffer.py` and the `/work-items*`
  routes in `orchestrator/backend/app/api/assessment.py`; CLI side:
  `agent/scripts/assess/commands/work_buffer.py`, `commands/dispatch/work_items.py`,
  `lib/bulk_ingest.py`, and the `ingest_*.py` producers.
