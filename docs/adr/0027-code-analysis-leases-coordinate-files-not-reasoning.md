# ADR 0027 — Code-analysis leases coordinate files, not reasoning

- Status: Accepted — implemented
- Date: 2026-09-12

## Context

Leases are needed to prevent concurrent or crashed workers from writing as the
same queue owner. They are not a useful measure of how much code an LLM can
understand. One-row-per-function reporting would turn a recovery token into
clerical scope and rely on free-text function names that are weaker than the
structural identities already available.

## Decision

A code-analysis lease owns one file-level queue write boundary. One fetch may
claim several file rows, each with its own lease token. The assigned hunter may
inspect any relevant part of the full sealed snapshot, trace across files, and
analyze as many callables and chains as the investigation requires. Fetch limits,
lease counts, and `functions_analyzed` are never reasoning quotas, coverage
ceilings, or permission boundaries.

The lease token only authorizes heartbeat, result, recovery, replacement, and
closeout writes for that file row. Reassignment rejects stale writers without
claiming that the prior worker's reasoning was narrow or incomplete.

A lease belongs to the source generation its row was queued in. A refresh commit
that advances the generation, and a carry apply
([ADR 0051](0051-byte-identical-review-carries-across-source-generations.md)), are
refused while the repository holds `processing` leases, and the refusal names
the holders and the commands that list them and adopt or reset them: a refresh
would leave each holder writing against a generation that is no longer active.

Coverage is reported as grouped file or call-chain receipts that name the covered
structural callable identities and source spans. Findings, suspicious results, and
unresolved work retain exact individual rows and evidence. Grouping must preserve review
coverage without forcing mechanical output that crowds out analysis. Reuse across source
generations is ADR 0051's carry, which copies grouped receipts as new rows re-linked to the
new generation's callables.

Every non-skipped receipt names exact current structural callables and/or disjoint
non-callable source spans. A cross-file call-chain receipt contributes each callable to
its referenced file's coverage union, while queue completion remains owned by the claimed
file and lease. Source spans are accepted only after the generation's callable
publication is sealed. A complete function dimension publishes exactly `total_functions`
function identities plus one `<top-level>` callable per top-level segment
(`total_top_level_segments`), and every `<top-level>` segment is owed like any other
callable. A file owes a whole-file span (still naming every registered callable it
overlaps) when its function registry is incomplete (structural analysis unsupported, or
the function dimension truncated or unavailable), when the index scanned no function
scope, or when an indexed file's registry holds no callable or segment; a stylesheet or
HTML page owes one only when its readers report an entry point, sink or source. A partial
span therefore cannot make omitted callable source look non-callable.

Writes have no free-text `function_name` field; structural references and spans are their
only source identity. Ambiguous or missing legacy bindings remain visible in explicit
history but do not count as current results, readiness, or coverage. Queue-less legacy
rows remain readable only through that explicit history surface.

## Consequences

- Recovery and concurrent-write safety do not choke investigation depth.
- Coverage receipts are structurally attributable without multiplying empty
  “clean” rows.
- Schema, CLI contract, backend projections, prompts, and generated wrappers
  enforce the grouped receipt model as one coherent contract.

## Alternatives considered

- **Lease one function at a time.** Rejected because it fragments cross-function
  reasoning and mistakes queue mechanics for analysis scope.
- **Keep one mandatory row per function.** Rejected because it adds output pressure
  without proving that the function was understood.
- **Use one repository-wide lease.** Rejected because it prevents safe parallelism
  and makes crash recovery unnecessarily broad.
