# ADR 0044 — Current discovery can associate a historical finding

- Status: Accepted — implemented
- Date: 2026-11-08
- Clarifies: [ADR 0026](0026-sealed-source-generations-own-current-code-truth.md)
- Relates to: [ADR 0051](0051-byte-identical-review-carries-across-source-generations.md)

## Context

A resumed code hunt can independently rediscover an issue recorded against an earlier
source generation. Requiring that finding to be rebound before recording the hunt's
analysis forces the hunter to mint a duplicate or leave reviewed work open. Finding
verification and source review are different receipts: the hunter owns current discovery,
while an independent verifier owns the finding's proof and generation binding.

## Decision

A lease-owned, current-generation analysis receipt may associate a reportable root file
finding from the same repository, including one whose finding provenance is stale.
The existing receipt records the current generation, exact reviewed source anchors,
lease identity, evidence, and canonical finding slug. Queue closeout applies the same
association rule and continues to require current source review and family coverage.

Association does not rewrite the finding, its original provenance, historical receipts,
or verification status. The stale finding remains stale for proof, report readiness, and
verification. Its earlier conclusions cannot cover the current generation; only the newly
authored analysis receipt covers the source actually reread. Rebinding the finding uses the
verification lifecycle, or the verifier rebind below. Active scan candidate promotion retains
its separate exact source identity requirement. A scan rediscovery instead records a `duplicate` candidate
naming the existing slug, with healthy proof receipts including a source observation for
that exact current run source. A finding analysis receipt can associate that candidate
without promoting the historical finding or changing its verification.

A stale finding carries a structured `code_snapshot_stale_reason` computed from the
generation inventories: `cited_source_unchanged` when the cited file and every file its
receipts anchor are byte-identical, at the same path, in the active generation;
`cited_source_changed` when one of them changed; `cited_file_removed` when the cited file was
renamed or retired; `binding_invalid` when the recorded binding does not name a verified
earlier generation whose sealed digest matches it. The reason routes the work and changes no
status or gate.

A `cited_source_unchanged` finding may be rebound with `finding rebind` by an independent
verifier dispatch that holds a `source_observation` proof receipt over the cited file's
active-generation bytes. The rebind moves only the finding's code-snapshot binding, through a
recorded `code_snapshot_rebound` transition; it keeps the verdict, severity and claim and
makes no earlier proof receipt or proof run current. Every other reason is rebound only by
`finding verify`.

Findings never rebind automatically, and no bulk provenance rewrite is introduced. Resolving
a path and line establishes that a citation exists, not that the previous vulnerability claim
remains correct, and an unchanged cited file does not show that the code it depends on is
unchanged.

## Consequences

- Correct deduplication can close reviewed queue work without a duplicate finding or a
  misleading verifier transition.
- The existing finding remains visible verification debt until independently reviewed
  against current source; its stale reason says whether that review is a source observation
  of unchanged bytes or a full re-verification.
- Receipt-free verdicts have reproduction basis `unknown`; this describes absence of
  current typed receipts and grants no source-only reproduction exemption. Typed proof
  receipts continue to identify the evidence actually observed.
