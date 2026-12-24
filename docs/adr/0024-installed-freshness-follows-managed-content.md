# ADR 0024 — Installed freshness follows managed content

- Status: Accepted — implemented in `src/vigil_cli/status.py` (`install_staleness`),
  `workspace.py`, `application.py` and `install_manifest.py`
- Date: 2026-09-12

## Context

A Vigil workspace runs a matched application (a release bundle or a source checkout)
against its own private data. Two checkouts can name the same revision while carrying
different bytes, and in a Jujutsu working copy unsnapshotted edits can be newer than the
revision identifier. Revision equality therefore cannot establish that the prompts,
scripts, schemas and other managed bytes the workspace was initialized against are the
ones the application now holds.

## Decision

Freshness is decided by a normalized digest of the install-managed content. Initializing or
adopting a workspace records the matched application's content identity in
`workspace.json` (`application.content_sha256`): the release bundle's `content_sha256`, or,
for a source checkout, the digest of its install-managed tree
(`install_source_content_sha256`). The workspace adopts the application in place; it does
not copy application trees. `vigil status` compares that recorded digest with the same
digest computed over the matched application now (`comparison_basis: content`) and reports
`current`, `stale` or `unknown`; a workspace with no stamp at all reports `no-stamp`
(`comparison_basis: none`), or `unknown` when neither the matched application's content
digest nor its revision can be read. A content change under an
unchanged revision is reported as `source_content_changed_without_revision`.

The source revision remains recorded as provenance and may support diagnostic
commit-distance output, but it never overrides a content mismatch or substitutes for an
unavailable content comparison. A stamp that records only a revision is compared by
revision (`comparison_basis: revision`) and keeps commit-distance output until the next
install writes a content digest.

## Consequences

- Unsnapshotted source changes cannot appear current merely because the revision is
  unchanged.
- Process restart requirements are derived separately (`restart_manifest`); this
  comparison describes workspace adoption.

## Alternatives considered

- **Compare only revisions.** Rejected because revisions do not identify live
  working-copy bytes.
- **Use timestamps.** Rejected because they do not prove byte equality.
