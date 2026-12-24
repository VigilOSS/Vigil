# ADR 0029 — Structural parsers are contained with honest fallback

- Status: Accepted — implemented (`agent/scripts/assess/lib/parser_boundary.py`)
- Date: 2026-09-12

## Context

Repository source is untrusted parser input. Malformed, huge, or adversarial files
can hang, exhaust, crash, or induce side effects in an exact parser. Running that
parser in the assessment process would risk the whole ingest while a silent skip
could turn parser failure into false clean coverage.

Repositories also carry Latin-1 and Windows-1252 bytes in comments, strings and
templates. Degrading a whole file for one such byte sends it to the streaming
fallback, which records no callables, no call sites and only the sinks its line
patterns match: a PHP file with a `// Café` comment in Latin-1 would lose its
functions and its dynamic-invocation sink.

## Decision

Exact structural parsing runs over the unchanged source bytes in a dedicated child
process with parent-owned time, memory, output, and cancellation limits. The child
denies network sockets, process creation, filesystem writes, and core/file output.
The parent verifies the request/source digest and validates the complete typed
result before accepting it.

Timeout, memory exhaustion, crash, malformed output, oversized source or lines,
result flooding, and denied capabilities become explicit degraded or incomplete
outcomes. The bounded streaming fallback still accounts for every input byte and
names unavailable dimensions; it never reports the file clean or fully indexed.

Source that is not valid UTF-8 is parsed, not degraded. The worker parses the
unchanged bytes, and every text value it derives from them (a name, snippet or
path) is decoded with replacement, so U+FFFD appears where a byte did not decode.
A replacement character never adds or removes a line break, so line counts and
callable spans match those of the UTF-8 equivalent. A byte the grammar cannot
accept in an identifier still produces a syntax error and the degraded fallback.
Source that starts with a UTF-16 or UTF-32 byte order mark takes the streaming
fallback as `utf16_or_utf32_source`, because the sealed snapshot counts its lines
in that encoding and a byte-level parse would disagree with the snapshot's line
numbers.

Parser products are navigation metadata. The sealed raw source remains unchanged
and directly available to the LLM and operator; containment does not sanitize,
redact, summarize, transcode, or replace it.

## Consequences

- One hostile file cannot silently crash or stall the parent indexing workflow.
- Failure remains visible coverage debt rather than a false negative.
- Single-byte encodings keep their structural index and hints. Multi-byte encodings
  (Shift-JIS, Big5, GBK) rely on the grammar's error recovery: a trailing byte of
  0x5C can escape a quote and hide code inside a string, so their sinks and segments
  still owe review.
- A callable named by a string key can carry U+FFFD; that name is what the index
  publishes and what a receipt cites.
- Exact source evidence retains the verbatim visibility required by ADR 0019.

## Alternatives considered

- **Parse in process.** Rejected because parser failure shares the assessment's
  fate and resource budget.
- **Skip failed files.** Rejected because absence of parser output is not clean.
- **Sanitize source before parsing or model review.** Rejected because it changes
  evidence and can hide the vulnerability-bearing bytes.
- **Degrade any file that is not valid UTF-8.** Rejected because it drops most hints
  for a byte that rarely matters to the code's behaviour.
- **Guess a legacy encoding and transcode.** Rejected because a wrong guess changes
  byte offsets and the parser would no longer read the sealed bytes.
