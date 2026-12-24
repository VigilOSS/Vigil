---
name: code-fuzz-campaign
description: AI-driven fuzz campaign orchestration — target selection, harness construction, sanitizer compilation, and crash triage for memory-safety vulnerabilities in C/C++ codebases
origin: Vigil
vuln_class: buffer-overflow, integer-overflow, format-string, null-dereference, use-after-free, uninitialized-memory, type-confusion, algorithmic-dos
---

# Code Fuzz Campaign

Together with `agent/shared-constraints-code.md` §5, this skill owns fuzz hunting depth: target
selection accounts for every required target, campaign execution is generation-bound and audited,
an empty, crashed, or failed run is interpreted from evidence, every crash is triaged, and sibling
root causes are checked before findings close. The web hunting rules are not required.

## When to Activate

Phase 4, after Verify + Variant, for C/C++ code that has or can take coverage-guided fuzzing
(libFuzzer, AFL++, OSS-Fuzz), and whenever current findings include a native memory-safety family
fuzzing can extend (buffer overflow, format string, integer overflow, null dereference, type
confusion, uninitialized memory, use-after-free). It can start during Phase 3 when the architect
flagged existing fuzzer infrastructure.

AI does not replace the fuzzer: you choose targets, write harnesses, repair builds, and triage
crashes, and the mutation engine does the byte-level exploration.

## Tools and execution boundary

Host-side work is reading sealed source and authoring harnesses, build glue, seeds, and campaign
configs beneath `$ENGAGEMENT_DIR/tools/fuzz-state/`. Every build, seed check, fuzz run,
minimization, and reproduction runs through `vigil assess fuzz <action>` (`check-toolchain`,
`build`, `seed-check`, `quick-run`, `campaign`, `minimize`, `reproduce`); `vigil assess contract
fuzz` prints the usage, config fields, defaults, and result shape. The verb stages Vigil's shipped
runtime driver under `tools/fuzz-state/driver/` by content digest and runs it in the runtime through
`kali exec` (technique `FUZZ`, `HEALTH` for `check-toolchain`), so each action is an audited command
run. Pass `--agent-id <your-agent_id>`, and `--phase <authorized_phase>` when yours is not the
default `code-fuzz`. Inspection tools (`nm`/`objdump`, a debugger on a driver-built binary) run
through `vigil assess kali exec` (`agent/shared-constraints-code.md` §3).

The driver enforces the campaign's integrity, so a refusal names a config fix, not something to
work around:
- every config path is engagement-relative POSIX, resolved with symlinks followed and refused
  outside its root; binaries must sit beneath `build_root`, and `build_root` must be bound to the
  current generation, so a binary built from other source never runs;
- the config's `source_identity` must equal the current Code Source Identity: the verb resolves it
  from the backend before anything runs, and the driver re-checks inside the runtime;
- only a binary a passing `fuzz build` of this generation produced, unchanged since, runs in the
  later actions;
- build steps and engines run as argument arrays without a shell, and every output stays under the
  engagement.

These checks protect what a campaign proves; the container is the host boundary. A runtime script
of your own, or a compiler or `afl-fuzz` launched through `kali exec`, skips them, and the driver
will not run a binary it did not build. If the verb reports that the sealed source is not under
this engagement's `tools/analysis-state/code-snapshots/`, or a build input is host-only, return
blocked so the operator can establish a runtime-visible sealed generation; never fall back to the
host.

## Methodology

### Stage 1: Target Selection

Read `vigil assess fetch findings --paginate` (native memory-safety families, with
`verification_status`) and `vigil assess fetch "code/files?repo_id=<id>" --paginate` (a hand-written
`limit` returns one page, so ranking would see only the files on it), the per-file structural
indexes (`vigil assess code-index show <path>`), `tools/analysis-state/architecture/<repo-id>/<generation>/call-graph.json`,
`code/threat-model/<repo-id>` when current, and the existing fuzzer inventory: search for
`fuzz_*.c`, `*_fuzzer.c`, `LLVMFuzzerTestOneInput`, and `oss-fuzz/`. Favor critical/high C/C++
files with `NETWORK-INPUT`, `FILE-CONTENT`, `PROTOCOL-FIELD`, or `SERIALIZED-DATA` slots.

Judge each candidate on six factors: product-reachable untrusted input (network bytes or a public
parser of an untrusted format weigh most, then shipped CLI/env/file input or a host callback, then a
public API with unresolved consumer control; internal-only code least), size arithmetic from
untrusted fields, narrowing casts, missing fuzz coverage, nearby Phase 2 signal, and parser
complexity. The goal is to spend campaign budget first where untrusted bytes meet arithmetic or
parsing that no existing fuzzer covers; a weak candidate still earns a campaign when a Phase 2
finding implicates it. Done when `tools/fuzz-state/targets.json` lists every candidate with its
factor notes, priority, and rationale, and each candidate you do not campaign says why.

### Stage 2: Pre-Fuzz Audit

A focused scan for what shapes the harness and seeds: unchecked length arithmetic (counts near
`SIZE_MAX / sizeof(entry)`), parsed offset/length pairs, decompression sized from a header,
`size_t`-to-`int` narrowing (sizes above `INT_MAX`), raw `memcpy` where the project has a growth
API, table indexes from input, magic bytes and checksums (CmpLog/laf-intel or valid magic in seeds),
and input-driven recursion depth. Record a bug that is reportable without fuzzing now, with
`vigil assess finding record`; the harness then extends it.

### Generation-Bound Build Workspace

The sealed snapshot is evidence, not a writable checkout: never change its permissions, generate
files beneath it, or build from the mutable origin. A config's `build_root` is
`tools/fuzz-state/builds/<repo_key>/<repo_generation>-<source_manifest_digest prefix>/<target_id>/`,
and its `build.steps` read `{source}` (the runtime-visible snapshot) and write into `{build_root}`:
out of tree when the project supports it (CMake `-S {source} -B {build_root}/obj`), with harness and
glue under `tools/fuzz-state/harnesses/<target_id>/`.

Only a build system that must write beside source sets `build.workspace: true`; `{source}` is then a
copy under `tools/fuzz-state/build-workspaces/<same path>/source/` that the driver fills from the
sealed snapshot. The driver fails a build that changes a sealed file or a product file in that copy,
and the binary is then not runnable. Generated outputs are build artifacts, not reviewed source. A
build that needs an input the manifest did not admit goes back to Phase 0 for a new sealed
generation rather than borrowing from the origin.

The build profile exports `CC`, `CXX`, `CFLAGS`/`CXXFLAGS` (sanitizer flags, plus
`-fsanitize=fuzzer-no-link` for the libFuzzer profiles), and `LIB_FUZZING_ENGINE` for the build
system to read. Argument arrays are not shell-expanded, so a step that links the fuzz target spells
its flags literally. Each config has one `binary_path`, so an MSan pass is its own config (its own
`sanitizers` and `binary_path`): ASan and MSan cannot share a binary.

### Source-build and allocator preflight

Read the snapshot's own build instructions first: a repository snapshot can need generated configure
or parser files that release tarballs ship (PHP needs `buildconf` with autoconf, bison, and re2c;
the [PHP source installation guide](https://www.php.net/manual/en/install.unix.source.php) separates
repository builds from release archives). Use the toolchain versions the sealed branch requires;
`vigil assess fuzz check-toolchain --config <config>` names what the config needs and records the
versions found in its receipt. Cache toolchains in the runtime image or a prepared writable volume,
never in the sealed tree. Container root does not override host mount permissions: a failed `chmod`
on sealed source means using the build workspace, and a mount that cannot host the build means
reporting the exact failure and provisioning an approved writable volume through the audited
runtime.

Inspect custom allocators before trusting a clean sanitizer run: one that suballocates large blocks
hides allocation boundaries from ASan. For PHP/ZendMM, compare the normal allocator with a
diagnostic `USE_ZEND_ALLOC=0` run (the
[Zend allocator](https://github.com/php/php-src/blob/master/Zend/zend_alloc.c) then uses the system
allocator; set it in the config's `run_env`) and record the setting with the receipt. Switching
allocators changes layout, failure handling, and memory-limit enforcement, so a diagnostic crash
proves behavior in that configuration only; trace or reproduce production behavior separately. A
clean run under an unvalidated allocation mode does not establish the absence of memory defects.

A crash or source claim from a build workspace is reproduced or traced back to the current sealed
bytes and recorded against the current `repo_id`, `repo_generation`, and `source_manifest_digest`.

### Stage 3: Harness Construction

The harness is the highest-leverage artifact: a good one finds bugs in minutes, a bad one produces
false crashes for hours. Match existing fuzzers (`oss-fuzz/`, `fuzz_*.c`, `*_fuzzer.c`) and reuse
their build glue, mirror CMake or Makefile test targets in external glue, and write a standalone
harness only when nothing exists.

Harness rules:
1. **Real parser entrypoints** — the function real code calls, not a helper that skips validation,
   setup, or state initialization.
2. **No fake stubs** — a real handle or initialized struct, the project's fixtures, or a mock the
   project provides; never fabricated impossible state.
3. **Respect caller preconditions** — if every caller validates X, so does the harness, or its
   crashes are harness bugs.
4. **Build against the real build system** — link real objects; copied sources lose preprocessor
   definitions, link dependencies, and platform config.
5. **Keep it simple** — 20 lines calling one real function beat 200 lines of fake state.

Seed from the project's tests plus minimal valid inputs and edge cases. Before Stage 4, confirm the
rules hold and the harness compiles without `-Wall -Wextra` warnings.
Templates, sanitizer flags, seeds, and engine quick references:
`agent/references/code-vuln-patterns/fuzz-harness-patterns.md`.

### Stage 4: Build + Validate

`fuzz build` (ASan+UBSan by default; `--profile memory` on an MSan config for uninitialized-memory
targets), then `fuzz seed-check`, which fails unless every seed runs cleanly, then `fuzz quick-run`
(60 seconds unless `run_budget.quick_seconds` says otherwise). A failed build step names its stderr
file: fix the harness or glue, never product code. Seeds that crash immediately are a harness bug,
unless the crash is in product code on valid input, which is a pre-existing bug to record now.
Coverage growth shows in the quick run's engine output (the step's `stderr_path` in
`driver_result`). Quick-run crashes go to Stage 6 before any longer campaign.

### Stage 5: Campaign Configuration

Quick (libFuzzer, minutes) for exploration; standard (libFuzzer, 1-4 h) for moderate targets; deep
(AFL++ with CmpLog, overnight) for magic bytes, checksums, and nesting; directed (AFL++ with
targeted seeds, 4-8 h) for a specific Stage 2 path. Escalate to an overnight campaign only when
the Stage 4 quick run shows coverage growth but no crashes. Each config lives at
`tools/fuzz-state/campaigns/<campaign_id>.json`; `vigil assess contract fuzz` lists its fields,
which options the driver derives from them, and which `engine_flags` it refuses.

`fuzz campaign` runs a budget that fits the blocking `--timeout` ceiling (600 s). A larger
`run_budget.max_total_time` is refused before it runs, and the refusal names the `--job` form: hand
the config to the operator in `next_steps`, who starts `vigil assess fuzz campaign --config <config>
--job`, the same driver run as an audited `kali job`. A specialist does not detach `screen`/`tmux`
or background a fuzzer, because a process that outlives the dispatch has no owner to stop it or
record its result.

### Stage 6: Crash Triage

Every crash goes Minimize → Reproduce → Trace → Validate → Classify before it can become a finding;
harness bugs and impossible-state crashes are the main false-positive source. A run that crashed
lists every artifact in `driver_result.crashes`; `fuzz minimize --crash <path>` writes
`<name>.min` into `crash_dir`, and `fuzz reproduce --crash <that .min>` (three runs by default)
fails unless every run hits the same sanitizer type and location. Trace from the sanitizer report to the
input bytes that controlled the bad size, offset, or pointer (`input[8:12] -> uint32 block_len ->
malloc(block_len) -> memcpy(..., block_len) -> heap-buffer-overflow`). Validate per `agent/shared-constraints-code.md` §5 that the
harness drives a real runtime entry, supported public API sequence, shipped CLI input, or registered
callback, and which product entries reach the function under which preconditions. Missing consumer
source caps impact; it does not turn a deterministic supported-API memory-safety crash into a
harness bug, whereas bypassing validation every applicable caller performs does.

| Classification | Criteria | Action |
|---------------|----------|--------|
| **TRUE FINDING** | Real code, target-kind entry, deterministic failure, attacker bytes or a valid API sequence reach the bad operation within preconditions | Record (CF-xxx); cap impact without consumer context |
| **HARNESS BUG** | Impossible state, fake buffers, bypassed preconditions | Fix the harness, re-run |
| **HARDENING-ONLY** | Writes go through a safe growth API the crash circumvented | Informational only if that API has a known bypass |
| **DUPLICATE** | Same root cause as an existing finding | Link it; note the fuzz confirmation |
| **UNREPRODUCIBLE** | Fails to reproduce after minimization | Discard |

Six false-positive gates, all passed by a TRUE FINDING: (1) real code and a target-kind entry; (2)
3/3 deterministic reproduction of the minimized input under ASan/UBSan; (3) caller preconditions
respected; (4) attacker bytes or the exact valid API sequence trace to the bad allocation, offset,
copy, or dereference; (5) no internal call with impossible sizes or fake backing buffers; (6) no safe
growth API (strbuf, vector) mediating the write on this path. Write
`tools/fuzz-state/reports/<target_id>-triage.json`.

## Where the Output Goes

The stage artifacts under `tools/fuzz-state/`, the driver receipts under
`tools/fuzz-state/runs/<campaign_id>/`, the recorded findings and the handoff are the durable
record; the return is the reasoning the specialist core's "Reasoned final return" asks
for: which targets were chosen and their gap against existing fuzzers, what the pre-fuzz audit and
build validation showed, and how crashes were triaged.

### Finding Recording

Record each Stage 6 true finding with `vigil assess finding record code-fuzz-engineer
<finding-json> --agent-id <your-agent_id>` under the conventions in
`agent/references/runtime-guides/code-finding-recording.md`. The record carries the minimized
input, the sanitizer summary, the byte-to-crash trace, caller feasibility, and the six gates with
pass/fail.

## Kill Signals

Stop or skip when the code is entirely memory-safe (Python, Go, Java, Rust without `unsafe`;
property-based logic fuzzing is another method); no candidate pairs product-reachable untrusted
input with size arithmetic or parsing and no Phase 2 finding implicates one; two repair
attempts cannot build a harness against the real build; every high-value target already has an
OSS-Fuzz harness above 70% branch coverage with an active corpus; or there are no memory-safety
findings and low structural risk together. Zero static findings alone is not a reason: unfuzzed
high-risk parsers are where fuzzing finds what static analysis missed.

## Escalate When

Widen the campaign when coverage plateaus below the reachable block count (add structure-aware
mutators, dictionaries, or a grammar harness); a sanitizer flags a near-miss without a crash
(loosen length caps, expose more entries); a new sanitizer surface appears (`-fsanitize=integer`,
`-fsanitize=bounds`, MSan on a dependency — stack at least two configurations); one root cause shows
several distinct stacks (hunt each caller as a variant); or the harness rejects input the real
caller accepts (match production's accept surface).

## Extended Resources

- `agent/references/runtime-guides/code-fuzz-campaign-artifacts.md` — before writing any
  `tools/fuzz-state/` artifact or running `vigil assess fuzz`: targets, audit, campaign config, and
  triage examples, the call for each action, and the state layout.
- `agent/references/code-vuln-patterns/fuzz-harness-patterns.md` — at Stage 3: harness templates,
  sanitizer flags, seed construction, engine quick references.
- `agent/references/code-vuln-patterns/buffer-overflow.md`, `integer-overflow.md`,
  `use-after-free.md`, `uninitialized-memory.md` — when triaging a crash of that class or seeding
  for it.
