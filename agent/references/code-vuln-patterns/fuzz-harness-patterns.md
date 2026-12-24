---
description: libFuzzer/AFL++ harness templates, sanitizer flag reference, seed corpus construction, engine quick references
skill: code-fuzz-campaign, code-vulnerability-analysis, code-variant-analysis
languages: C/C++
---

# Fuzz Harness Patterns

Harness, sanitizer, and engine reference for `code-fuzz-engineer` (Phase 4). The flags and engine
invocations below explain what `vigil assess fuzz` builds and runs inside the runtime
(`agent/skills/code-fuzz-campaign/SKILL.md` "Tools and execution boundary"); you express them as
campaign config fields and build steps, never as a host command or a `kali exec` of your own.
Harness rules and the six triage gates are owned by that skill.

## Sanitizers

- **ASan:** `-fsanitize=address -g -O1 -fno-omit-frame-pointer`, runtime (the config's `run_env`)
  `ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:symbolize=1:abort_on_error=1`. `-O1` is
  for speed with usable stacks; leak detection is noisy for fuzzing; `allocator_may_return_null=1`
  keeps huge allocations from aborting. ASan and MSan cannot share a binary.
- **UBSan:** `-fsanitize=undefined -fno-sanitize-recover=all` so the first violation aborts; combine
  as `-fsanitize=address,undefined`. Its signed-overflow checks matter for CWE-190 targets; add
  `-fsanitize=integer` or `-fsanitize=bounds` for a second configuration.
- **MSan:** `-fsanitize=memory -fsanitize-memory-track-origins=2`. Every library the program uses
  must be MSan-instrumented or it reports false positives; much slower, so run it as a second pass.

Combined libFuzzer build: compile project objects with
`-fsanitize=fuzzer-no-link,address,undefined` and link only the fuzz target with
`-fsanitize=fuzzer,address,undefined`, so libFuzzer's `main()` does not land in every object (this
matters when the same objects also build normal executables or tests). The `address-undefined` and
`memory` build profiles export these compile flags in `CFLAGS`/`CXXFLAGS`; the link step names its
own. AFL++ build: the `afl` profile exports `CC=afl-clang-fast` with `AFL_USE_ASAN=1
AFL_USE_UBSAN=1` and no `-fsanitize=fuzzer`; the CmpLog binary is a separate `afl-cmplog` build
(`AFL_LLVM_CMPLOG=1`) into `cmplog_binary_path`.

## Harness Shapes

- **Byte buffer:** `LLVMFuzzerTestOneInput(data, size)` calls `init`, the real `feed`/`parse`, and
  `cleanup`. Prefer it; refactor a descriptor-only target to accept bytes when possible.
- **Minimum size gate:** return early below the real parser's mandatory header size, never smaller
  or larger than what the real parser rejects.
- **Several fields:** use C++ `FuzzedDataProvider` (`ConsumeIntegralInRange`,
  `ConsumeBytes`, `ConsumeRemainingBytes`) instead of casting `data` to wider integers, which is
  unaligned undefined behavior that UBSan reports against the harness.
- **File-descriptor targets:** `fmemopen()` for `FILE*` APIs, or a `mkstemp` file written and
  rewound; slower, so only when the API requires it.
- **Stateful multi-call:** feed the input in chunks whose sizes come from input bytes
  (`chunk = data[off] + 1`, clamped to what remains) so the fuzzer explores split points; a parser
  error ends the loop normally.
- **AFL++ persistent mode:**
  ```c
  __AFL_FUZZ_INIT();
  int main(void) {
      __AFL_INIT();
      unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
      while (__AFL_LOOP(10000)) {
          int len = __AFL_FUZZ_TESTCASE_LEN;
          struct parser_ctx ctx; parser_init(&ctx); parser_feed(&ctx, buf, len); parser_cleanup(&ctx);
      }
      return 0;
  }
  ```

## Seeds

Sources in order: project fixtures (`test/`, `t/`, `tests/`, `testdata/`, `fixtures/`; group find
alternatives, e.g. `find "$root" -path '*/test*' -type f \( -name '*.bin' -o -name '*.dat' \)`),
a generated smallest valid input (the most valuable seed), small public samples for public formats,
and mechanical edge cases: empty, single bytes 0x00/0xFF/0x41, header only, header plus one byte,
maximum header field values, all-zero payload after a valid header. `vigil assess fuzz seed-check`
confirms every seed runs clean before mutating.

## Engine options

The driver derives the options that name paths or budgets from the config: seeds, corpus, and
crash directories, `-dict`/`-x` from `dictionary_path`, `-c` from `cmplog_binary_path`,
`-max_total_time`/`-V` and `-max_len`/`-G` from `run_budget`, and minimization (`-minimize_crash`,
`afl-tmin`) from `fuzz minimize`. `engine_flags` carries the rest; `vigil assess contract fuzz
--notes` lists what it refuses.

AFL++ (`engine_flags.aflpp`): CmpLog `-l 1`/`2`/`3` set intensity (higher is slower); suffix `A`
adds arithmetic solving and `T` transformational solving (`-l 2AT` for checksums and length fields),
`X` extreme transforms, `R` random colorization; `-p <schedule>` picks the power schedule.

libFuzzer (`engine_flags.libfuzzer`): `-detect_leaks=0`, `-use_value_profile=1` (helps with magic
comparisons), `-only_ascii=1` for text formats.
