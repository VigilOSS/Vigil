---
description: Code-fuzz appendix — tools/fuzz-state artifact examples (targets, pre-fuzz audit, campaign config, triage), the `vigil assess fuzz` call for each action, and the campaign state layout
skill: code-fuzz-campaign
---

# Code Fuzz Campaign Artifacts

Load this from `agent/skills/code-fuzz-campaign/SKILL.md` before writing a `tools/fuzz-state/`
artifact or running `vigil assess fuzz`. The skill's stages, execution boundary, and triage gates
stay authoritative, and `vigil assess contract fuzz` (with `--notes`, or `fuzz <action>`) owns the
usage, config fields, defaults, and result shape. Every example uses one hypothetical target.

Each call runs the shipped driver through `kali exec` and prints one JSON object: `driver_result`
(outcome, reason, per-step output paths, binary SHA-256, crashes, receipt path), `run` (the command
run), and `driver` (the staged copy and its digest). A blocking call keeps `--timeout` at 600 or
less (the default is 600; the driver stops 15 s early to write its receipt). The examples assume a
`fuzz` dispatch, whose audit tag `code-fuzz` is the default `--phase`; pass your `authorized_phase`
when it differs.

## Stage 1: `tools/fuzz-state/targets.json`

```json
[
  {
    "target_id": "reftable-block-parse",
    "entry_function": "block_reader_init",
    "source_files": ["reftable/block.c", "reftable/record.c"],
    "factors": {
      "attacker_input": "binary reftable blocks from pack files delivered by clone/fetch",
      "size_arithmetic": "header_off + block_len computed without an overflow check",
      "narrowing_casts": "uint64 restart count stored in an int",
      "existing_coverage": "no fuzzer covers the block path",
      "phase2_signal": "OOB read in adjacent record parsing",
      "complexity": "restart table plus variable-length records"
    },
    "rationale": "Untrusted pack-file bytes meet unchecked offset arithmetic with no fuzzer on the path; Phase 2 found an OOB read next door.",
    "suspected_bug_classes": ["CWE-120", "CWE-190", "CWE-125"],
    "existing_fuzzer": null,
    "priority": 1
  }
]
```

A candidate you do not campaign keeps its entry with a `rationale` saying why (for example, an
OSS-Fuzz harness with strong branch coverage and an active corpus already covers it).

## Stage 2: pre-fuzz audit, per target

```json
{
  "target_id": "reftable-block-parse",
  "audit_findings": [
    {
      "file": "reftable/block.c", "line": 142,
      "pattern": "unchecked_length_arithmetic",
      "description": "block_reader_init computes header_off + block_len without an overflow check",
      "seed_implication": "Seed with header_off near SIZE_MAX - block_len"
    }
  ],
  "harness_constraints": [
    "Initialize reftable_buf with valid header magic before mutation",
    "Use structure-aware fuzzing for offset/length fields in the block header"
  ],
  "directly_reportable": false
}
```

## Stage 5: `tools/fuzz-state/campaigns/<campaign_id>.json`

Written before the first build: `fuzz build` reads `build`, `build_root`, and the binary paths from
it.

```json
{
  "campaign_id": "reftable-block-v1",
  "target_id": "reftable-block-parse",
  "engine": "libfuzzer",
  "sanitizers": ["address", "undefined"],
  "source_identity": {
    "repo_id": 7,
    "repo_key": "reftable",
    "repo_generation": 3,
    "source_manifest_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  },
  "build_root": "tools/fuzz-state/builds/reftable/3-0123456789abcdef/reftable-block-parse/",
  "binary_path": "tools/fuzz-state/builds/reftable/3-0123456789abcdef/reftable-block-parse/fuzz_reftable-block-parse",
  "build": {
    "steps": [
      {"argv": ["cmake", "-S", "{source}", "-B", "{build_root}/obj", "-DBUILD_SHARED_LIBS=OFF"]},
      {"argv": ["cmake", "--build", "{build_root}/obj", "--target", "reftable"]},
      {"argv": ["clang", "-g", "-O1", "-fno-omit-frame-pointer",
                "-fsanitize=fuzzer,address,undefined", "-I{source}/reftable",
                "{engagement_root}/tools/fuzz-state/harnesses/reftable-block-parse/harness.c",
                "{build_root}/obj/libreftable.a",
                "-o", "{build_root}/fuzz_reftable-block-parse"]}
    ]
  },
  "seed_dir": "tools/fuzz-state/harnesses/reftable-block-parse/seeds/",
  "corpus_dir": "tools/fuzz-state/harnesses/reftable-block-parse/corpus/",
  "crash_dir": "tools/fuzz-state/crashes/reftable-block-parse/",
  "run_budget": {"max_total_time": 540, "quick_seconds": 60, "max_len": 65536},
  "engine_flags": {"libfuzzer": "-detect_leaks=0 -use_value_profile=1"},
  "suspected_bug_classes": ["CWE-120", "CWE-190"],
  "notes": "Focus on block header parsing; a Phase 2 finding shows an OOB read in record.c"
}
```

CMake reads the profile's exported `CC`, `CFLAGS`, and `CXXFLAGS`, so the project objects get the
sanitizer and `fuzzer-no-link` flags; the final link step spells its flags because argument arrays
are not shell-expanded. A `run_budget.max_total_time` of 540 fits a blocking 600 s call; a larger
budget is an operator `--job`. Driver-owned options (artifact paths, `-max_total_time`, `-dict`,
`-max_len`, AFL++ `-i`/`-o`/`-c`/`-x`) come from config fields, and `engine_flags` carrying one of
them or a path is refused.

AFL++ by parser shape (an `aflpp` config adds `afl_binary_path`, built with `--profile afl`): magic
bytes in the header → `cmplog_binary_path` built with `--profile afl-cmplog` and `"aflpp": "-l 2"`;
checksums or length gates → the same CmpLog binary with `-l 2AT`; deeply nested structures → a
grammar custom mutator (`run_env` `AFL_CUSTOM_MUTATOR_ONLY=1`); a simple binary format → no extra
flags.

## Stage 4: build and validate

```bash
CONFIG=tools/fuzz-state/campaigns/reftable-block-v1.json
vigil assess fuzz check-toolchain --config "$CONFIG" --agent-id <your-agent_id>
vigil assess fuzz build --config "$CONFIG" --agent-id <your-agent_id>
vigil assess fuzz seed-check --config "$CONFIG" --agent-id <your-agent_id>
vigil assess fuzz quick-run --config "$CONFIG" --agent-id <your-agent_id>
```

An MSan pass is a second config with `"sanitizers": ["memory"]`, its own `build_root` subdirectory
and `binary_path`, built with `fuzz build --profile memory`.

## Stage 5: campaign

```bash
vigil assess fuzz campaign --config "$CONFIG" --agent-id <your-agent_id>
```

A budget beyond the blocking ceiling is refused with the `--job` form to hand to the operator in
`next_steps`: `vigil assess fuzz campaign --config "$CONFIG" --job` starts the same driver as an
audited `kali job`, and `vigil assess kali job status <job-id>` reports it.

## Stage 6: minimize, reproduce, and triage output

```bash
vigil assess fuzz minimize --config "$CONFIG" \
  --crash tools/fuzz-state/crashes/reftable-block-parse/crash-abc123 --agent-id <your-agent_id>
# Fails unless every run hits the same sanitizer type and location
vigil assess fuzz reproduce --config "$CONFIG" \
  --crash tools/fuzz-state/crashes/reftable-block-parse/crash-abc123.min --agent-id <your-agent_id>
```

`tools/fuzz-state/reports/<target_id>-triage.json`, one object per crash:

```json
{
  "crash_id": "reftable-block-parse-001",
  "campaign_id": "reftable-block-v1",
  "classification": "true_finding",
  "crash_file": "tools/fuzz-state/crashes/reftable-block-parse/crash-abc123.min",
  "reproduce_receipt": "tools/fuzz-state/runs/reftable-block-v1/20261224T101500Z-reproduce-3f9a1c/receipt.json",
  "asan_summary": "heap-buffer-overflow READ of size 4 at block.c:187",
  "trace": "input[8:12] parsed as uint32 block_count -> block_count * 24 wraps small -> malloc(small) -> memcpy(buf, records, block_count * 24) -> OOB read",
  "attacker_control": "block_count field in the reftable block header (bytes 8-11)",
  "caller_feasibility": "block_reader_init reached from reftable_reader_seek_ref with pack-file data delivered by clone/fetch",
  "cwe": "CWE-190",
  "false_positive_gates": {
    "real_entrypoint": true,
    "deterministic": true,
    "caller_preconditions": true,
    "attacker_trace": true,
    "not_impossible_state": true,
    "not_safe_api_mediated": true
  }
}
```

The campaign's `code-record fuzz-campaign` receipt cites the campaign run's driver `receipt.json`
as its `evidence_ref` and takes `crash_count` and `executions` from it.

## Campaign state layout

```
tools/fuzz-state/
├── targets.json                          # Stage 1
├── driver/runtime_driver-<sha256 prefix>.py   # staged by `vigil assess fuzz`; never edited
├── builds/<repo_key>/<generation>-<digest-prefix>/<target_id>/            # build_root
│   └── .vigil-fuzz-build.json            # verified binaries and their SHA-256
├── build-workspaces/<repo_key>/<generation>-<digest-prefix>/<target_id>/source/  # build.workspace only
├── campaigns/<campaign_id>.json          # Stage 5
├── runs/<campaign_id>/<stamp>-<action>-<id>/receipt.json   # one per driver call
├── harnesses/<target_id>/
│   ├── harness.c, build glue
│   ├── seeds/  corpus/  afl-out/
│   └── README.md                         # target rationale and audit findings
├── crashes/<target_id>/crash-<hash>[.min]
└── reports/
    ├── <target_id>-triage.json           # Stage 6
    └── campaign-summary.json
```
