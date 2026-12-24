"""The shipped fuzz runtime driver and the `vigil assess fuzz` verb that runs it.

The driver tests execute the real script against a sealed Acme snapshot and a
fake libFuzzer binary (a Python script that mimics libFuzzer's argv contract and
AddressSanitizer's report), so containment, source identity, build verification
and crash handling are exercised end to end without a runtime container. The
verb tests replace only `kali_exec`, `kali job start` and the backend client.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest

from _fake_client import StubClient
from assess.lib.client import AssessError
from assess.lib.code_snapshot import SnapshotBuilder, capture_regular_file
from assess.lib.kali_output import KaliResult

DRIVER = Path(__file__).resolve().parents[2] / "fuzz" / "runtime_driver.py"
REPO_ID = 7
GENERATION = 3
MANIFEST_DIGEST = "d" * 64
BUILD_ROOT = f"tools/fuzz-state/builds/acme/{GENERATION}-{MANIFEST_DIGEST[:16]}/acme-parse"
HARNESS = "tools/fuzz-state/harnesses/acme-parse"
CRASH_DIR = "tools/fuzz-state/crashes/acme-parse"
CONFIG = "tools/fuzz-state/campaigns/acme-v1.json"
COPY_STEP = (
    "import os, shutil, sys; shutil.copyfile(sys.argv[1], sys.argv[2]); os.chmod(sys.argv[2], 0o755)"
)

FAKE_FUZZER = """
import hashlib, os, sys
opts, files = {}, []
for arg in sys.argv[1:]:
    if arg.startswith("-") and "=" in arg:
        key, value = arg[1:].split("=", 1)
        opts[key] = value
    else:
        files.append(arg)

def inputs():
    for item in files:
        if os.path.isdir(item):
            for name in sorted(os.listdir(item)):
                if not name.endswith(".count"):
                    yield os.path.join(item, name)
        else:
            yield item

if "minimize_crash" in opts:
    data = open(files[0], "rb").read()
    open(opts["exact_artifact_path"], "wb").write(data[:5])
    sys.exit(0)
for path in inputs():
    data = open(path, "rb").read()
    if b"SLEEP" in data:
        open(os.environ["FAKE_FUZZER_PID"], "w").write(str(os.getpid()))
        import time
        time.sleep(120)
    where = None
    if b"CRASH" in data:
        where = "lib.c:187"
    elif b"FLAKY" in data:
        counter = path + ".count"
        seen = int(open(counter).read()) if os.path.exists(counter) else 0
        open(counter, "w").write(str(seen + 1))
        where = "lib.c:%d" % (100 + seen)
    if where:
        sys.stderr.write("==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602\\n")
        sys.stderr.write("    #0 0x4f5a in parse_block /src/%s:5\\n" % where)
        sys.stderr.write("SUMMARY: AddressSanitizer: heap-buffer-overflow /src/%s:5 in parse_block\\n" % where)
        if "max_total_time" in opts:
            name = opts["artifact_prefix"] + "crash-" + hashlib.sha1(data).hexdigest()
            open(name, "wb").write(data)
        sys.exit(1)
if "max_total_time" in opts:
    sys.stderr.write("stat::number_of_executed_units: 4242\\n")
sys.exit(0)
"""


@dataclass
class Engagement:
    root: Path
    snapshot_source: Path
    snapshot_digest: str

    @property
    def snapshot_rel(self) -> str:
        return self.snapshot_source.relative_to(self.root).as_posix()

    def path(self, rel: str) -> Path:
        return self.root / rel

    def write_config(self, **overrides) -> dict:
        config = {
            "campaign_id": "acme-v1",
            "target_id": "acme-parse",
            "engine": "libfuzzer",
            "sanitizers": ["address", "undefined"],
            "source_identity": {
                "repo_id": REPO_ID,
                "repo_key": "acme",
                "repo_generation": GENERATION,
                "source_manifest_digest": MANIFEST_DIGEST,
            },
            "build_root": BUILD_ROOT + "/",
            "binary_path": f"{BUILD_ROOT}/fuzz_acme",
            "seed_dir": f"{HARNESS}/seeds/",
            "corpus_dir": f"{HARNESS}/corpus/",
            "crash_dir": CRASH_DIR + "/",
            "run_budget": {"max_total_time": 30, "max_len": 4096},
            "engine_flags": {"libfuzzer": "-detect_leaks=0"},
            "build": {
                "steps": [
                    {
                        "argv": [
                            sys.executable, "-c", COPY_STEP,
                            "{engagement_root}/" + HARNESS + "/fake_fuzzer.py",
                            "{build_root}/fuzz_acme",
                        ]
                    }
                ]
            },
        }
        config.update(overrides)
        path = self.path(CONFIG)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(config), encoding="utf-8")
        return config

    def driver_argv(self, action: str, *extra: str, deadline: int = 600, generation: int = GENERATION,
                    digest: str | None = None) -> list[str]:
        return [
            sys.executable, str(DRIVER),
            "--engagement-root", str(self.root),
            "--driver-sha256", digest or hashlib.sha256(DRIVER.read_bytes()).hexdigest(),
            "--deadline-seconds", str(deadline),
            "--repo-id", str(REPO_ID), "--repo-key", "acme",
            "--repo-generation", str(generation),
            "--source-manifest-digest", MANIFEST_DIGEST,
            "--snapshot", self.snapshot_rel, "--snapshot-digest", self.snapshot_digest,
            action, *extra,
        ]

    def driver(self, action: str, *extra: str, deadline: int = 600, generation: int = GENERATION,
               digest: str | None = None, env: dict | None = None):
        argv = self.driver_argv(action, *extra, deadline=deadline, generation=generation, digest=digest)
        completed = subprocess.run(
            argv, capture_output=True, text=True, timeout=120, check=False,
            env={**os.environ, **(env or {})},
        )
        lines = [line for line in completed.stdout.splitlines() if line.strip()]
        assert len(lines) == 1, (completed.stdout, completed.stderr)
        return completed.returncode, json.loads(lines[0])


@pytest.fixture
def engagement(tmp_path: Path):
    root = tmp_path / "acme-eng"
    origin = tmp_path / "origin"
    origin.mkdir()
    (origin / "lib.c").write_bytes(b"int parse_block(const char *p) { return p[0]; }\n")
    (origin / "Makefile").write_bytes(b"all:\n\tcc -c lib.c\n")
    builder = SnapshotBuilder(root / "tools" / "analysis-state" / "code-snapshots", "acme")
    for name in ("Makefile", "lib.c"):
        builder.add(name, capture_regular_file(origin / name), language="c")
    sealed = builder.finish(repo_key="acme", repo_name="acme", source_origin_path=str(origin),
                            git={"head": "", "branch": "", "dirty": None})
    harness = root / HARNESS
    (harness / "seeds").mkdir(parents=True)
    (harness / "seeds" / "seed-1").write_bytes(b"hello")
    (harness / "fake_fuzzer.py").write_text(f"#!{sys.executable}\n{FAKE_FUZZER}", encoding="utf-8")
    yield Engagement(root=root, snapshot_source=sealed.source_path, snapshot_digest=sealed.snapshot_digest)
    for item in sealed.source_path.parent.rglob("*"):
        item.chmod(0o700 if item.is_dir() else 0o600)
    sealed.source_path.parent.chmod(0o700)


# --------------------------------------------------------------------------- #
# Driver: containment and identity
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "build_root",
    [
        "/etc/fuzz",
        f"{BUILD_ROOT}/../../../../../../etc",
        "tools//fuzz-state/builds/acme/x",
        "./tools/fuzz-state/builds",
    ],
)
def test_paths_that_are_absolute_or_escape_are_refused(engagement, build_root):
    engagement.write_config(build_root=build_root)

    code, result = engagement.driver("build", "--config", CONFIG)

    assert code == 2
    assert result["outcome"] == "refused"
    assert "build_root" in result["reason"]
    assert not result["steps"]


def test_a_binary_symlinked_out_of_the_build_root_is_refused(engagement):
    engagement.write_config()
    outside = engagement.path(HARNESS) / "fake_fuzzer.py"
    binary = engagement.path(f"{BUILD_ROOT}/fuzz_acme")
    binary.parent.mkdir(parents=True)
    binary.symlink_to(outside)

    code, result = engagement.driver("seed-check", "--config", CONFIG)

    assert code == 2
    assert "binary_path" in result["reason"] and "outside build_root" in result["reason"]


def test_a_build_root_of_another_generation_is_refused(engagement):
    stale = f"tools/fuzz-state/builds/acme/{GENERATION - 1}-{MANIFEST_DIGEST[:16]}/acme-parse"
    engagement.write_config(build_root=stale, binary_path=f"{stale}/fuzz_acme")

    code, result = engagement.driver("build", "--config", CONFIG)

    assert code == 2
    assert f"generation {GENERATION}" in result["reason"]
    assert f"{GENERATION}-{MANIFEST_DIGEST[:16]}" in result["reason"]


def test_a_stale_source_identity_is_refused(engagement):
    engagement.write_config()

    code, result = engagement.driver("build", "--config", CONFIG, generation=GENERATION + 1)

    assert code == 2
    assert "source_identity does not match" in result["reason"]
    assert f"repo_generation={GENERATION}" in result["reason"]


def test_a_driver_whose_bytes_differ_from_the_staged_digest_refuses(engagement):
    engagement.write_config()

    code, result = engagement.driver("build", "--config", CONFIG, digest="0" * 64)

    assert code == 2
    assert "staged digest" in result["reason"]


def test_a_relative_executable_refuses_the_build_before_any_step_runs(engagement):
    config = engagement.write_config()
    assert engagement.driver("build", "--config", CONFIG)[0] == 0
    marker = engagement.path(BUILD_ROOT) / "first-step-ran"
    config["build"]["steps"] = [
        {"argv": [sys.executable, "-c", "open(__import__('sys').argv[1], 'w')", str(marker)]},
        {"argv": ["./configure"]},
    ]
    engagement.write_config(build=config["build"])

    code, result = engagement.driver("build", "--config", CONFIG)

    assert code == 2
    assert "relative path" in result["reason"]
    assert not marker.exists()
    assert engagement.driver("seed-check", "--config", CONFIG)[0] == 0


def test_an_engine_flag_that_names_a_path_is_refused(engagement):
    engagement.write_config(engine_flags={"libfuzzer": "-detect_leaks=0 -seed_inputs=/tmp/x"})
    assert engagement.driver("build", "--config", CONFIG)[0] == 0

    code, result = engagement.driver("campaign", "--config", CONFIG)

    assert code == 2
    assert "names a path" in result["reason"]


# --------------------------------------------------------------------------- #
# Driver: builds are verified, and only verified binaries run
# --------------------------------------------------------------------------- #


def test_build_steps_run_as_argument_arrays_without_a_shell(engagement):
    marker = engagement.path(BUILD_ROOT) / "argv.json"
    step = {
        "argv": [
            sys.executable, "-c",
            "import json, sys; json.dump(sys.argv[1:], open(sys.argv[1], 'w'))",
            str(marker), "$(touch pwned)", "; touch pwned2",
        ]
    }
    config = engagement.write_config()
    config["build"]["steps"].insert(0, step)
    engagement.write_config(build=config["build"])

    code, result = engagement.driver("build", "--config", CONFIG)

    assert code == 0, result
    assert json.loads(marker.read_text())[1:] == ["$(touch pwned)", "; touch pwned2"]
    assert not list(engagement.root.rglob("pwned*"))


def test_a_build_that_changes_the_sealed_source_fails_and_leaves_no_runnable_binary(engagement):
    sealed_file = engagement.snapshot_source / "lib.c"
    sealed_file.chmod(0o644)
    config = engagement.write_config()
    config["build"]["steps"].append(
        {"argv": [sys.executable, "-c", "open(__import__('sys').argv[1], 'a').write('x')", str(sealed_file)]}
    )
    engagement.write_config(build=config["build"])

    code, result = engagement.driver("build", "--config", CONFIG)

    assert code == 1
    assert result["outcome"] == "failed"
    assert "changed the sealed source" in result["reason"]
    assert result["sealed_source_drift"] == ["lib.c: content differs from the sealed manifest"]
    code, result = engagement.driver("seed-check", "--config", CONFIG)
    assert code == 2
    assert "not the binary a verified driver build produced" in result["reason"]


def test_a_build_that_modifies_a_workspace_product_file_is_invalid(engagement):
    config = engagement.write_config()
    config["build"]["workspace"] = True
    config["build"]["steps"].append(
        {"argv": [sys.executable, "-c", "open('lib.c', 'a').write('x')"], "cwd": "{source}"}
    )
    engagement.write_config(build=config["build"])

    code, result = engagement.driver("build", "--config", CONFIG)

    assert code == 1
    assert "modified 1 product file(s) in the workspace" in result["reason"]
    workspace = engagement.path(
        f"tools/fuzz-state/build-workspaces/acme/{GENERATION}-{MANIFEST_DIGEST[:16]}/acme-parse/source"
    )
    assert result["workspace"] == workspace.relative_to(engagement.root).as_posix()
    assert (engagement.snapshot_source / "lib.c").read_bytes().endswith(b"}\n")


def test_a_binary_not_produced_by_a_driver_build_is_refused(engagement):
    engagement.write_config()
    binary = engagement.path(f"{BUILD_ROOT}/fuzz_acme")
    binary.parent.mkdir(parents=True)
    binary.write_text((engagement.path(HARNESS) / "fake_fuzzer.py").read_text())
    binary.chmod(0o755)

    code, result = engagement.driver("quick-run", "--config", CONFIG)

    assert code == 2
    assert "no verified driver build" in result["reason"]
    assert f"vigil assess fuzz build --config {CONFIG}" in result["reason"]


def test_a_binary_changed_after_its_build_is_refused(engagement):
    engagement.write_config()
    assert engagement.driver("build", "--config", CONFIG)[0] == 0
    with open(engagement.path(f"{BUILD_ROOT}/fuzz_acme"), "a") as handle:
        handle.write("# changed\n")

    code, result = engagement.driver("seed-check", "--config", CONFIG)

    assert code == 2
    assert "changed since" in result["reason"]


# --------------------------------------------------------------------------- #
# Driver: runs, budgets, minimization and reproduction
# --------------------------------------------------------------------------- #


def test_build_seed_check_and_campaign_report_crash_artifacts(engagement):
    engagement.write_config()
    code, built = engagement.driver("build", "--config", CONFIG)
    assert code == 0, built
    assert built["binary"]["path"] == f"{BUILD_ROOT}/fuzz_acme"
    assert built["profile"] == "address-undefined"
    assert "-fsanitize=address,undefined" in built["build_env"]["CFLAGS"]

    code, seeds = engagement.driver("seed-check", "--config", CONFIG)
    assert (code, seeds["outcome"], seeds["seed_count"]) == (0, "completed", 1)

    code, clean = engagement.driver("campaign", "--config", CONFIG)
    assert (code, clean["outcome"], clean["crash_count"], clean["executions"]) == (0, "completed", 0, 4242)

    corpus = engagement.path(f"{HARNESS}/corpus")
    (corpus / "input-crash").write_bytes(b"xxCRASHxx")
    code, crashed = engagement.driver("campaign", "--config", CONFIG)

    assert code == 0, crashed
    assert crashed["outcome"] == "crashed"
    assert crashed["crash_count"] == 1
    crash = crashed["crashes"][0]
    assert crash["path"].startswith(CRASH_DIR + "/crash-")
    assert crash["sha256"] == hashlib.sha256(b"xxCRASHxx").hexdigest()
    receipt = json.loads(engagement.path(crashed["receipt_path"]).read_text())
    assert receipt["source_identity"]["repo_generation"] == GENERATION
    assert receipt["snapshot_digest"] == engagement.snapshot_digest
    assert receipt["binary"]["sha256"] == built["binary"]["sha256"]

    code, again = engagement.driver("campaign", "--config", CONFIG)
    assert (code, again["outcome"], again["crash_count"]) == (0, "crashed", 1)


FAKE_AFL_FUZZ = """
import json, os, sys
argv = sys.argv[1:]
out = argv[argv.index("-o") + 1]
json.dump(argv, open(os.path.join(os.environ["FAKE_AFL_LOG"]), "w"))
crashes = os.path.join(out, "default", "crashes")
os.makedirs(crashes, exist_ok=True)
open(os.path.join(crashes, "README.txt"), "w").write("afl")
open(os.path.join(crashes, "id:000000,sig:06"), "wb").write(b"CRASH")
open(os.path.join(out, "default", "fuzzer_stats"), "w").write("execs_done        : 9001\\n")
"""


def test_an_aflpp_campaign_runs_afl_fuzz_on_the_verified_afl_build(engagement, tmp_path):
    overrides = {
        "engine": "aflpp",
        "afl_binary_path": f"{BUILD_ROOT}/fuzz_acme_afl",
        "engine_flags": {"aflpp": "-p explore"},
    }
    config = engagement.write_config(**overrides)
    config["build"]["steps"][0]["argv"][-1] = "{build_root}/fuzz_acme_afl"
    engagement.write_config(build=config["build"], **overrides)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "afl-fuzz").write_text(f"#!{sys.executable}\n{FAKE_AFL_FUZZ}")
    (bin_dir / "afl-fuzz").chmod(0o755)
    log = tmp_path / "afl-argv.json"
    env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "FAKE_AFL_LOG": str(log)}

    code, built = engagement.driver("build", "--config", CONFIG, "--profile", "afl", env=env)
    assert code == 0, built
    code, result = engagement.driver("campaign", "--config", CONFIG, env=env)

    assert code == 0, result
    assert (result["engine_used"], result["outcome"], result["executions"]) == ("aflpp", "crashed", 9001)
    assert [crash["path"].rsplit("/", 1)[-1] for crash in result["crashes"]] == ["id:000000,sig:06"]
    argv = json.loads(log.read_text())
    assert argv[argv.index("-V") + 1] == "30"
    assert argv[argv.index("-i") + 1] == str(engagement.path(f"{HARNESS}/seeds").resolve())
    assert argv[-3:-1] == ["--", str(engagement.path(f"{BUILD_ROOT}/fuzz_acme_afl").resolve())]
    assert argv[-1] == "@@" and "explore" in argv


def test_a_campaign_budget_that_does_not_fit_the_call_is_refused_with_the_job_command(engagement):
    engagement.write_config(run_budget={"max_total_time": 3600})
    assert engagement.driver("build", "--config", CONFIG)[0] == 0

    code, result = engagement.driver("campaign", "--config", CONFIG, deadline=585)

    assert code == 2
    assert "does not fit" in result["reason"]
    assert f"vigil assess fuzz campaign --config {CONFIG} --job" in result["reason"]
    assert not result["steps"]


def test_seed_check_with_no_seeds_fails(engagement):
    engagement.write_config()
    assert engagement.driver("build", "--config", CONFIG)[0] == 0
    (engagement.path(HARNESS) / "seeds" / "seed-1").unlink()

    code, result = engagement.driver("seed-check", "--config", CONFIG)

    assert (code, result["outcome"]) == (1, "failed")
    assert "no seed files" in result["reason"]


def test_reproduce_passes_only_when_every_run_hits_the_same_crash(engagement):
    engagement.write_config()
    assert engagement.driver("build", "--config", CONFIG)[0] == 0
    crashes = engagement.path(CRASH_DIR)
    crashes.mkdir(parents=True)
    (crashes / "crash-steady").write_bytes(b"CRASH")
    (crashes / "crash-flaky").write_bytes(b"FLAKY")

    code, steady = engagement.driver("reproduce", "--config", CONFIG, "--crash", f"{CRASH_DIR}/crash-steady")
    assert code == 0, steady
    assert [run["key"] for run in steady["runs"]] == ["AddressSanitizer:heap-buffer-overflow@/src/lib.c:187"] * 3

    code, flaky = engagement.driver(
        "reproduce", "--config", CONFIG, "--crash", f"{CRASH_DIR}/crash-flaky", "--count", "3"
    )
    assert (code, flaky["outcome"]) == (1, "failed")
    assert "not deterministic" in flaky["reason"]

    (crashes / "not-a-crash").write_bytes(b"benign")
    code, clean = engagement.driver("reproduce", "--config", CONFIG, "--crash", f"{CRASH_DIR}/not-a-crash")
    assert code == 1
    assert "not reproduced" in clean["reason"]


def test_minimize_writes_beside_the_crash_and_refuses_inputs_outside_the_crash_dirs(engagement):
    engagement.write_config()
    assert engagement.driver("build", "--config", CONFIG)[0] == 0
    crashes = engagement.path(CRASH_DIR)
    crashes.mkdir(parents=True)
    (crashes / "crash-big").write_bytes(b"CRASH-and-a-long-tail")

    code, result = engagement.driver("minimize", "--config", CONFIG, "--crash", f"{CRASH_DIR}/crash-big")

    assert code == 0, result
    assert result["minimized"]["path"] == f"{CRASH_DIR}/crash-big.min"
    assert engagement.path(f"{CRASH_DIR}/crash-big.min").read_bytes() == b"CRASH"
    code, refused = engagement.driver("minimize", "--config", CONFIG, "--crash", f"{HARNESS}/seeds/seed-1")
    assert code == 2
    assert "outside crash_dir" in refused["reason"]


# --------------------------------------------------------------------------- #
# The `vigil assess fuzz` verb
# --------------------------------------------------------------------------- #


def _repo_row(engagement: Engagement, *, generation: int = GENERATION) -> dict:
    return {
        "id": REPO_ID,
        "repo_key": "acme",
        "repo_role": "analysis",
        "active_generation": generation,
        "source_manifest_digest": MANIFEST_DIGEST,
        "snapshot_digest": engagement.snapshot_digest,
        "repo_path": str(engagement.snapshot_source),
    }


@pytest.fixture
def verb(engagement, monkeypatch):
    from assess.commands import fuzz

    state = SimpleNamespace(repo=_repo_row(engagement), calls=[], driver_result=None)

    class Client(StubClient):
        def get(self, endpoint):
            assert endpoint == f"code/repos/{REPO_ID}"
            return state.repo

    def fake_kali_exec(cmd, **kwargs):
        state.calls.append((list(cmd), kwargs))
        stdout = engagement.root / "scans" / "kali" / "run.out"
        stdout.parent.mkdir(parents=True, exist_ok=True)
        payload = state.driver_result or {"outcome": "completed"}
        stdout.write_text("note\n" + json.dumps(payload) + "\n")
        failed = payload.get("outcome") in {"failed", "refused"}
        return KaliResult(
            run_id=41, status="failed" if failed else "completed", return_code=1 if failed else 0,
            stdout_path=str(stdout), stderr_path=str(stdout.with_suffix(".err")), duration_ms=5,
            peak_rss_bytes=None, stdout_preview="", stderr_preview="", timed_out=False,
            partial_results=False, resolved_argv=list(cmd),
        )

    monkeypatch.setattr(fuzz, "AssessmentClient", Client)
    monkeypatch.setattr(fuzz, "load_config", lambda flag=None: SimpleNamespace(
        base_url="http://backend.example", engagement_key=engagement.root.name,
        engagement_dir=str(engagement.root)))
    monkeypatch.setattr(fuzz, "kali_exec", fake_kali_exec)
    state.module = fuzz
    return state


def _parse(*argv: str) -> argparse.Namespace:
    from assess.commands import fuzz

    parser = argparse.ArgumentParser()
    parser.add_argument("--engagement-dir", dest="engagement_dir", default=None)
    fuzz.register(parser.add_subparsers(dest="command"))
    return parser.parse_args(["fuzz", *argv])


def test_the_verb_stages_the_driver_by_content_and_replaces_a_tampered_copy(engagement, verb, capsys):
    engagement.write_config()
    digest = hashlib.sha256(DRIVER.read_bytes()).hexdigest()
    staged = engagement.root / "tools" / "fuzz-state" / "driver" / f"runtime_driver-{digest[:16]}.py"

    args = _parse("build", "--config", CONFIG, "--agent-id", "cfe-1")
    args.func(args)
    assert staged.read_bytes() == DRIVER.read_bytes()

    staged.chmod(0o644)
    staged.write_text("print('tampered')\n")
    args.func(args)

    assert staged.read_bytes() == DRIVER.read_bytes()
    assert "replaced" in capsys.readouterr().err


def test_the_verb_runs_the_staged_driver_through_kali_exec_with_the_current_identity(engagement, verb, capsys):
    engagement.write_config()
    verb.driver_result = {"outcome": "crashed", "crash_count": 1,
                          "crashes": [{"path": f"{CRASH_DIR}/crash-1"}]}

    args = _parse("campaign", "--config", CONFIG, "--agent-id", "cfe-1", "--timeout", "300")
    args.func(args)

    (cmd, kwargs), = verb.calls
    digest = hashlib.sha256(DRIVER.read_bytes()).hexdigest()
    key = engagement.root.name
    assert cmd[:3] == ["python3", "-I", f"/engagements/{key}/tools/fuzz-state/driver/runtime_driver-{digest[:16]}.py"]
    flags = dict(zip(cmd[3::2], cmd[4::2]))
    assert flags["--engagement-root"] == f"/engagements/{key}"
    assert flags["--driver-sha256"] == digest
    assert flags["--deadline-seconds"] == "285"
    assert flags["--repo-generation"] == str(GENERATION)
    assert flags["--snapshot"] == engagement.snapshot_rel
    assert flags["--snapshot-digest"] == engagement.snapshot_digest
    assert cmd[-3:] == ["campaign", "--config", CONFIG]
    assert (kwargs["technique"], kwargs["phase"], kwargs["probe_kind"]) == ("FUZZ", "code-fuzz", "payload")
    assert (kwargs["timeout"], kwargs["agent_name"]) == (300, "cfe-1")
    captured = capsys.readouterr()
    printed = json.loads(captured.out)
    assert printed["driver_result"]["outcome"] == "crashed"
    assert printed["run"]["run_id"] == 41
    assert "1 crash artifact" in captured.err and "fuzz minimize" in captured.err


def test_a_stale_config_is_refused_before_anything_runs(engagement, verb):
    engagement.write_config()
    verb.repo = _repo_row(engagement, generation=GENERATION + 1)

    args = _parse("build", "--config", CONFIG)
    with pytest.raises(AssessError, match="source_identity does not match"):
        args.func(args)

    assert verb.calls == []
    assert not (engagement.root / "tools" / "fuzz-state" / "driver").exists()


def test_a_driver_failure_exits_non_zero_and_says_why(engagement, verb, capsys):
    engagement.write_config()
    verb.driver_result = {"outcome": "failed", "reason": "build.steps[1] exited 2"}

    args = _parse("build", "--config", CONFIG)
    with pytest.raises(SystemExit) as exited:
        args.func(args)

    assert exited.value.code == 3
    assert "build.steps[1] exited 2" in capsys.readouterr().err


def test_a_deep_campaign_job_runs_the_same_driver_through_kali_job_start(engagement, verb, monkeypatch):
    engagement.write_config(run_budget={"max_total_time": 28800})
    from assess.commands import kali_job

    started = []
    monkeypatch.setattr(kali_job, "_run_start", lambda ns: started.append(ns))

    args = _parse("campaign", "--config", CONFIG, "--job", "--agent-id", "operator")
    args.func(args)

    (job,) = started
    assert verb.calls == []
    assert job.command[:2] == ["python3", "-I"]
    assert "runtime_driver-" in job.command[2]
    assert job.command[-3:] == ["campaign", "--config", CONFIG]
    assert (job.technique, job.phase, job.timeout) == ("FUZZ", "code-fuzz", 28800 + 300)
    flags = dict(zip(job.command[3::2], job.command[4::2]))
    assert flags["--deadline-seconds"] == str(28800 + 300 - 15)


def test_job_is_offered_only_for_campaigns():
    with pytest.raises(SystemExit):
        _parse("quick-run", "--config", CONFIG, "--job")


def test_staged_paths_are_engagement_relative_on_both_sides(engagement, verb):
    engagement.write_config()
    args = _parse("reproduce", "--config", CONFIG, "--crash", f"{CRASH_DIR}/crash-1", "--count", "5")
    args.func(args)

    (cmd, kwargs), = verb.calls
    assert cmd[-7:] == ["reproduce", "--config", CONFIG, "--crash", f"{CRASH_DIR}/crash-1", "--count", "5"]
    assert kwargs["probe_kind"] == "replay"
    assert os.path.isabs(cmd[2])


def test_the_driver_argv_clears_kali_attribution_and_tool_policy(engagement, verb):
    from assess.lib import scope as scope_lib
    from assess.lib.kali import prepare_execution_command
    from assess.lib.kali_tool_naming import _derive_tool_name

    (engagement.root / "scope.json").write_text(json.dumps(
        {"hosts": ["app.example.com"], "required_headers": {"X-Bug-Bounty": "acme"}}
    ))
    engagement.write_config()
    args = _parse("seed-check", "--config", CONFIG)
    args.func(args)
    (cmd, kwargs), = verb.calls

    report: dict = {}
    tool = _derive_tool_name(cmd)
    prepare_execution_command(
        list(cmd), tool_name=tool, engagement_dir=engagement.root,
        no_target_requests=kwargs["no_target_requests"], report=report,
    )
    policy = scope_lib.enforce_execution_policy(
        cmd, tool_name=tool, engagement_dir=engagement.root, execution_phase=kwargs["phase"],
    )

    # The staged driver is read (``-I`` no longer hides it) and names no
    # declared target, so the run proceeds without the fallback statement.
    assert report["required_header_status"] == "not_applicable_no_in_scope_url"
    assert policy["target_facing"] is False


def test_a_campaign_budget_beyond_the_call_is_refused_before_an_audit_row(engagement, verb):
    engagement.write_config(run_budget={"max_total_time": 3600})

    args = _parse("campaign", "--config", CONFIG)
    with pytest.raises(AssessError, match=r"needs --timeout 3630s.*--job"):
        args.func(args)

    assert verb.calls == []


def test_a_terminating_signal_stops_the_running_tool_and_still_writes_the_receipt(engagement, tmp_path):
    import signal
    import time

    engagement.write_config()
    assert engagement.driver("build", "--config", CONFIG)[0] == 0
    corpus = engagement.path(f"{HARNESS}/corpus")
    corpus.mkdir(parents=True)
    (corpus / "slow").write_bytes(b"SLEEP")
    pid_file = tmp_path / "fuzzer.pid"
    process = subprocess.Popen(
        engagement.driver_argv("quick-run", "--config", CONFIG),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={**os.environ, "FAKE_FUZZER_PID": str(pid_file)},
    )
    deadline = time.monotonic() + 30
    while not pid_file.exists() or not pid_file.read_text():
        assert time.monotonic() < deadline and process.poll() is None
        time.sleep(0.05)
    fuzzer_pid = int(pid_file.read_text())

    process.send_signal(signal.SIGTERM)
    stdout, _stderr = process.communicate(timeout=10)

    result = json.loads(stdout.strip().splitlines()[-1])
    assert (process.returncode, result["outcome"]) == (1, "failed")
    assert "stopped by SIGTERM" in result["reason"]
    assert json.loads(engagement.path(result["receipt_path"]).read_text())["outcome"] == "failed"
    with pytest.raises(ProcessLookupError):
        os.kill(fuzzer_pid, 0)


@pytest.mark.parametrize(
    ("stderr", "exit_code", "key"),
    [
        (
            "==9==ERROR: AddressSanitizer: heap-use-after-free on address 0x1\n"
            "    #0 0x55 in block_free /src/acme/block.c:42:7\n"
            "SUMMARY: AddressSanitizer: heap-use-after-free /src/acme/block.c:42:7 in block_free\n",
            1,
            "AddressSanitizer:heap-use-after-free@/src/acme/block.c:42",
        ),
        (
            "==9== ERROR: libFuzzer: timeout after 25 seconds\n"
            "    #0 0x77 in spin_somewhere /src/acme/loop.c:9:3\n"
            "SUMMARY: libFuzzer: timeout\n",
            70,
            "libFuzzer:timeout@",
        ),
        ("", -11, "signal:signal 11@"),
        ("plain failure without a sanitizer report\n", 2, ""),
    ],
)
def test_crash_signatures_key_on_sanitizer_type_and_top_frame(stderr, exit_code, key):
    from assess.commands import fuzz

    driver = fuzz.load_driver()

    assert driver._signature_key(driver.crash_signature(stderr, exit_code)) == key
