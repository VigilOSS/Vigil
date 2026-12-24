"""Script-driven runs: ROE attribution (I-155) and multi-identity carriage (I-156).

Both defects come from the same structural fact: injection is argv REWRITING,
and a shell script FILE has no argv to rewrite — an appended ``-H`` becomes the
script's ``$1`` and never reaches the requests inside it. The consequences
diverged:

  * required attribution headers degraded to a WARNING, so the multi-request
    rehearsal script that produces an engagement's best evidence fired at a
    production target with no deconfliction header and no record of the fact;
  * identity material was correctly REFUSED rather than claimed (stamping
    ``auth_context`` on a request that never carried the credential would be
    fabricated evidence) — which left a two-identity access-control proof, the
    thing the identity system exists for, with no supported shape at all.

Env is the carrier both need: it crosses into a script file, and because the
script must NAME the variable to use it, the audit stays honest.
"""
from __future__ import annotations

import json

import pytest
from assess.lib import kali
from assess.lib.kali_runtime_exec import _build_docker_exec
from assess.lib.scope import ScopePolicyError

_HANDLE = {"X-HackerOne": "acme-researcher"}


def _engagement(tmp_path, *, required=None):
    (tmp_path / "scope.json").write_text(
        json.dumps(
            {
                "hostname": "app.example.com",
                "hosts": ["app.example.com"],
                "engagement_type": "web",
                **({"required_headers": required} if required else {}),
            }
        )
    )
    return tmp_path


def _script(tmp_path, body: str, name: str = "probe.sh"):
    scripts = tmp_path / "scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    path = scripts / name
    path.write_text(body)
    return path


def _attribution_report(argv: list[str], *, tool_name: str, eng) -> dict:
    """Prepare ``argv`` against ``eng`` and return the attribution report it filled."""
    report: dict = {}
    kali.prepare_execution_command(
        argv, tool_name=tool_name, engagement_dir=eng, report=report
    )
    return report


# --------------------------------------------------------------------------- #
# I-155 — a script that cannot carry the mandatory header must not fire.
# --------------------------------------------------------------------------- #


def test_script_referencing_the_header_runs_and_records_verification(tmp_path):
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, '#!/bin/bash\ncurl -H "X-HackerOne: acme-researcher" https://app.example.com/a\n')
    report = _attribution_report(["bash", f"/engagements/{eng.name}/scripts/probe.sh"], tool_name="bash", eng=eng)

    assert report["required_header_status"] == "referenced_in_script"


def test_script_referencing_only_the_env_carrier_is_accepted(tmp_path):
    """The env carrier is what makes the check satisfiable without hand-copying
    the handle into every curl line, so referencing it must count."""
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, '#!/bin/bash\ncurl -H "$VIGIL_REQUIRED_HEADERS" https://app.example.com/a\n')
    report = _attribution_report(["bash", "scripts/probe.sh"], tool_name="bash", eng=eng)

    assert report["required_header_status"] == "referenced_in_script"


def test_script_without_the_header_refuses_before_any_traffic(tmp_path):
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, "import requests\nrequests.get('https://app.example.com/a')\n", "probe.py")

    with pytest.raises(ScopePolicyError) as excinfo:
        kali.prepare_execution_command(
            ["python3", "scripts/probe.py"], tool_name="python3", engagement_dir=eng
        )

    message = str(excinfo.value)
    assert "X-HackerOne" in message
    assert "VIGIL_REQUIRED_HEADERS" in message  # the remedy, not just the refusal


def test_header_name_in_comment_does_not_satisfy_script_check(tmp_path):
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(
        eng,
        "# X-HackerOne is required\nimport requests\nrequests.get('https://app.example.com/a')\n",
        "probe.py",
    )

    with pytest.raises(ScopePolicyError, match="X-HackerOne"):
        kali.prepare_execution_command(
            ["python3", "scripts/probe.py"], tool_name="python3", engagement_dir=eng
        )


def test_unreadable_or_out_of_engagement_script_is_refused_as_unknown(tmp_path):
    eng = _engagement(tmp_path, required=_HANDLE)
    with pytest.raises(ScopePolicyError, match="not readable beneath the engagement"):
        _attribution_report(["bash", "/etc/probe.sh"], tool_name="bash", eng=eng)


def test_foreign_container_script_is_refused_not_rebased_for_header_inspection(tmp_path):
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, "#!/bin/bash\ncurl https://app.example.com/a\n")
    with pytest.raises(ScopePolicyError, match="other"):
        kali.prepare_execution_command(
            ["bash", "/engagements/other/scripts/probe.sh"],
            tool_name="bash",
            engagement_dir=eng,
        )


@pytest.mark.parametrize(
    "body",
    [
        "#!/bin/bash\nprintf 'offline analysis only\\n'\n",
        "#!/bin/bash\ncurl https://outside.example.net/a\n",
        "#!/bin/bash\ncurl \"https://$TARGET/a\"\n",
    ],
)
def test_script_without_lexically_established_in_scope_request_is_not_refused(
    tmp_path, body
):
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, body)
    report = _attribution_report(["bash", "scripts/probe.sh"], tool_name="bash", eng=eng)

    # A run-time target is carried by an attributed copy of the script.
    assert report["required_header_status"] in {
        "not_applicable_no_in_scope_url",
        "injected",
    }


def test_header_reference_does_not_turn_an_offline_script_into_target_proof(tmp_path):
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(
        eng,
        '#!/bin/bash\nprintf "%s\\n" "$VIGIL_REQUIRED_HEADERS" > report.txt\n',
    )
    report = _attribution_report(["bash", "scripts/probe.sh"], tool_name="bash", eng=eng)

    assert report["required_header_status"] == "not_applicable_no_in_scope_url"


def test_python_script_is_held_to_the_same_rule(tmp_path):
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, "import requests\nrequests.get('https://app.example.com/a')\n", "probe.py")

    with pytest.raises(ScopePolicyError):
        kali.prepare_execution_command(
            ["python3", "scripts/probe.py"], tool_name="python3", engagement_dir=eng
        )


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("probe.sh", "#!/bin/sh\n# curl https://app.example.com/a\nprintf 'offline\\n'\n"),
        ("probe.sh", "#!/bin/sh\nprintf '%s\\n' 'curl https://app.example.com/a'\n"),
        ("probe.py", '# requests.get("https://app.example.com/a")\nprint("offline")\n'),
        ("probe.py", 'print(\'requests.get("https://app.example.com/a")\')\n'),
        ("probe.js", 'console.log(\'fetch("https://app.example.com/a")\');\n'),
        ("probe.rb", "puts 'Net::HTTP.get(URI(\"https://app.example.com/a\"))'\n"),
        ("probe.pl", "print 'LWP::UserAgent->new->get(\"https://app.example.com/a\")';\n"),
        ("probe.php", 'echo \'curl_init("https://app.example.com/a")\';\n'),
    ],
    ids=[
        "shell-comment",
        "shell-string",
        "python-comment",
        "python-string",
        "node-string",
        "ruby-string",
        "perl-string",
        "php-string",
    ],
)
def test_inert_script_request_text_does_not_trigger_required_header_refusal(
    tmp_path, name: str, body: str
) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, body, name)
    interpreter = {
        ".js": "node",
        ".php": "php",
        ".pl": "perl",
        ".py": "python3",
        ".rb": "ruby",
        ".sh": "bash",
    }[name[name.rfind(".") :]]
    report = _attribution_report([interpreter, f"scripts/{name}"], tool_name=interpreter, eng=eng)

    assert report["required_header_status"] == "not_applicable_no_in_scope_url"


@pytest.mark.parametrize(
    ("interpreter", "name", "body"),
    [
        ("node", "probe.js", 'fetch("https://app.example.com/a");\n'),
        ("ruby", "probe.rb", 'Net::HTTP.get(URI("https://app.example.com/a"))\n'),
        ("perl", "probe.pl", "LWP::UserAgent->new->get('https://app.example.com/a');\n"),
        ("php", "probe.php", 'curl_init("https://app.example.com/a");\n'),
    ],
)
def test_supported_script_literal_request_still_requires_header(
    tmp_path, interpreter: str, name: str, body: str
) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, body, name)

    with pytest.raises(ScopePolicyError, match="X-HackerOne"):
        kali.prepare_execution_command(
            [interpreter, f"scripts/{name}"],
            tool_name=interpreter,
            engagement_dir=eng,
        )


def test_a_program_with_no_required_headers_is_unaffected(tmp_path):
    eng = _engagement(tmp_path)
    _script(eng, "#!/bin/bash\ncurl https://app.example.com/a\n")
    report = _attribution_report(["bash", "scripts/probe.sh"], tool_name="bash", eng=eng)

    assert report["required_header_status"] == "none_required"


def test_a_c_body_still_injects_and_is_never_refused(tmp_path):
    """Must NOT regress: the ``-c`` body path rewrites the sub-commands inside
    the script text, so it never reaches the script-file check."""
    eng = _engagement(tmp_path, required=_HANDLE)
    cmd = ["bash", "-c", "curl -sS https://app.example.com/a"]
    report = _attribution_report(cmd, tool_name="curl", eng=eng)

    assert report["required_header_status"] == "injected"
    assert "X-HackerOne: acme-researcher" in cmd[2]


@pytest.mark.parametrize(
    "command",
    [
        ["node", "-e", "fetch('https://app.example.com/a')"],
        ["node", "--eval", "fetch('https://app.example.com/a')"],
        ["node", "-p", "fetch('https://app.example.com/a')"],
        ["ruby", "-e", "Net::HTTP.get(URI('https://app.example.com/a'))"],
        ["perl", "-e", "LWP::UserAgent->new->get('https://app.example.com/a')"],
        ["php", "-r", "curl_init('https://app.example.com/a');"],
    ],
    ids=["node-e", "node-eval", "node-print", "ruby-e", "perl-e", "php-r"],
)
def test_inline_interpreter_program_is_not_mistaken_for_a_script_file(
    tmp_path, command
) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    with pytest.raises(ScopePolicyError, match="the inline program"):
        _attribution_report(command, tool_name=command[0], eng=eng)


def test_long_inline_interpreter_program_never_reaches_filesystem_path_lookup(
    tmp_path,
) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    with pytest.raises(ScopePolicyError, match="the inline program"):
        _attribution_report(
            ["node", "-e", "fetch('https://app.example.com/a');" + ("x" * 10_000)],
            tool_name="node", eng=eng,
        )


@pytest.mark.parametrize(
    ("command", "script_name", "body"),
    [
        (
            ["python3", "-W", "ignore", "scripts/probe.py"],
            "probe.py",
            "import requests\nrequests.get('https://app.example.com/a')\n",
        ),
        (
            ["node", "--require", "module", "scripts/probe.js"],
            "probe.js",
            "fetch('https://app.example.com/a');\n",
        ),
    ],
    ids=["python-warning", "node-require"],
)
def test_interpreter_option_values_are_skipped_before_the_script_file(
    tmp_path, command, script_name, body
) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, body, script_name)

    with pytest.raises(ScopePolicyError, match="X-HackerOne"):
        kali.prepare_execution_command(
            command,
            tool_name=command[0],
            engagement_dir=eng,
        )


@pytest.mark.parametrize(
    "flags",
    [["-I"], ["-u"], ["-I", "-u"], ["-Iu"], ["-uW", "ignore"]],
    ids=["isolated", "unbuffered", "separate", "cluster", "cluster-with-value"],
)
def test_python_flags_before_the_script_file_still_find_the_script(
    tmp_path, flags
) -> None:
    """``python3 -I probe.py`` runs the same file as ``python3 probe.py``: a
    script that carries the header proceeds, one that does not is refused for
    the missing header rather than for an unreadable argv."""
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(
        eng,
        "import os, requests\nrequests.get('https://app.example.com/a', "
        "headers={'X-HackerOne': 'acme-researcher'})\n",
        "probe.py",
    )
    report = _attribution_report(
        ["python3", *flags, "scripts/probe.py"], tool_name="python3", eng=eng
    )
    assert report["required_header_status"] == "referenced_in_script"

    _script(eng, "import requests\nrequests.get('https://app.example.com/a')\n", "bare.py")
    with pytest.raises(ScopePolicyError, match="the script 'scripts/bare.py'"):
        _attribution_report(
            ["python3", *flags, "scripts/bare.py"], tool_name="python3", eng=eng
        )


def test_an_interpreter_argv_with_no_identifiable_script_says_so(tmp_path) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    with pytest.raises(ScopePolicyError, match="no script file Vigil can identify"):
        _attribution_report(
            ["perl", "-wq", "scripts/probe.pl"], tool_name="perl", eng=eng
        )


def test_shell_option_values_are_skipped_before_the_script_file(tmp_path) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, "curl https://app.example.com/a\n")
    command = ["bash", "-O", "extglob", "scripts/probe.sh"]

    report = _attribution_report(command, tool_name="bash", eng=eng)

    assert report["required_header_status"] == "injected"
    assert command[:3] == ["bash", "-O", "extglob"]
    assert command[3].startswith("scripts/.probe.attributed-")


def test_a_passive_tool_is_skipped_not_refused(tmp_path):
    """``gau`` reads third-party archives, never the in-scope target — injecting
    there would LEAK the researcher handle to web.archive.org."""
    eng = _engagement(tmp_path, required=_HANDLE)
    report: dict = {}

    kali.prepare_execution_command(
        ["gau", "app.example.com"], tool_name="gau", engagement_dir=eng, report=report
    )

    assert report["required_header_status"] == "skipped"


@pytest.mark.parametrize(
    ("command", "tool_name"),
    [
        (["which", "jsluice"], "which"),
        (["timeout", "30", "which", "uro"], "which"),
        (
            [
                "bash", "-lc",
                "find /engagements/acme/js -type f -print0 | xargs -0 -r jsluice urls "
                "> /engagements/acme/jsluice.jsonl 2>/dev/null || true",
            ],
            "jsluice",
        ),
        (
            [
                "bash", "-lc",
                "trufflehog filesystem /engagements/acme/js --json --no-update "
                "> /engagements/acme/trufflehog.json",
            ],
            "trufflehog",
        ),
    ],
    ids=["which", "launcher-which", "jsluice-pipeline", "trufflehog"],
)
def test_a_run_that_makes_no_target_traffic_needs_no_attribution(
    tmp_path, capsys, command, tool_name
):
    """Every executable in these argvs is declared offline in the tool roster, so
    the run sends nothing to a target: no warning, and the row says why."""
    eng = _engagement(tmp_path, required=_HANDLE)
    before = list(command)

    report = _attribution_report(command, tool_name=tool_name, eng=eng)

    assert report["required_header_status"] == "not_applicable_offline"
    assert command == before
    assert "could not be injected" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "command",
    [
        ["bash", "-c", "jsluice urls app.js; python3 scripts/fetch.py"],
        ["bash", "-c", "find . -name '*.js' -exec wafw00f https://app.example.com {} ;"],
        ["bash", "-c", "which jsluice && $TOOL https://app.example.com"],
    ],
    ids=["offline-then-interpreter", "find-exec", "dynamic-head"],
)
def test_an_offline_tool_beside_a_traffic_capable_command_is_not_exempt(tmp_path, command):
    eng = _engagement(tmp_path, required=_HANDLE)
    with pytest.raises(ScopePolicyError, match="X-HackerOne"):
        _attribution_report(command, tool_name="jsluice", eng=eng)


# --------------------------------------------------------------------------- #
# I-12 — a script's destinations are invisible to the audit, so its row says so.
# --------------------------------------------------------------------------- #


def _recorded_notes(cmd: list[str], *, recognized: bool, eng) -> dict:
    from assess.lib.kali_audit import _post_pre_exec_row

    posted: list[dict] = []

    class _Client:
        def post(self, endpoint, payload):
            posted.append(payload)
            return {"id": 1}

    _post_pre_exec_row(
        _Client(), cmd=cmd, technique="RECON", intent="probe", probe_kind="fingerprint",
        phase="recon", destructive=False, agent_name="sa-acme-1", engagement_dir=eng,
        container_name="vigil", timeout=60, force=False,
        started_at_iso="2026-11-14T00:00:00Z", stdout_path="", stderr_path="",
        working_dir="", scope_version="", auth_context="anonymous",
        tool_name=cmd[0], run_uuid="0" * 32,
        execution_policy={"target_facing": recognized, "required_header_status": "none_required"},
    )
    return json.loads(posted[0]["notes"])


@pytest.mark.parametrize(
    ("cmd", "recognized", "expected"),
    [
        (["python3", "scripts/login.py", "t1_guest"], False, "unknown"),
        (["python3", "-c", "import urllib.request"], False, "unknown"),
        (["bash", "scripts/probe.sh"], False, "unknown"),
        (["bash", "-c", "cd scripts && python3 login.py"], False, "unknown"),
        (["env", "MODE=fast", "node", "scripts/probe.js"], False, "unknown"),
        (["curl", "-s", "https://app.example.com/"], True, True),
        (["which", "jsluice"], False, False),
        (["bash", "-c", "grep -c token scans/a.txt | sort"], False, False),
        (["gau", "app.example.com"], False, False),
        (["./probe.sh", "app.example.com"], False, "unknown"),
        (["/engagements/acme/tools/run.py"], False, "unknown"),
        (["bash", "-c", "cd tools && ./probe.sh"], False, "unknown"),
        (["go", "run", "tools/probe.go"], False, "unknown"),
        (["java", "-jar", "tools/probe.jar"], False, "unknown"),
        (["pwsh", "-File", "tools/probe.ps1"], False, "unknown"),
        (["deno", "run", "tools/probe.ts"], False, "unknown"),
        (["bun", "tools/probe.js"], False, "unknown"),
        (["acme-scanner", "app.example.com"], False, "unknown"),
        (["find", "scans", "-exec", "acme-scanner", "{}", ";"], False, "unknown"),
        (["find", "scans", "-name", "*.json"], False, False),
    ],
    ids=[
        "python-script", "python-inline", "bash-script", "bash-c-python", "env-node",
        "curl", "which", "text-pipeline", "archive-tool", "relative-script",
        "absolute-script", "bash-c-relative-script", "go-run", "java-jar", "pwsh",
        "deno", "bun", "unrecognized-tool", "find-exec-child", "find-offline",
    ],
)
def test_the_audit_row_records_unknown_target_traffic_for_scripts(
    tmp_path, cmd, recognized, expected
):
    notes = _recorded_notes(cmd, recognized=recognized, eng=tmp_path)

    assert notes["target_facing"] == expected
    assert notes["required_header_status"] == "none_required"


def test_required_headers_are_exported_for_the_script_to_read(tmp_path):
    pairs = kali.required_header_env_pairs(_HANDLE)
    assert ("VIGIL_REQUIRED_HEADERS", "X-HackerOne: acme-researcher") in pairs
    assert ("VIGIL_REQUIRED_HEADER_X_HACKERONE", "acme-researcher") in pairs


# --------------------------------------------------------------------------- #
# I-156 — two identities, one script, one audited window.
# --------------------------------------------------------------------------- #


def _identity(name, cookies):
    return {
        "mode": "proxy_capture",
        "state": "available",
        "host_cookies": [{"host": "app.example.com", "cookies": cookies}],
    }


def _stub_identities(monkeypatch, table):
    monkeypatch.setattr(
        kali,
        "resolve_identity",
        lambda _eng, requested, **_kw: (requested, table.get(requested, {})),
    )


def test_two_identities_export_two_distinct_variable_sets(monkeypatch, tmp_path):
    _stub_identities(
        monkeypatch,
        {
            "org2_admin": _identity("org2_admin", {"sid": "ADMIN"}),
            "member_lowpriv": _identity("member_lowpriv", {"sid": "MEMBER"}),
        },
    )

    pairs, names = kali.resolve_identity_env(
        ["ADMIN=org2_admin", "MEMBER=member_lowpriv"],
        engagement_dir=tmp_path,
        tool_name="bash",
        cmd=["bash", "scripts/probe.sh"],
    )

    exported = dict(pairs)
    assert exported["VIGIL_COOKIE_ADMIN"] == "sid=ADMIN"
    assert exported["VIGIL_COOKIE_MEMBER"] == "sid=MEMBER"
    assert exported["VIGIL_IDENTITY_ADMIN"] == "org2_admin"
    assert exported["VIGIL_HEADERS_MEMBER"] == "Cookie: sid=MEMBER"
    assert names == ["org2_admin", "member_lowpriv"]


def test_exported_values_reach_the_container_as_env_arguments(monkeypatch, tmp_path):
    _stub_identities(monkeypatch, {"admin": _identity("admin", {"sid": "A"})})
    pairs, _names = kali.resolve_identity_env(
        ["ADMIN=admin"],
        engagement_dir=tmp_path,
        tool_name="bash",
        cmd=["bash", "scripts/probe.sh"],
    )

    argv = _build_docker_exec(
        ["bash", "scripts/probe.sh"],
        container_name="vigil",
        run_uuid="r1",
        engagement_key="eng",
        env_pairs=pairs,
    )

    assert "--env" in argv
    assert "VIGIL_COOKIE_ADMIN=sid=A" in argv
    # The shared engagement mirror is untouched.
    assert "ENGAGEMENT_KEY=eng" in argv


def test_auth_context_records_every_identity_sorted_and_deduped():
    assert kali.merge_auth_context("anonymous", "member", "admin") == "admin,member"
    assert kali.merge_auth_context("admin", "admin") == "admin"
    assert kali.merge_auth_context("anonymous") == "anonymous"


def test_an_over_long_auth_context_is_refused_not_silently_mangled():
    with pytest.raises(ScopePolicyError) as excinfo:
        kali.merge_auth_context(*[f"identity_number_{n:03d}" for n in range(20)])
    assert "128-char limit" in str(excinfo.value)


@pytest.mark.parametrize(
    "entry", ["ADMIN", "=org2_admin", "ADMIN=", "9BAD=org2_admin", "A-B=org2_admin"]
)
def test_malformed_identity_env_entries_are_refused(monkeypatch, tmp_path, entry):
    _stub_identities(monkeypatch, {"org2_admin": _identity("a", {"sid": "A"})})
    with pytest.raises(ScopePolicyError):
        kali.resolve_identity_env(
            [entry], engagement_dir=tmp_path, tool_name="bash", cmd=["bash", "scripts/probe.sh"]
        )


def test_a_repeated_variable_name_is_refused(monkeypatch, tmp_path):
    """Silently overwriting would leave the script probing ONE identity while the
    audit row claims two."""
    _stub_identities(
        monkeypatch,
        {"a": _identity("a", {"sid": "A"}), "b": _identity("b", {"sid": "B"})},
    )
    with pytest.raises(ScopePolicyError) as excinfo:
        kali.resolve_identity_env(
            ["X=a", "X=b"], engagement_dir=tmp_path, tool_name="bash", cmd=["bash", "scripts/probe.sh"]
        )
    assert "given twice" in str(excinfo.value)


def test_a_missing_identity_in_any_position_refuses(monkeypatch, tmp_path):
    _stub_identities(monkeypatch, {"admin": _identity("admin", {"sid": "A"})})
    with pytest.raises(ScopePolicyError) as excinfo:
        kali.resolve_identity_env(
            ["ADMIN=admin", "MEMBER=ghost"],
            engagement_dir=tmp_path,
            tool_name="bash",
            cmd=["bash", "scripts/probe.sh"],
        )
    assert "'ghost' was not found" in str(excinfo.value)


def test_a_dead_identity_refuses_before_execution(monkeypatch, tmp_path):
    dead = _identity("dead", {"sid": "D"})
    dead["state"] = "revoked"
    _stub_identities(monkeypatch, {"dead": dead})
    with pytest.raises(ScopePolicyError):
        kali.resolve_identity_env(
            ["A=dead"], engagement_dir=tmp_path, tool_name="bash", cmd=["bash", "scripts/probe.sh"]
        )


def test_an_identity_with_nothing_to_export_refuses_rather_than_running_anonymously(
    monkeypatch, tmp_path
):
    empty = {"mode": "proxy_capture", "state": "available", "cookies": {}}
    _stub_identities(monkeypatch, {"hollow": empty})
    with pytest.raises(ScopePolicyError) as excinfo:
        kali.resolve_identity_env(
            ["A=hollow"], engagement_dir=tmp_path, tool_name="bash", cmd=["bash", "scripts/probe.sh"]
        )
    assert "would be empty" in str(excinfo.value)


def test_a_multi_bucket_identity_with_no_argv_host_is_refused_not_bled(
    monkeypatch, tmp_path
):
    """Must NOT regress the cross-host bleed rule: with several captured hosts
    and no URL in the argv there is no defensible bucket, so we refuse rather
    than route one host's session at another."""
    multi = {
        "mode": "proxy_capture",
        "state": "available",
        "cookies": {"sid": "PORTAL", "apikey": "K"},
        "host_cookies": [
            {"host": "portal.example.com", "cookies": {"sid": "PORTAL"}},
            {"host": "api.example.com", "cookies": {"apikey": "K"}},
        ],
    }
    _stub_identities(monkeypatch, {"multi": multi})
    with pytest.raises(ScopePolicyError):
        kali.resolve_identity_env(
            ["A=multi"], engagement_dir=tmp_path, tool_name="bash", cmd=["bash", "scripts/probe.sh"]
        )


def test_a_c_body_url_scopes_the_exported_cookie_to_that_host(monkeypatch, tmp_path):
    multi = {
        "mode": "proxy_capture",
        "state": "available",
        "host_cookies": [
            {"host": "portal.example.com", "cookies": {"sid": "PORTAL"}},
            {"host": "api.example.com", "cookies": {"apikey": "K"}},
        ],
    }
    _stub_identities(monkeypatch, {"multi": multi})

    pairs, _names = kali.resolve_identity_env(
        ["A=multi"],
        engagement_dir=tmp_path,
        tool_name="curl",
        cmd=["bash", "-c", "curl -s 'https://api.example.com/v1/x'"],
    )

    assert dict(pairs)["VIGIL_COOKIE_A"] == "apikey=K"


@pytest.mark.parametrize(
    "body",
    [
        "import websocket\nws = websocket.create_connection('wss://app.example.com/ws')\n",
        "import websocket\napp = websocket.WebSocketApp('wss://app.example.com/ws')\n",
        "from websocket import create_connection\ncreate_connection('ws://app.example.com/ws')\n",
        "import asyncio, websockets\n"
        "async def main():\n"
        "    async with websockets.connect('wss://app.example.com/ws') as ws:\n"
        "        await ws.send('hi')\n",
        "from websockets.sync.client import connect\nconnect('wss://app.example.com/ws')\n",
        "import aiohttp\n"
        "async def main():\n"
        "    async with aiohttp.ClientSession() as session:\n"
        "        async with session.ws_connect('wss://app.example.com/ws') as ws:\n"
        "            await ws.send_str('hi')\n",
    ],
    ids=[
        "websocket-client-create-connection",
        "websocket-client-app",
        "websocket-client-from-import",
        "websockets-connect",
        "websockets-sync-connect",
        "aiohttp-ws-connect",
    ],
)
def test_websocket_handshake_to_a_declared_target_requires_the_header(
    tmp_path, body: str
) -> None:
    """The WebSocket handshake is an HTTP request to the target host."""
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, body, "probe.py")

    with pytest.raises(ScopePolicyError, match="X-HackerOne"):
        kali.prepare_execution_command(
            ["python3", "scripts/probe.py"], tool_name="python3", engagement_dir=eng
        )


@pytest.mark.parametrize(
    ("body", "status"),
    [
        (
            "import websocket\nwebsocket.create_connection('wss://outside.example.net/ws')\n",
            "not_applicable_no_in_scope_url",
        ),
        (
            "import os, websocket\nwebsocket.create_connection("
            "'wss://app.example.com/ws', header=[os.environ['VIGIL_REQUIRED_HEADERS']])\n",
            "referenced_in_script",
        ),
        (
            "import socket\nsocket.create_connection(('app.example.com', 443))\n",
            "not_applicable_no_in_scope_url",
        ),
    ],
    ids=["out-of-scope", "carries-header", "plain-socket"],
)
def test_websocket_handshake_classification(tmp_path, body: str, status: str) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, body, "probe.py")
    report = _attribution_report(["python3", "scripts/probe.py"], tool_name="python3", eng=eng)

    assert report["required_header_status"] == status


def test_websocket_handshake_to_a_run_time_url_is_refused_as_dynamic(tmp_path) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, "import websocket, sys\nwebsocket.create_connection(sys.argv[1])\n", "probe.py")

    with pytest.raises(ScopePolicyError, match="builds its request targets at run time"):
        kali.prepare_execution_command(
            ["python3", "scripts/probe.py"], tool_name="python3", engagement_dir=eng
        )


# --------------------------------------------------------------------------- #
# A cookie-only reference drops the identity's other captured headers.
# --------------------------------------------------------------------------- #


def _identity_with_csrf():
    return {
        **_identity("csrf_user", {"sid": "S"}),
        "headers": {"X-CSRF-Token": "T"},
    }


@pytest.mark.parametrize(
    "cmd",
    [
        ["bash", "-c", "curl -s -b \"$VIGIL_COOKIE_A\" https://app.example.com/x"],
        ["python3", "-c", "import os; os.environ['VIGIL_COOKIE_A']"],
    ],
)
def test_cookie_only_reference_warns_and_names_the_headers_form(
    monkeypatch, tmp_path, capsys, cmd
):
    _stub_identities(monkeypatch, {"csrf_user": _identity_with_csrf()})

    kali.resolve_identity_env(
        ["A=csrf_user"], engagement_dir=tmp_path, tool_name="curl", cmd=cmd
    )

    err = capsys.readouterr().err
    assert "X-CSRF-Token" in err
    assert "VIGIL_HEADERS_A" in err


def test_cookie_only_reference_in_a_script_file_warns(monkeypatch, tmp_path, capsys):
    _stub_identities(monkeypatch, {"csrf_user": _identity_with_csrf()})
    script = tmp_path / "scripts" / "probe.sh"
    script.parent.mkdir()
    script.write_text('curl -s -H "Cookie: $VIGIL_COOKIE_A" https://app.example.com/x\n')

    kali.resolve_identity_env(
        ["A=csrf_user"],
        engagement_dir=tmp_path,
        tool_name="bash",
        cmd=["bash", "scripts/probe.sh"],
    )

    assert "VIGIL_HEADERS_A" in capsys.readouterr().err


@pytest.mark.parametrize(
    "cmd, table",
    [
        # The headers carrier is referenced: nothing is dropped.
        (
            ["bash", "-c", "curl -H @<(printf '%s\\n' \"$VIGIL_HEADERS_A\") -b \"$VIGIL_COOKIE_A\" x"],
            {"csrf_user": _identity_with_csrf()},
        ),
        # The identity holds only a cookie, so the cookie projection is complete.
        (
            ["bash", "-c", "curl -b \"$VIGIL_COOKIE_A\" https://app.example.com/x"],
            {"csrf_user": _identity("csrf_user", {"sid": "S"})},
        ),
        # A different lane's name is not this lane's reference.
        (
            ["bash", "-c", "curl -b \"$VIGIL_COOKIE_AB\" https://app.example.com/x"],
            {"csrf_user": _identity_with_csrf()},
        ),
    ],
)
def test_no_projection_warning_when_nothing_is_dropped(
    monkeypatch, tmp_path, capsys, cmd, table
):
    _stub_identities(monkeypatch, table)

    kali.resolve_identity_env(
        ["A=csrf_user"], engagement_dir=tmp_path, tool_name="curl", cmd=cmd
    )

    assert "VIGIL_HEADERS_A" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [
        ["python3.13", "/engagements/other/scripts/probe.py"],
        ["perl", "-w", "/engagements/other/scripts/probe.pl"],
        ["ruby", "-w", "/engagements/other/scripts/probe.rb"],
        ["node", "--no-warnings", "/engagements/other/scripts/probe.js"],
    ],
)
def test_a_flagged_or_versioned_interpreter_keeps_the_cross_engagement_check(
    tmp_path, argv
):
    eng = _engagement(tmp_path, required=_HANDLE)
    with pytest.raises(ScopePolicyError, match="other"):
        kali.prepare_execution_command(argv, tool_name=argv[0], engagement_dir=eng)


@pytest.mark.parametrize(
    ("argv", "suffix", "carrying", "bare"),
    [
        (
            ["python3.13", "-I"], "py",
            "import requests\nrequests.get('https://app.example.com/a', "
            "headers={'X-HackerOne': 'acme-researcher'})\n",
            "import requests\nrequests.get('https://app.example.com/a')\n",
        ),
        (
            ["perl", "-wT", "-Mstrict"], "pl",
            "use LWP::UserAgent;\nLWP::UserAgent->new->get('https://app.example.com/a', "
            "'X-HackerOne' => 'acme-researcher');\n",
            "use LWP::UserAgent;\nLWP::UserAgent->new->get('https://app.example.com/a');\n",
        ),
        (
            ["ruby", "-w", "-rnet/http"], "rb",
            "Net::HTTP.get(URI('https://app.example.com/a'), "
            "{'X-HackerOne' => 'acme-researcher'})\n",
            "Net::HTTP.get(URI('https://app.example.com/a'))\n",
        ),
        (
            ["node", "--no-warnings", "--unhandled-rejections", "strict"], "js",
            "fetch('https://app.example.com/a', "
            "{headers: {'X-HackerOne': 'acme-researcher'}});\n",
            "fetch('https://app.example.com/a');\n",
        ),
    ],
    ids=["python3.13", "perl", "ruby", "node"],
)
def test_interpreter_flags_before_the_script_file_still_find_the_script(
    tmp_path, argv, suffix, carrying, bare
) -> None:
    eng = _engagement(tmp_path, required=_HANDLE)
    _script(eng, carrying, f"probe.{suffix}")
    report = _attribution_report(
        [*argv, f"scripts/probe.{suffix}"], tool_name=argv[0], eng=eng
    )
    assert report["required_header_status"] == "referenced_in_script"

    _script(eng, bare, f"bare.{suffix}")
    with pytest.raises(ScopePolicyError, match=f"the script 'scripts/bare.{suffix}'"):
        _attribution_report([*argv, f"scripts/bare.{suffix}"], tool_name=argv[0], eng=eng)
