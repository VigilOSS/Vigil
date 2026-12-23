"""What `kali exec` records and injects matches what goes on the wire.

* ``--identity`` keeps a cookie the command already sets (``-b``/``--cookie``)
  and says how many requests it rewrote, so a step meant as an anonymous or
  other-identity control is not silently re-authenticated.
* curl keeps literal ``.``/``..`` path segments (``--path-as-is``), so a
  traversal request leaves the machine as written.
* httpx/nuclei list files name their seed hosts on the audit row, like katana
  and wafw00f; a list too long for the column records the hosts that fit and
  says how many it left out.
* ``required_header_status`` comes from one vocabulary that the kali exec
  contract documents.
"""
from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest
from assess.lib import kali, kali_audit, kali_output
from assess.lib.contracts import get_contract
from assess.lib.kali_audit import MAX_COMMAND_RUN_TARGET_HOST_LEN, _post_pre_exec_row


# --------------------------------------------------------------------------- #
# --identity respects an author-set cookie
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "cookie_args",
    [["-b", "author=1"], ["--cookie", "author=1"], ["-bauthor=1"], ["--cookie=author=1"]],
)
def test_identity_cookie_is_not_added_to_curl_that_sets_its_own(cookie_args) -> None:
    cmd = ["curl", *cookie_args, "https://app.example.com/account"]
    before = list(cmd)

    status = kali_output._apply_identity_headers(cmd, "curl", {"Cookie": "sid=identity"})

    assert status == "already_present"
    assert cmd == before


@pytest.mark.parametrize(
    "cookie_args",
    [["-b", ""], ["--cookie", ""], ["--cookie="], ["-b", "jar.txt", "-c", "jar.txt"],
     ["--cookie=jar.txt", "--cookie-jar", "jar.txt"]],
    ids=["empty-b", "empty-cookie", "empty-cookie-eq", "jar-round-trip", "jar-round-trip-long"],
)
def test_identity_cookie_rides_a_curl_whose_cookie_engine_sends_nothing_authored(
    cookie_args,
) -> None:
    """``-b ''`` only enables curl's cookie engine, and ``-b F -c F`` replays what
    the server set: neither is a cookie the author chose, so the identity's rides."""
    cmd = ["curl", *cookie_args, "https://app.example.com/account"]

    status = kali_output._apply_identity_headers(cmd, "curl", {"Cookie": "sid=identity"})

    assert status == "injected"
    assert "Cookie: sid=identity" in cmd


def test_a_cookie_file_the_command_does_not_also_write_stays_the_authors() -> None:
    cmd = ["curl", "-b", "exported.txt", "-c", "other.txt", "https://app.example.com/a"]

    assert kali_output._apply_identity_headers(cmd, "curl", {"Cookie": "sid=identity"}) == "already_present"


def test_identity_adds_only_what_the_command_does_not_set() -> None:
    cmd = ["curl", "-b", "author=1", "https://app.example.com/account"]

    status = kali_output._apply_identity_headers(
        cmd, "curl", {"Cookie": "sid=identity", "Authorization": "Bearer tok"}
    )

    assert status == "injected"
    assert "Authorization: Bearer tok" in cmd
    assert "Cookie: sid=identity" not in cmd


def test_cookie_flag_recognition_is_per_tool() -> None:
    # sqlmap's -b is --banner, not a cookie: the identity cookie still rides.
    cmd = ["sqlmap", "-u", "https://app.example.com/item?id=1", "-b"]
    assert kali_output._apply_identity_headers(cmd, "sqlmap", {"Cookie": "sid=identity"}) == "injected"
    assert "Cookie: sid=identity" in cmd


def test_identity_skips_the_shell_step_that_sets_its_own_cookie() -> None:
    script = (
        "curl -b author=1 https://app.example.com/a; "
        "curl https://app.example.com/b"
    )
    cmd = ["bash", "-lc", script]
    counts: dict = {}

    status = kali_output._apply_identity_headers(
        cmd, "curl", {"Cookie": "sid=identity"}, counts=counts
    )

    assert status == "injected"
    first, second = (shlex.split(part) for part in cmd[2].split(";"))
    assert "Cookie: sid=identity" not in first
    assert "Cookie: sid=identity" in second
    assert counts == {"requests": 2, "rewritten": 1, "author_cookie_kept": 1}


def _identity(monkeypatch, material: dict) -> None:
    monkeypatch.setattr(kali, "resolve_identity", lambda _eng, requested: (requested, material))


def test_identity_reports_how_many_requests_it_rewrote(monkeypatch, tmp_path, capsys) -> None:
    _identity(monkeypatch, {"identity_name": "member", "state": "available",
                            "headers": {"Cookie": "sid=identity"}})
    cmd = [
        "bash", "-c",
        "curl https://app.example.com/a; curl https://app.example.com/b; "
        "curl -H 'Cookie:' https://app.example.com/c",
    ]
    report: dict = {}

    auth_context = kali.prepare_execution_command(
        cmd, tool_name="curl", engagement_dir=tmp_path, identity="member", report=report
    )

    assert auth_context == "member"
    assert report["identity_injected_requests"] == 2
    err = capsys.readouterr().err
    assert "2 of 3 requests" in err
    assert "-H 'Cookie:'" in err
    assert "--identity-env" in err


def test_identity_refusal_names_the_author_set_cookie(monkeypatch, tmp_path) -> None:
    _identity(monkeypatch, {"identity_name": "member", "state": "available",
                            "headers": {"Cookie": "sid=identity"}})

    with pytest.raises(kali.scope_lib.ScopePolicyError) as excinfo:
        kali.prepare_execution_command(
            ["curl", "-b", "author=1", "https://app.example.com/account"],
            tool_name="curl", engagement_dir=tmp_path, identity="member",
        )

    message = str(excinfo.value)
    assert "already sets" in message
    assert "Cookie" in message


# --------------------------------------------------------------------------- #
# curl keeps literal dot segments
# --------------------------------------------------------------------------- #


def test_curl_with_literal_dot_segments_runs_path_as_is(tmp_path, capsys) -> None:
    cmd = ["curl", "-sS", "https://app.example.com/static/../admin/./panel"]

    kali.prepare_execution_command(cmd, tool_name="curl", engagement_dir=tmp_path)

    assert "--path-as-is" in cmd
    assert "--path-as-is" in capsys.readouterr().err


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.com/static/%2e%2e/admin",
        "https://app.example.com/a..b/c",
        "https://app.example.com/search?next=../admin",
    ],
)
def test_curl_without_literal_dot_segments_is_left_alone(tmp_path, url) -> None:
    cmd = ["curl", "-sS", url]

    kali.prepare_execution_command(cmd, tool_name="curl", engagement_dir=tmp_path)

    assert "--path-as-is" not in cmd


@pytest.mark.parametrize(
    "args",
    [
        ["a.example.com/static/../../etc/passwd"],
        ["-sS", "app.example.com:8080/a/./b"],
        ["--url", "app.example.com/a/../b"],
        ["-sSo", "out.txt", "app.example.com/a/../b"],
    ],
    ids=["bare", "port", "url-flag", "clustered-output"],
)
def test_scheme_less_curl_url_with_dot_segments_runs_path_as_is(tmp_path, args) -> None:
    cmd = ["curl", *args]

    kali.prepare_execution_command(cmd, tool_name="curl", engagement_dir=tmp_path)

    assert "--path-as-is" in cmd


@pytest.mark.parametrize(
    "args",
    [
        ["-o", "out.example/../loot.html", "https://app.example.com/a"],
        ["-T", "reports.example/../upload.bin", "https://app.example.com/a"],
        ["-d", "@data.example/../body.json", "https://app.example.com/a"],
        ["-sSD", "hdrs.example/../h.txt", "https://app.example.com/a"],
        ["-e", "ref.example.com/../x", "https://app.example.com/a"],
        ["app.example.com/static/..%2fadmin"],
    ],
    ids=["output-file", "upload-file", "data-file", "clustered-dump-header", "referer", "encoded"],
)
def test_option_values_and_local_paths_do_not_trigger_path_as_is(tmp_path, args) -> None:
    cmd = ["curl", *args]

    kali.prepare_execution_command(cmd, tool_name="curl", engagement_dir=tmp_path)

    assert "--path-as-is" not in cmd


def test_shell_wrapped_curl_with_dot_segments_runs_path_as_is(tmp_path) -> None:
    cmd = [
        "bash", "-lc",
        "curl -s https://app.example.com/ok; curl -s 'https://app.example.com/a/../../etc/passwd' | head",
    ]

    kali.prepare_execution_command(cmd, tool_name="curl", engagement_dir=tmp_path)

    first, second = cmd[2].split(";", 1)
    assert "--path-as-is" not in first
    assert "--path-as-is" in second


def test_path_as_is_is_not_added_twice(tmp_path) -> None:
    cmd = ["curl", "--path-as-is", "https://app.example.com/a/../b"]

    kali.prepare_execution_command(cmd, tool_name="curl", engagement_dir=tmp_path)

    assert cmd.count("--path-as-is") == 1


# --------------------------------------------------------------------------- #
# httpx / nuclei list files name their seed hosts
# --------------------------------------------------------------------------- #


def _list_file(engagement: Path, lines: list[str]) -> str:
    relative = "scans/live_urls.txt"
    path = engagement / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return f"/engagements/{engagement.name}/{relative}"


@pytest.mark.parametrize(
    ("tool", "flag"),
    [("httpx", "-l"), ("httpx", "-list"), ("nuclei", "-l"), ("nuclei", "-list")],
)
def test_list_mode_names_each_seed_host(tmp_path, tool, flag) -> None:
    engagement = tmp_path / "acme-eng"
    engagement.mkdir()
    listed = _list_file(engagement, ["https://b.example.com/", "a.example.com", "https://b.example.com/x"])

    host = kali_audit._extract_target_host(tool, [tool, flag, listed], engagement_dir=engagement)

    assert host == "a.example.com,b.example.com"


def _pre_exec(cmd: list[str], tool: str, engagement: Path) -> dict:
    posted: list[dict] = []

    class _Client:
        def post(self, endpoint, payload):
            posted.append(payload)
            return {"id": 1}

    _post_pre_exec_row(
        _Client(), cmd=cmd, technique="RECON", intent="seed sweep", probe_kind="fingerprint",
        phase="recon", destructive=False, agent_name="recon", engagement_dir=engagement,
        container_name="vigil", timeout=60, force=False, started_at_iso="2026-07-01T00:00:00Z",
        stdout_path="o", stderr_path="e", working_dir="/engagements/x", scope_version="",
        auth_context="anonymous", tool_name=tool, run_uuid="u1",
        execution_policy={"target_facing": True},
    )
    return posted[0]


def test_long_seed_list_records_the_hosts_that_fit_and_says_what_it_left_out(tmp_path) -> None:
    engagement = tmp_path / "acme-eng"
    engagement.mkdir()
    hosts = [f"host-{n:03d}.example.com" for n in range(60)]
    listed = _list_file(engagement, [f"https://{h}/" for h in hosts])

    payload = _pre_exec(["httpx", "-l", listed, "-json"], "httpx", engagement)

    recorded = payload["target_host"].split(",")
    assert len(payload["target_host"]) <= MAX_COMMAND_RUN_TARGET_HOST_LEN
    assert recorded == sorted(hosts)[: len(recorded)]
    notes = json.loads(payload["notes"])
    assert notes["target_host_truncated"] == {
        "list_file": listed,
        "hosts_total": 60,
        "hosts_recorded": len(recorded),
    }


def test_seed_list_that_fits_records_no_truncation(tmp_path) -> None:
    engagement = tmp_path / "acme-eng"
    engagement.mkdir()
    listed = _list_file(engagement, ["https://a.example.com/"])

    payload = _pre_exec(["nuclei", "-l", listed], "nuclei", engagement)

    assert payload["target_host"] == "a.example.com"
    assert "target_host_truncated" not in json.loads(payload["notes"])


# --------------------------------------------------------------------------- #
# required_header_status vocabulary
# --------------------------------------------------------------------------- #


def test_every_header_already_on_the_argv_reads_already_present() -> None:
    cmd = ["curl", "-H", "X-Researcher: acme", "https://app.example.com/"]

    assert kali_output._apply_required_headers(cmd, "curl", {"X-Researcher": "acme"}) == "already_present"
    shell = ["sh", "-c", "curl -H 'X-Researcher: acme' https://app.example.com/"]
    assert kali_output._apply_required_headers(shell, "curl", {"X-Researcher": "acme"}) == "already_present"
    whatweb = ["whatweb", "--header", "X-Researcher: acme", "https://app.example.com/"]
    assert kali_output._apply_required_headers(whatweb, "whatweb", {"X-Researcher": "acme"}) == "already_present"


def test_prepared_statuses_belong_to_the_documented_vocabulary(tmp_path) -> None:
    (tmp_path / "scope.json").write_text(
        json.dumps({"hosts": ["app.example.com"], "required_headers": {"X-Researcher": "acme"}})
    )
    shapes = [
        ["curl", "https://app.example.com/"],
        ["curl", "-H", "X-Researcher: acme", "https://app.example.com/"],
        ["gau", "app.example.com"],
        ["which", "curl"],
    ]
    for cmd in shapes:
        report: dict = {}
        kali.prepare_execution_command(cmd, tool_name=cmd[0], engagement_dir=tmp_path, report=report)
        assert report["required_header_status"] in kali_output.REQUIRED_HEADER_STATUSES, cmd


def test_kali_exec_contract_documents_every_header_status() -> None:
    contract = get_contract("kali exec")
    assert contract is not None
    text = "\n".join(contract.notes)
    for status in kali_output.REQUIRED_HEADER_STATUSES:
        assert f"`{status}`" in text, status


def test_shell_body_is_classified_by_every_command_it_runs() -> None:
    # The derived tool name is the body's first command; a passive first command
    # must not wave through a later one that sends requests.
    mixed = ["bash", "-lc", "subfinder -d acme.example; python3 probe.py"]
    assert kali_output._apply_required_headers(mixed, "subfinder", {"X-Researcher": "acme"}) == "warned"
    passive = ["bash", "-lc", "subfinder -d acme.example | dnsx -silent"]
    assert kali_output._apply_required_headers(passive, "dnsx", {"X-Researcher": "acme"}) == "skipped"
