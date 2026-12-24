"""CLI behaviour a blue (incident-response) operator relies on.

Each test drives the real command path with a stub backend and pins an
executable outcome: what reaches stdout/stderr, what is written, and what the
execution gate admits or refuses.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_client import StubClient

from assess.commands import agent, artifact, host_exec, log_entry
from assess.lib import scope as scope_lib
from assess.lib.client import AssessError

REPO_ROOT = Path(__file__).resolve().parents[4]
AGENT_ROOT = REPO_ROOT / "agent"


# ── agent start: launch envelope, warnings, prompt context ─────────────────


def _agent_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    agent.register(parser.add_subparsers())
    return parser


class _DispatchClient(StubClient):
    def __init__(self) -> None:
        self.recorded: list[dict] = []

    def list_dispatches(self, **_filters) -> list[dict]:
        return []

    def record_dispatch(self, payload: dict) -> dict:
        self.recorded.append(payload)
        packet = dict(payload.get("prompt_packet") or {})
        packet["sha256"] = hashlib.sha256(packet["rendered_prompt"].encode()).hexdigest()
        return {"id": 7558, **payload, "status": "in-progress", "prompt_packet": packet,
                "launch_required": True}


def _context_file(tmp_path: Path, **extra) -> Path:
    path = tmp_path / "prompt-context.json"
    path.write_text(json.dumps({"authorized_phase": "investigate", **extra}), encoding="utf-8")
    return path


def _start(monkeypatch, tmp_path: Path, argv: list[str]) -> _DispatchClient:
    engagement = tmp_path / "engagements" / "2026-01-05-acme-ir"
    engagement.mkdir(parents=True, exist_ok=True)
    client = _DispatchClient()
    cfg = SimpleNamespace(engagement_dir=str(engagement), agent_root=str(AGENT_ROOT))
    monkeypatch.setattr(agent.dispatch, "_client_for", lambda _args: (client, cfg))
    monkeypatch.setattr(agent, "_attach_dispatch_provenance", lambda *_args: [])
    monkeypatch.setattr(agent, "_warn_missing_native_wrapper", lambda *_args: None)
    args = _agent_parser().parse_args(["agent", "start", *argv])
    args.func(args)
    return client


_OSINT_START = [
    "--agent-id", "acme-osint-a", "--role", "osint-analyst",
    "--dispatch-mode", "item-iterating", "--no-target-traffic",
]


def test_launch_message_names_the_role_prompt_by_absolute_path(monkeypatch, capsys, tmp_path) -> None:
    """A specialist's cwd is the engagement dir, where `agent/agents/` does not exist."""
    _start(monkeypatch, tmp_path, [*_OSINT_START, "--model", "m", "--reasoning", "high",
                                   "--prompt-context-json", str(_context_file(tmp_path))])

    receipt = json.loads(capsys.readouterr().out.splitlines()[0])
    role_prompt = AGENT_ROOT.resolve() / "agents" / "osint-analyst.md"
    assert str(role_prompt) in receipt["launch_message"]
    packet = Path(receipt["packet_path"]).read_text(encoding="utf-8")
    assert str(role_prompt) in packet


@pytest.mark.parametrize("dry_run", [True, False])
def test_start_warnings_go_to_stderr_and_the_receipt_is_stdout_line_one(
    monkeypatch, capsys, tmp_path, dry_run
) -> None:
    """`agent start ... | head -1` must yield the receipt, and a dry run must
    surface the same advisories a real registration would, before any write."""
    client = _start(monkeypatch, tmp_path, [
        *_OSINT_START, "--prompt-context-json", str(_context_file(tmp_path)),
        *(["--dry-run"] if dry_run else []),
    ])

    captured = capsys.readouterr()
    first = json.loads(captured.out.splitlines()[0])
    assert first["dry_run" if dry_run else "dispatch_id"] == (True if dry_run else 7558)
    assert "WARN" not in captured.out
    assert first["not_recorded"] == ["requested_model", "requested_reasoning"]
    assert "dispatch_mode 'item-iterating' is not one osint-analyst declares" in captured.err
    assert bool(client.recorded) is not dry_run


@pytest.mark.parametrize(
    ("key", "guidance"),
    [
        ("customer", "scope.json"),
        ("platforms", "scope.json"),
        ("outcome_objective", "--task"),
        ("skills", "--skills"),
    ],
)
def test_prompt_context_names_the_owner_of_a_packet_field(monkeypatch, capsys, tmp_path, key, guidance) -> None:
    with pytest.raises(SystemExit):
        _start(monkeypatch, tmp_path, [
            *_OSINT_START, "--dry-run",
            "--prompt-context-json", str(_context_file(tmp_path, **{key: "x"})),
        ])

    err = capsys.readouterr().err
    assert f"unknown prompt context keys: {key} (" in err
    assert guidance in err


# ── vigil assess log: receipt ──────────────────────────────────────────────


def test_log_prints_the_created_activity_id(monkeypatch, capsys, tmp_path) -> None:
    class _Client(StubClient):
        def __init__(self, *_args) -> None:
            pass

        def post_engagement(self, endpoint: str, payload: dict) -> dict:
            return {**payload, "id": 4101}

        def post_event(self, _payload: dict) -> None:
            return None

    monkeypatch.setattr(log_entry, "AssessmentClient", _Client)
    monkeypatch.setattr(log_entry, "load_config", lambda _dir: SimpleNamespace(
        base_url="http://127.0.0.1:9", engagement_key="acme"))

    log_entry.run(SimpleNamespace(
        eng_dir=str(tmp_path), agent="acme-inv-a", title="pass done", action="investigate",
        result="complete", actor_kind="agent", metadata_inline=None, metadata_file=None,
    ))

    receipt = json.loads(capsys.readouterr().out.strip())
    assert receipt == {"id": 4101, "actor_kind": "agent", "actor_name": "acme-inv-a"}


# ── artifact register --json: compact receipt ──────────────────────────────


def test_artifact_register_json_omits_the_indexed_text_body(monkeypatch, capsys, tmp_path) -> None:
    (tmp_path / "report.md").write_text("# Report\n" + "x" * 4096, encoding="utf-8")
    body = "# Report\n" + "x" * 4096

    class _Client(StubClient):
        def post(self, endpoint: str, payload: dict, *, read_timeout: float | None = None) -> dict:
            return {"id": 4103, "relative_path": payload["path"], "path": payload["path"],
                    "kind": payload.get("kind", ""), "present": True, "scratch": False,
                    "preview_text": body[:80], "indexed_text": body,
                    "indexed_bytes": len(body), "index_status": "indexed"}

    monkeypatch.setattr(artifact, "require_artifact_write_response",
                        lambda row, **_kwargs: row)
    monkeypatch.setattr(artifact, "_canonical_artifact_path",
                        lambda _eng, path, **_kwargs: Path(path).name)

    cfg = SimpleNamespace(engagement_dir=str(tmp_path))
    args = SimpleNamespace(as_json=True, kind="report", media_type="", finding="", agent_id="",
                           agent_role="", command_run_id=None)
    monkeypatch.setattr(artifact, "_register_payload", lambda _args, path: {"path": path, "kind": "report"})
    artifact._register_one(_Client(), cfg, args, str(tmp_path / "report.md"))

    row = json.loads(capsys.readouterr().out)
    assert row["id"] == 4103
    assert "indexed_text" not in row
    assert row["indexed_bytes"] == len(body)


# ── host-exec --agent-id ───────────────────────────────────────────────────


def _host_exec_args(*flags: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    host_exec.register(parser.add_subparsers())
    return parser.parse_args(["host-exec", "--tool", "dig", "--intent", "i", "--technique", "t",
                              "--phase", "investigate", *flags, "--", "dig", "example.com"])


def test_host_exec_attributes_the_run_to_the_dispatch_agent_id(monkeypatch) -> None:
    monkeypatch.setenv("AGENT_NAME", "stale-role")
    args = _host_exec_args("--agent-id", "acme-ver-a")
    assert host_exec._resolve_agent_name(args.agent_id) == "acme-ver-a"


def test_host_exec_from_json_refuses_an_attribution_it_would_drop() -> None:
    with pytest.raises(AssessError, match="set agent_id"):
        host_exec._merge_from_json(_host_exec_args(), {"agent_name": "acme-ver-a"})


def test_host_exec_from_json_accepts_agent_id(monkeypatch) -> None:
    monkeypatch.delenv("VIGIL_AGENT_NAME", raising=False)
    monkeypatch.delenv("AGENT_NAME", raising=False)
    args = _host_exec_args()
    host_exec._merge_from_json(args, {"agent_id": "acme-ver-a"})
    assert host_exec._resolve_agent_name(args.agent_id) == "acme-ver-a"


# ── host-exec gate: blue third-party enrichment ────────────────────────────


def _engagement(
    tmp_path: Path,
    *,
    engagement_type: str = "blue",
    hosts: list | None = None,
    tenant_api_hosts: object = None,
) -> Path:
    engagement = tmp_path / "2026-01-05-acme-ir"
    engagement.mkdir()
    doc: dict = {"engagement_type": engagement_type, "current_phase": "investigate", "hosts": hosts or []}
    if tenant_api_hosts is not None:
        doc["tenant_api_hosts"] = tenant_api_hosts
    (engagement / "scope.json").write_text(json.dumps(doc), encoding="utf-8")
    return engagement


def _policy(engagement: Path, cmd: list[str]) -> dict:
    return scope_lib.enforce_execution_policy(cmd, tool_name=cmd[0], engagement_dir=engagement)


@pytest.mark.parametrize(
    "cmd",
    [
        ["curl", "-q", "-s", "--max-time", "20", "https://rdap.verisign.com/com/v1/domain/ioc.example"],
        ["curl", "--disable", "-sI", "-H", "Accept: application/rdap+json", "https://rdap.org/domain/ioc.example"],
        ["wget", "--no-config", "--max-redirect=0", "-qO-", "https://rdap.arin.net/registry/ip/192.0.2.1"],
        ["wget", "--no-config", "-q", "--max-redirect", "0", "-O-", "https://rdap.arin.net/registry/ip/192.0.2.1"],
        # Passive reads of reports a reputation service already holds.
        ["curl", "-q", "-s", "-H", "@vt.hdr", "https://www.virustotal.com/api/v3/domains/ioc.example"],
        ["curl", "-q", "-s", "-H", "@vt.hdr", "https://www.virustotal.com/api/v3/ip_addresses/192.0.2.1"],
        ["curl", "-q", "-s", "-H", "@vt.hdr", "https://www.virustotal.com/api/v3/urls/aHR0cHM6Ly9pb2MuZXhhbXBsZS8"],
        ["curl", "-q", "-s", "-H", "@vt.hdr", "https://www.virustotal.com/api/v3/files/" + "a" * 64],
        ["curl", "-q", "-s", "-H", "Key: k", "-H", "Accept: application/json",
         "https://api.abuseipdb.com/api/v2/check?ipAddress=192.0.2.1&maxAgeInDays=90"],
        ["curl", "-q", "-s", "-H", "X-OTX-API-KEY: k",
         "https://otx.alienvault.com/api/v1/indicators/IPv4/192.0.2.1/general"],
        ["curl", "-q", "-s", "https://api.shodan.io/shodan/host/192.0.2.1?key=k"],
        ["curl", "-q", "-s", "-H", "API-Key: k", "https://urlscan.io/api/v1/search/?q=domain:ioc.example"],
        ["curl", "-q", "-s", "https://urlscan.io/api/v1/result/0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b/"],
        ["curl", "-q", "-s", "-u", "acct:k", "https://geoip.maxmind.com/geoip/v2.1/city/192.0.2.1"],
    ],
)
def test_blue_engagement_admits_registry_rdap_without_declared_hosts(tmp_path, cmd) -> None:
    policy = _policy(_engagement(tmp_path), cmd)

    assert policy["target_facing"] is False
    assert policy["third_party_enrichment"]


@pytest.mark.parametrize(
    "cmd",
    [
        # The IOC itself, or anything not on the fixed registry list.
        ["curl", "-s", "https://ioc.example/landing"],
        ["curl", "-s", "https://rdap.ioc.example/domain/ioc.example"],
        # A registry URL alongside another destination.
        ["curl", "-s", "https://rdap.org/domain/ioc.example", "https://ioc.example/"],
        ["curl", "-s", "https://rdap.org/domain/ioc.example", "ioc.example"],
        # Bare words curl still dials: a decimal/hex IPv4, a single-label
        # host, and a one-slash scheme that urlsplit does not see as a URL.
        ["curl", "-s", "https://rdap.org/domain/ioc.example", "3221225985"],
        ["curl", "-s", "https://rdap.org/domain/ioc.example", "0xc0000201"],
        ["curl", "-s", "https://rdap.org/domain/ioc.example", "intranet"],
        ["curl", "-s", "https://rdap.org/domain/ioc.example", "https:/ioc.example"],
        ["wget", "-q", "https://rdap.org/domain/ioc.example", "3221225985"],
        # wget (GNU getopt) accepts unique long-option prefixes.
        ["wget", "-q", "--input-f=urls.txt", "https://rdap.org/domain/ioc.example"],
        ["wget", "-q", "--exec=use_proxy=on", "https://rdap.org/domain/ioc.example"],
        # Flags that send a registry hostname somewhere else.
        ["curl", "--resolve", "rdap.org:443:192.0.2.7", "https://rdap.org/domain/ioc.example"],
        ["curl", "-x", "http://proxy.example:8080", "https://rdap.org/domain/ioc.example"],
        ["curl", "-K", "extra.cfg", "https://rdap.org/domain/ioc.example"],
        # Cleartext, or a shell that hides the real argv.
        ["curl", "http://rdap.org/domain/ioc.example"],
        ["sh", "-c", "curl https://rdap.org/domain/ioc.example"],
        ["nuclei", "-u", "https://rdap.org/"],
        # A redirect may land on a registrar RDAP server the IOC's owner runs:
        # curl must not follow one, and wget (which follows by default) must
        # cap redirects at zero, with no later option raising the cap.
        ["curl", "-q", "-sL", "https://rdap.org/domain/ioc.example"],
        ["curl", "-q", "-L", "https://rdap.org/domain/ioc.example"],
        ["curl", "-q", "--location", "https://rdap.org/domain/ioc.example"],
        ["curl", "-q", "--location-trusted", "https://rdap.org/domain/ioc.example"],
        ["curl", "-q", "--follow", "https://rdap.org/domain/ioc.example"],
        ["wget", "--no-config", "-qO-", "https://rdap.org/domain/ioc.example"],
        ["wget", "--no-config", "--max-redirect=5", "https://rdap.org/domain/ioc.example"],
        ["wget", "--no-config", "--max-redirect=0", "--max-redirect=3", "https://rdap.org/domain/ioc.example"],
        ["wget", "--no-config", "--max-redirect=0", "--max-redir=5", "https://rdap.org/domain/ioc.example"],
        ["wget", "--no-config", "--max-redirect=0", "-r", "https://rdap.org/domain/ioc.example"],
        # A client config file (~/.curlrc `location`, ~/.wgetrc `input`) can
        # follow redirects or add URLs the argv never shows: curl must open with
        # -q/--disable (honoured only as the first argument), wget with --no-config.
        ["curl", "-s", "https://rdap.org/domain/ioc.example"],
        ["curl", "-s", "-q", "https://rdap.org/domain/ioc.example"],
        ["wget", "--max-redirect=0", "-qO-", "https://rdap.org/domain/ioc.example"],
        ["wget", "--max-redirect=0", "-O", "--no-config", "https://rdap.org/domain/ioc.example"],
        # Anything but a GET: submissions and rescans make the service fetch the IOC.
        ["curl", "-q", "-X", "POST", "https://www.virustotal.com/api/v3/urls"],
        ["curl", "-q", "-XPOST", "https://www.virustotal.com/api/v3/domains/ioc.example"],
        ["curl", "-q", "--request", "GET", "https://www.virustotal.com/api/v3/domains/ioc.example"],
        ["curl", "-q", "-d", "url=https://ioc.example/", "https://www.virustotal.com/api/v3/urls"],
        ["curl", "-q", "-sd", "url=https://ioc.example/", "https://urlscan.io/api/v1/search/"],
        ["curl", "-q", "--data-urlencode", "url=https://ioc.example/", "https://urlscan.io/api/v1/search/"],
        ["curl", "-q", "-G", "--data-urlencode", "ipAddress=192.0.2.1", "https://api.abuseipdb.com/api/v2/check"],
        ["curl", "-q", "-F", "file=@sample.bin", "https://www.virustotal.com/api/v3/files/" + "a" * 64],
        ["curl", "-q", "--json", "{}", "https://urlscan.io/api/v1/search/"],
        ["curl", "-q", "-T", "sample.bin", "https://www.virustotal.com/api/v3/files/" + "a" * 64],
        ["curl", "-q", "--request-target", "/api/v1/scan/", "https://urlscan.io/api/v1/search/"],
        ["wget", "--no-config", "--max-redirect=0", "--post-data=url=x", "https://urlscan.io/api/v1/search/"],
        ["wget", "--no-config", "--max-redirect=0", "--meth=POST", "https://urlscan.io/api/v1/search/"],
        # Reputation hosts admit only their read-only report paths.
        ["curl", "-q", "https://urlscan.io/api/v1/scan/"],
        ["curl", "-q", "https://www.virustotal.com/api/v3/urls/aHR0cHM6Ly9pb2MuZXhhbXBsZS8/analyse"],
        ["curl", "-q", "https://www.virustotal.com/api/v3/files/" + "a" * 64 + "/download"],
        ["curl", "-q", "https://www.virustotal.com/api/v3/files/../../ui/x"],
        ["curl", "-q", "https://www.virustotal.com/api/v3/files/%2e%2e/%2E%2E/ui/x"],
        ["curl", "-q", "https://www.virustotal.com/api/v3/files/.."],
        ["curl", "-q", "https://otx.alienvault.com/api/v1/indicators/url/../../pulses/create"],
        ["curl", "-q", "https://api.shodan.io/shodan/scan"],
        ["curl", "-q", "https://api.abuseipdb.com/api/v2/report"],
        ["curl", "-q", "http://www.virustotal.com/api/v3/domains/ioc.example"],
        # curl and wget read a single-dash word as clustered short options:
        # `-tags` is `-t ags`, so the next word is a URL they fetch, not a value.
        ["curl", "-q", "-tags", "https://ioc.example/", "https://rdap.org/domain/ioc.example"],
        ["curl", "-q", "-etags", "https://ioc.example/", "https://rdap.org/domain/ioc.example"],
        ["curl", "-q", "-exclude-tags", "https://ioc.example/", "https://rdap.org/domain/ioc.example"],
        ["wget", "--no-config", "--max-redirect=0", "-tags", "https://ioc.example/",
         "https://rdap.org/domain/ioc.example"],
        # After `--` every word is a URL, even `-@bob.test` (userinfo `-`, host `bob.test`).
        ["curl", "-q", "--", "https://rdap.org/domain/ioc.example", "-@bob.test"],
        ["wget", "--no-config", "--max-redirect=0", "--", "https://rdap.org/domain/ioc.example", "-@bob.test"],
        # curl's `--expand-<option>` is <option> with variable expansion.
        ["curl", "-q", "--expand-data", "https://urlscan.io/api/v1/search/", "https://urlscan.io/api/v1/search/"],
        ["curl", "-q", "--expand-request-target", "https://urlscan.io/api/v1/search/",
         "https://urlscan.io/api/v1/search/"],
        # Metalink input names more URLs; askpass runs a program.
        ["wget", "--no-config", "--max-redirect=0", "--input-metalink=urls.meta4", "https://rdap.org/domain/ioc.example"],
        ["wget", "--no-config", "--max-redirect=0", "--metalink-over-http", "https://rdap.org/domain/ioc.example"],
        ["wget", "--no-config", "--max-redirect=0", "--use-askpass=helper", "https://rdap.org/domain/ioc.example"],
    ],
)
def test_blue_enrichment_allowance_refuses_anything_but_a_plain_registry_read(tmp_path, cmd) -> None:
    with pytest.raises(scope_lib.ScopePolicyError, match="blue engagement admits only"):
        _policy(_engagement(tmp_path), cmd)


def test_registry_reads_still_need_hosts_outside_blue(tmp_path) -> None:
    with pytest.raises(scope_lib.ScopePolicyError, match="non-empty, valid scope.json"):
        _policy(_engagement(tmp_path, engagement_type="web"),
                ["curl", "-s", "https://rdap.org/domain/ioc.example"])


# ── host-exec gate: blue tenant-API reads (scope.json tenant_api_hosts) ────

_TENANT_HOSTS = ["graph.microsoft.com", "acme.okta.com"]


def _tenant_engagement(tmp_path: Path, **kwargs) -> Path:
    engagement = _engagement(tmp_path, tenant_api_hosts=kwargs.pop("tenant_api_hosts", _TENANT_HOSTS), **kwargs)
    # A blue engagement carries the generated STUB brief; a tenant read is
    # authorized by tenant_api_hosts, not by the web program-brief decision.
    (engagement / "ENGAGEMENT.md").write_text("> **STUB — fill this in**\n", encoding="utf-8")
    return engagement


@pytest.mark.parametrize(
    ("cmd", "host"),
    [
        (["curl", "-q", "-s", "-H", "Authorization: Bearer t",
          "https://graph.microsoft.com/v1.0/users/u-1/messages/m-1/$value"], "graph.microsoft.com"),
        (["curl", "-q", "-sS", "-i", "-H", "@okta.hdr",
          "https://acme.okta.com/api/v1/logs?since=2026-01-01T00:00:00Z&filter=actor.id+eq+%22u%22"],
         "acme.okta.com"),
        (["curl", "--disable", "-sI", "https://acme.okta.com/api/v1/org"], "acme.okta.com"),
        (["curl", "-q", "--head", "https://ACME.okta.com/api/v1/org"], "acme.okta.com"),
        (["curl", "-q", "-s", "-o", "out.json", "https://acme.okta.com:443/api/v1/users/u-1/factors"],
         "acme.okta.com"),
        (["wget", "--no-config", "--max-redirect=0", "-qO-", "https://acme.okta.com/api/v1/api/tokens"],
         "acme.okta.com"),
    ],
)
def test_blue_engagement_admits_a_get_to_a_declared_tenant_api_host(tmp_path, cmd, host) -> None:
    policy = _policy(_tenant_engagement(tmp_path), cmd)

    assert policy["tenant_api_read"] == [host]
    assert policy["target_facing"] is False
    assert "third_party_enrichment" not in policy


def test_a_tenant_read_and_a_registry_read_are_recorded_apart(tmp_path) -> None:
    policy = _policy(
        _tenant_engagement(tmp_path),
        ["curl", "-q", "-s", "https://acme.okta.com/api/v1/org", "https://rdap.org/domain/ioc.example"],
    )

    assert policy["tenant_api_read"] == ["acme.okta.com"]
    assert policy["third_party_enrichment"] == ["rdap.org"]


@pytest.mark.parametrize(
    "cmd",
    [
        # Writes and anything but a GET/HEAD.
        ["curl", "-q", "-X", "POST", "https://graph.microsoft.com/v1.0/users/u-1/revokeSignInSessions"],
        ["curl", "-q", "-XDELETE", "https://acme.okta.com/api/v1/users/u-1/sessions"],
        ["curl", "-q", "--request", "PATCH", "https://graph.microsoft.com/v1.0/users/u-1"],
        ["curl", "-q", "-d", "{}", "https://acme.okta.com/api/v1/users/u-1/lifecycle/suspend"],
        ["curl", "-q", "-sd", "{}", "https://acme.okta.com/api/v1/users/u-1/lifecycle/suspend"],
        ["curl", "-q", "--json", "{}", "https://graph.microsoft.com/v1.0/users"],
        ["curl", "-q", "-T", "body.json", "https://graph.microsoft.com/v1.0/users/u-1"],
        ["curl", "-q", "-G", "--data-urlencode", "q=x", "https://acme.okta.com/api/v1/users"],
        ["wget", "--no-config", "--max-redirect=0", "--method=DELETE", "https://acme.okta.com/api/v1/users/u-1"],
        ["wget", "--no-config", "--max-redirect=0", "--post-data=x", "https://acme.okta.com/api/v1/users"],
        # Redirects, proxies, resolver overrides, config files, `--`.
        ["curl", "-q", "-sL", "https://acme.okta.com/api/v1/org"],
        ["curl", "-q", "-x", "http://proxy.example:8080", "https://acme.okta.com/api/v1/org"],
        ["curl", "-q", "--resolve", "acme.okta.com:443:192.0.2.7", "https://acme.okta.com/api/v1/org"],
        ["curl", "-q", "--connect-to", "acme.okta.com:443:evil.example:443", "https://acme.okta.com/api/v1/org"],
        ["curl", "-q", "--dns-servers=192.0.2.53", "https://acme.okta.com/api/v1/org"],
        ["curl", "-q", "--alt-svc=altsvc.cache", "https://acme.okta.com/api/v1/org"],
        ["wget", "--no-config", "--max-redirect=0", "--dns-servers=192.0.2.53", "https://acme.okta.com/api/v1/org"],
        ["curl", "-q", "-K", "extra.cfg", "https://acme.okta.com/api/v1/org"],
        ["curl", "-s", "https://acme.okta.com/api/v1/org"],
        ["curl", "-q", "--", "https://acme.okta.com/api/v1/org"],
        ["wget", "--no-config", "-qO-", "https://acme.okta.com/api/v1/org"],
        ["wget", "--max-redirect=0", "-qO-", "https://acme.okta.com/api/v1/org"],
        # Cleartext, another port, userinfo, a wrapper, another tool.
        ["curl", "-q", "http://acme.okta.com/api/v1/org"],
        ["curl", "-q", "https://acme.okta.com:8443/api/v1/org"],
        ["curl", "-q", "https://u:p@acme.okta.com/api/v1/org"],
        ["sh", "-c", "curl -q https://acme.okta.com/api/v1/org"],
        ["httpx", "-u", "https://acme.okta.com/"],
    ],
)
def test_blue_tenant_read_refuses_writes_redirects_proxies_and_wrappers(tmp_path, cmd) -> None:
    with pytest.raises(scope_lib.ScopePolicyError, match="blue engagement admits only"):
        _policy(_tenant_engagement(tmp_path), cmd)


@pytest.mark.parametrize(
    ("cmd", "named"),
    [
        (["curl", "-q", "-s", "https://evil.example/api/v1/org"], "evil.example"),
        # Exact hosts only: a sibling tenant or the vendor apex is not declared.
        (["curl", "-q", "-s", "https://other.okta.com/api/v1/org"], "other.okta.com"),
        (["curl", "-q", "-s", "https://okta.com/api/v1/org"], "okta.com"),
        (["curl", "-q", "-s", "https://api.graph.microsoft.com/v1.0/me"], "api.graph.microsoft.com"),
        # One declared and one undeclared destination in the same run.
        (["curl", "-q", "-s", "https://acme.okta.com/api/v1/org", "https://evil.example/"], "evil.example"),
    ],
)
def test_an_undeclared_tenant_host_is_refused_with_the_operator_action(tmp_path, cmd, named) -> None:
    with pytest.raises(scope_lib.ScopePolicyError) as excinfo:
        _policy(_tenant_engagement(tmp_path), cmd)

    message = str(excinfo.value)
    assert f"'{named}' is not in scope.json `tenant_api_hosts`" in message
    assert "vigil blue tenant-api add <host>" in message
    assert "acme.okta.com, graph.microsoft.com" in message


def test_the_blue_refusal_names_the_rejected_flag(tmp_path) -> None:
    with pytest.raises(scope_lib.ScopePolicyError, match=r"`-X` .*refused"):
        _policy(_tenant_engagement(tmp_path),
                ["curl", "-q", "-X", "POST", "https://acme.okta.com/api/v1/users"])


def test_the_blue_refusal_names_the_missing_config_guard(tmp_path) -> None:
    with pytest.raises(scope_lib.ScopePolicyError, match=r"`-q` or `--disable` as its first argument"):
        _policy(_tenant_engagement(tmp_path), ["curl", "-s", "https://acme.okta.com/api/v1/org"])


@pytest.mark.parametrize(
    "entries",
    [["*.okta.com"], ["https://acme.okta.com"], ["acme.okta.com/api"], ["acme.okta.com:443"], ["192.0.2.1"]],
)
def test_a_tenant_api_hosts_entry_that_is_not_an_exact_hostname_admits_nothing(tmp_path, entries) -> None:
    with pytest.raises(scope_lib.ScopePolicyError, match=r"`tenant_api_hosts` entry .* is not an exact hostname"):
        _policy(_tenant_engagement(tmp_path, tenant_api_hosts=entries),
                ["curl", "-q", "-s", "https://acme.okta.com/api/v1/org"])


def test_a_malformed_tenant_api_hosts_value_admits_nothing(tmp_path) -> None:
    with pytest.raises(scope_lib.ScopePolicyError, match="`tenant_api_hosts` must be a list"):
        _policy(_tenant_engagement(tmp_path, tenant_api_hosts="acme.okta.com"),
                ["curl", "-q", "-s", "https://acme.okta.com/api/v1/org"])


def test_tenant_api_hosts_admit_nothing_outside_blue(tmp_path) -> None:
    engagement = _engagement(tmp_path, engagement_type="web", tenant_api_hosts=_TENANT_HOSTS)

    with pytest.raises(scope_lib.ScopePolicyError, match="non-empty, valid scope.json `hosts`") as excinfo:
        _policy(engagement, ["curl", "-q", "-s", "https://acme.okta.com/api/v1/org"])
    assert "report the host to the operator" in str(excinfo.value)


@pytest.mark.parametrize(
    "cmd",
    [
        ["az", "account", "get-access-token", "--resource", "https://api.loganalytics.io"],
        ["az", "account", "get-access-token", "--resource=https://api.loganalytics.io"],
        ["az", "account", "get-access-token", "--scope", "https://graph.microsoft.com/.default"],
        ["az", "account", "get-access-token", "--scope=https://graph.microsoft.com/.default"],
    ],
)
def test_an_az_token_audience_is_not_a_request_destination(tmp_path, cmd) -> None:
    policy = _policy(_tenant_engagement(tmp_path, tenant_api_hosts=[]), cmd)

    assert policy["target_facing"] is False


def test_az_rest_to_a_url_is_still_a_request(tmp_path) -> None:
    with pytest.raises(scope_lib.ScopePolicyError, match="blue engagement admits only"):
        _policy(_tenant_engagement(tmp_path),
                ["az", "rest", "--resource", "https://graph.microsoft.com",
                 "--uri", "https://graph.microsoft.com/v1.0/me"])


def test_a_web_engagement_with_declared_hosts_is_unchanged(tmp_path) -> None:
    engagement = _engagement(tmp_path, engagement_type="web", hosts=["app.example.com"],
                             tenant_api_hosts=_TENANT_HOSTS)

    policy = _policy(engagement, ["curl", "-s", "-X", "POST", "https://app.example.com/login"])

    assert policy["target_facing"] is True
    assert "tenant_api_read" not in policy


# ── fetch: the activity feed and its point read ────────────────────────────


def _fetch(monkeypatch, endpoint: str) -> list[str]:
    from assess.commands import fetch

    reads: list[str] = []

    class _Client(StubClient):
        def __init__(self, *_args) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_exc) -> None:
            return None

        def get_engagement(self, path: str, query: str = "") -> dict:
            reads.append(path)
            return {"id": "audit:4102", "summary": "pass done"}

        def get(self, path: str) -> dict:
            reads.append(f"assessment/{path}")
            return {}

    monkeypatch.setattr(fetch, "AssessmentClient", _Client)
    monkeypatch.setattr(fetch, "load_config", lambda _dir: SimpleNamespace(
        base_url="http://127.0.0.1:9", engagement_key="acme"))
    fetch.run(SimpleNamespace(endpoint=endpoint, list_routes=False, engagement_dir=None,
                              compact=True, paginate=False, jq=""))
    return reads


@pytest.mark.parametrize("endpoint", ["activity", "activity/audit:4102"])
def test_fetch_reads_the_activity_feed_outside_assessment(monkeypatch, endpoint) -> None:
    assert _fetch(monkeypatch, endpoint) == [endpoint]


def test_fetch_points_an_activity_entry_id_at_the_feed_point_read(monkeypatch, capsys) -> None:
    with pytest.raises(SystemExit):
        _fetch(monkeypatch, "activity-entries/4102")

    assert "vigil assess fetch activity/audit:4102" in capsys.readouterr().err


# ── transition-phase complete: the blue final artifact ─────────────────────


class _CompleteGateClient:
    def __init__(self, artifacts: list[dict]) -> None:
        self.artifacts = artifacts

    def get(self, endpoint: str):
        if endpoint.startswith("artifacts/search?"):
            return self.artifacts if endpoint.endswith("offset=0") else []
        if endpoint == "findings":
            return [{"slug": "AT-001", "workflow_status": "reported"}]
        raise AssertionError(f"unexpected endpoint: {endpoint}")


def _complete_blocker_kinds(artifacts: list[dict]) -> list[str]:
    from assess.commands import transition_phase

    client = _CompleteGateClient(artifacts)
    return [b["kind"] for b in transition_phase._blue_check_report_to_complete(client)]


@pytest.mark.parametrize("artifact_row", [
    {"kind": "ir_evidence", "relative_path": "report.md"},
    {"kind": "ir_closeout", "relative_path": "closeout.md"},
])
def test_blue_complete_accepts_the_engagement_report_or_closeout(artifact_row) -> None:
    assert _complete_blocker_kinds([artifact_row]) == []


@pytest.mark.parametrize("path", [
    "ir/reports/gws-audit-export.json",
    "evidence/reporting-chain.csv",
    "notes/report.md",
])
def test_blue_complete_refuses_evidence_whose_path_only_mentions_report(path) -> None:
    kinds = _complete_blocker_kinds([{"kind": "ir_evidence", "relative_path": path}])
    assert "no_report_artifact" in kinds


def test_blue_complete_refuses_report_md_registered_under_another_kind() -> None:
    kinds = _complete_blocker_kinds([{"kind": "report", "relative_path": "report.md"}])
    assert "no_report_artifact" in kinds


# ── host-exec --intent and blue --technique ────────────────────────────────


def test_host_exec_refuses_an_intent_over_the_limit_instead_of_cutting_it(capsys) -> None:
    args = _host_exec_args("--intent", "x" * 201)
    args.intent = "proposal=acme-7 action=disable-user " + "x" * 200
    with pytest.raises(SystemExit) as excinfo:
        host_exec._validate_required(args)
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "--intent" in err and str(len(args.intent)) in err and "200" in err


def test_host_exec_from_json_intent_is_held_to_the_same_limit(capsys) -> None:
    args = _host_exec_args()
    host_exec._merge_from_json(args, {"intent": "y" * 250})
    with pytest.raises(SystemExit):
        host_exec._validate_required(args)
    assert "250" in capsys.readouterr().err


def _scope(tmp_path, scope: dict):
    (tmp_path / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return tmp_path


_BLUE_SCOPE = {"tracks": {"blue": {"phase": "investigate"}}}


@pytest.mark.parametrize(
    ("given", "recorded"),
    [
        ("T1078.004", "T1078.004"),
        ("t1071", "T1071"),
        ("CONTAINMENT", "CONTAINMENT"),
        ("ioc_enrich", "IOC-ENRICH"),
        ("audit-pull", "AUDIT-PULL"),
    ],
)
def test_blue_host_exec_technique_accepts_mitre_ids_and_ir_tags(tmp_path, given, recorded) -> None:
    assert host_exec._blue_technique(given, _scope(tmp_path, _BLUE_SCOPE)) == recorded


@pytest.mark.parametrize("bad", ["IR-EVIDENCE", "SQLI", "T107", "triage pull"])
def test_blue_host_exec_technique_refusal_lists_the_allowed_set(tmp_path, capsys, bad) -> None:
    with pytest.raises(SystemExit) as excinfo:
        host_exec._blue_technique(bad, _scope(tmp_path, _BLUE_SCOPE))
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert repr(bad) in err or bad in err
    assert "TRIAGE-FETCH" in err and "CONTAINMENT" in err and "T1078.004" in err


def test_technique_is_free_text_outside_blue(tmp_path) -> None:
    scope = _scope(tmp_path, {"tracks": {"web": {"phase": "recon"}}})
    assert host_exec._blue_technique("AUTH", scope) == "AUTH"
