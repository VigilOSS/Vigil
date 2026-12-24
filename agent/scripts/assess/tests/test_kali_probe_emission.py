from __future__ import annotations

import pytest

from assess.lib import kali


class _RecordingClient:
    def __init__(self) -> None:
        self.payloads: list[dict[str, object]] = []

    def post(self, endpoint: str, payload: dict[str, object]) -> None:
        assert endpoint == "probe-runs"
        self.payloads.append(payload)


@pytest.mark.parametrize("technique", ["IDOR", "AUTH"])
@pytest.mark.parametrize(
    ("http_status", "expected_result"),
    [(401, "tested"), (403, "tested"), (404, "error"), (500, "error")],
)
def test_auth_family_probe_only_credits_actual_auth_denials(
    technique: str,
    http_status: int,
    expected_result: str,
) -> None:
    client = _RecordingClient()

    kali._emit_probe_run(
        client,
        engagement_type="web",
        technique=technique,
        probe_kind="payload",
        auth_context="user_a",
        tool_name="curl",
        agent_name="va-authz",
        return_code=0,
        timed_out=False,
        cmd=["curl", "-i", "https://api.example.test/v1/objects/7"],
        evidence_ref="scans/authz-response.txt",
        stdout_preview=f"HTTP/1.1 {http_status} response\r\n\r\nbody",
    )

    assert len(client.payloads) == 1
    assert client.payloads[0]["observed_http_status"] == http_status
    assert client.payloads[0]["result_status"] == expected_result


def test_non_auth_probe_still_rejects_an_http_denial_as_coverage() -> None:
    client = _RecordingClient()

    kali._emit_probe_run(
        client,
        engagement_type="web",
        technique="SQLI",
        probe_kind="payload",
        auth_context="unauthenticated",
        tool_name="curl",
        agent_name="va-sqli",
        return_code=0,
        timed_out=False,
        cmd=["curl", "-i", "https://api.example.test/search?q=probe"],
        evidence_ref="scans/sqli-response.txt",
        stdout_preview="HTTP/1.1 403 forbidden\r\n\r\nbody",
    )

    assert client.payloads[0]["result_status"] == "error"


def _emit(client: _RecordingClient, **overrides: object) -> None:
    kwargs: dict = dict(
        engagement_type="web",
        technique="SQLI",
        probe_kind="payload",
        auth_context="anonymous",
        tool_name="curl",
        agent_name="va-sqli",
        return_code=0,
        timed_out=False,
        cmd=["curl", "-i", "https://api.example.test/search?q=probe"],
        evidence_ref="scans/sqli-response.txt",
        stdout_preview="HTTP/1.1 200 OK\r\n\r\nbody",
        command_run_id=41,
    )
    kwargs.update(overrides)
    kali._emit_probe_run(client, **kwargs)


def test_auto_emitted_probe_row_is_bound_to_its_command_run() -> None:
    client = _RecordingClient()

    _emit(client)

    assert client.payloads[0]["command_run_id"] == 41


def test_run_with_no_single_target_emits_no_probe_row_and_says_so(capsys) -> None:
    client = _RecordingClient()

    _emit(client, tool_name="nuclei", cmd=["nuclei", "-l", "scans/live.txt", "-t", "sqli/"])

    assert client.payloads == []
    err = capsys.readouterr().err
    assert "no probe row" in err
    assert "record-probe" in err


def test_fingerprint_run_of_a_class_technique_says_it_credits_no_coverage(capsys) -> None:
    client = _RecordingClient()

    _emit(client, technique="CORS", probe_kind="fingerprint")

    assert client.payloads == []
    err = capsys.readouterr().err
    assert "no probe row" in err and "fingerprint" in err
    assert "--probe-kind payload" in err and "baseline" in err


def test_fingerprint_run_of_an_operational_technique_stays_quiet(capsys) -> None:
    client = _RecordingClient()

    _emit(client, technique="RECON", probe_kind="fingerprint")

    assert client.payloads == []
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("technique", "tool_name", "cmd", "stdout"),
    [
        ("SQLI", "curl", ["curl", "-s", "https://api.example.test/search?q=probe"], "<html>Not Found</html>"),
        ("IDOR", "curl", ["curl", "-s", "https://api.example.test/v1/objects/7"], '{"id": 7}'),
        ("SQLI", "sqlmap", ["sqlmap", "-u", "https://api.example.test/search?q=1"], "[INFO] testing"),
    ],
    ids=["body-only-curl", "body-only-auth-family", "tool-without-status"],
)
def test_a_run_with_no_recovered_http_status_credits_no_coverage(
    capsys, technique, tool_name, cmd, stdout
) -> None:
    """Exit 0 says the process finished, not what the target answered: a
    ``curl -s`` that fetched a 404 exits 0. With no recovered HTTP status the
    run measured nothing, so its row is ``attempted`` (non-covering)."""
    client = _RecordingClient()

    _emit(client, technique=technique, tool_name=tool_name, cmd=cmd, stdout_preview=stdout)

    assert len(client.payloads) == 1
    assert client.payloads[0]["observed_http_status"] is None
    assert client.payloads[0]["result_status"] == "attempted"
    err = capsys.readouterr().err
    assert "attempted" in err and "record-probe" in err


def test_a_recovered_2xx_still_credits_coverage(capsys) -> None:
    client = _RecordingClient()

    _emit(client)

    assert client.payloads[0]["observed_http_status"] == 200
    assert client.payloads[0]["result_status"] == "tested"
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    "cmd",
    [
        # Expanded by the shell at run time: the literal text is not the route hit.
        ["bash", "-c", "for u in a b; do curl -i https://api.example.test/u/$u; done"],
        ["bash", "-c", 'curl -i "https://api.example.test/u/${id}/x"'],
        ["bash", "-c", "curl -i https://api.example.test/u/$(cat ids)"],
        ["bash", "-c", 'curl -i "https://api.example.test/u/`cat ids`"'],
        ["sh", "-c", "curl -i https://api.example.test/u/${uid}"],
    ],
)
def test_a_placeholder_target_path_credits_no_route_and_says_so(capsys, cmd) -> None:
    client = _RecordingClient()

    _emit(client, cmd=cmd, stdout_preview="HTTP/1.1 200 OK\r\n\r\n")

    assert client.payloads == []
    err = capsys.readouterr().err
    assert "no probe row" in err and "record-probe" in err


@pytest.mark.parametrize(
    ("cmd", "path"),
    [
        # A literal OData segment: not expanded (no shell, or single-quoted).
        (["curl", "-i", "https://api.example.test/odata/$metadata"], "/odata/$metadata"),
        (
            ["bash", "-c", "curl -i 'https://api.example.test/odata/$metadata'"],
            "/odata/$metadata",
        ),
        # A $ in the query string is not part of the recorded path.
        (["curl", "-i", "https://api.example.test/odata/Items?$top=5"], "/odata/Items"),
        # Valid percent-encoding is not a printf placeholder.
        (["curl", "-i", "https://api.example.test/a%2Fb/%d0"], "/a%2Fb/%d0"),
        # A plain argv reaches the target as written: the caller's shell already
        # ran, so these payloads are the literal route the request hit.
        (["curl", "-i", "https://api.example.test/search/${7*7}"], "/search/${7*7}"),
        (["curl", "-i", "https://api.example.test/ssti/{{7*7}}"], "/ssti/{{7*7}}"),
        (["curl", "-i", "https://api.example.test/ping/$(id)"], "/ping/$(id)"),
        (["curl", "-i", "https://api.example.test/ping/`id`"], "/ping/`id`"),
        (["curl", "-i", "https://api.example.test/fmt/%s%s%n"], "/fmt/%s%s%n"),
        # Single-quoted inside a shell script: never expanded.
        (
            ["bash", "-c", "curl -i 'https://api.example.test/search/${7*7}'"],
            "/search/${7*7}",
        ),
        (
            ["bash", "-c", "curl -i 'https://api.example.test/ping/$(id)'"],
            "/ping/$(id)",
        ),
        # A shell never fills a template or printf token.
        (["bash", "-c", "curl -i https://api.example.test/ssti/{{7*7}}"], "/ssti/{{7*7}}"),
    ],
)
def test_a_literal_dollar_or_percent_path_still_records(cmd, path) -> None:
    client = _RecordingClient()

    _emit(client, cmd=cmd, stdout_preview="HTTP/1.1 200 OK\r\n\r\n")

    assert client.payloads[0]["target_path"] == path
    assert client.payloads[0]["result_status"] == "tested"
