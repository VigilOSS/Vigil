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
