"""web-discovery names the hosts whose liveness answer was a WAF/challenge page.

A bulk httpx pass over many hosts can be live for most of them while a few
answer with an edge interstitial. Those rows describe the edge, not the
application, so web-discovery records exactly which hosts produced a challenge
signature (on either route) and warns, so the operator re-probes only those.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from _fake_client import StubClient

from assess.commands import recon, web_discovery

_ROWS = [
    '{"url":"https://www.acme.example","input":"www.acme.example","status_code":200,'
    '"title":"Acme Store","webserver":"nginx"}',
    '{"url":"https://shop.acme.example","input":"shop.acme.example","status_code":403,'
    '"title":"Just a moment...","webserver":"cloudflare"}',
    '{"url":"https://api.acme.example","input":"api.acme.example","status_code":200,'
    '"title":"Acme API","webserver":"envoy"}',
]


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        base_url="http://127.0.0.1:18000", engagement_key="eng", engagement_dir=str(tmp_path)
    )


def _wire(monkeypatch, tmp_path: Path) -> None:
    (tmp_path / "scope.json").write_text(
        json.dumps({"engagement_type": "web", "hosts": ["*.acme.example"]}), encoding="utf-8"
    )
    monkeypatch.setattr(web_discovery, "load_config", lambda d: _cfg(tmp_path))
    monkeypatch.setattr(web_discovery, "AssessmentClient", lambda *a, **k: StubClient())
    monkeypatch.setattr(
        web_discovery, "ingest_httpx_results", lambda *a, **k: {"upserted": 0, "by_class": {}}
    )

    def write_rows(out: str) -> None:
        host = Path(out.replace("/engagements/eng/", str(tmp_path) + "/"))
        host.parent.mkdir(parents=True, exist_ok=True)
        host.write_text("".join(row + "\n" for row in _ROWS), encoding="utf-8")

    def fake_kali(cmd, **kwargs):
        if kwargs.get("tool_name") == "httpx":
            write_rows(cmd[cmd.index("-o") + 1])
        return SimpleNamespace(return_code=0)

    def fake_host(cmd, **kwargs):
        write_rows(cmd[cmd.index("-o") + 1])
        return SimpleNamespace(return_code=0)

    monkeypatch.setattr(web_discovery, "kali_exec", fake_kali)
    monkeypatch.setattr(web_discovery, "_host_dispatch", fake_host)


@pytest.mark.parametrize("runtime", ["container", "host"])
def test_challenged_hosts_are_recorded_and_warned(monkeypatch, tmp_path, capsys, runtime):
    _wire(monkeypatch, tmp_path)
    monkeypatch.setattr(web_discovery, "_route_for", lambda args, tool: runtime)
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("www.acme.example\nshop.acme.example\napi.acme.example\n", encoding="utf-8")

    web_discovery.run(SimpleNamespace(
        hosts_file=str(hosts), engagement_dir=str(tmp_path), runtime=runtime,
        no_crawl=True, no_revalidate_ports=True,
    ))

    out_dir = tmp_path / "scans" / "web-discovery"
    health = json.loads((out_dir / "httpx-health.json").read_text(encoding="utf-8"))
    assert health["challenged_count"] == 1
    assert health["challenged_hosts"] == [{
        "host": "shop.acme.example",
        "url": "https://shop.acme.example",
        "status_code": 403,
        "signature": "cloudflare WAF/bot-challenge signature: 'just a moment'",
    }]
    assert (out_dir / "challenged_hosts.txt").read_text(encoding="utf-8") == "shop.acme.example\n"
    err = capsys.readouterr().err
    warning = next(line for line in err.splitlines() if "challenge" in line.lower())
    assert warning.startswith("WARN: ")
    assert "1 of 3 live hosts" in warning
    assert "shop.acme.example" in warning
    assert str(out_dir / "challenged_hosts.txt") in warning
    assert "www.acme.example" not in warning

    assert recon._stage_counts(_cfg(tmp_path), recon._WEB_STAGE) == {
        "live_probes": 3, "challenged_hosts": 1,
    }


def test_the_warning_lists_a_bounded_sample_and_says_where_the_rest_are(tmp_path):
    rows = [
        {"url": f"https://h{i}.acme.example", "status_code": 403, "title": "Just a moment..."}
        for i in range(15)
    ]
    live = tmp_path / "httpx_live.jsonl"
    live.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    challenged = web_discovery._challenged_hosts(live)
    warning = web_discovery._challenge_warning(challenged, live_count=15, listing=tmp_path / "c.txt")

    assert len(challenged) == 15
    assert "h9.acme.example" in warning and "h10.acme.example" not in warning
    assert f"5 more in {tmp_path / 'c.txt'}" in warning
