"""W1 — `vigil assess kali browser` headless-render verb.

The browser verb drives Playwright/system Chromium inside the runtime to render
a URL and return the origin HTTP status + final DOM + screenshot path. It is the
trustworthy-signal recovery for a curl/httpx run that the WAF-challenge detector
flagged. These tests pin the host-side CLI glue WITHOUT a live container:

  - register() wires the audit-flag set + the url positional and the render flags;
  - run() builds a ``python3 -c <playwright-driver> <execution-plan-json>``
    argv, derives default engagement-relative output paths under scans/browser/,
    honours explicit --screenshot/--dom-out/--wait-selector, attributes the run as
    tool_name='browser', and threads the audit flags through to kali_exec;
  - a missing url is rejected before exec;
  - program attribution is routed by the SCOPE boundary (the shared
    ``scope.host_admitted`` semantics, mirrored into the driver) rather than by
    document origin, and scope data never gates whether a request is sent;
  - the verb is a registered, contract-discoverable KALI_TARGET_VERBS member.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import ipaddress
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from assess.commands import kali_browser as kb
from assess.lib import contracts
from assess.lib import scope as scope_lib
from assess.lib.client import AssessError
from assess.lib.kali_output import KaliResult

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


@pytest.fixture
def eng_dir(tmp_path: Path) -> Path:
    """The engagement root every scope-driven browser test writes its scope into."""
    return tmp_path / "eng"


def _mk_result() -> KaliResult:
    return KaliResult(
        run_id=1,
        status="completed",
        return_code=0,
        stdout_path="scans/kali/abc.out",
        stderr_path="scans/kali/abc.err",
        duration_ms=10,
        peak_rss_bytes=None,
        stdout_preview='{"http_status": 200, "screenshot": "scans/browser/x.png"}',
        stderr_preview="",
        timed_out=False,
        partial_results=False,
    )


def _browser_args(**overrides) -> SimpleNamespace:
    base = dict(
        url="https://api.example.com/login",
        screenshot="",
        dom_out="",
        wait_selector="",
        wait_state="attached",
        wait_until="domcontentloaded",
        page_timeout=30.0,
        settle=2.0,
        eval_js="",
        extra_headers=[],
        attribution_scope="scope",
        steps_file="",
        har_out="",
        capture_bodies=False,
        body_dir="",
        max_body_bytes=262144,
        storage_state="",
        technique="RECON",
        intent="render flagged surface",
        probe_kind="baseline",
        phase="recon",
        destructive=False,
        timeout=120,
        force=False,
        kali_agent_id=None,
        identity=None,
        identity_scope="",
        container_name="vigil",
        engagement_dir=None,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def _capture_run(monkeypatch, args) -> dict:
    captured: dict = {}

    def recorder(cmd, *, tool_name, **kwargs):
        captured["cmd"] = list(cmd)
        captured["tool_name"] = tool_name
        captured["kwargs"] = kwargs
        return _mk_result()

    monkeypatch.setattr(kb, "kali_exec", recorder)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        kb.run(args)
    captured["stdout"] = out.getvalue()
    return captured


def _driver_host_admitted(allow: list[dict], deny: list[dict]):
    """Exec the in-container driver's attribution matcher over given scope tables.

    The matcher is the one piece of scope logic that must live inside the driver
    (request hosts are only known at run time), so it is exercised directly here
    against the shared primitive it mirrors.
    """
    body = kb._BROWSER_DRIVER[
        kb._BROWSER_DRIVER.index("def entry_matches(entry, host):") : kb._BROWSER_DRIVER.index(
            "def add_candidate(request):"
        )
    ]
    namespace: dict = {
        "ipaddress": ipaddress,
        "re": re,
        "allow_entries": allow,
        "deny_entries": deny,
    }
    exec(compile(body, "<browser-driver>", "exec"), namespace)  # noqa: S102
    return namespace["host_admitted"]


class _FakeRoute:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def continue_(self, **kwargs) -> None:
        self.calls.append(kwargs)


class _FakeRequest:
    """Playwright's split: ``headers`` omits security-related headers, ``all_headers()`` has them."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.headers = {"accept": "text/html", "user-agent": "Chromium"}
        self.all_headers_calls = 0

    def all_headers(self) -> dict:
        self.all_headers_calls += 1
        return {
            **self.headers,
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "cookie": "sid=acme",
        }


def _driver_route_request(**config):
    """Exec the in-container driver's route handler over the given run settings."""
    driver = kb._BROWSER_DRIVER
    body = driver[driver.index("def origin(raw):") : driver.index("raw = sys.argv")]
    body += driver[driver.index("def routed_headers(") : driver.index("def capture_failure")]
    namespace: dict = {
        "urlsplit": __import__("urllib.parse").parse.urlsplit,
        "operator_headers": {},
        "identity_headers": {},
        "identity_hosts": set(),
        "required_headers": {},
        "attribute_every_origin": False,
        "host_admitted": lambda host: host.endswith("example.com"),
        "omitted": set(),
        **config,
    }
    exec(compile(body, "<browser-driver>", "exec"), namespace)  # noqa: S102
    return namespace["route_request"]


def test_driver_continues_untouched_when_nothing_is_added():
    route, request = _FakeRoute(), _FakeRequest("https://app.example.com/")
    _driver_route_request()(route, request)
    # No override: Chromium sends its own complete header set, Sec-Fetch-* and cookies included.
    assert route.calls == [{}]
    assert request.all_headers_calls == 0


def test_driver_merges_additions_onto_the_complete_header_set():
    route, request = _FakeRoute(), _FakeRequest("https://app.example.com/")
    handler = _driver_route_request(
        operator_headers={"X-Trace": "operator", "Accept": "application/json"},
        identity_headers={"Authorization": "Bearer acme"},
        identity_hosts={"app.example.com"},
        required_headers={"X-Acme-Research": "researcher", "x-trace": "program"},
    )
    handler(route, request)
    [call] = route.calls
    headers = call["headers"]
    assert headers["sec-fetch-dest"] == "document"
    assert headers["sec-fetch-mode"] == "navigate"
    assert headers["cookie"] == "sid=acme"
    assert headers["Authorization"] == "Bearer acme"
    assert headers["X-Acme-Research"] == "researcher"
    # Later layers win case-insensitively, and an added header replaces the
    # browser's own value instead of travelling beside it.
    assert {k.lower() for k in headers if k.lower() == "x-trace"} == {"x-trace"}
    assert [v for k, v in headers.items() if k.lower() == "x-trace"] == ["program"]
    assert [v for k, v in headers.items() if k.lower() == "accept"] == ["application/json"]


def _route_body() -> str:
    return kb._BROWSER_DRIVER.split("def route_request(route, request):", 1)[1].split(
        "def capture_failure", 1
    )[0]


# --------------------------------------------------------------------------- #
# register()
# --------------------------------------------------------------------------- #


def test_register_wires_url_and_audit_flags():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    kb.register(sub)
    args = parser.parse_args([
        "browser", "https://t.example/x", "--technique", "RECON", "--intent", "render",
        "--probe-kind", "baseline", "--phase", "recon", "--timeout", "120", "--identity",
        "member", "--identity-scope", "billing",
    ])
    assert args.url == "https://t.example/x"
    assert args.identity == "member"
    assert args.identity_scope == "billing"
    assert args.func is kb.run


# --------------------------------------------------------------------------- #
# run() — argv construction
# --------------------------------------------------------------------------- #


def test_run_builds_python_playwright_driver_argv(monkeypatch):
    cap = _capture_run(monkeypatch, _browser_args(url="https://api.example.com/login"))
    cmd = cap["cmd"]
    # python3 -c <driver> <validated execution-plan JSON>
    assert cmd[0] == "python3"
    assert cmd[1] == "-c"
    assert cmd[2] == kb._BROWSER_DRIVER
    config = json.loads(cmd[3])
    assert config["url"] == "https://api.example.com/login"
    assert config["screenshot"].startswith("scans/browser/") and config["screenshot"].endswith(".png")
    assert config["dom_path"].startswith("scans/browser/") and config["dom_path"].endswith(".html")
    assert config["page_timeout"] == 30.0
    assert config["settle"] == 2.0
    assert config["wait_selector"] == ""
    assert cap["tool_name"] == "browser"
    assert "playwright.sync_api" in kb._BROWSER_DRIVER


def test_run_threads_audit_flags(monkeypatch):
    cap = _capture_run(monkeypatch, _browser_args())
    kwargs = cap["kwargs"]
    assert kwargs["technique"] == "RECON"
    assert kwargs["probe_kind"] == "baseline"
    assert kwargs["phase"] == "recon"
    assert kwargs["timeout"] == 120


def test_run_default_paths_derive_from_host(monkeypatch):
    cap = _capture_run(monkeypatch, _browser_args(url="https://shop.example.com/cart"))
    config = json.loads(cap["cmd"][3])
    assert "shop.example.com" in config["screenshot"]
    assert "shop.example.com" in config["dom_path"]
    # Screenshot and DOM share the same slug/token stem.
    assert config["screenshot"][: -len(".png")] == config["dom_path"][: -len(".html")]


def test_run_honours_explicit_screenshot_and_dom(monkeypatch):
    cap = _capture_run(
        monkeypatch,
        _browser_args(screenshot="scans/browser/custom.png", dom_out="scans/browser/custom.html"),
    )
    config = json.loads(cap["cmd"][3])
    assert config["screenshot"] == "scans/browser/custom.png"
    assert config["dom_path"] == "scans/browser/custom.html"


def test_run_passes_wait_selector_and_timings(monkeypatch):
    cap = _capture_run(
        monkeypatch,
        _browser_args(wait_selector="#app", page_timeout=45.0, settle=5.0),
    )
    config = json.loads(cap["cmd"][3])
    assert config["page_timeout"] == 45.0
    assert config["settle"] == 5.0
    assert config["wait_selector"] == "#app"


def test_run_threads_wait_state_and_wait_until(monkeypatch):
    cap = _capture_run(
        monkeypatch,
        _browser_args(wait_selector="#root", wait_state="visible", wait_until="networkidle"),
    )
    config = json.loads(cap["cmd"][3])
    assert config["wait_state"] == "visible"
    assert config["wait_until"] == "networkidle"


def test_driver_initial_navigation_honours_wait_until_and_wait_state():
    assert 'page.goto(cfg["url"], wait_until=cfg.get("wait_until") or "domcontentloaded"' in (
        kb._BROWSER_DRIVER
    )
    assert 'wait_for(state=cfg.get("wait_state") or "attached"' in kb._BROWSER_DRIVER


def test_driver_settles_after_the_selector_resolves():
    # --wait-selector and --settle compose: an XHR can land (selector attached)
    # while the DOM it drives keeps mutating, which is the false-negative case.
    body = kb._BROWSER_DRIVER.split('result["http_status"]', 1)[1].split(
        'if cfg.get("eval_js")', 1
    )[0]
    assert body.index('cfg.get("wait_selector")') < body.index('cfg.get("settle")')
    # Not the old mutually-exclusive shape, where the settle lived in the
    # selector's else branch and so could never run after it.
    assert "else:\n            page.wait_for_timeout" not in kb._BROWSER_DRIVER


def test_driver_step_wait_honours_its_state():
    assert 'wait_for(state=step.get("state") or "attached"' in kb._BROWSER_DRIVER


def test_run_warns_when_the_wrapper_timeout_cannot_outlast_the_driver_budget(
    monkeypatch, capsys
):
    # A wrapper kill mid-run writes no DOM/screenshot/HAR, which is structurally
    # indistinguishable from a clean negative. Say so, loudly, with both numbers
    # named - but still run: the budget is a ceiling, not a cost.
    _capture_run(monkeypatch, _browser_args(timeout=60, page_timeout=60.0, settle=2.0))
    err = capsys.readouterr().err
    assert "--timeout 60s" in err and "62s" in err
    assert "ZERO artifacts" in err
    assert "Raise --timeout above 62s" in err


def test_run_never_refuses_a_tight_timeout_budget(monkeypatch, capsys):
    # The page-timeout values the reference doc steers agents toward (45s load,
    # 45s selector, 5s settle) budget to 95s while the page typically renders in
    # seconds. Refusing that pairing dead-ended a working run mid-engagement.
    cap = _capture_run(
        monkeypatch,
        _browser_args(timeout=90, page_timeout=45.0, settle=5.0, wait_selector="#root"),
    )
    assert json.loads(cap["cmd"][3])["page_timeout"] == 45.0
    assert "WARN --timeout 90s" in capsys.readouterr().err


def test_run_timeout_budget_counts_the_wait_selector_leg(monkeypatch, capsys):
    # The selector wait gets its own --page-timeout, so the same numbers that
    # are comfortable without it are tight with it.
    _capture_run(monkeypatch, _browser_args(timeout=70, page_timeout=45.0, settle=5.0))
    assert "WARN" not in capsys.readouterr().err
    _capture_run(
        monkeypatch,
        _browser_args(timeout=70, page_timeout=45.0, settle=5.0, wait_selector="#root"),
    )
    err = capsys.readouterr().err
    assert "--wait-selector" in err and "95s" in err


def test_run_missing_url_raises(monkeypatch):
    monkeypatch.setattr(kb, "kali_exec", lambda *a, **k: _mk_result())
    with pytest.raises(AssessError):
        kb.run(_browser_args(url=""))


# --------------------------------------------------------------------------- #
# run() — program attribution headers reach the Playwright request router
# --------------------------------------------------------------------------- #


def _write_scope(eng_dir: Path, **fields) -> None:
    """Write a minimal scope.json (an engagement root) under ``eng_dir``."""
    eng_dir.mkdir(parents=True, exist_ok=True)
    payload = {"engagement_type": "web", "hosts": ["api.example.com"]}
    payload.update(fields)
    (eng_dir / "scope.json").write_text(json.dumps(payload), encoding="utf-8")


def test_run_threads_required_headers_into_driver_argv(eng_dir, monkeypatch):
    # An engagement with required_headers must have those headers reach the
    # headless-chromium navigation. kali_exec's -H injector cannot reach a
    # Browser execution cannot consume CLI -H flags, so the verb threads them in
    # as a JSON execution-plan field installed before Playwright navigation.
    _write_scope(eng_dir, required_headers={"X-Bug-Bounty": "researcher"})
    cap = _capture_run(monkeypatch, _browser_args(engagement_dir=str(eng_dir)))
    config = json.loads(cap["cmd"][3])
    assert config["required_headers"] == {"X-Bug-Bounty": "researcher"}
    # Playwright request routing installs attribution before navigation.
    assert "context.route" in kb._BROWSER_DRIVER
    assert "route.continue_" in kb._BROWSER_DRIVER


def test_run_no_headers_when_scope_has_none(eng_dir, monkeypatch):
    # No required_headers configured → an empty header map (no header is set).
    _write_scope(eng_dir)
    cap = _capture_run(monkeypatch, _browser_args(engagement_dir=str(eng_dir)))
    assert json.loads(cap["cmd"][3])["required_headers"] == {}


def test_run_no_headers_when_engagement_unresolvable(monkeypatch, tmp_path):
    # An unresolvable engagement (no --engagement-dir, no scope.json reachable)
    # degrades quietly to an empty header map rather than failing the render.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ENGAGEMENT_DIR", raising=False)
    cap = _capture_run(monkeypatch, _browser_args(engagement_dir=None))
    assert json.loads(cap["cmd"][3])["required_headers"] == {}


def test_run_required_headers_drop_malformed_pairs(eng_dir, monkeypatch):
    # Only str->str pairs survive (mirrors the shared _required_headers reader),
    # so a malformed scope can never inject a non-header value into the driver.
    _write_scope(
        eng_dir,
        required_headers={"X-Bug-Bounty": "researcher", "X-Bad": 5, "": "blank"},
    )
    cap = _capture_run(monkeypatch, _browser_args(engagement_dir=str(eng_dir)))
    assert json.loads(cap["cmd"][3])["required_headers"] == {"X-Bug-Bounty": "researcher"}


# --------------------------------------------------------------------------- #
# run() — operator --header merge and --eval threading (LLM-friendly additions)
# --------------------------------------------------------------------------- #


def test_parse_header_args_splits_first_colon_and_trims():
    got = kb._parse_header_args(["X-Debug: 1", "X-Trace:abc", "Authorization: Bearer a:b:c"])
    assert got == {"X-Debug": "1", "X-Trace": "abc", "Authorization": "Bearer a:b:c"}


def test_parse_header_args_skips_malformed():
    assert kb._parse_header_args(["no-colon", "", ": empty-name", "  : x"]) == {}


def test_run_merges_operator_headers_into_driver_argv(eng_dir, monkeypatch):
    _write_scope(eng_dir, required_headers={"X-Bug-Bounty": "researcher"})
    cap = _capture_run(
        monkeypatch,
        _browser_args(engagement_dir=str(eng_dir), extra_headers=["X-Debug: 1"]),
    )
    config = json.loads(cap["cmd"][3])
    assert config["required_headers"] == {"X-Bug-Bounty": "researcher"}
    assert config["operator_headers"] == {"X-Debug": "1"}


def test_run_required_header_wins_over_operator_same_name(eng_dir, monkeypatch):
    # An operator --header must NEVER strip/override a program attribution header
    # of the same name — required headers win the merge.
    _write_scope(eng_dir, required_headers={"X-Bug-Bounty": "researcher"})
    cap = _capture_run(
        monkeypatch,
        _browser_args(
            engagement_dir=str(eng_dir), extra_headers=["X-Bug-Bounty: attacker"]
        ),
    )
    config = json.loads(cap["cmd"][3])
    assert config["required_headers"]["X-Bug-Bounty"] == "researcher"
    assert "X-Bug-Bounty" not in config["operator_headers"]


def test_run_required_header_wins_case_insensitive_operator_collision(
    eng_dir, monkeypatch
):
    _write_scope(eng_dir, required_headers={"X-Bug-Bounty": "researcher"})
    cap = _capture_run(
        monkeypatch,
        _browser_args(
            engagement_dir=str(eng_dir), extra_headers=["x-bug-bounty: attacker"]
        ),
    )
    config = json.loads(cap["cmd"][3])
    assert config["required_headers"] == {"X-Bug-Bounty": "researcher"}
    assert not any(
        name.lower() == "x-bug-bounty" for name in config["operator_headers"]
    )


def test_run_threads_eval_js_as_final_argv(monkeypatch):
    cap = _capture_run(monkeypatch, _browser_args(eval_js="return document.title"))
    assert json.loads(cap["cmd"][3])["eval_js"] == "return document.title"


def test_run_eval_js_defaults_empty(monkeypatch):
    cap = _capture_run(monkeypatch, _browser_args())
    assert json.loads(cap["cmd"][3])["eval_js"] == ""


def test_register_wires_eval_and_header_flags():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    kb.register(sub)
    args = parser.parse_args([
        "browser", "https://t.example/x", "--technique", "RECON", "--intent", "render",
        "--probe-kind", "baseline", "--phase", "recon", "--timeout", "120", "--eval",
        "window.__xss_fired", "--header", "X-Debug: 1", "--header", "X-Trace: 2",
    ])
    assert args.eval_js == "window.__xss_fired"
    assert args.extra_headers == ["X-Debug: 1", "X-Trace: 2"]


def test_register_wires_playwright_workflow_flags():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    kb.register(sub)
    args = parser.parse_args([
        "browser", "https://t.example/x", "--technique", "RECON", "--intent", "workflow",
        "--probe-kind", "baseline", "--phase", "recon", "--timeout", "120", "--attribution-scope",
        "all", "--steps-file", "steps.json", "--har-out", "scans/browser/run.har",
        "--capture-bodies", "--body-dir", "scans/browser/bodies", "--max-body-bytes", "4096",
    ])
    assert args.attribution_scope == "all"
    assert args.steps_file == "steps.json"
    assert args.har_out.endswith("run.har")
    assert args.capture_bodies is True
    assert args.max_body_bytes == 4096


def test_register_defaults_attribution_to_scope_and_waits():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    kb.register(sub)
    args = parser.parse_args(
        [
            "browser", "https://t.example/x",
            "--technique", "RECON", "--intent", "render",
            "--probe-kind", "baseline", "--phase", "recon", "--timeout", "120",
            "--wait-selector", "#root", "--wait-state", "visible",
            "--wait-until", "networkidle",
        ]
    )
    # Scope-bounded attribution is the default; 'all' is the explicit escape hatch.
    assert args.attribution_scope == "scope"
    assert (args.wait_selector, args.wait_state, args.wait_until) == (
        "#root", "visible", "networkidle"
    )


def test_load_steps_accepts_typed_bounded_workflow(tmp_path):
    path = tmp_path / "steps.json"
    path.write_text(
        json.dumps(
            [
                {"action": "navigate", "url": "https://api.example.com/account"},
                {"action": "fill", "selector": "#q", "value": "needle"},
                {"action": "click", "selector": "button[type=submit]"},
                {"action": "wait", "selector": "#results", "state": "visible", "timeout_ms": 5000},
                {"action": "eval", "script": "document.title"},
                {"action": "assert", "selector": "#results", "contains": "needle"},
            ]
        ),
        encoding="utf-8",
    )
    steps = kb._load_steps(path)
    assert [step["action"] for step in steps] == [
        "navigate", "fill", "click", "wait", "eval", "assert"
    ]


@pytest.mark.parametrize(
    "payload",
    [
        [{"action": "shell", "command": "curl evil"}],
        [{"action": "fill", "selector": "#x"}],
        [{"action": "navigate", "url": "file:///etc/passwd"}],
        [{"action": "click", "selector": "#x", "unexpected": True}],
        [{"action": "wait", "timeout_ms": 999999}],
        [{"action": "wait", "selector": "#x", "state": "settled"}],
    ],
)
def test_load_steps_rejects_untyped_or_unsafe_steps(tmp_path, payload):
    path = tmp_path / "steps.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(AssessError):
        kb._load_steps(path)


def test_load_steps_enforces_step_cap(tmp_path):
    path = tmp_path / "steps.json"
    path.write_text(
        json.dumps([{"action": "click", "selector": "#x"}] * 51),
        encoding="utf-8",
    )
    with pytest.raises(AssessError, match="50"):
        kb._load_steps(path)


def test_run_threads_steps_and_capture_options(tmp_path, monkeypatch):
    steps_file = tmp_path / "steps.json"
    steps_file.write_text(
        json.dumps(
            [{"action": "navigate", "url": "https://api.example.com/account"}]
        ),
        encoding="utf-8",
    )
    cap = _capture_run(
        monkeypatch,
        _browser_args(
            steps_file=str(steps_file),
            har_out="scans/browser/run.har",
            capture_bodies=True,
            body_dir="scans/browser/bodies",
            max_body_bytes=4096,
        ),
    )
    config = json.loads(cap["cmd"][3])
    assert config["url"] == "https://api.example.com/login"
    assert config["attribution_scope"] == "scope"
    assert config["steps"][0]["url"].endswith("/account")
    assert config["har_out"] == "scans/browser/run.har"
    assert config["capture_bodies"] is True
    assert config["max_body_bytes"] == 4096


def test_run_exposes_declared_navigation_urls_as_policy_anchors(tmp_path, monkeypatch):
    """Every explicit navigation must remain visible to shared scope policy.

    The browser driver consumes a JSON plan, but the generic execution-policy
    parser deliberately does not mine program/data blobs for URL-shaped text.
    Plain trailing argv anchors let it warn on declared CODE targets without
    making the parser browser-specific or blocking the navigation.
    """
    steps_file = tmp_path / "steps.json"
    steps_file.write_text(
        json.dumps(
            [
                {"action": "navigate", "url": "https://app.example.test/account"},
                {"action": "click", "selector": "#continue"},
            ]
        ),
        encoding="utf-8",
    )

    cap = _capture_run(
        monkeypatch,
        _browser_args(
            url="https://docs.python.org/3/",
            steps_file=str(steps_file),
            phase="code-hunt",
        ),
    )

    assert cap["cmd"][4:] == [
        "https://docs.python.org/3/",
        "https://app.example.test/account",
    ]


def test_run_threads_scope_entries_for_attribution_routing(eng_dir, monkeypatch):
    # Attribution is a SCOPE decision, so the normalized allow/deny entries travel
    # in the execution plan and the driver answers per request host.
    _write_scope(
        eng_dir,
        hosts=["*.example.com", "10.0.0.0/24"],
        out_of_scope=["blog.example.com"],
        required_headers={"X-HackerOne": "researcher"},
    )
    cap = _capture_run(monkeypatch, _browser_args(engagement_dir=str(eng_dir)))
    config = json.loads(cap["cmd"][3])
    assert config["attribution_allow"] == [
        {"entry_kind": "wildcard", "host": "example.com"},
        {"entry_kind": "cidr", "host": "10.0.0.0/24"},
    ]
    assert config["attribution_deny"] == [
        {"entry_kind": "bare_host", "host": "blog.example.com"}
    ]


@pytest.mark.parametrize(
    "host,admitted",
    [
        ("api.example.com", True),      # in-scope sibling carrying the real traffic
        ("example.com", True),          # wildcard covers the apex
        ("blog.example.com", False),    # denylist wins over the wildcard
        ("www.google-analytics.com", False),  # third party never sees the handle
        ("notexample.com", False),      # suffix match must not be a substring match
        ("10.0.0.7", True),
        ("10.0.1.7", False),
        ("", False),
    ],
)
def test_driver_attribution_matcher_mirrors_the_shared_scope_primitive(host, admitted):
    scope = {"hosts": ["*.example.com", "10.0.0.0/24"], "out_of_scope": ["blog.example.com"]}
    allow = scope_lib.scope_entries(scope)
    deny = scope_lib.out_of_scope_entries(scope)
    driver_admitted = _driver_host_admitted(
        kb._attribution_entries(allow), kb._attribution_entries(deny)
    )
    assert driver_admitted(host) is admitted
    # The in-container matcher must answer exactly what every other scope-reading
    # surface answers; drift here silently mis-attributes live traffic.
    assert scope_lib.host_admitted(host, allow, deny) is admitted


@pytest.mark.parametrize(
    "host,admitted",
    [
        ("app.example.com", True),
        ("foo-test-bar.example.com", False),
        ("a.test.example.com", False),
        ("foo-api.example.net", True),
        ("www.example.net", False),
    ],
)
def test_driver_attribution_matcher_honours_mid_label_wildcard_patterns(host, admitted):
    scope = {
        "hosts": ["*.example.com", "*api*.example.net"],
        "out_of_scope": ["*test*.example.com"],
    }
    allow = scope_lib.scope_entries(scope)
    deny = scope_lib.out_of_scope_entries(scope)
    driver_admitted = _driver_host_admitted(
        kb._attribution_entries(allow), kb._attribution_entries(deny)
    )
    assert driver_admitted(host) is admitted
    assert scope_lib.host_admitted(host, allow, deny) is admitted


def test_run_refuses_mandated_attribution_with_an_unresolvable_boundary(eng_dir):
    # The one fail-closed case: the program mandates a header and scope.json
    # declares no host, so no request could be attributed. Refuse before
    # navigating rather than send unattributed in-scope traffic.
    _write_scope(eng_dir, hosts=[], required_headers={"X-HackerOne": "researcher"})
    with pytest.raises(AssessError, match="cannot resolve the scope boundary") as exc:
        kb.run(_browser_args(engagement_dir=str(eng_dir)))
    # The next step is the operator's declaration of the in-scope hosts.
    assert "operator" in str(exc.value)
    assert "scope.json `hosts`" in str(exc.value)


def test_run_without_mandated_headers_tolerates_an_empty_scope(eng_dir, monkeypatch):
    # No mandated header means nothing to misattribute: an empty boundary is not
    # a reason to refuse a render.
    _write_scope(eng_dir, hosts=[])
    config = json.loads(_capture_run(monkeypatch, _browser_args(engagement_dir=str(eng_dir)))["cmd"][3])
    assert config["attribution_allow"] == []


def test_run_attribution_scope_all_names_the_leak_on_stderr(eng_dir, monkeypatch, capsys):
    _write_scope(eng_dir, required_headers={"X-HackerOne": "researcher"})
    cap = _capture_run(
        monkeypatch,
        _browser_args(engagement_dir=str(eng_dir), attribution_scope="all"),
    )
    assert json.loads(cap["cmd"][3])["attribution_scope"] == "all"
    err = capsys.readouterr().err
    assert "X-HackerOne" in err and "leaks off-target" in err


def test_run_attribution_scope_all_bypasses_the_boundary_refusal(eng_dir, monkeypatch):
    # 'all' answers the boundary question by fiat, so it is the documented way
    # past the refusal rather than a dead end.
    _write_scope(eng_dir, hosts=[], required_headers={"X-HackerOne": "researcher"})
    cap = _capture_run(
        monkeypatch,
        _browser_args(engagement_dir=str(eng_dir), attribution_scope="all"),
    )
    assert json.loads(cap["cmd"][3])["attribution_scope"] == "all"


def test_driver_records_origins_it_left_unattributed():
    assert "omitted_attribution_origins" in kb._BROWSER_DRIVER
    # The handler must install before the first navigation and fail the process
    # when required-attribution routing cannot be established.
    assert kb._BROWSER_DRIVER.index("context.route") < kb._BROWSER_DRIVER.index("page.goto")
    assert "required attribution routing failed" in kb._BROWSER_DRIVER
    assert "omitted.add(request_origin)" in _route_body()


def test_driver_never_aborts_a_network_request_from_scope_policy():
    route_body = _route_body()
    assert "route.abort" not in route_body
    assert "route.continue_" in route_body


def test_scope_data_only_decides_attribution_never_whether_a_request_runs():
    # Scope reaches exactly one consumer in the driver: the attribution-header
    # branch. Nothing may drop, stub or gate a request or navigation with it.
    driver = kb._BROWSER_DRIVER
    assert driver.count("host_admitted(") == 2  # the definition and its one call
    assert "host_admitted(request_host)" in _route_body()
    for gating in ("route.abort", "route.fulfill"):
        assert gating not in driver
    goto_call = driver.split("response = page.goto", 1)[1].split("\n", 1)[0]
    assert "admitted" not in goto_call and "allow_entries" not in goto_call


def test_driver_sends_identity_headers_only_to_declared_navigation_hosts():
    route_body = _route_body()
    assert 'identity_hosts = set(cfg.get("identity_hosts") or [])' in kb._BROWSER_DRIVER
    assert "if request_host in identity_hosts:" in route_body


def test_run_identity_hosts_follow_declared_navigate_steps(tmp_path, monkeypatch):
    # Cookies follow a cross-host navigation through Chromium's own scoping;
    # bearer/custom identity headers must follow the declared steps too, or a
    # multi-step workflow silently de-authenticates after the first hop.
    steps_file = tmp_path / "steps.json"
    steps_file.write_text(
        json.dumps(
            [
                {"action": "navigate", "url": "https://people.example.com/me"},
                {"action": "click", "selector": "#go"},
            ]
        ),
        encoding="utf-8",
    )
    cap = _capture_run(
        monkeypatch,
        _browser_args(url="https://api.example.com/login", steps_file=str(steps_file)),
    )
    config = json.loads(cap["cmd"][3])
    assert config["identity_hosts"] == ["api.example.com", "people.example.com"]


def test_driver_bounds_network_console_and_body_capture():
    assert "MAX_NETWORK_EVENTS" in kb._BROWSER_DRIVER
    assert "MAX_CONSOLE_EVENTS" in kb._BROWSER_DRIVER
    assert "max_body_bytes" in kb._BROWSER_DRIVER
    assert "route_candidates" in kb._BROWSER_DRIVER


def test_driver_visible_false_assertion_waits_for_hidden_state():
    assert 'state="hidden" if step.get("visible") is False else "visible"' in (
        kb._BROWSER_DRIVER
    )
    assert 'if "contains" in step or "equals" in step:' in kb._BROWSER_DRIVER


def test_driver_creates_body_capture_directory_before_response_writes():
    setup = kb._BROWSER_DRIVER.split('result = {', 1)[0]
    assert 'directory = value if key == "body_dir" else os.path.dirname(value)' in setup
    assert "os.makedirs(directory, exist_ok=True)" in setup


def test_run_prepares_identity_for_browser_and_audit(eng_dir, monkeypatch):
    _write_scope(eng_dir)
    monkeypatch.setattr(
        kb,
        "prepare_browser_identity_material",
        lambda *_, **__: (
            "alice",
            {
                "headers": {"Authorization": "Bearer token"},
                "cookies": [{"name": "sid", "value": "abc", "domain": "api.example.com", "path": "/"}],
                "storage_state": {"origins": []},
            },
        ),
    )
    cap = _capture_run(
        monkeypatch,
        _browser_args(engagement_dir=str(eng_dir), identity="alice"),
    )
    config = json.loads(cap["cmd"][3])
    assert config["identity_headers"] == {"Authorization": "Bearer token"}
    assert config["cookies"][0]["name"] == "sid"
    assert config["storage_state"] is None
    assert cap["kwargs"]["identity"] is None
    assert cap["kwargs"]["prepared_auth_context"] == "alice"


def test_run_passes_explicit_scope_to_browser_identity_resolution(eng_dir, monkeypatch):
    _write_scope(eng_dir)
    scopes = []

    def prepare(
        _engagement,
        _identity,
        _url,
        *,
        scope_key="",
        external_state_applied=False,
    ):
        scopes.append((scope_key, external_state_applied))
        return "alice", {"headers": {"X-Auth": "yes"}, "cookies": [], "storage_state": None}

    monkeypatch.setattr(kb, "prepare_browser_identity_material", prepare)
    _capture_run(
        monkeypatch,
        _browser_args(
            engagement_dir=str(eng_dir),
            identity="member",
            identity_scope="billing",
        ),
    )
    assert scopes == [("billing", False)]


def test_run_loads_storage_state_only_from_explicit_engagement_artifact(
    eng_dir, monkeypatch
):
    _write_scope(eng_dir)
    artifact = eng_dir / "tools" / "auth" / "browser-state.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(
        json.dumps(
            {
                "cookies": [],
                "origins": [
                    {"origin": "https://api.example.com", "localStorage": []}
                ],
            }
        ),
        encoding="utf-8",
    )
    calls = []

    def prepare(*_args, **kwargs):
        calls.append(kwargs)
        return "member", {"headers": {}, "cookies": [], "storage_state": None}

    monkeypatch.setattr(kb, "prepare_browser_identity_material", prepare)
    cap = _capture_run(
        monkeypatch,
        _browser_args(
            engagement_dir=str(eng_dir),
            identity="member",
            storage_state="tools/auth/browser-state.json",
        ),
    )

    config = json.loads(cap["cmd"][3])
    assert config["storage_state"]["origins"][0]["origin"] == "https://api.example.com"
    assert calls == [{"scope_key": "", "external_state_applied": True}]
    assert cap["kwargs"]["prepared_auth_context"] == "member"


def test_run_rejects_storage_state_without_identity(eng_dir, monkeypatch):
    _write_scope(eng_dir)
    artifact = eng_dir / "state.json"
    artifact.write_text('{"cookies": [], "origins": []}', encoding="utf-8")

    with pytest.raises(AssessError, match="requires --identity"):
        kb.run(
            _browser_args(
                engagement_dir=str(eng_dir), storage_state="state.json"
            )
        )


def test_run_rejects_storage_state_for_missing_or_disabled_identity(
    eng_dir, monkeypatch
):
    _write_scope(eng_dir)
    artifact = eng_dir / "state.json"
    artifact.write_text('{"cookies": [], "origins": []}', encoding="utf-8")
    monkeypatch.setattr(
        kb,
        "prepare_browser_identity_material",
        lambda *_, **__: (
            "anonymous",
            {"headers": {}, "cookies": [], "storage_state": None},
        ),
    )

    with pytest.raises(
        AssessError,
        match="requested identity 'missing-or-dead'.*refusing to run anonymously",
    ):
        kb.run(
            _browser_args(
                engagement_dir=str(eng_dir),
                identity="missing-or-dead",
                storage_state="state.json",
            )
        )


def test_run_rejects_storage_state_artifact_that_escapes_engagement(
    tmp_path, eng_dir, monkeypatch
):
    _write_scope(eng_dir)
    outside = tmp_path / "outside.json"
    outside.write_text('{"cookies": [], "origins": []}', encoding="utf-8")
    (eng_dir / "state.json").symlink_to(outside)

    with pytest.raises(AssessError, match="inside the engagement"):
        kb.run(
            _browser_args(
                engagement_dir=str(eng_dir), storage_state="state.json"
            )
        )


def test_run_refuses_unprepared_requested_identity(eng_dir, monkeypatch):
    _write_scope(eng_dir)
    monkeypatch.setattr(
        kb,
        "prepare_browser_identity_material",
        lambda *_, **__: (
            "anonymous",
            {"headers": {}, "cookies": [], "storage_state": None},
        ),
    )
    with pytest.raises(
        AssessError,
        match="requested identity 'missing'.*refusing to run anonymously",
    ):
        kb.run(_browser_args(engagement_dir=str(eng_dir), identity="missing"))


def test_run_refuses_requested_identity_without_engagement_context():
    with pytest.raises(AssessError, match="identity requires engagement context"):
        kb.run(_browser_args(identity="member"))


# --------------------------------------------------------------------------- #
# artifact paths — the shared kali path convention
# --------------------------------------------------------------------------- #

# (args attribute, execution-plan key, the field name the error must name)
_OUTPUT_PATH_FLAGS = (
    ("screenshot", "screenshot", "screenshot"),
    ("dom_out", "dom_path", "dom-out"),
    ("har_out", "har_out", "har-out"),
    ("body_dir", "body_dir", "body-dir"),
)

# Rejected for every path flag: another engagement's tree, an unrelated absolute
# path, a traversal, and a prefix with nothing after it. Containment is the point
# of _artifact_path — accepting the container form must not widen it.
_REJECTED_PATHS = (
    "/engagements/other-eng/x",
    "/etc/passwd",
    "../x",
    "/engagements/eng/",
)


@pytest.mark.parametrize(
    "attr, plan_key", [(attr, key) for attr, key, _field in _OUTPUT_PATH_FLAGS]
)
def test_container_absolute_artifact_path_matches_the_relative_form(
    eng_dir, monkeypatch, attr, plan_key
):
    """`/engagements/<key>/scans/x` and a bare `scans/x` resolve identically.

    The container-absolute form is what the tool itself prints and what every
    other kali verb accepts (``kali_cli._anchor_list_path``); browser used to
    reject it outright, inverting the convention for this one verb.
    """
    _write_scope(eng_dir)
    relative = _capture_run(
        monkeypatch, _browser_args(engagement_dir=str(eng_dir), **{attr: "scans/x"})
    )
    absolute = _capture_run(
        monkeypatch,
        _browser_args(engagement_dir=str(eng_dir), **{attr: "/engagements/eng/scans/x"}),
    )
    assert json.loads(relative["cmd"][3])[plan_key] == "scans/x"
    assert json.loads(absolute["cmd"][3])[plan_key] == "scans/x"


@pytest.mark.parametrize("bad", _REJECTED_PATHS)
@pytest.mark.parametrize(
    "attr, field", [(attr, field) for attr, _key, field in _OUTPUT_PATH_FLAGS]
)
def test_artifact_path_rejection_names_its_own_flag(
    eng_dir, monkeypatch, attr, field, bad
):
    _write_scope(eng_dir)
    with pytest.raises(AssessError) as excinfo:
        _capture_run(
            monkeypatch, _browser_args(engagement_dir=str(eng_dir), **{attr: bad})
        )
    message = str(excinfo.value)
    assert message.startswith(f"browser {field} must be engagement-relative")
    assert "/engagements/eng/" in message  # the accepted container form is named
    assert repr(bad) in message


def test_storage_state_accepts_the_container_absolute_form(eng_dir, monkeypatch):
    _write_scope(eng_dir)
    artifact = eng_dir / "tools" / "auth" / "browser-state.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(
        json.dumps(
            {"cookies": [], "origins": [{"origin": "https://api.example.com"}]}
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        kb,
        "prepare_browser_identity_material",
        lambda *_a, **_k: (
            "member",
            {"headers": {}, "cookies": [], "storage_state": None},
        ),
    )
    cap = _capture_run(
        monkeypatch,
        _browser_args(
            engagement_dir=str(eng_dir),
            identity="member",
            storage_state="/engagements/eng/tools/auth/browser-state.json",
        ),
    )
    config = json.loads(cap["cmd"][3])
    assert config["storage_state"]["origins"][0]["origin"] == "https://api.example.com"


@pytest.mark.parametrize("bad", _REJECTED_PATHS)
def test_storage_state_rejection_names_its_own_flag(eng_dir, monkeypatch, bad):
    _write_scope(eng_dir)
    with pytest.raises(AssessError) as excinfo:
        kb.run(_browser_args(engagement_dir=str(eng_dir), storage_state=bad))
    message = str(excinfo.value)
    assert message.startswith("browser storage-state must be engagement-relative")
    assert "/engagements/eng/" in message
    assert repr(bad) in message


def test_artifact_path_error_is_honest_when_the_engagement_is_unresolvable():
    """With no engagement there is no key to strip, so the message says so
    rather than naming a key it could not resolve."""
    with pytest.raises(AssessError) as excinfo:
        kb.run(_browser_args(engagement_dir=None, screenshot="/engagements/eng/x.png"))
    assert "/engagements/<this-key>/" in str(excinfo.value)


# --------------------------------------------------------------------------- #
# contract discoverability
# --------------------------------------------------------------------------- #


def test_browser_is_a_target_verb():
    assert "browser" in contracts.KALI_TARGET_VERBS


def test_browser_contract_resolves():
    contract = contracts.get_contract("kali browser")
    assert contract is not None
    assert contract.name == "kali browser"
    # Target-facing verb carries the audit-flag author fields.
    joined = " ".join(contract.author_supplied_fields)
    assert "--technique" in joined
    rendered = contracts.render_contract("kali browser")
    assert "browser" in rendered.lower()


# --------------------------------------------------------------------------- #
# QC: scope routing must not silently drop attribution from the run's OWN target
# --------------------------------------------------------------------------- #


def test_target_not_declared_in_scope_hosts_warns_before_navigating(eng_dir, monkeypatch, capsys):
    # Vigil does not gate execution on scope (`host_admitted` is a predicate, not
    # a gate), and recon-discovered siblings live in `discovered_hosts`, not
    # `hosts`. Under scope routing such a run navigates the real target with NO
    # program attribution — and `kali_output` reports `browser` as
    # self-attributing, so no injection warning fires either. The omission must
    # be loud at dispatch, not buried in `omitted_attribution_origins`.
    _write_scope(eng_dir, hosts=["api.example.com"], required_headers={"X-Bug-Bounty": "researcher"})
    cap = _capture_run(
        monkeypatch,
        _browser_args(url="https://app.example.com/dash", engagement_dir=str(eng_dir)),
    )
    err = capsys.readouterr().err
    assert "app.example.com" in err
    assert "WITHOUT the mandated" in err
    assert "ask the operator to declare it in scope.json `hosts`" in err
    # It stays a warning: the run is still dispatched.
    config = json.loads(cap["cmd"][3])
    assert config["url"] == "https://app.example.com/dash"


def test_declared_target_navigates_without_the_warning(eng_dir, monkeypatch, capsys):
    _write_scope(eng_dir, hosts=["*.example.com"], required_headers={"X-Bug-Bounty": "researcher"})
    _capture_run(
        monkeypatch,
        _browser_args(url="https://app.example.com/dash", engagement_dir=str(eng_dir)),
    )
    assert "WITHOUT the mandated" not in capsys.readouterr().err


def test_attribution_scope_all_suppresses_the_unattributed_warning(eng_dir, monkeypatch, capsys):
    # `all` attributes every origin, so nothing is left unattributed to warn about.
    _write_scope(eng_dir, hosts=["api.example.com"], required_headers={"X-Bug-Bounty": "researcher"})
    _capture_run(
        monkeypatch,
        _browser_args(
            url="https://app.example.com/dash",
            engagement_dir=str(eng_dir),
            attribution_scope="all",
        ),
    )
    assert "WITHOUT the mandated" not in capsys.readouterr().err


def test_declared_navigate_steps_are_checked_too(tmp_path, eng_dir, monkeypatch, capsys):
    # Identity headers already follow declared navigate steps; the attribution
    # check must cover the same hosts or a multi-step workflow leaks an
    # unattributed leg.
    _write_scope(eng_dir, hosts=["app.example.com"], required_headers={"X-Bug-Bounty": "researcher"})
    steps = tmp_path / "steps.json"
    steps.write_text(
        json.dumps([{"action": "navigate", "url": "https://admin.example.com/panel"}]),
        encoding="utf-8",
    )
    _capture_run(
        monkeypatch,
        _browser_args(
            url="https://app.example.com/dash",
            engagement_dir=str(eng_dir),
            steps_file=str(steps),
        ),
    )
    err = capsys.readouterr().err
    assert "admin.example.com" in err
    assert "app.example.com will be" not in err


# --------------------------------------------------------------------------- #
# The printed result stays bounded and says where the rest is.
# --------------------------------------------------------------------------- #


def _driver_output(tmp_path: Path) -> tuple[Path, dict]:
    output = {
        "url": "https://app.example.com/",
        "screenshot": "scans/browser/app.png",
        "dom_path": "scans/browser/app.html",
        "network": [
            {"event": "request", "method": "GET", "url": f"https://app.example.com/a{n}",
             "resource_type": "script", "header_names": ["accept"]}
            for n in range(300)
        ],
        "console": [{"type": "log", "text": f"line {n}"} for n in range(60)],
        "route_candidates": [
            {"method": "GET", "origin": "https://app.example.com", "path": f"/a{n}",
             "resource_type": "script"}
            for n in range(120)
        ],
        "dropped": {"network": 40},
        "http_status": 200,
        "title": "Acme",
        "screenshot_ok": True,
    }
    path = tmp_path / "run.out"
    path.write_text(json.dumps(output) + "\n", encoding="utf-8")
    return path, output


def test_the_printed_result_names_the_driver_by_digest_not_its_source(monkeypatch, tmp_path):
    stdout_path, _output = _driver_output(tmp_path)

    def recorder(cmd, *, tool_name, **kwargs):
        result = _mk_result()
        result.stdout_path = str(stdout_path)
        result.resolved_argv = list(cmd)
        return result

    monkeypatch.setattr(kb, "kali_exec", recorder)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        kb.run(_browser_args(har_out="scans/browser/app.har"))
    printed = json.loads(out.getvalue())

    assert kb._BROWSER_DRIVER not in printed["resolved_argv"]
    digest = __import__("hashlib").sha256(kb._BROWSER_DRIVER.encode()).hexdigest()
    assert any(digest in token for token in printed["resolved_argv"])
    assert len(out.getvalue()) < 16_000

    preview = printed["stdout_preview"]
    summary = json.loads(preview.splitlines()[0])
    assert summary["title"] == "Acme" and summary["http_status"] == 200
    assert len(summary["network"]) < 300
    omitted = preview.splitlines()[1]
    assert str(stdout_path) in omitted
    assert "scans/browser/app.har" in omitted and "scans/browser/app.html" in omitted
    assert "network" in omitted and "40" in omitted


def test_a_small_driver_result_is_printed_whole(monkeypatch, tmp_path):
    path = tmp_path / "run.out"
    path.write_text(json.dumps({"url": "https://app.example.com/", "network": [], "title": "Acme"}) + "\n")

    def recorder(cmd, *, tool_name, **kwargs):
        result = _mk_result()
        result.stdout_path = str(path)
        return result

    monkeypatch.setattr(kb, "kali_exec", recorder)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        kb.run(_browser_args())
    preview = json.loads(out.getvalue())["stdout_preview"]

    assert json.loads(preview)["title"] == "Acme"
    assert "omitted" not in preview


def test_a_large_evaluated_result_is_cut_and_the_cut_named(monkeypatch, tmp_path):
    """An eval result is page-sized; the printed preview keeps the kali preview
    cap and names each cut value and the stdout file that holds it whole."""
    eval_result = {"html": "<div>Acme</div>" * 140_000}
    step_result = ["https://app.example.com/item/" + str(n) for n in range(40_000)]
    path = tmp_path / "run.out"
    path.write_text(json.dumps({
        "url": "https://app.example.com/", "title": "Acme", "http_status": 200,
        "dom_path": "scans/browser/app.html", "eval_result": eval_result,
        "steps": [
            {"index": 0, "action": "eval", "status": "completed", "result": step_result},
            {"index": 1, "action": "eval", "status": "completed", "result": 7},
        ],
    }) + "\n", encoding="utf-8")

    def recorder(cmd, *, tool_name, **kwargs):
        result = _mk_result()
        result.stdout_path = str(path)
        return result

    monkeypatch.setattr(kb, "kali_exec", recorder)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        kb.run(_browser_args(har_out="scans/browser/app.har"))
    preview = json.loads(out.getvalue())["stdout_preview"]

    summary_line, omitted = preview.splitlines()
    assert len(summary_line.encode("utf-8")) <= 32_768
    summary = json.loads(summary_line)
    assert summary["title"] == "Acme" and summary["steps"][1]["result"] == 7
    compact = {"ensure_ascii": False, "separators": (",", ":")}
    assert json.dumps(eval_result, **compact).startswith(summary["eval_result"])
    assert json.dumps(step_result, **compact).startswith(summary["steps"][0]["result"])
    assert "eval_result" in omitted and "steps[0].result" in omitted
    assert "steps[1].result" not in omitted
    assert str(path) in omitted
    assert "scans/browser/app.har" in omitted and "scans/browser/app.html" in omitted


def test_the_driver_counts_what_its_own_caps_drop():
    for key in ("network", "console", "route_candidates"):
        assert f'result["dropped"]["{key}"]' in kb._BROWSER_DRIVER
