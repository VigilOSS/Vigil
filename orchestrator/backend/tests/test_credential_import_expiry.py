"""Identity usability from Vigil's own output: import formats and expiry.

A browser-exported cookie jar (Playwright ``storageState`` or a cookie list) is
accepted by the credential store, a bearer JWT's ``exp`` becomes the stored
``expires_at``, and the operator CLI and resume brief say when the store holds
nothing usable. The backend runs for real through the FastAPI TestClient; the
CLI's one network boundary (``vigil_cli.auth._api``) is bridged onto it.
"""
from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from test_engagements_api import write_engagement

KEY = "2026-03-30-120000-example"
BASE = f"/engagements/{KEY}/credentials"


def _seed(client, isolate_settings) -> Path:
    eng = write_engagement(isolate_settings["engagements_dir"], KEY)
    assert client.get("/engagements").status_code == 200
    return eng


def _epoch(delta: timedelta) -> float:
    return (datetime.now(timezone.utc) + delta).timestamp()


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _jwt(claims: dict) -> str:
    def segment(value: dict) -> str:
        raw = json.dumps(value).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{segment({'alg': 'none', 'typ': 'JWT'})}.{segment(claims)}.sig"


def _playwright_cookie(name: str, value: str, domain: str, expires: float) -> dict:
    return {
        "name": name,
        "value": value,
        "domain": domain,
        "path": "/",
        "expires": expires,
        "httpOnly": True,
        "secure": True,
        "sameSite": "Lax",
    }


# ── A1: storageState / cookie-list import ─────────────────────────────────────


def test_put_accepts_playwright_storage_state(client, isolate_settings):
    _seed(client, isolate_settings)
    sid_expiry = _epoch(timedelta(hours=2))
    state = {
        "cookies": [
            _playwright_cookie("sessionid", "s-123", ".app.acme.example", sid_expiry),
            _playwright_cookie("_ga", "GA1.2", ".acme.example", _epoch(timedelta(days=400))),
            _playwright_cookie("_gat", "1", ".acme.example", _epoch(timedelta(minutes=1))),
        ],
        "origins": [{"origin": "https://app.acme.example", "localStorage": [{"name": "k", "value": "v"}]}],
    }

    response = client.put(f"{BASE}/user_a", json=state)

    assert response.status_code == 200, response.text
    material = response.json()
    assert material["cookies"] == {"sessionid": "s-123", "_ga": "GA1.2", "_gat": "1"}
    buckets = {bucket["host"]: bucket["cookies"] for bucket in material["host_cookies"]}
    assert buckets == {
        "app.acme.example": {"sessionid": "s-123"},
        "acme.example": {"_ga": "GA1.2", "_gat": "1"},
    }
    assert material["state"] == "available"
    # The session-anchor cookie decides the identity's expiry, not the
    # one-minute analytics throttle cookie.
    assert material["expires_at"] == _iso(sid_expiry)
    # Non-cookie storageState data is preserved verbatim, not dropped.
    assert material["origins"] == state["origins"]


def test_cookie_list_without_session_anchor_expires_only_when_every_cookie_has(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    later = _epoch(timedelta(hours=5))
    cookies = [
        _playwright_cookie("acme_auth", "a", "acme.example", _epoch(timedelta(hours=1))),
        _playwright_cookie("acme_pref", "b", "acme.example", later),
    ]
    material = client.put(f"{BASE}/user_a", json={"cookies": cookies}).json()
    assert material["expires_at"] == _iso(later)

    # A browser-session cookie (Playwright expires=-1) has no client-side end,
    # so nothing bounds the identity.
    cookies.append(_playwright_cookie("acme_tab", "c", "acme.example", -1))
    material = client.put(f"{BASE}/user_b", json={"cookies": cookies}).json()
    assert material["expires_at"] is None


def test_cookie_expiry_reads_in_scope_cookies_before_an_identity_provider_jar(
    client, isolate_settings
):
    """A browser export carries every site the login visited; the IdP's expired
    session cookie does not expire the in-scope app session."""
    _seed(client, isolate_settings)  # scope: example.com
    cookies = [
        {**_playwright_cookie("connect.sid", "app", "app.example.com", -1), "session": True},
        _playwright_cookie("session", "idp", "login.idp.example", _epoch(timedelta(hours=-1))),
    ]

    material = client.put(f"{BASE}/user_a", json={"cookies": cookies}).json()

    assert material["expires_at"] is None


def test_cookie_list_rejects_an_entry_without_a_name(client, isolate_settings):
    _seed(client, isolate_settings)
    response = client.put(f"{BASE}/user_a", json={"cookies": [{"value": "x"}]})
    assert response.status_code == 422
    assert "name" in response.text


# ── A2: bearer staleness from the JWT exp ──────────────────────────────────────


def test_bearer_jwt_exp_becomes_expires_at(client, isolate_settings):
    _seed(client, isolate_settings)
    exp = int(_epoch(timedelta(minutes=30)))
    token = _jwt({"sub": "acme-user", "exp": exp})

    via_header = client.put(
        f"{BASE}/user_a", json={"headers": {"Authorization": f"Bearer {token}"}}
    ).json()
    via_tokens = client.put(f"{BASE}/user_b", json={"tokens": {"access_token": token}}).json()

    assert via_header["expires_at"] == _iso(exp)
    assert via_tokens["expires_at"] == _iso(exp)


def test_explicit_expires_at_wins_over_the_jwt_exp(client, isolate_settings):
    _seed(client, isolate_settings)
    token = _jwt({"sub": "acme-user", "exp": int(_epoch(timedelta(hours=1)))})
    material = client.put(
        f"{BASE}/user_a",
        json={"tokens": {"access_token": token}, "expires_at": "2030-01-01T00:00:00Z"},
    ).json()
    assert material["expires_at"] == "2030-01-01T00:00:00Z"


def test_editing_in_a_fresh_bearer_rederives_a_derived_expiry(client, isolate_settings):
    """`auth edit` PUTs back the record it read, derived expires_at included."""
    _seed(client, isolate_settings)
    old_exp = int(_epoch(timedelta(minutes=5)))
    new_exp = int(_epoch(timedelta(days=1)))
    client.put(f"{BASE}/user_a", json={"tokens": {"access_token": _jwt({"exp": old_exp})}})
    edited = client.get(f"{BASE}/user_a").json()
    assert edited["expires_at"] == _iso(old_exp)
    edited["tokens"] = {"access_token": _jwt({"exp": new_exp})}

    material = client.put(f"{BASE}/user_a", json=edited).json()

    assert material["expires_at"] == _iso(new_exp)


def test_editing_keeps_an_explicit_expiry(client, isolate_settings):
    _seed(client, isolate_settings)
    client.put(
        f"{BASE}/user_a",
        json={"tokens": {"access_token": _jwt({"exp": int(_epoch(timedelta(minutes=5)))})},
              "expires_at": "2030-01-01T00:00:00Z"},
    )
    edited = client.get(f"{BASE}/user_a").json()
    edited["tokens"] = {"access_token": _jwt({"exp": int(_epoch(timedelta(days=1)))})}

    material = client.put(f"{BASE}/user_a", json=edited).json()

    assert material["expires_at"] == "2030-01-01T00:00:00Z"


def test_capture_of_a_refreshed_bearer_moves_expires_at(client, isolate_settings):
    _seed(client, isolate_settings)
    first_exp = int(_epoch(timedelta(minutes=5)))
    second_exp = int(_epoch(timedelta(hours=1)))
    for exp in (first_exp, second_exp):
        token = _jwt({"sub": "acme-user", "iss": "https://idp.acme.example", "exp": exp})
        response = client.post(
            f"{BASE}/capture",
            json={"host": "api.acme.example", "headers": {"Authorization": f"Bearer {token}"}},
        )
        assert response.status_code == 200, response.text
    identities = client.get(BASE).json()["identities"]
    assert len(identities) == 1
    assert next(iter(identities.values()))["expires_at"] == _iso(second_exp)


# ── vigil auth import / status against the real store ─────────────────────────


@pytest.fixture
def cli_engagement(client, isolate_settings, monkeypatch):
    """Route ``vigil_cli.auth._api`` onto the TestClient backend."""
    from vigil_cli import auth as auth_module

    eng = _seed(client, isolate_settings)

    def bridged_api(engagement_dir, method, path="", payload=None):
        key = Path(engagement_dir).name
        response = client.request(
            method, f"/engagements/{key}/credentials{path}", json=payload
        )
        if response.status_code == 404 and method == "GET":
            return {}
        if response.status_code >= 400:
            raise SystemExit(f"HTTP {response.status_code}: {response.text}")
        return response.json() if response.content else {}

    monkeypatch.setattr(auth_module, "_api", bridged_api)
    return eng


def test_auth_import_accepts_a_bare_cookie_list(cli_engagement, tmp_path, capsys):
    from vigil_cli import auth as auth_module

    source = tmp_path / "cookies.json"
    source.write_text(
        json.dumps([_playwright_cookie("sid", "abc", "acme.example", _epoch(timedelta(hours=1)))]),
        encoding="utf-8",
    )

    auth_module.import_auth(cli_engagement, str(source), "user_a")

    stored = auth_module.read_identity(cli_engagement, "user_a")
    assert stored["cookies"] == {"sid": "abc"}
    assert "expired" not in capsys.readouterr().err


def test_auth_import_warns_when_everything_imported_is_expired(
    cli_engagement, tmp_path, capsys
):
    from vigil_cli import auth as auth_module

    past = _epoch(timedelta(hours=-3))
    source = tmp_path / "state.json"
    source.write_text(
        json.dumps(
            {
                "cookies": [
                    _playwright_cookie("sid", "abc", "acme.example", past),
                    _playwright_cookie("pref", "x", "acme.example", _epoch(timedelta(hours=-1))),
                ],
                "origins": [],
            }
        ),
        encoding="utf-8",
    )

    auth_module.import_auth(cli_engagement, str(source), "user_a")

    err = capsys.readouterr().err
    assert "user_a" in err
    assert "already expired" in err
    assert _iso(past) in err


def test_auth_status_distinguishes_empty_store_from_expired_identity(
    cli_engagement, capsys
):
    from vigil_cli import auth as auth_module

    empty = auth_module.status_line(cli_engagement)
    assert "no identity imported" in empty
    assert "vigil auth import" in empty

    token = _jwt({"sub": "acme-user", "exp": int(_epoch(timedelta(minutes=-10)))})
    auth_module._api(
        cli_engagement, "PUT", "/user_a",
        {"headers": {"Authorization": f"Bearer {token}"}, "make_active": True},
    )
    expired = auth_module.status_line(cli_engagement)
    assert "stale=true" in expired
    assert "expired" in expired.split("stale=true", 1)[1]
    assert "no identity imported" not in expired
    assert "--identity user_a" in expired  # the re-import targets the expired identity

    live = _jwt({"sub": "acme-user", "exp": int(_epoch(timedelta(hours=1)))})
    auth_module._api(
        cli_engagement, "PUT", "/user_a",
        {"headers": {"Authorization": f"Bearer {live}"}, "make_active": True},
    )
    assert "stale=false" in auth_module.status_line(cli_engagement)


# ── A4: resume brief names an unusable auth store ─────────────────────────────


def test_resume_brief_auth_store_flags_empty_and_fully_expired_store(client, isolate_settings):
    _seed(client, isolate_settings)
    brief_url = f"/engagements/{KEY}/assessment/resume-brief"

    empty = client.get(brief_url).json()["auth_store"]
    assert empty["identity_count"] == 0
    assert "vigil auth import" in empty["notice"]

    client.put(
        f"{BASE}/user_a",
        json={"cookies": {"sid": "a"}, "expires_at": "2020-01-01T00:00:00Z", "make_active": True},
    )
    expired = client.get(brief_url).json()["auth_store"]
    assert expired["identity_count"] == 1
    assert expired["usable_count"] == 0
    assert "expired" in expired["notice"]
    assert "vigil auth import" in expired["notice"]

    client.put(f"{BASE}/user_b", json={"cookies": {"sid": "b"}})
    usable = client.get(brief_url).json()["auth_store"]
    assert usable["usable_count"] == 1
    assert usable["notice"] == ""


def test_resume_brief_auth_store_counts_identities_disabled_for_requests_as_unusable(
    client, isolate_settings
):
    _seed(client, isolate_settings)
    client.put(f"{BASE}/user_a", json={"cookies": {"sid": "a"}, "use_for_requests": False})

    section = client.get(f"/engagements/{KEY}/assessment/resume-brief").json()["auth_store"]

    assert section["usable_count"] == 0
    assert section["disabled_count"] == 1
    assert "1 disabled for requests" in section["notice"]
