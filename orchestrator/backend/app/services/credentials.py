"""Engagement credential store service (centralized — replaces auth.json).

Wraps :mod:`app.db` credential CRUD with the merge + named-identity logic the
proxy capture path and the ``vigil auth`` CLI need. The named-identity model is
preserved end to end: an engagement holds N identities and exactly one is
active (resolved when no ``--identity`` is requested).

The proxy used to merge captured cookies into ``auth.json`` itself; that merge
now lives here (:func:`capture_material`) so the mitmproxy addon stays a thin
HTTP client and the merge is unit-tested server-side.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlparse

from .. import db

DEFAULT_IDENTITY = "default"

# Session-anchor cookie NAMES (case-insensitive). A capture's identity is derived
# from these plus a JWT/bearer anchor, so the same login coalesces (refresh) while
# a genuinely-distinct login appends (multi-identity IDOR/BOLA). Deliberately
# generic (no per-provider hardcoding): a rotating anti-CSRF cookie or a per-client
# stickiness cookie (AWSALB) is high-entropy too, so keying on "any high-entropy
# cookie" would either churn on every reload or wrongly merge two accounts. Keeping
# the anchor hint-scoped is what makes reload-refresh and shared-cookie-no-merge
# both correct.
_SESSION_HINT_COOKIE_NAMES = frozenset(
    {
        "sid", "sessionid", "session", "sess", "jsessionid", "phpsessid",
        "asp.net_sessionid", "connect.sid", "laravel_session", "_session",
        "mrhsession", "smsession",
    }
)

# JWT payload claims used as a stable identity anchor, in priority order. A `sub`
# is stable across a token refresh, so the same user's refreshed bearer coalesces
# to one row while a different subject appends.
_JWT_ANCHOR_CLAIMS = ("sub", "uid", "user_id", "email")

# Human-readable identity-label charset + length cap. A derived `cap-<label>` name
# is used as a DB identity key and shown in `vigil auth list`, so it must be
# lowercase and restricted to filesystem/label-safe characters.
_LABEL_SAFE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._-")
_LABEL_MAX_LEN = 40

# Token dict keys (case-insensitive) whose value may hold a bearer credential —
# mirrors proxy_addon.BEARER_TOKEN_PRIORITY so the derivation sees the same bearer
# the addon would synthesize into an Authorization header.
_BEARER_TOKEN_KEYS = ("access_token", "id_token", "jwt")
_NON_BEARER_VALUES = frozenset({"bearer", "basic"})

# Fields stored in typed columns or used as control flags — everything else in
# an upsert payload is preserved verbatim in raw_json.
# Set in the stored extras when ``expires_at`` was derived from the material.
_EXPIRY_DERIVED_KEY = "expires_at_derived"

_MODELED_KEYS = frozenset(
    {
        "identity_name", "mode", "state", "use_for_requests", "auth_context",
        "is_active", "cookies", "headers", "tokens", "host_cookies", "notes",
        "expires_at", "created_at", "last_seen_at", "liveness_verdict",
        "last_probed_at", "updated_at", "make_active", "principal_id", "mfa_factor",
    }
)


def _is_session_hint_cookie(name: str) -> bool:
    lowered = name.lower()
    if lowered in _SESSION_HINT_COOKIE_NAMES:
        return True
    return "session" in re.split(r"[^a-z0-9]+", lowered)


def load_identities(
    engagement_id: int,
    *,
    host: str | None = None,
    include_dead: bool = False,
) -> dict[str, Any]:
    """Return ``{"identities": {name: material}, "active_identity": name}``.

    Mirrors the shape the legacy ``identity.load_identities`` produced from
    auth.json, so runtime consumers are storage-agnostic. ``host`` filters to
    sessions usable at that host (subdomain-aware); ``include_dead`` surfaces
    probe-proven-dead sessions that are hidden by default.
    """
    active_material = db.get_active_credential(engagement_id)
    active = (
        str(active_material.get("identity_name") or DEFAULT_IDENTITY)
        if active_material is not None
        else DEFAULT_IDENTITY
    )
    rows = db.list_credentials(engagement_id, host=host, include_dead=include_dead)
    rows = [_project_list_liveness(row, requested_host=host) for row in rows]
    identities = {row["identity_name"]: row for row in rows}
    return {"identities": identities, "active_identity": active}


def _project_list_liveness(
    material: dict[str, Any], *, requested_host: str | None
) -> dict[str, Any]:
    """Return the effective liveness view for one listed identity.

    ``expires_at`` is authoritative over a cached verdict: once it has passed,
    a live or unknown verdict observed before it (or no verdict at all)
    projects as ``expired``. A probe observed after expiry still describes the
    session, because it looked at the target after the token's declared end;
    that includes a scoped probe this listing cannot promote, which therefore
    stays ``unknown``. A probe-proven ``dead`` stays ``dead``.
    """
    projected = _project_observed_liveness(material, requested_host=requested_host)
    if projected.get("liveness_verdict") == "dead":
        return projected
    expires_at = _parse_utc(projected.get("expires_at"))
    if expires_at is None or expires_at > datetime.now(timezone.utc):
        return projected
    probed_at = _parse_utc(projected.get("last_probed_at"))
    if probed_at is not None:
        observed_after_expiry = probed_at > expires_at
    else:
        observed_after_expiry = any(
            (observed_at := _parse_utc(item.get("observed_at"))) is not None
            and observed_at > expires_at
            for item in (material.get("liveness_observations") or [])
            if isinstance(item, dict) and item.get("fresh") is True
        )
    if not observed_after_expiry:
        projected["liveness_verdict"] = "expired"
    return projected


def _parse_utc(value: Any) -> datetime | None:
    raw = str(value or "").strip().replace("Z", "+00:00")
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _project_observed_liveness(
    material: dict[str, Any], *, requested_host: str | None
) -> dict[str, Any]:
    """Return the observed (probe-derived) liveness view for one identity.

    The typed ``liveness_verdict``/``last_probed_at`` columns predate scoped
    observations and are only a legacy global projection.  A later origin-scoped
    probe must therefore win when the list has a defensible host (an explicit
    ``--host`` or exactly one usable cookie host).  Without such a host, a newer
    scoped observation cannot be truthfully promoted to a global verdict, so the
    aggregate is ``unknown`` at that observation's time.

    This is a read projection only.  It neither mutates credential lifecycle
    state nor crosses identity rows, and expired scoped observations never win.
    """
    projected = dict(material)
    observations = [
        {
            "scope_key": str(item.get("scope_key") or ""),
            "verdict": str(item.get("verdict") or ""),
            "observed_at": str(item.get("observed_at") or ""),
            "typed": True,
        }
        for item in (material.get("liveness_observations") or [])
        if isinstance(item, dict)
        and item.get("fresh") is True
        and str(item.get("verdict") or "") in {"live", "dead", "unknown"}
        and str(item.get("observed_at") or "")
    ]
    legacy_verdict = str(material.get("liveness_verdict") or "")
    legacy_probed_at = str(material.get("last_probed_at") or "")
    if legacy_verdict in {"live", "dead", "unknown"} and legacy_probed_at:
        observations.append(
            {
                "scope_key": "",
                "verdict": legacy_verdict,
                "observed_at": legacy_probed_at,
                "typed": False,
            }
        )
    if not observations:
        if legacy_verdict == "dead" and material.get("state") != "dead":
            projected["liveness_verdict"] = "unknown"
            projected["last_probed_at"] = None
        return projected

    host = _normalized_host(requested_host or "")
    if not host:
        material_hosts = {
            normalized
            for bucket in (material.get("host_cookies") or [])
            if isinstance(bucket, dict)
            and isinstance(bucket.get("cookies"), dict)
            and bucket["cookies"]
            if (normalized := _normalized_host(str(bucket.get("host") or "")))
        }
        if len(material_hosts) == 1:
            host = next(iter(material_hosts))

    if host:
        compatible = [
            item
            for item in observations
            if not item["scope_key"]
            or _origin_host(item["scope_key"]) == host
        ]
        if compatible:
            chosen = max(compatible, key=_liveness_order_key)
            projected["liveness_verdict"] = chosen["verdict"]
            projected["last_probed_at"] = chosen["observed_at"]
        return projected

    chosen = max(observations, key=_liveness_order_key)
    if chosen["scope_key"]:
        # An unscoped list cannot claim that one application-scoped observation
        # is the identity's global status.  Nor can its timestamp be shown as an
        # unqualified "last probed" time: doing so beside ``unknown`` still
        # implies the scoped verdict applies everywhere.
        projected["liveness_verdict"] = "unknown"
        projected["last_probed_at"] = None
    elif chosen["verdict"] == "dead" and material.get("state") != "dead":
        # ``state=available`` is the lifecycle authority.  A legacy global dead
        # column beside it is stale/incompatible state (commonly left by an old
        # probe before refreshed material or scoped liveness existed), never a
        # current death verdict.
        projected["liveness_verdict"] = "unknown"
        projected["last_probed_at"] = None
    else:
        projected["liveness_verdict"] = chosen["verdict"]
        projected["last_probed_at"] = chosen["observed_at"]
    return projected


def _normalized_host(value: str) -> str:
    raw = str(value or "").strip().rstrip(".")
    if not raw:
        return ""
    try:
        parsed = urlparse(raw if "://" in raw else f"//{raw}")
        return str(parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def _origin_host(scope_key: str) -> str:
    try:
        parsed = urlparse(scope_key)
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"}:
        return ""
    return str(parsed.hostname or "").rstrip(".").lower()


def _liveness_order_key(item: dict[str, Any]) -> tuple[datetime, bool]:
    observed_at = _parse_utc(item.get("observed_at")) or datetime.min.replace(
        tzinfo=timezone.utc
    )
    return observed_at, bool(item.get("typed"))


def resolve_identity(
    engagement_id: int,
    requested: str | None,
    *,
    scope_key: str = "",
    record_use: bool = True,
) -> tuple[str | None, dict[str, Any]]:
    """Resolve a ``--identity`` request, matching legacy semantics.

    * ``requested`` is None -> the active identity, or ``(None, {})`` when the
      engagement declares no identities (caller keeps legacy auth_context).
    * known identity -> that identity's material.
    * unknown identity -> ``(requested, {})`` so the caller can warn while the
      requested name is still recorded as the probe's auth_context.

    ``record_use`` (default True) is the resolve-for-replay contract: this is the
    path kali identity injection and the browser identity path take before putting
    the session on the wire, so a hit counts as a USE and refreshes
    ``last_seen_at`` — an identity that is actively being replayed must not age
    into ``stale`` while it is in use.

    A caller that only INSPECTS the record (``auth status`` without ``--probe``)
    passes ``record_use=False``. Recording a use there would be a lie with teeth:
    the 8-hour stale flag and the 5-day purge both key off ``last_seen_at``, so a
    status view on a loop would keep an unused, never-probed session looking fresh
    forever and print a misleading age while doing it.
    """
    if requested is None:
        material = db.get_active_credential(engagement_id, touch=record_use)
        if material is None:
            return (None, {})
        return (str(material.get("identity_name") or DEFAULT_IDENTITY), material)
    requested = requested.strip()
    material = db.get_credential(engagement_id, requested, touch=record_use)
    if material is not None:
        return (requested, material)
    aliased = db.resolve_credential_alias(
        engagement_id, requested, scope_key, touch=record_use
    )
    if aliased is not None:
        return (str(aliased["identity_name"]), aliased)
    return (requested, {})


def upsert_material(
    engagement_id: int,
    identity_name: str,
    material: dict[str, Any],
    *,
    make_active: bool = False,
) -> dict[str, Any]:
    """Insert/replace one identity's material from a full payload dict.

    ``cookies`` may be a name->value map or a browser-exported cookie list
    (see :func:`_cookie_list_material`). An explicit ``expires_at`` is stored as
    given; without one it is derived from the material itself — the cookie
    list's expiry and the replayed bearer JWT's ``exp`` — so staleness is known
    whenever the material states it (:func:`_derived_expires_at`). A derived
    value restated unchanged on a later write is derived again.
    """
    existing = db.get_credential(engagement_id, identity_name) or {}
    raw_cookies = material.get("cookies")
    headers = _as_dict(material.get("headers"))
    tokens = _as_dict(material.get("tokens"))
    host_cookies = material.get("host_cookies")
    host_cookies = list(host_cookies) if isinstance(host_cookies, list) else []
    cookie_expiry: datetime | None = None
    if isinstance(raw_cookies, list):
        cookies, imported_buckets, cookie_expiry = _cookie_list_material(
            raw_cookies, in_scope=_scope_admits(engagement_id)
        )
        host_cookies = _merge_host_buckets(host_cookies, imported_buckets)
    else:
        cookies = _as_dict(raw_cookies)
    # A derived expiry is marked so a read-modify-write (`vigil auth edit`, a
    # re-imported export) that restates it unchanged re-derives from the new
    # material instead of freezing the old token's expiry as if explicit.
    stated = material.get("expires_at")
    restated_derived = (
        bool(stated)
        and existing.get(_EXPIRY_DERIVED_KEY) is True
        and stated == existing.get("expires_at")
    )
    if stated and not restated_derived:
        expires_at, derived = stated, False
    else:
        expires_at = _derived_expires_at(cookie_expiry, _replayed_bearer_expiry(material))
        derived = expires_at is not None
    has_material = bool(cookies or headers or tokens)
    mode = str(material.get("mode") or "manual")
    state = str(material.get("state") or ("available" if has_material else "missing"))
    # raw_json preserves ONLY fields we don't model as typed columns, so weird
    # session shapes survive without re-surfacing control flags on read.
    extras = {k: v for k, v in material.items() if k not in _MODELED_KEYS}
    extras.pop(_EXPIRY_DERIVED_KEY, None)
    if derived:
        extras[_EXPIRY_DERIVED_KEY] = True
    return db.upsert_credential(
        engagement_id,
        identity_name,
        principal_id=str(
            material.get("principal_id") or existing.get("principal_id") or ""
        ),
        mfa_factor=str(
            material.get("mfa_factor") or existing.get("mfa_factor") or ""
        ),
        mode=mode,
        state=state,
        use_for_requests=bool(material.get("use_for_requests", True)),
        auth_context=str(material.get("auth_context") or "authenticated"),
        cookies=cookies,
        headers=headers,
        tokens=tokens,
        host_cookies=host_cookies,
        raw=extras,
        notes=str(material.get("notes") or ""),
        expires_at=expires_at,
        make_active=make_active,
    )


# Browser cookie exporters' expiry keys: Playwright ``expires`` (epoch seconds,
# ``-1`` for a browser-session cookie) and extension ``expirationDate``.
_COOKIE_EXPIRY_KEYS = ("expires", "expirationDate")


def _scope_admits(engagement_id: int) -> Callable[[str], bool] | None:
    """The engagement's coverage scope admission for a host, or None without a scope."""
    from .scope_admission import coverage_admitted_host
    from .state_manager.coverage import _engagement_scope_admission

    engagement = db.get_engagement_by_id(engagement_id)
    admission = _engagement_scope_admission(engagement) if engagement is not None else None
    if admission is None:
        return None
    allow, deny = admission
    return lambda host: coverage_admitted_host(host, allow, deny)


def _cookie_list_material(
    entries: list[Any],
    *,
    in_scope: Callable[[str], bool] | None = None,
) -> tuple[dict[str, str], list[dict[str, Any]], datetime | None]:
    """Convert a browser-exported cookie list into store material.

    Returns ``(flat cookies, host buckets, expiry)``. When every cookie carries a
    ``domain`` each lands in the host bucket for that domain (leading dot
    stripped; buckets match subdomains at replay) and the flat view is their
    display union; a list with any domain-less cookie keeps the flat view only,
    because replay ignores the flat view wherever host buckets exist.

    The expiry is read from the cookies that carry the session: those whose
    ``domain`` the engagement scope admits (``in_scope``), or every cookie when
    none is in scope, so an identity provider's jar in the same export does not
    decide the app session's expiry. When any of those cookies
    is named like a session anchor (:data:`_SESSION_HINT_COOKIE_NAMES`), it is the
    earliest expiry among those anchors: the session ends with the first. With
    no anchor it is the latest expiry of all cookies, and none if any cookie is
    browser-session scoped: without knowing which cookie carries the session,
    only "every cookie has expired" proves the identity expired, so a
    short-lived analytics cookie cannot mark it expired.
    """
    cookies = [entry for entry in entries if isinstance(entry, dict) and entry.get("name")]
    flat: dict[str, str] = {}
    buckets: dict[str, dict[str, str]] = {}
    scoped = bool(cookies) and all(str(entry.get("domain") or "").strip() for entry in cookies)
    for entry in cookies:
        name = str(entry["name"])
        value = str(entry.get("value") or "")
        flat[name] = value
        if scoped:
            host = str(entry["domain"]).strip().lstrip(".").rstrip(".").lower()
            buckets.setdefault(host, {})[name] = value
    basis = [
        entry
        for entry in cookies
        if in_scope is not None
        and (domain := str(entry.get("domain") or "").strip().lstrip(".").rstrip(".").lower())
        and in_scope(domain)
    ] or cookies
    anchors = [entry for entry in basis if _is_session_hint_cookie(str(entry["name"]))]
    if anchors:
        known = [expiry for entry in anchors if (expiry := _cookie_expiry(entry)) is not None]
        expiry = min(known) if known else None
    else:
        expiries = [_cookie_expiry(entry) for entry in basis]
        bounded = [item for item in expiries if item is not None]
        expiry = max(bounded) if bounded and len(bounded) == len(expiries) else None
    return flat, [{"host": host, "cookies": jar} for host, jar in buckets.items()], expiry


def _cookie_expiry(entry: dict[str, Any]) -> datetime | None:
    """One exported cookie's expiry, or ``None`` for a browser-session cookie."""
    if entry.get("session") is True:
        return None
    for key in _COOKIE_EXPIRY_KEYS:
        value = entry.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            continue
        try:
            return datetime.fromtimestamp(float(value), timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    return None


def _merge_host_buckets(
    existing: list[Any], incoming: list[dict[str, Any]]
) -> list[Any]:
    """Overlay imported host buckets onto supplied ones, matching by host."""
    merged = list(existing)
    index = {
        str(bucket.get("host", "")).lower(): position
        for position, bucket in enumerate(merged)
        if isinstance(bucket, dict) and bucket.get("host")
    }
    for bucket in incoming:
        position = index.get(bucket["host"])
        if position is None:
            index[bucket["host"]] = len(merged)
            merged.append(bucket)
        else:
            jar = dict(merged[position].get("cookies") or {})
            jar.update(bucket["cookies"])
            merged[position] = {**merged[position], "cookies": jar}
    return merged


def _replayed_bearer(material: dict[str, Any]) -> str:
    """The bearer replay injects for this material.

    Mirrors replay precedence (``assess.lib.kali._identity_header_pairs``): an
    ``Authorization: Bearer`` header first, then ``_identity_bearer_token``'s
    legacy top-level fields and ``tokens`` keys.
    """
    for name, value in _as_dict(material.get("headers")).items():
        if str(name).lower() == "authorization" and isinstance(value, str):
            stripped = value.strip()
            return stripped[7:].strip() if stripped.lower().startswith("bearer ") else ""
    for value in (material.get("token"), material.get("bearer")):
        if isinstance(value, str) and value.strip():
            return value.strip()
    tokens = _as_dict(material.get("tokens"))
    for key in ("access_token", "accessToken", "bearer", "token", "id_token", "idToken"):
        value = tokens.get(key)
        if isinstance(value, str) and value.strip():
            stripped = value.strip()
            return stripped[7:].strip() if stripped.lower().startswith("bearer ") else stripped
    return ""


def _replayed_bearer_expiry(material: dict[str, Any]) -> datetime | None:
    """The replayed bearer JWT's ``exp`` (decoded, never verified), if any."""
    bearer = _replayed_bearer(material)
    claims = _jwt_payload(bearer) if bearer else None
    exp = claims.get("exp") if claims else None
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return None
    try:
        return datetime.fromtimestamp(float(exp), timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _derived_expires_at(*candidates: datetime | None) -> str | None:
    """The later of the expiries the material states, as the stored ISO form.

    Either the cookie session or the bearer may be what authenticates, so the
    identity is not called expired while one of them is still valid.
    """
    known = [candidate for candidate in candidates if candidate is not None]
    if not known:
        return None
    return max(known).strftime("%Y-%m-%dT%H:%M:%SZ")


def derive_capture_identity(
    cookies: dict[str, str],
    headers: dict[str, str],
    tokens: dict[str, str],
    *,
    host: str = "",
) -> str | None:
    """Derive a deterministic, stateless capture ``identity_name`` from a
    capture's session-anchor material — or ``None`` when there is none.

    This is the churn fix + the multi-identity key (2026-07). The same login
    (same anchor) hashes to the same ``cap-<sha1>`` name so the existing UPSERT
    REFRESHES one row; a genuinely-distinct login (different anchor) yields a
    different name so it APPENDS a new row.

    When the capture carries an identifiable PRINCIPAL — a decoded JWT
    ``sub``/``uid``/``user_id``/``email`` claim — the name is a human-readable
    ``cap-<sanitized-claim>`` (e.g. ``cap-acme-user``) instead of the opaque hash,
    so ``vigil auth list``/``show`` can tell account A from account B for
    IDOR/BOLA cross-account testing. The label derives from the DURABLE claim
    (stable across a token refresh), NEVER from a rotating cookie value, so
    refreshes of the same login still coalesce to one row. Stable JWT issuer and
    audience context scopes that principal across tenants/apps; when both claims
    are absent, the normalized capture host is the fail-distinct fallback. A
    short hash suffix is appended only when sanitization is lossy, so two distinct
    principals whose claims sanitize to the same label never wrongly share a row.
    A capture with no identifiable principal (cookie-only, opaque bearer) keeps
    ``cap-<sha1>``.
    Anchor material, in order:

    * **anchor cookies** — cookies whose NAME is in the generic session-hint set
      (:data:`_SESSION_HINT_COOKIE_NAMES`, case-insensitive). If none match, the
      fallback is every cookie with ``len(value) >= 16``. Rotating anti-CSRF /
      per-client stickiness cookies are excluded from the hint path so a reload
      refreshes (no churn) and two accounts sharing an ``AWSALB`` still separate.
    * **JWT / bearer anchor** — an ``Authorization: Bearer <jwt>`` header (or a
      bearer in ``tokens``): decode the JWT payload (middle segment only, NO
      signature check) and anchor on the first present of
      ``sub``/``uid``/``user_id``/``email`` — stable across a token refresh — else
      the raw bearer string.

    Deletion/logout cookie values are filtered before deriving, so a pure-logout
    capture (only ``deleted``/empty cookies, no bearer) derives ``None`` and is a
    no-op that never evicts a live row.

    Guiding rule (behavioral pass): when the anchor is ambiguous the derivation
    errs toward a DISTINCT key (an extra row the LLM ignores + the age backstop),
    never toward collapsing two sessions. Overwrite only ever happens within one
    derived identity (= one login).
    """
    anchor_pairs: list[tuple[str, str]] = []

    # Filter deletion/logout cookies and dequote so `sid="abc"` and `sid=abc`
    # anchor identically and a logout cookie contributes no anchor.
    live_cookies = {
        str(name): _dequote_cookie_value(value)
        for name, value in (cookies or {}).items()
        if not _is_deletion_cookie_value(value)
    }
    hint_cookies = {
        name: value
        for name, value in live_cookies.items()
        if _is_session_hint_cookie(name)
    }
    if hint_cookies:
        anchor_cookies = hint_cookies
    else:
        anchor_cookies = {
            name: value
            for name, value in live_cookies.items()
            if isinstance(value, str) and len(value) >= 16
        }
    for name, value in anchor_cookies.items():
        anchor_pairs.append((name, str(value)))

    jwt_anchor = _bearer_anchor_term(headers, tokens)
    if jwt_anchor is not None:
        anchor_pairs.append(jwt_anchor)

    if not anchor_pairs:
        return None

    # Prefer a human-readable name derived from a durable principal claim. Scope
    # it by stable JWT context so the same subject in two apps cannot share a
    # globally replayed Authorization header. No identifiable principal -> the
    # opaque per-anchor fingerprint.
    principal = _principal_identity(jwt_anchor)
    if principal is not None:
        principal_scope = _bearer_principal_scope(headers, tokens)
        if principal_scope:
            return f"{principal}-{principal_scope}"
        host_scope = _capture_host_scope(host)
        if host_scope:
            return f"{principal}-{host_scope}"
        return principal

    key_material = "\n".join(sorted(f"{name}={value}" for name, value in anchor_pairs))
    digest = hashlib.sha1(key_material.encode("utf-8"), usedforsecurity=False).hexdigest()[:10]
    return f"cap-{digest}"


def _bearer_anchor_term(
    headers: dict[str, str], tokens: dict[str, str]
) -> tuple[str, str] | None:
    """Return a ``(name, value)`` anchor pair from a bearer/JWT, or ``None``.

    Prefers a decoded JWT claim (stable across refresh); falls back to the raw
    bearer string. The pair name is namespaced (``jwt:<claim>`` / ``bearer``) so
    it can never collide with a cookie named ``sub``.
    """
    bearer = _extract_bearer(headers, tokens)
    if not bearer:
        return None
    claim = _jwt_payload_claim(bearer)
    if claim is not None:
        claim_name, claim_value = claim
        return (f"jwt:{claim_name}", str(claim_value))
    return ("bearer", bearer)


def derive_capture_principal(
    headers: dict[str, str], tokens: dict[str, str]
) -> str | None:
    """Return a durable JWT-claim principal, never a rotating cookie/bearer."""
    anchor = _bearer_anchor_term(headers, tokens)
    if anchor is None or not anchor[0].startswith("jwt:"):
        return None
    return f"{anchor[0]}:{anchor[1]}"


def _principal_identity(jwt_anchor: tuple[str, str] | None) -> str | None:
    """Return a human-readable ``cap-<principal>`` identity name, or ``None``.

    Only a DECODED JWT claim (``jwt:sub``/``uid``/``user_id``/``email``, produced
    by :func:`_bearer_anchor_term`) is treated as an identifiable principal — a
    raw opaque bearer or an opaque cookie session value is not human-readable, so
    those fall through to the ``cap-<sha1>`` fingerprint. The label derives from
    the durable claim value, so it is stable across a token refresh (same
    principal -> same name -> the row REFRESHES in place). A short hash of the
    claim (durable, never a rotating cookie) is appended only when sanitization
    is lossy, so two distinct principals whose claims sanitize to the same label
    still get distinct names (errs toward a distinct key, never a wrong merge).
    """
    if jwt_anchor is None:
        return None
    claim_name, claim_value = jwt_anchor
    if not claim_name.startswith("jwt:"):
        return None  # raw/opaque bearer — no human-identifiable principal
    raw = str(claim_value)
    label = _sanitize_label(raw)
    if not label:
        return None  # claim was all-unsafe/empty — fall back to the fingerprint
    if _label_is_lossy(raw, label):
        disamb = hashlib.sha1(
            f"{claim_name}={raw}".encode("utf-8"), usedforsecurity=False
        ).hexdigest()[:6]
        return f"cap-{label}-{disamb}"
    return f"cap-{label}"


def _sanitize_label(value: str) -> str:
    """Lowercase ``value`` and reduce it to a filesystem/label-safe token.

    Any run of characters outside ``[a-z0-9._-]`` collapses to a single ``_``;
    leading/trailing separators are stripped and the result is capped at
    :data:`_LABEL_MAX_LEN`. Returns ``""`` when nothing safe survives.
    """
    out: list[str] = []
    prev_sep = False
    for ch in value.strip().lower():
        if ch in _LABEL_SAFE_CHARS:
            out.append(ch)
            prev_sep = False
        elif not prev_sep:
            out.append("_")
            prev_sep = True
    return "".join(out).strip("._-")[:_LABEL_MAX_LEN].strip("._-")


def _label_is_lossy(raw: str, label: str) -> bool:
    """True when :func:`_sanitize_label` may have conflated distinct claims.

    The label faithfully represents the claim only when the (stripped) claim was
    already lowercase, label-safe, and short enough that nothing was replaced,
    case-folded, stripped, or truncated. Otherwise two distinct principals could
    collapse to the same label — including case-only-differing claims, since the
    label is forced lowercase — so the caller appends a disambiguating hash of
    the durable claim (err toward a distinct key, never a wrong merge).
    """
    stripped = raw.strip()
    return label != stripped or len(stripped) > _LABEL_MAX_LEN


def _extract_bearer(headers: dict[str, str], tokens: dict[str, str]) -> str | None:
    """Pull a bearer credential from an Authorization header or the token bag."""
    for name, value in (headers or {}).items():
        if str(name).lower() == "authorization" and isinstance(value, str):
            stripped = value.strip()
            if stripped.lower().startswith("bearer "):
                return stripped[7:].strip()
    lowered = {str(k).lower(): v for k, v in (tokens or {}).items()}
    for key in _BEARER_TOKEN_KEYS:
        value = lowered.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        stripped = value.strip()
        if stripped.lower() in _NON_BEARER_VALUES:
            continue
        if stripped.lower().startswith("bearer "):
            stripped = stripped[7:].strip()
        return stripped or None
    return None


def _jwt_payload(bearer: str) -> dict[str, Any] | None:
    """Decode a JWT payload without verifying its signature."""
    parts = bearer.split(".")
    if len(parts) != 3:
        return None
    payload = parts[1]
    try:
        padded = payload + "=" * (-len(payload) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        claims = json.loads(decoded.decode("utf-8"))
    except (ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    return claims if isinstance(claims, dict) else None


def _jwt_payload_claim(bearer: str) -> tuple[str, Any] | None:
    """Return the first stable principal claim from a bearer JWT, if present."""
    claims = _jwt_payload(bearer)
    if claims is None:
        return None
    for name in _JWT_ANCHOR_CLAIMS:
        value = claims.get(name)
        if value not in (None, ""):
            return (name, value)
    return None


def _bearer_principal_scope(
    headers: dict[str, str], tokens: dict[str, str]
) -> str | None:
    """Return a stable issuer/audience suffix for a principal-derived identity.

    ``iss`` separates tenants; ``aud`` separates apps that share an issuer and
    subject namespace. Audience arrays are set-like, so sorting and deduplication
    prevents a harmless order change across refreshes from creating a new row.
    Issuer-only tokens retain the historical ``iss<hash>`` form.
    """
    bearer = _extract_bearer(headers or {}, tokens or {})
    if not bearer:
        return None
    claims = _jwt_payload(bearer)
    if claims is None:
        return None

    scope_terms: list[str] = []
    issuer = claims.get("iss")
    if isinstance(issuer, str) and issuer:
        scope_terms.append(f"iss={issuer}")

    raw_audience = claims.get("aud")
    if isinstance(raw_audience, str):
        audiences = [raw_audience] if raw_audience else []
    elif isinstance(raw_audience, list):
        audiences = sorted(
            {item for item in raw_audience if isinstance(item, str) and item}
        )
    else:
        audiences = []
    if audiences:
        scope_terms.append(
            "aud=" + json.dumps(audiences, ensure_ascii=False, separators=(",", ":"))
        )

    if not scope_terms:
        return None
    digest = hashlib.sha1(
        "\n".join(scope_terms).encode("utf-8"), usedforsecurity=False
    ).hexdigest()[:6]
    return f"{'ctx' if audiences else 'iss'}{digest}"


def _capture_host_scope(host: str) -> str | None:
    """Return a stable fallback suffix for a context-less principal JWT."""
    normalized = str(host or "").strip().lower().rstrip(".")
    if not normalized:
        return None
    digest = hashlib.sha1(
        f"host={normalized}".encode("utf-8"), usedforsecurity=False
    ).hexdigest()[:6]
    return f"host{digest}"


def capture_material(
    engagement_id: int,
    identity_name: str | None,
    *,
    host: str,
    cookies: dict[str, str],
    headers: dict[str, str],
    tokens: dict[str, str],
    scope_host: str,
) -> dict[str, Any]:
    """Merge a proxy-captured delta into a DERIVED identity and persist it.

    The identity is derived server-side by :func:`derive_capture_identity` from
    the capture's session-anchor material; any caller-supplied ``identity_name``
    is IGNORED (the addon posts a placeholder). This is what makes the store
    append-only + multi-identity: the same login refreshes one row, a distinct
    login appends. A capture with no anchor material (anonymous / pre-login /
    pure-logout) creates and refreshes NOTHING and returns ``{}``.

    Replicates the merge the mitmproxy addon used to do against auth.json:
    cookies are accumulated into per-host buckets, and the flat ``cookies`` view
    is recomputed as a UNION across every captured (in-scope) host bucket so
    flat-view consumers (e.g. ``vigil auth status``) never undercount a
    multi-host session. ``scope_host`` here is the host that was ACTUALLY
    captured (the addon passes the captured host, not a "primary" scope pattern);
    it only breaks cookie-name collisions in the flat view — the freshest
    captured host wins. ``host_cookies`` remains the authoritative per-host
    source of truth. Any extracted bearer/Authorization headers + tokens are
    merged in. Marks the identity proxy_capture / available / authenticated.
    """
    derived = derive_capture_identity(
        cookies or {}, headers or {}, tokens or {}, host=host
    )
    if derived is None:
        # No session-anchor material — anonymous/pre-login/pure-logout traffic.
        # Never mint a spurious row and never evict an existing session.
        return {}
    identity_name = derived
    existing = db.get_credential(engagement_id, identity_name) or {}
    host_cookies: list[dict[str, Any]] = list(existing.get("host_cookies") or [])
    index = {
        str(b.get("host", "")).lower(): i
        for i, b in enumerate(host_cookies)
        if isinstance(b, dict) and b.get("host")
    }
    host_l = (host or "").lower()
    if cookies:
        # Strip deletion cookies before merging — never let a logout
        # Set-Cookie (value == "deleted", empty) overwrite or evict a stored
        # live session cookie.  The primary filter is in the proxy_addon
        # (full Set-Cookie directive available); this is defense-in-depth
        # at the persist layer in case any caller sends a deletion delta.
        live_cookies = {
            k: _dequote_cookie_value(v)
            for k, v in cookies.items()
            if not _is_deletion_cookie_value(v)
        }
        if live_cookies:
            if host_l in index:
                merged = dict(host_cookies[index[host_l]].get("cookies") or {})
                merged.update(live_cookies)
                host_cookies[index[host_l]]["cookies"] = merged
            else:
                host_cookies.append({"host": host_l, "cookies": dict(live_cookies)})

    merged_headers = _as_dict(existing.get("headers"))
    merged_headers.update(headers or {})
    merged_tokens = _as_dict(existing.get("tokens"))
    merged_tokens.update(tokens or {})

    flat_cookies = _flat_cookies_for_scope(host_cookies, scope_host)

    return db.upsert_credential(
        engagement_id,
        identity_name,
        principal_id=str(existing.get("principal_id") or derive_capture_principal(headers, tokens) or ""),
        mfa_factor=str(existing.get("mfa_factor") or ""),
        mode="proxy_capture",
        state="available" if flat_cookies or merged_headers else "missing",
        use_for_requests=True,
        auth_context=str(existing.get("auth_context") or "authenticated")
        if existing.get("auth_context") not in (None, "", "anonymous")
        else "authenticated",
        cookies=flat_cookies,
        headers=merged_headers,
        tokens=merged_tokens,
        host_cookies=host_cookies,
        # Carry the existing raw_json extras forward — a capture only changes the
        # cookie/header/token deltas, so unmodeled custom fields (custom token /
        # session shapes) must survive. A bare `raw={}` here silently dropped them
        # on every proxy refresh. `existing` is the merged material (raw_json base +
        # typed overlay), so the non-modeled keys ARE the preserved extras.
        raw={k: v for k, v in existing.items() if k not in _MODELED_KEYS},
        notes=str(existing.get("notes") or ""),
        # A captured bearer states its own end; a refresh moves it forward.
        expires_at=_derived_expires_at(
            _replayed_bearer_expiry({"headers": headers or {}, "tokens": tokens or {}})
        )
        or existing.get("expires_at"),
        make_active=db.get_active_credential(engagement_id) is None,
    )


def set_active(engagement_id: int, identity_name: str) -> bool:
    return db.set_active_identity(engagement_id, identity_name)


def clear(engagement_id: int, identity_name: str | None) -> None:
    if identity_name is None:
        db.delete_all_credentials(engagement_id)
    else:
        db.delete_credential(engagement_id, identity_name)


def _flat_cookies_for_scope(
    host_cookies: list[dict[str, Any]], scope_host: str
) -> dict[str, str]:
    """Flatten host-cookie buckets into the legacy single-host ``cookies`` view.

    UNION across EVERY captured host bucket (all buckets are in-scope — the proxy
    never captures an out-of-scope host) so a multi-host session is never
    undercounted by flat-view consumers. On a cookie-name collision the bucket
    matching ``scope_host`` (the just-captured host, or its subdomains) wins so
    the freshest capture is reflected; ``host_cookies`` stays the authoritative
    per-host source of truth for consumers that need host-correct values.

    INVARIANT: this flat union is for DISPLAY / aggregate consumers only (e.g.
    ``vigil auth status``). Per-host REPLAY must NOT inject this union — it would
    bleed one host's uniquely-named cookies into another host's request. Replay
    reads ``host_cookies`` per request host (kali ``_identity_header_pairs`` uses
    the matching bucket ALONE, falling back to the flat view only when the host
    has no bucket). Do not route this union into a per-host request path.
    """
    scope = (scope_host or "").lower().lstrip("*.")
    flat: dict[str, str] = {}
    scoped: dict[str, str] = {}
    for bucket in host_cookies:
        if not isinstance(bucket, dict):
            continue
        entry = bucket.get("cookies")
        if not isinstance(entry, dict):
            continue
        pairs = {str(k): str(v) for k, v in entry.items()}
        flat.update(pairs)
        bhost = str(bucket.get("host", "")).lower()
        if scope and (bhost == scope or bhost.endswith("." + scope)):
            scoped.update(pairs)
    # Captured-host buckets win name collisions.
    flat.update(scoped)
    return flat


def _as_dict(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _dequote_cookie_value(value: Any) -> Any:
    """Strip a single pair of surrounding DQUOTEs from a cookie value.

    RFC 6265 permits a quoted cookie-value (``name="value"``). A quoted-empty
    logout cookie (``MRHSession=""``) must be recognized as a deletion, and a
    live quoted value must be STORED unquoted so a later injection doesn't
    double-quote it. Non-strings and unbalanced quotes pass through untouched.
    """
    if not isinstance(value, str):
        return value
    v = value.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1]
    return v


def _is_deletion_cookie_value(value: Any) -> bool:
    """Return True if a cookie value is a deletion sentinel.

    Complements the full Set-Cookie parsing in proxy_addon._is_deletion_set_cookie
    as a last-resort filter at the persist layer: any caller that sends a cookie
    with value ``deleted`` (case-insensitive), empty, or quoted-empty (``""``) is
    treated as a no-op for that key rather than overwriting a stored live session
    value.
    """
    if not isinstance(value, str):
        return False
    v = _dequote_cookie_value(value)
    if not isinstance(v, str):
        return False
    v = v.strip()
    return not v or v.lower() == "deleted"
