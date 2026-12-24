"""Host-side `vigil assess kali` orchestration.

Owns ``kali_exec`` — the high-level loop that ties the docker-exec
subprocess, the audit pipeline (pre-exec POST + finalize PATCH), output
spilling under ``${ENGAGEMENT_DIR}/scans/kali/<run-id>.{out,err}``, the
two-namespace process-group cleanup on timeout, scope/auth context
capture, and dedup warnings together. Typed kali_* commands and the raw
``kali exec`` fallback all delegate here.

Implementation responsibilities are split across sibling modules so the
blast radius of future changes stays scoped:

- ``kali_tool_naming``  — tool-name derivation + shell-pipeline parsing
- ``kali_runtime_exec`` — docker-exec wrapping + two-namespace kill cascade
- ``kali_audit``        — pre-exec POST, finalize PATCH, failed-audit marker,
                          input validation, agent-name + engagement-dir resolution
- ``kali_output``       — head+tail preview, RSS rollup, scope/auth context,
                          ``KaliResult`` dataclass
- ``kali_cli``          — argparse scaffolding (flags, kwargs builder,
                          ``emit_result``) used by every ``kali_<verb>`` file

This module re-exports the public surface (``kali_exec``, ``KaliResult``,
``ALLOWED_PHASES``, ``add_required_kali_flags``, etc.) plus the private
helpers that ``orchestrator/backend/tests/test_kali_cli.py`` patches via
``monkeypatch.setattr(kali, "<name>", ...)`` so test mocks keep resolving
without touching the rest of the suite.
"""
from __future__ import annotations

import ast
import hashlib
import io
import os
import re
import resource
import signal
import subprocess
import sys
import time
import tokenize
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from . import kali_resolve, vuln_taxonomy
from . import scope as scope_lib

# Re-exports — keep this block ordered by source module so the public surface
# is grep-friendly. Tests patch a number of these via the legacy
# ``kali.<name>`` attribute path; the orchestrator below also calls them via
# bare name lookup, which resolves to these globals (so patches take effect).
from .audit_enums import (
    PROBE_KIND_ENUM,
    TECHNIQUE_ENUM,
    normalize_probe_kind,
    normalize_technique,
)
from .client import AssessError, AssessmentClient, default_runtime_container
from .config import Config, load_config
from .identity import (
    browser_cookies_for,
    host_cookie_hosts,
    host_cookies_for,
    resolve_identity,
)
from .kali_audit import (
    _INTENT_MAX_LEN,
    ALLOWED_PHASES,
    _extract_target_anchor,
    _extract_target_host,
    _is_plausible_host,
    _patch_finalize,
    _post_pre_exec_row,
    _resolve_agent_name,
    _resolve_engagement_dir,
    _validate_inputs,
    _write_failed_audit_marker,
    FinalizeUndelivered,
    audit_phase_tag,
    target_path_placeholder,
    write_undelivered_finalize,
)
from .kali_cli import (
    ScopedErrorParser,
    add_passthrough_args_flag,
    add_required_kali_flags,
    count_list_targets,
    emit_result,
    extend_cmd_with_extra_args,
    incomplete_list_run_warning,
    kali_args_to_kwargs,
    parse_list_progress,
    resolve_crawl_rate_limit,
    safe_engagement_dir,
)
from .kali_output import (
    KALI_EXIT_CODES,
    _REQUIRED_HEADER_FLAG_SPECS,
    _REQUIRED_HEADER_INJECTABLE,
    _REQUIRED_HEADER_SKIP,
    KaliResult,
    _apply_identity_headers,
    _apply_required_headers,
    _auth_context,
    _engagement_type,
    _existing_header_names,
    _peak_rss_kilobytes_to_bytes,
    _read_proc_peak_rss,
    _read_safely,
    _required_headers,
    _SHELL_SUBCMD_HEAD_RE,
    _inject_headers_into_script,
    _shell_segment_end,
    _scope_version,
    _simple_commands,
    _utcnow_iso,
    _wrapped_shell_script_index,
    apply_curl_path_as_is,
    curl_multi_arm_warning,
    detect_transport_error,
    detect_waf_challenge,
    http_response_clients,
    extract_http_status,
    extract_probe_response_headers,
    handwritten_auth_headers,
    interpreter_script_argv,
    is_http_prober,
    output_describes_one_exchange,
    output_describes_one_response,
    shell_script_body_gap,
    shell_script_file_argv,
)
from .kali_runtime_exec import (
    _build_docker_exec,
    _check_container_running,
    _cleanup_container_pid_file,
    _container_pid_file,
    _kill_in_container,
    _read_container_pid,
)
from .kali_tool_naming import (
    _SHELL_BINARIES,
    _SHELL_KEYWORDS,
    _analyze_tool_name,
    _derive_tool_name,
    _is_plausible_executable,
    _scan_inner_for_first_exec,
    _split_inner_pipeline_stages,
)
from .execution_recency import emit_foreign_lane_recency, emit_prior_identical_run

# Test-mode override: when set, skips both audit POST and `docker exec` so
# argparse round-trip tests don't require a live backend or container. The
# `run` callable on every kali_* command should still be reachable for `--help`
# without going through the helper.
_KALI_NOOP_ENV = "VIGIL_KALI_NOOP"


_PROBE_EMITTING_KINDS = frozenset({"payload", "exploit", "baseline", "replay"})

# A caller-supplied run_uuid names files under scans/kali and /tmp in the
# container, so it is one plain token.
_RUN_UUID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")


def run_stop_marker(stdout_path: Path) -> Path:
    """``<run_uuid>.stop`` beside a synchronous run's spill: written by
    ``kali stop`` before it signals the run, read by the run's recorder so the
    row says ``killed`` rather than the signal's exit status."""
    return stdout_path.with_suffix(".stop")

_NON_WEB_ENGAGEMENT_TYPES = frozenset({"code", "blue", "offensive"})

# Families where an explicit HTTP authentication/authorization denial IS the
# measurement rather than a failed probe. Other 4xx responses can be a bad
# route, and a 5xx is an application failure; neither earns depth credit.
_HTTP_DENIAL_TOLERANT_FAMILIES = frozenset({"access-control", "auth"})
_HTTP_DENIAL_STATUS_CODES = frozenset({401, 403})


def _killpg(process: subprocess.Popen, sig: int) -> None:
    """Signal the host-side process group, tolerating an already-dead group."""
    try:
        os.killpg(os.getpgid(process.pid), sig)
    except (ProcessLookupError, PermissionError):
        pass


def _terminate_container_run(
    process: subprocess.Popen,
    *,
    container_name: str,
    run_uuid: str,
    reason: str,
) -> int | None:
    """Two-namespace kill cascade for a live docker-exec run; returns its rc.

    ``os.killpg`` only signals the host-side ``docker exec`` client and any
    siblings in our process group — it cannot reach the user command running
    inside the container's PID namespace under ``dockerd+tini``, and dockerd's
    signal forwarding is best-effort. SIGTERM-trapping tools (sqlmap, nuclei)
    survive that path. The wrapper shell records the in-container PID to a pid
    file so we can also send ``docker exec kill`` directly at the user command
    across the namespace boundary.

    Shared by the only two ways a run ends early — our own ``--timeout`` and a
    terminating signal from the caller — so the reaping cannot drift between
    them. That matters most on the signal path: the worker is spawned with
    ``start_new_session=True`` and therefore sits OUTSIDE the caller's kill
    domain, so if this does not reap it, nothing does.
    """
    container_pid = _read_container_pid(container_name, run_uuid)
    if container_pid is not None:
        _kill_in_container(container_name, container_pid, "TERM")
    else:
        # If the exact PID is unavailable, avoid argv-pattern cleanup. `pkill -f`
        # can match sibling agent runs inside the shared runtime container;
        # host-side kill plus sweep-orphans is safer than a broad in-container
        # signal.
        print(
            f"warning: in-container pid file missing for run {run_uuid} "
            f"({reason}); using host process-group cleanup only.",
            file=sys.stderr,
        )
    _killpg(process, signal.SIGTERM)
    try:
        return_code: int | None = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        if container_pid is not None:
            _kill_in_container(container_name, container_pid, "KILL")
        _killpg(process, signal.SIGKILL)
        try:
            return_code = process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            return_code = None
    _cleanup_container_pid_file(container_name, run_uuid)
    return return_code


def _emit_probe_run(
    client: AssessmentClient,
    *,
    engagement_type: str,
    technique: str,
    probe_kind: str,
    auth_context: str,
    tool_name: str,
    agent_name: str,
    return_code: int | None,
    timed_out: bool,
    cmd: list[str],
    evidence_ref: str,
    stdout_preview: str = "",
    command_run_id: int | None = None,
    waf_challenge: bool = False,
) -> None:
    """Best-effort auto-emit one probe_run from a finished Kali run.

    This is the linchpin that makes depth observable: every typed kali call
    already carries a vuln-class ``--technique`` and a ``--probe-kind``, so a
    completed real-attack probe records its outcome for that vuln class against
    this host WITHOUT any new specialist behavior, covering the class only when
    the run's own output measured the response.

    Emission rules (each derived from durable run state, never a blind default):
      * WEB-ONLY GUARD: skip unless the engagement has a web track — no
        cross-track bleed onto code/blue engagements that have no declared HTTP host scope.
      * Only for a REAL test (probe_kind ∈ payload/exploit/baseline/replay);
        fingerprint/cleanup never emit. A fingerprint run under a vuln-class
        technique says so on stderr, because the caller expected coverage.
      * attack_family = TECHNIQUE_TO_CLASS[technique]; if None (operational
        technique like RECON/FUZZ/HEALTH) there is no vuln class to attribute,
        so SKIP — never invent a class.
      * result_status: timed_out → "error"; a run the WAF guard labelled
        (``waf_challenge``) → "blocked", because a WAF/edge wall answered
        instead of the application; any other return_code not in (0, None) →
        "error"; otherwise the HTTP status below decides. Neither "error" nor
        "blocked" is in PROBE_RESULT_STATUSES_COVERING, so a failed or blocked
        probe never counts as covered (S4).
      * observed_http_status: recovered from the run's OWN output when the probe
        surfaced headers (``curl -i``/``-D -``, ``httpx -json``), else null —
        never invented. Only a recovered status lets the row cover the class
        ("tested"): exit 0 says the process finished, not what the target
        answered (a ``curl -s`` that fetched a 404 exits 0), so a run with no
        recovered status is "attempted", which covers nothing, and the stderr
        note points at ``record-probe`` for the author's verdict. A recovered
        4xx/5xx is "error" for every family EXCEPT access-control/auth, because
        a request that 404s or is rejected at the edge never reached the code
        path the class lives in, and crediting coverage for it is how a blind
        spot gets closed on paper. For access-control and auth an explicit
        401/403 IS the measurement, so it stands; other 4xx/5xx responses
        remain errors.
      * The row is bound to its run (``command_run_id``), and the backend keys it
        per run: a later run's row never re-attributes, re-points or downgrades
        this one, and no auto row ever overwrites a deliberate ``record-probe``.
      * A run that names no single target host (list mode, a dynamic URL) emits
        NO row and says so: an unanchored row can never map to an application
        unit or a per-input cell, so it would only be noise.

    BEST-EFFORT: any failure warns to stderr and returns; it must NEVER block or
    fail the tool run, and must not raise.
    """
    target_host = ""
    attack_family: str | None = None
    try:
        if str(engagement_type or "").lower() in _NON_WEB_ENGAGEMENT_TYPES:
            return
        attack_family = vuln_taxonomy.TECHNIQUE_TO_CLASS.get(technique)
        if probe_kind not in _PROBE_EMITTING_KINDS:
            if probe_kind == "fingerprint" and attack_family is not None:
                print(
                    f"note: no probe row recorded: `--probe-kind fingerprint` never "
                    f"credits {attack_family} coverage. Use `--probe-kind baseline` "
                    "for the unmodified control request and `--probe-kind payload` "
                    "for a crafted input that tests the class.",
                    file=sys.stderr,
                )
            return
        if attack_family is None:
            return
        if timed_out:
            result_status = "error"
        elif waf_challenge:
            result_status = "blocked"
        elif return_code not in (0, None):
            result_status = "error"
        else:
            result_status = "tested"
        observed_http_status = extract_http_status(
            stdout_preview,
            extract_probe_response_headers(tool_name, cmd, stdout_preview),
        )
        family = vuln_taxonomy.family_of(attack_family)
        is_auth_denial = (
            family in _HTTP_DENIAL_TOLERANT_FAMILIES
            and observed_http_status in _HTTP_DENIAL_STATUS_CODES
        )
        if result_status == "tested":
            if observed_http_status is None:
                result_status = "attempted"
            elif observed_http_status >= 400 and not is_auth_denial:
                result_status = "error"
        target_host, target_path, target_port = _extract_target_anchor(tool_name, cmd)
        if not target_host:
            target_host = _extract_target_host(tool_name, cmd)
        if not _is_plausible_host(target_host):
            # The backend caps target_host at 256 chars, and a value that is not
            # a host maps to no application unit anyway.
            target_host = ""
        if not target_host:
            print(
                f"note: no probe row recorded for this {attack_family} run: its argv "
                "names no single target host (a list file or a run-time URL), so the "
                "row could not map to any host. Record each target's outcome with "
                "`vigil assess record-probe --target-host <host> ...`.",
                file=sys.stderr,
            )
            return
        placeholder = target_path_placeholder(cmd, target_path)
        if placeholder:
            print(
                f"note: no probe row recorded for this {attack_family} run: its target "
                f"path {target_path!r} holds {placeholder!r}, which its shell script "
                "expands at run time, so the written path is not the route the request "
                "hit. Record each concrete path's outcome with "
                "`vigil assess record-probe --target-host "
                f"{target_host} --target-path <path> ...`.",
                file=sys.stderr,
            )
            return
        payload = {
            "target_host": target_host,
            "target_path": target_path,
            "target_port": target_port,
            "auth_context": auth_context,
            "input_slot": "unknown",
            "attack_family": attack_family,
            "payload_family": "",
            "payload_value": "",
            "tool_name": tool_name,
            "agent_name": agent_name,
            "result_status": result_status,
            "observed_http_status": observed_http_status,
            "evidence_ref": evidence_ref,
            "command_run_id": command_run_id,
        }
        client.post("probe-runs", payload)
        if result_status == "blocked":
            print(
                f"note: probe row for this {attack_family} run on {target_host} recorded "
                "as `blocked`: a WAF/edge block answered instead of the application, "
                "so no coverage credited.",
                file=sys.stderr,
            )
        elif result_status == "attempted":
            print(
                f"note: probe row for this {attack_family} run on {target_host} recorded "
                "as `attempted` (no coverage credited): its output shows no HTTP status, "
                "so the run did not measure what the target answered. Send curl with "
                "`-i` (or httpx with `-json`) to let the row carry the status, or record "
                "your verdict with `vigil assess record-probe --input-slot <slot> "
                "--result-status <status> ...`.",
                file=sys.stderr,
            )
    except Exception as exc:  # noqa: BLE001 — best-effort, must never break a run
        # Stay non-fatal (a depth-ledger write must never fail a completed
        # probe) but stop being quiet about it. A 4xx means WE built a bad
        # payload — a client defect, not a transient backend outage — and the
        # cost is the same either way: this run earned no depth credit, and the
        # phase gate will keep blocking as if the class had never been tested.
        detail = str(exc)
        label = (
            "BUG: probe-run auto-emit was REJECTED"
            if detail.startswith("HTTP 4")
            else "warning: probe-run auto-emit failed"
        )
        print(
            f"{label}: {detail}\n"
            f"  no depth credit for this run (target_host={target_host!r}, "
            f"attack_family={attack_family!r}); record it by hand with "
            "`vigil assess record-probe` if the class was genuinely tested.",
            file=sys.stderr,
        )


def _record_waf_observation(
    client: AssessmentClient,
    *,
    run_id: int,
    reason: str,
    evidence_ref: str,
    tool_name: str,
    agent_name: str,
    cmd: list[str],
) -> None:
    """Best-effort durable record of a WAF verdict already derived from a run."""

    target_host, target_path, _target_port = _extract_target_anchor(tool_name, cmd)
    try:
        client.record_decision(
            {
                "kind": "egress_decision",
                "surfaced_to_user": True,
                "payload": {
                    "subtype": "waf_challenge",
                    "verdict": "waf_challenge",
                    "reason": reason,
                    "target_host": target_host,
                    "target_path": target_path,
                    "artifact_ref": evidence_ref,
                    "provenance": {
                        "source": "vigil assess kali",
                        "detector": "detect_waf_challenge",
                        "command_run_id": run_id,
                        "tool_name": tool_name,
                        "agent_name": agent_name,
                    },
                },
            }
        )
    except Exception as exc:  # noqa: BLE001 - observation failure cannot rewrite run truth
        print(
            f"warning: WAF observation persistence failed for command run {run_id}: {exc}",
            file=sys.stderr,
        )


# HTTP verbs that mutate server state. A CSRF double-submit token is only
# meaningful on these — a GET/HEAD is read-only and never needs it (and a
# framework that rejects an unexpected header on a safe request would be
# needlessly tripped).
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _request_is_state_changing(cmd: list[str]) -> bool:
    """True when the argv describes a state-changing HTTP request (curl-style).

    Derived from the argv the same way the target host is (see
    ``kali_resolve.target_host_port``). Precedence — and the reason we scan the
    WHOLE argv before deciding rather than returning on the first hit:

      1. An explicit ``-X/--request <verb>`` (attached ``-XPOST`` / ``--request=POST``
         or a separate value) is AUTHORITATIVE — it sets the method. If that verb
         is GET/HEAD the request is read-only even with a ``-d`` body attached, so
         we must not let an earlier ``-d`` short-circuit us into "state-changing".
      2. ``-G``/``--get`` forces curl to send a GET and move any ``-d`` data into the
         query string, so ``-G -d k=v`` is a GET — the CSRF header must NOT inject
         (a ``-d`` body no longer implies POST once ``-G`` is present).
      3. Otherwise a request-body flag (``-d`` / ``--data`` / ``--data-*`` / ``--json``)
         is curl's implicit POST → state-changing.

    GET/HEAD — and anything we cannot positively classify (including bundled short
    clusters like ``-sd`` we do not attempt to split) — are read-only, so the CSRF
    header stays off by default (fail-safe: never stamp a header we are not sure
    the request needs; a missed injection is harmless, a false one is not).
    """
    tokens = [str(t) for t in (cmd or [])]
    n = len(tokens)
    explicit_method: str | None = None
    force_get = False
    has_body_flag = False
    for idx, tok in enumerate(tokens):
        # -X POST / --request POST (verb as a separate token).
        if tok in ("-X", "--request"):
            if idx + 1 < n:
                explicit_method = tokens[idx + 1].strip().upper()
            continue
        # -XPOST (attached short form) / --request=POST.
        if tok.startswith("-X") and len(tok) > 2:
            explicit_method = tok[2:].strip().upper()
            continue
        if tok.startswith("--request="):
            explicit_method = tok.split("=", 1)[1].strip().upper()
            continue
        # -G / --get: curl sends a GET and appends -d data to the query string.
        if tok in ("-G", "--get"):
            force_get = True
            continue
        # Request-body flags imply a body → curl's implicit POST (unless -G/-X overrides).
        if tok in ("-d", "--json"):
            has_body_flag = True
            continue
        if tok.startswith("--data"):  # --data / --data-raw / --data-binary / --data-urlencode / --data=...
            has_body_flag = True
            continue
        if tok.startswith("-d") and len(tok) > 2:  # -d@file / -dvalue (attached short form)
            has_body_flag = True
            continue
    # Explicit method is authoritative; -G forces GET; else a body implies POST.
    if explicit_method is not None:
        return explicit_method in _STATE_CHANGING_METHODS
    if force_get:
        return False
    return has_body_flag


def _csrf_double_submit_pair(
    material: dict, cookie_map: dict[str, str]
) -> tuple[str, str] | None:
    """Resolve an opt-in CSRF double-submit ``(header, value)`` from identity material.

    The mapping is APP-SPECIFIC and OPT-IN — the header name and its source cookie
    vary per target, so nothing is hardcoded::

        material["csrf"] = {"cookie": "<cookie-name>", "header": "<header-name>"}

    The value is mirrored from the named cookie in the ALREADY-BUILT ``cookie_map``
    (the same host-scoped view that becomes the ``Cookie`` header), so the header
    carries exactly the token the request also sends as a cookie — the double-submit
    invariant. Returns ``None`` when the mapping is absent/malformed or the named
    cookie is not present in this request's cookie view (no crash, no header).
    """
    csrf = material.get("csrf")
    if not isinstance(csrf, dict):
        return None
    cookie_name = str(csrf.get("cookie") or "").strip()
    header_name = str(csrf.get("header") or "").strip()
    if not cookie_name or not header_name:
        return None
    value = cookie_map.get(cookie_name)
    if not isinstance(value, str) or not value.strip():
        return None
    return (header_name, value)


def _identity_header_pairs(
    material: dict, *, request_host: str = "", state_changing: bool = False
) -> list[tuple[str, str]]:
    """Flatten an identity's auth material into ``(header, value)`` pairs.

    Supports a ``headers`` map, a ``cookies`` map plus the request-host-scoped
    ``host_cookies`` jar (joined into one ``Cookie`` header the way a browser
    sends it), an optional bearer ``token``, and an opt-in CSRF double-submit
    header derived from a named cookie. Order is deterministic.

    ``request_host`` selects the matching ``host_cookies`` bucket(s) (I-22): a
    cookie-session app on a host other than the capture-time primary scope host
    would otherwise be sent the flat (mismatched/empty) cookie view and read the
    request as "session stale". When a per-host bucket matches, it is used ALONE:
    the flat ``cookies`` view is a UNION across every captured host, so blending it
    in would leak another host's uniquely-named session cookies into this request
    (cross-host session bleed). We fall back to the flat view ONLY for identities
    that carry no per-host buckets at all (manual/legacy identities with no
    ``host_cookies``); when buckets exist but none match this request host, we omit
    cookies entirely rather than route the display-only union onto an unrelated
    target.

    ``state_changing`` gates the CSRF double-submit header: on a POST/PUT/PATCH/
    DELETE the ``material["csrf"]`` mapping (if present) mirrors the named cookie's
    value into the configured header so writes aren't CSRF-rejected and misread as
    an auth gate (a false-negative BFLA risk). GET/HEAD never inject it.
    """
    pairs: list[tuple[str, str]] = []
    headers = material.get("headers")
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).strip():
                pairs.append((str(key), str(value)))
    cookie_map: dict[str, str] = {}
    host_scoped = host_cookies_for(material, request_host)
    if host_scoped:
        # Authoritative per-host bucket: use it alone (no flat-union blend), so a
        # cookie captured for a DIFFERENT host never rides this request.
        cookie_map.update(host_scoped)
    elif not host_cookie_hosts(material):
        # No per-host buckets at all (manual/legacy identity): fall back to the
        # flat ``cookies`` view. When buckets DO exist but none match this host,
        # cookies are omitted instead — see docstring (cross-host session bleed).
        cookies = material.get("cookies")
        if isinstance(cookies, dict):
            cookie_map.update({str(k): str(v) for k, v in cookies.items()})
    if cookie_map:
        cookie = "; ".join(f"{k}={v}" for k, v in cookie_map.items())
        pairs.append(("Cookie", cookie))
        # CSRF double-submit (opt-in, method-gated). Only on a state-changing
        # request, only when the app-specific mapping resolves against a cookie
        # this request actually carries, and never clobbering an operator-set
        # header (mirrors the Authorization guard below).
        if state_changing:
            csrf_pair = _csrf_double_submit_pair(material, cookie_map)
            if csrf_pair is not None:
                header_name, header_value = csrf_pair
                if not any(name.lower() == header_name.lower() for name, _ in pairs):
                    pairs.append((header_name, header_value))
    token = _identity_bearer_token(material)
    if token and not any(name.lower() == "authorization" for name, _ in pairs):
        pairs.append(("Authorization", f"Bearer {token}"))
    return pairs


def _identity_bearer_token(material: dict) -> str:
    """Return a bearer token from either legacy top-level fields or backend
    credential ``tokens`` material.
    """
    for value in (material.get("token"), material.get("bearer")):
        if isinstance(value, str) and value.strip():
            return value.strip()
    tokens = material.get("tokens")
    if isinstance(tokens, dict):
        for key in ("access_token", "accessToken", "bearer", "token", "id_token", "idToken"):
            value = tokens.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


# Identity lifecycle states, from the credential store (backend db.py):
#   ""/"available" — replay normally.
#   "stale"        — ADVISORY age flag only. `_sweep_credential_age` sets it
#                    purely because `now - last_seen_at > 8h`; NOTHING has
#                    observed the session failing. Replay it and WARN.
#   "missing"      — no material was stored; nothing to inject.
#   "dead"         — a liveness PROBE proved the session dead. Refuse.
#   anything else  — an operator-set marker (the upsert API takes free text).
#                    Refuse: an explicit marker is a deliberate signal.
# `stale` is the ONE state that widened. Treating that advisory flag as a hard
# refusal deadlocked the store: an identity aged out at exactly 8h no matter how
# actively it was used, and the documented recovery (`auth status --probe`) runs
# THROUGH this same injector, so the recovery could not run against the state it
# recovers from. Operators worked around it by pasting the cookie as a plain
# `-H "Cookie: ..."` header, which records the audit row as
# auth_context=anonymous and silently destroys the cross-identity evidence the
# depth ledger measures access-control coverage from.
_IDENTITY_STATES_CLEAN = frozenset({"", "available"})
_IDENTITY_STATES_ADVISORY = frozenset({"stale"})
_IDENTITY_STATE_DEAD = "dead"


def _identity_material_replayable(material: dict, *, probe: bool = False) -> bool:
    """Honor the credential store's explicit replay and lifecycle controls.

    ``probe=True`` is the AUTH liveness-probe path (``auth status --probe``). It
    allows ANY flagged state, including ``dead``: probing is precisely how a
    flag gets re-tested, and ``db.set_liveness`` documents that a ``live``
    verdict "revives a session probed with --include-dead" — unreachable if the
    probe itself is refused. No other caller sets it, so a proven-dead or
    operator-flagged session is still never replayed by ordinary tooling.
    """
    if material.get("use_for_requests") is False:
        return False
    state = str(material.get("state") or "").strip().lower()
    if state in _IDENTITY_STATES_CLEAN or state in _IDENTITY_STATES_ADVISORY:
        return True
    return bool(probe)


def _identity_age_text(material: dict) -> str:
    """Human-readable ``last_seen_at`` + age, or ``"never recorded"``."""
    raw = str(material.get("last_seen_at") or "").strip()
    if not raw:
        return "last_seen_at never recorded"
    parsed: datetime | None = None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            parsed = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
            break
        except ValueError:
            continue
    if parsed is None:
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return f"last seen {raw}"
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - parsed).total_seconds()
    if age < 0:
        return f"last seen {raw}"
    hours, minutes = divmod(int(age) // 60, 60)
    return f"last seen {raw} ({hours}h{minutes:02d}m ago)"


def _identity_probe_recovery_command(identity_name: str) -> str:
    return (
        "vigil assess auth status --probe --identity "
        f"{identity_name or '<identity>'} --probe-url <an-authenticated-url>"
    )


def _warn_degraded_identity(material: dict) -> None:
    """Warn — but do not refuse — when replaying an advisory identity state."""
    state = str(material.get("state") or "").strip().lower()
    if state not in _IDENTITY_STATES_ADVISORY:
        return
    name = str(material.get("identity_name") or "").strip()
    print(
        f"warning: identity '{name or '(unnamed)'}' is in state '{state}' "
        f"({_identity_age_text(material)}; set by age, no probe has failed); "
        f"replaying it. Confirm or refresh: {_identity_probe_recovery_command(name)}",
        file=sys.stderr,
    )


def identity_refusal_detail(identity: str, material: dict) -> str:
    """Explain WHY a requested identity cannot be replayed, and how to recover.

    The old message named neither the state nor the age nor a recovery command,
    so an operator hitting it had no path forward except the anonymous-header
    workaround that corrupts the audit trail.
    """
    name = str(material.get("identity_name") or identity or "").strip()
    if material.get("use_for_requests") is False:
        return (
            "it is quarantined (use_for_requests=0), so the store forbids "
            "replaying it. Re-enable it by re-importing the session "
            "(`vigil auth import`), or pick another identity with "
            "`vigil assess auth list`"
        )
    state = str(material.get("state") or "").strip().lower()
    if state == _IDENTITY_STATE_DEAD:
        return (
            f"its stored state is 'dead' ({_identity_age_text(material)}) — a "
            "liveness probe PROVED this session dead, so it is never replayed. "
            "Re-authenticate and re-capture the session (proxy login, or "
            "`vigil auth import`), then verify with: "
            f"{_identity_probe_recovery_command(name)}"
        )
    if state not in _IDENTITY_STATES_CLEAN and state not in _IDENTITY_STATES_ADVISORY:
        return (
            f"the credential store holds it in state '{state}' "
            f"({_identity_age_text(material)}), which the injector will not "
            "replay — only the age-advisory 'stale' state is replayed with a "
            "warning. Re-test it (this clears the flag when the session is "
            f"still live) with: {_identity_probe_recovery_command(name)}"
        )
    return (
        f"the stored material carries nothing this tool can take (state="
        f"{state or 'unset'}, {_identity_age_text(material)}): no headers, no "
        "cookies for this request host, and no bearer token — or the tool "
        "accepts no injected headers. Check what the store actually holds with "
        "`vigil assess auth list`, then refresh it with "
        f"{_identity_probe_recovery_command(name)}"
    )


def _script_identity_env_remedy(identity: str) -> str:
    """The carrier that does reach a script file: the --identity-env exports."""
    return (
        f"Pass `--identity-env A={identity}` instead of --identity and have the "
        "script send every line of `$VIGIL_HEADERS_A` on its requests (e.g. "
        "`curl -H @<(printf '%s\\n' \"$VIGIL_HEADERS_A\")`; `$VIGIL_COOKIE_A` alone "
        "drops the CSRF token and custom headers); the run is then recorded as "
        "that identity"
    )


def identity_argv_shape_detail(identity: str, tool_name: str, cmd: list[str]) -> str:
    """Explain a refusal caused by the ARGV SHAPE rather than the stored material.

    The credential is fine — there is simply no header-capable command head on
    this argv to attach it to. :func:`identity_refusal_detail` cannot say that:
    its catch-all reads as a credential problem, which is why agents hitting
    ``bash /path/poc.sh --identity user_a`` concluded the session was broken and
    fell back to a hand-written ``-H "Cookie: …"`` — recorded as
    ``auth_context=anonymous``, destroying the cross-identity evidence the flag
    exists to protect. Name the real cause and both remedies instead.
    """
    injectable = ", ".join(
        sorted(set(_REQUIRED_HEADER_INJECTABLE) | set(_REQUIRED_HEADER_FLAG_SPECS))
    )
    script = interpreter_script_argv(cmd)
    if script:
        inline = (
            ", or re-run its requests inline as `bash -c '<the curl commands>'`, "
            "which injects into each sub-command"
            if shell_script_file_argv(cmd)
            else ""
        )
        return (
            f"the argv runs a SCRIPT FILE ('{script}'): an appended header flag "
            "would become the script's own argument and never reach its requests, "
            f"so identity '{identity}' has nowhere to go — the stored material "
            "itself is fine. " + _script_identity_env_remedy(identity) + inline
            + " (`--identity-target` cannot rescue this shape)"
        )
    body_gap = shell_script_body_gap(cmd)
    if body_gap:
        # The argv already IS `sh -c '<script>'`. Telling the operator to
        # re-shape it that way, and pointing at `--identity-target` (which
        # `_identity_injection_tool` ignores for this shape), is a dead end.
        return (
            f"{body_gap}; identity '{identity}' has nowhere to go until then — "
            "the stored material itself is fine"
        )
    return (
        f"tool '{tool_name}' accepts no injected auth header, so this argv has "
        f"nowhere to carry identity '{identity}' — the stored material itself is "
        "fine. If this really is a header-capable HTTP client under another name, "
        "say so with `--identity-target <tool>` (one of: "
        f"{injectable}); otherwise re-shape the run as `bash -c '<curl …>'`"
    )


def prepare_browser_identity_material(
    engagement_dir: str | Path,
    identity_name: str | None,
    target_url: str,
    *,
    scope_key: str = "",
    external_state_applied: bool = False,
) -> tuple[str, dict[str, object]]:
    """Resolve one identity into Playwright-ready browser material.

    The returned auth context stays ``anonymous`` unless at least one header,
    cookie, or explicitly loaded storage-state artifact can actually be handed
    to the browser. Credential records never supply Playwright storage state.
    """
    empty: dict[str, object] = {
        "headers": {},
        "cookies": [],
        "storage_state": None,
    }
    if not identity_name:
        return "anonymous", empty
    resolved_name, material = (
        resolve_identity(engagement_dir, identity_name, scope_key=scope_key)
        if scope_key
        else resolve_identity(engagement_dir, identity_name)
    )
    if not isinstance(material, dict) or not material:
        empty["refusal_detail"] = (
            f"identity '{identity_name}' was not found in the credential store "
            "(check `vigil assess auth list`; `--include-dead` also shows "
            "probe-proven-dead sessions)"
        )
        return "anonymous", empty
    if not _identity_material_replayable(material):
        empty["refusal_detail"] = identity_refusal_detail(
            str(identity_name), material
        )
        return "anonymous", empty
    _warn_degraded_identity(material)
    try:
        host = (urlsplit(target_url).hostname or "").lower()
    except ValueError:
        host = ""
    headers = {
        str(name): str(value)
        for name, value in (material.get("headers") or {}).items()
        if str(name).strip()
    } if isinstance(material.get("headers"), dict) else {}
    token = _identity_bearer_token(material)
    if token and not any(name.lower() == "authorization" for name in headers):
        headers["Authorization"] = f"Bearer {token}"
    cookies = browser_cookies_for(material, host)
    if not cookies and not host_cookie_hosts(material):
        raw_cookies = material.get("cookies")
        if isinstance(raw_cookies, dict):
            cookies = [
                {
                    "name": str(name),
                    "value": str(value),
                    "domain": host,
                    "path": "/",
                }
                for name, value in raw_cookies.items()
                if host
            ]
    prepared: dict[str, object] = {
        "headers": headers,
        "cookies": cookies,
        "storage_state": None,
    }
    applied = bool(headers or cookies or external_state_applied)
    if applied:
        return (resolved_name or identity_name, prepared)
    prepared["refusal_detail"] = identity_refusal_detail(
        str(resolved_name or identity_name), material
    )
    return ("anonymous", prepared)


def _apply_identity_material(
    cmd: list[str], tool_name: str, material: dict, *, probe: bool = False,
    report: dict | None = None,
) -> str:
    """Inject a named identity's auth headers/cookies into an HTTP command argv so
    the request actually runs AS that identity.

    Returns WHY the identity did or did not reach the argv:

      * ``"injected"``    — the credentials are on the wire; the caller may
                            relabel auth_context to the identity.
      * ``"no_head"``     — the material is fine, but this argv has no
                            header-capable command head to attach it to
                            (``bash /path/poc.sh``, nmap, an unknown binary).
      * ``"already_present"`` — every header the material carries is already
                            sent by the argv as written (a hand-set ``-H``, or the
                            tool's own cookie option such as curl ``-b``); its
                            value may not be this identity's, so we must not
                            claim it, and the author's value is never replaced.
      * ``"unavailable"`` — nothing usable to apply: the store forbids replaying
                            this material, or it carries no header, no cookie for
                            the request host and no bearer token.

    Anything other than ``"injected"`` MUST prevent relabeling, so a run that did
    not actually carry the identity's credentials is never counted as a distinct
    identity by the depth ledger's cross-identity rule. The two failure reasons
    are distinguished because they need OPPOSITE remedies — refresh the
    credential vs. re-shape the command — and collapsing them into one message
    is what pushed operators onto the hand-written ``-H "Cookie: …"`` fallback.

    ``probe=True`` marks the AUTH liveness-probe path, which may also replay a
    ``dead`` identity (that is how a dead verdict gets re-tested).

    An injection that rewrites several requests (a multi-step ``-c`` body) says
    so on stderr, since a step meant as an anonymous or other-identity control
    now carries this identity too, and ``report["identity_injected_requests"]``
    records the count for the audit row.
    """
    if not isinstance(material, dict):
        return "unavailable"
    if not _identity_material_replayable(material, probe=probe):
        return "unavailable"
    _warn_degraded_identity(material)
    request_host = kali_resolve.target_host_port(tool_name, cmd)[0]
    state_changing = _request_is_state_changing(cmd)
    pairs = _identity_header_pairs(
        material, request_host=request_host, state_changing=state_changing
    )
    # WARN when the identity carries captured host_cookies that did NOT make it
    # into this request — a request to a host with no matching bucket (or a
    # list-mode run with no single request host) — so a cookie-session app isn't
    # silently probed without its session and read as "session stale" (I-22).
    # Emitted BEFORE the empty-``pairs`` short-circuit: when the identity's only
    # material is per-host cookies and none match this host, we now correctly omit
    # the cross-host flat-union fallback, which can leave ``pairs`` empty — but the
    # operator still needs to know the session did not ride this run.
    bucket_hosts = host_cookie_hosts(material)
    if bucket_hosts and not host_cookies_for(material, request_host):
        print(
            "warning: identity carries captured host_cookies for "
            f"{', '.join(sorted(set(bucket_hosts)))} but none match this run's "
            f"request host '{request_host or '(none / list-mode)'}' — the request "
            "runs without that host session and a cookie-session app may read it "
            "as stale; target a single host this identity has a session for.",
            file=sys.stderr,
        )
    if not pairs:
        return "unavailable"
    counts: dict = {}
    status = _apply_identity_headers(cmd, tool_name, dict(pairs), counts=counts)
    if status == "injected":
        _announce_identity_rewrites(counts, report)
        return "injected"
    if status == "already_present":
        return "already_present"
    return "no_head" if status == "warned" else "unavailable"


def _identity_header_names(material: dict, cmd: list[str], tool_name: str) -> list[str]:
    """The header names an identity would send on this argv."""
    pairs = _identity_header_pairs(
        material,
        request_host=kali_resolve.target_host_port(tool_name, cmd)[0],
        state_changing=_request_is_state_changing(cmd),
    )
    return [name for name, _value in pairs]


def _announce_identity_rewrites(counts: dict, report: dict | None) -> None:
    """Say how many requests ``--identity`` rewrote, and which it left alone."""
    rewritten = int(counts.get("rewritten") or 0)
    requests = int(counts.get("requests") or 0)
    kept = int(counts.get("author_cookie_kept") or 0)
    if report is not None:
        report["identity_injected_requests"] = rewritten
    if kept:
        print(
            f"note: --identity left the Cookie the command sets itself on {kept} "
            "request(s) (-b/--cookie or a written Cookie header) and did not add "
            "the identity's cookie there.",
            file=sys.stderr,
        )
    if requests > 1:
        print(
            f"warning: --identity added this identity's credentials to {rewritten} "
            f"of {requests} requests in this command. A step meant as an anonymous "
            "or other-identity control must opt out with -H 'Cookie:' (and "
            "-H 'Authorization:'), or take each step's credentials from "
            "--identity-env instead of --identity.",
            file=sys.stderr,
        )


def _nuclei_stages_disable_callbacks(cmd: list[str], *, depth: int = 0) -> bool:
    if depth > 16:
        return False
    effective = scope_lib._unwrap_launcher_argv(cmd)
    executable = Path(str(effective[0])).name.lower() if effective else ""
    if executable == "nuclei":
        flags = {
            str(token).split("=", 1)[0].lstrip("-") for token in effective[1:]
        }
        return bool({"ni", "no-interactsh"} & flags)
    if executable not in scope_lib._SHELL_BINARIES:
        return "nuclei" not in scope_lib.execution_tools(effective)
    found = False
    for index, option in enumerate(effective[:-1]):
        if not (option.startswith("-") and option.endswith("c")):
            continue
        segments, ambiguous = scope_lib._shell_command_segments(effective[index + 1])
        if ambiguous:
            return False
        for segment in segments:
            if "nuclei" not in scope_lib.execution_tools(segment):
                continue
            found = True
            if not _nuclei_stages_disable_callbacks(segment, depth=depth + 1):
                return False
    return found


def _apply_nuclei_oob_safety(cmd: list[str], *, explicit_oob: bool = False) -> None:
    """Disable nuclei callbacks for raw sync/job commands before audit or spawn."""
    tools = scope_lib.execution_tools(cmd)
    if "nuclei" not in tools:
        return
    if explicit_oob:
        return
    joined = " ".join(str(token) for token in cmd)
    override_pattern = re.compile(
        r"(?<!\S)--?(?:interactsh-url|interactsh-server|iserver)(?==|\s|$)"
    )
    if override_pattern.search(joined):
        raise scope_lib.ScopePolicyError(
            "raw nuclei interactsh configuration is not allowed; use the typed "
            "nuclei wrapper with --oob-mode none|public|vigil"
        )
    effective = scope_lib._unwrap_launcher_argv(cmd)
    executable = Path(str(effective[0])).name.lower() if effective else ""
    if executable == "nuclei":
        normalized_flags = {
            str(token).split("=", 1)[0].lstrip("-") for token in effective[1:]
        }
        if not {"ni", "no-interactsh"} & normalized_flags:
            cmd.append("-ni")
        return
    if not _nuclei_stages_disable_callbacks(cmd):
        raise scope_lib.ScopePolicyError(
            "raw shell-wrapped nuclei must disable callbacks with -ni; use the typed "
            "nuclei wrapper for public or Vigil OOB"
        )


def _warn_handwritten_auth_headers(cmd: list[str]) -> None:
    """WARN when an anonymous dispatch carries hand-written credentials.

    ``kali_exec`` labels an ``--identity``-less run ``auth_context=anonymous``.
    That is accurate for a genuinely anonymous probe — but a run that pasted a
    ``Cookie:`` / ``Authorization:`` header by hand IS authenticated, and
    recording it as anonymous silently voids the cross-identity evidence the
    depth ledger credits for IDOR/BOLA/BFLA work. Warn, never block: the header
    may be a deliberate negative test (a forged/expired token), and a refusal
    here would be a dead end mid-engagement.
    """
    names = handwritten_auth_headers(cmd)
    if not names:
        return
    print(
        f"warning: this run writes {' and '.join(names)} by hand but passes no "
        "--identity, so it is recorded as auth_context=anonymous — an "
        "authenticated request filed as anonymous, which is exactly the evidence "
        "an access-control finding needs and cannot be reconstructed later. "
        "Re-run with `--identity <name>` (see `vigil assess auth list`) so the "
        "audit row names who the request ran as; keep the hand-written header "
        "only when the point IS an unowned/forged credential.",
        file=sys.stderr,
    )


def _identity_injection_tool(
    cmd: list[str], *, tool_name: str, identity_target: str
) -> str:
    """The tool name whose header convention identity material is injected under.

    Normally the derived tool name. ``--identity-target`` substitutes it ONLY
    when Vigil could not inject into the derived name anyway: the flag is an
    escape hatch for an unclassifiable command head (a wrapper binary, a renamed
    HTTP client), never a way to override a tool Vigil already handles — aiming
    ``--identity-target curl`` at an arjun run would append a ``-H`` arjun
    rejects. It is likewise ignored for a SCRIPT FILE on any interpreter (``bash
    poc.sh``, ``python3 probe.py``), where the appended flag becomes the script's
    own argument: honouring it there would stamp
    ``auth_context=<identity>`` on a request that never carried the credential,
    which is strictly worse than the refusal it was meant to avoid.

    An override that cannot apply always says so on stderr rather than being
    dropped silently — the caller needs to know the flag changed nothing.
    """
    target = str(identity_target or "").strip().lower()
    if not target:
        return tool_name
    known = set(_REQUIRED_HEADER_INJECTABLE) | set(_REQUIRED_HEADER_FLAG_SPECS)
    script = interpreter_script_argv(cmd)
    if target not in known:
        reason = (
            f"'{target}' is not a header-injectable tool; known targets: "
            + ", ".join(sorted(known))
        )
    elif _wrapped_shell_script_index(cmd) is not None:
        # Injection into a `-c` body rewrites the sub-commands INSIDE the script,
        # never the shell's own argv, so renaming the head changes nothing. Say
        # that rather than the flatly false "Vigil already knows how to inject
        # into 'bash'" — which is wrong precisely when the body failed to inject.
        reason = (
            "identity headers are injected into the sub-commands INSIDE a `-c` "
            "script body, not onto the shell's own argv, so naming a different "
            "head tool changes nothing here"
        )
    elif tool_name.lower() in known:
        reason = f"Vigil already knows how to inject into '{tool_name}' on this argv"
    elif script:
        reason = (
            f"the argv runs a script FILE ('{script}'), so an appended header flag "
            "would become the script's own argument instead of reaching its "
            "requests — use `--identity-env A=<identity>` and send "
            "`$VIGIL_HEADERS_A` from the script"
        )
    else:
        print(
            f"warning: injecting identity material with the '{target}' header "
            f"convention (--identity-target), because tool '{tool_name}' is not one "
            "Vigil knows how to inject into; confirm resolved_argv on the result.",
            file=sys.stderr,
        )
        return target
    print(f"warning: --identity-target ignored: {reason}.", file=sys.stderr)
    return tool_name


# --------------------------------------------------------------------------- #
# Multi-identity env carrier (--identity-env)
# --------------------------------------------------------------------------- #
#
# Every access-control proof is inherently TWO-identity: the same request, twice,
# as two principals. The identity system's unit of work was "one identity,
# injected as headers into one HTTP argv", so the shape that proves an IDOR had
# no supported expression at all — lanes hand-rolled a `.creds.sh`, the run
# recorded ``auth_context=anonymous``, and the depth ledger credited nothing for
# the engagement's best evidence.
#
# Env is the right carrier, and not only for the second identity: a header flag
# appended to ``bash poc.sh`` becomes the script's ``$1``, while an env var
# crosses into the script and is read by the requests inside it. Because the
# script must NAME the variable to use it, ``auth_context`` stays honest —
# unlike ``--identity`` on a script file, which would stamp an identity onto a
# request that never carried it.

_IDENTITY_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# ``auth_context`` is a 128-char column and a depth-ledger matching key. The
# canonical multi-identity form is sorted + deduped + comma-joined so a reader
# can split on ',' and get a stable set.
_AUTH_CONTEXT_MAX_LEN = 128


def merge_auth_context(*names: str) -> str:
    """Canonical ``auth_context`` for a run that carried several identities.

    Sorted, deduped, comma-joined. ``anonymous`` is dropped as soon as a real
    identity is present — a run that carried a credential is not anonymous, and
    leaving the literal in would make every reader special-case it.
    """
    parts = {str(name).strip() for name in names if str(name or "").strip()}
    real = sorted(parts - {"anonymous"})
    if not real:
        return "anonymous"
    joined = ",".join(real)
    if len(joined) > _AUTH_CONTEXT_MAX_LEN:
        raise scope_lib.ScopePolicyError(
            f"auth_context '{joined}' is {len(joined)} chars, over the "
            f"{_AUTH_CONTEXT_MAX_LEN}-char limit. Truncating it would silently "
            "mislabel which identities the run carried, which is the one thing "
            "this field exists to state — use shorter identity names, or split "
            "the run."
        )
    return joined


def _identity_env_request_host(material: dict, tool_name: str, cmd: list[str]) -> str:
    """The host whose cookie bucket this run should carry.

    Prefers the host the argv actually targets. A script FILE names no URL, so
    fall back to the identity's ONLY captured host bucket when it has exactly
    one — with a single bucket there is no cross-host union to leak, which is
    the risk the flat-view fallback exists to avoid. With several buckets and no
    argv host we return ``""`` and the existing omit-rather-than-bleed rule in
    :func:`_identity_header_pairs` applies unchanged.
    """
    # A script-file argv names no target: its only non-flag word is the script
    # path, and a path like ``probe.sh`` is shaped exactly like a hostname. Ask
    # the buckets instead of letting the filename become a request host.
    host = (
        ""
        if interpreter_script_argv(cmd)
        else kali_resolve.target_host_port(tool_name, cmd)[0]
    )
    if host:
        return host
    buckets = host_cookie_hosts(material)
    return buckets[0] if len(buckets) == 1 else ""


def _identity_env_pairs_for(
    name: str, resolved_name: str, material: dict, request_host: str
) -> list[tuple[str, str]]:
    """The four env vars one identity exports, always all four.

    ``VIGIL_HEADERS_<NAME>`` is the COMPLETE carrier (newline-joined
    ``Name: Value``) so nothing the identity holds — a CSRF double-submit
    header, a custom API key header — is unreachable from a script.
    ``VIGIL_COOKIE_<NAME>`` / ``VIGIL_AUTH_<NAME>`` are the two projections of it
    a script almost always wants inline, and ``VIGIL_IDENTITY_<NAME>`` is the
    resolved name so the script can label its own evidence with it. They are
    emitted even when empty so a script can reference them unconditionally.
    """
    pairs = _identity_header_pairs(
        material,
        request_host=request_host,
        state_changing=True,  # a rehearsal script may well POST.
    )
    headers = dict(pairs)
    cookie = ""
    authorization = ""
    for header_name, value in pairs:
        lowered = header_name.lower()
        if lowered == "cookie":
            cookie = value
        elif lowered == "authorization":
            authorization = value
    return [
        (f"VIGIL_IDENTITY_{name}", resolved_name),
        (
            f"VIGIL_HEADERS_{name}",
            "\n".join(f"{k}: {v}" for k, v in headers.items()),
        ),
        (f"VIGIL_COOKIE_{name}", cookie),
        (f"VIGIL_AUTH_{name}", authorization),
    ]


def resolve_identity_env(
    identity_env,
    *,
    engagement_dir: Path,
    tool_name: str,
    cmd: list[str],
    identity_scope: str = "",
) -> tuple[list[tuple[str, str]], list[str]]:
    """Resolve ``--identity-env NAME=<identity>`` into env pairs + audit names.

    Refuses exactly where ``--identity`` refuses — an unknown, unusable, or
    materially-empty identity in ANY position stops the run before it fires,
    because a two-identity proof with one silently-missing credential is a
    false negative dressed as a result.
    """
    entries = [str(item) for item in (identity_env or []) if str(item).strip()]
    if not entries:
        return [], []
    pairs: list[tuple[str, str]] = []
    names: list[str] = []
    seen_vars: set[str] = set()
    for entry in entries:
        var, sep, requested = entry.partition("=")
        var = var.strip()
        requested = requested.strip()
        if not sep or not var or not requested:
            raise scope_lib.ScopePolicyError(
                f"--identity-env '{entry}' must be NAME=<identity> (e.g. "
                "--identity-env ADMIN=org2_admin --identity-env MEMBER=lowpriv); "
                "NAME becomes the suffix of the VIGIL_* variables the script reads."
            )
        var = var.upper()
        if not _IDENTITY_ENV_NAME_RE.match(var):
            raise scope_lib.ScopePolicyError(
                f"--identity-env name '{var}' is not a usable environment-variable "
                "name; use letters, digits and underscores only."
            )
        if var in seen_vars:
            raise scope_lib.ScopePolicyError(
                f"--identity-env name '{var}' is given twice; the second would "
                "silently overwrite the first and the script would probe one "
                "identity while claiming two."
            )
        seen_vars.add(var)
        resolved_name, material = (
            resolve_identity(engagement_dir, requested, scope_key=identity_scope)
            if identity_scope
            else resolve_identity(engagement_dir, requested)
        )
        if not material:
            raise scope_lib.ScopePolicyError(
                f"--identity-env {var}: identity '{requested}' was not found in "
                "the credential store, so nothing would be exported and the "
                "script would run that lane anonymously. List what IS stored "
                "with `vigil assess auth list`."
            )
        if not _identity_material_replayable(material):
            raise scope_lib.ScopePolicyError(
                f"--identity-env {var}: identity '{requested}' cannot be replayed "
                f"because {identity_refusal_detail(str(requested), material)}."
            )
        _warn_degraded_identity(material)
        request_host = _identity_env_request_host(material, tool_name, cmd)
        exported = _identity_env_pairs_for(
            var, str(resolved_name or requested), material, request_host
        )
        if not dict(exported).get(f"VIGIL_HEADERS_{var}"):
            raise scope_lib.ScopePolicyError(
                f"--identity-env {var}: identity '{requested}' resolved but "
                "carries no header, no cookie for this run's request host "
                f"('{request_host or 'unknown'}'), and no bearer token — the "
                "variables would be empty and the lane would run anonymously. "
                "Target a single host this identity has a session for, or "
                "refresh it with `vigil auth`."
            )
        pairs.extend(exported)
        names.append(str(resolved_name or requested))
    _warn_identity_env_projection_only(cmd, pairs, engagement_dir=engagement_dir)
    return pairs, names


def _identity_env_reference_text(cmd: list[str], engagement_dir: Path) -> str:
    """The argv plus, for a script-file argv, the engagement-owned script's text."""
    text = "\n".join(str(token) for token in cmd)
    script = interpreter_script_argv(cmd)
    if not script:
        return text
    try:
        path = scope_lib.execution_script_path(script, engagement_dir)
    except scope_lib.ScopePolicyError:
        return text
    if path is None:
        return text
    try:
        return text + "\n" + path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return text


# The header each single-header identity export carries.
_IDENTITY_ENV_PROJECTIONS = {"COOKIE": "cookie", "AUTH": "authorization"}


def _warn_identity_env_projection_only(
    cmd: list[str], pairs: list[tuple[str, str]], *, engagement_dir: Path
) -> None:
    """Warn when a run reads VIGIL_COOKIE_/VIGIL_AUTH_<N> but not VIGIL_HEADERS_<N>.

    The two projections carry only the Cookie and Authorization headers. An
    identity that also holds a CSRF token or a custom header loses it, and the
    target's refusal then reads as an authorization denial. A token check on the
    argv and script text, never a gate: the run proceeds.
    """
    exported = dict(pairs)
    prefix = "VIGIL_HEADERS_"
    lanes = [key[len(prefix):] for key in exported if key.startswith(prefix)]
    if not lanes:
        return
    text = _identity_env_reference_text(cmd, engagement_dir)
    for lane in lanes:
        def referenced(kind: str) -> bool:
            return re.search(rf"VIGIL_{kind}_{re.escape(lane)}(?![A-Za-z0-9_])", text) is not None

        if referenced("HEADERS"):
            continue
        used = [kind for kind in _IDENTITY_ENV_PROJECTIONS if referenced(kind)]
        if not used:
            continue
        covered_names = {_IDENTITY_ENV_PROJECTIONS[kind] for kind in used}
        dropped = [
            line.split(":", 1)[0].strip()
            for line in exported[f"{prefix}{lane}"].splitlines()
            if ":" in line and line.split(":", 1)[0].strip().lower() not in covered_names
        ]
        if not dropped:
            continue
        sent = " and ".join(f"$VIGIL_{kind}_{lane}" for kind in used)
        print(
            f"warning: this command reads {sent} but not ${prefix}{lane}, so identity "
            f"'{exported.get(f'VIGIL_IDENTITY_{lane}', lane)}' will not send its "
            f"{', '.join(dropped)} header(s), and a refusal may then come from the "
            f"missing header rather than from authorization. Send every line of ${prefix}{lane} instead, e.g. "
            f"curl -H @<(printf '%s\\n' \"${prefix}{lane}\") ... (in a script: "
            f"args=(); while IFS= read -r h; do args+=(-H \"$h\"); done "
            f"<<<\"${prefix}{lane}\"; curl \"${{args[@]}}\" ...).",
            file=sys.stderr,
        )


# --------------------------------------------------------------------------- #
# ROE attribution headers on script-driven runs (I-155)
# --------------------------------------------------------------------------- #
#
# Required-header injection is argv rewriting, and a script FILE has no argv to
# rewrite: appending ``-H`` to ``bash poc.sh`` makes it the script's ``$1``. The
# wrapper therefore degraded to a warning on exactly the shape that produces an
# engagement's best evidence — the multi-request rehearsal script — fired at a
# production target with no deconfliction header and no record of the omission.
#
# Three complementary moves, none sufficient alone: carry the headers in as env
# (the one channel that crosses into a script file), CHECK that the script
# actually references them, and record what the check concluded so the audit
# trail STATES compliance instead of assuming it.

_REQUIRED_HEADER_ENV_PREFIX = "VIGIL_REQUIRED_HEADER_"
_REQUIRED_HEADER_ENV_ALL = "VIGIL_REQUIRED_HEADERS"


def required_header_env_pairs(headers: dict[str, str]) -> list[tuple[str, str]]:
    """Env carrier for the program's required attribution headers.

    ``VIGIL_REQUIRED_HEADERS`` is the whole set, newline-joined as
    ``Name: Value`` and directly usable as a ``-H`` argument for the common
    single-header case; the per-header ``VIGIL_REQUIRED_HEADER_<NAME>`` vars
    carry each value on its own for scripts that build requests some other way.
    """
    if not headers:
        return []
    pairs = [
        (
            _REQUIRED_HEADER_ENV_ALL,
            "\n".join(f"{name}: {value}" for name, value in headers.items()),
        )
    ]
    for name, value in headers.items():
        env_name = _REQUIRED_HEADER_ENV_PREFIX + re.sub(
            r"[^A-Za-z0-9]", "_", name
        ).upper()
        pairs.append((env_name, value))
    return pairs


def _is_python_interpreter(head: str) -> bool:
    return head in {"python", "python3"}


def _script_without_comments(text: str, script_head: str) -> str:
    """Remove comment text while preserving strings that may carry headers."""
    if _is_python_interpreter(script_head):
        try:
            tokens = tokenize.generate_tokens(io.StringIO(text).readline)
            return " ".join(
                token.string
                for token in tokens
                if token.type not in {tokenize.COMMENT, tokenize.ENCODING}
            )
        except (IndentationError, tokenize.TokenError):
            return text

    slash_comments = script_head in {"node", "nodejs", "php"}
    hash_comments = script_head in _SHELL_BINARIES | {"perl", "php", "ruby"}
    rendered: list[str] = []
    index = 0
    quote = ""
    line_comment = False
    block_comment = False
    while index < len(text):
        char = text[index]
        following = text[index : index + 2]
        if line_comment:
            if char == "\n":
                line_comment = False
                rendered.append(char)
            index += 1
            continue
        if block_comment:
            if following == "*/":
                block_comment = False
                index += 2
            else:
                if char == "\n":
                    rendered.append(char)
                index += 1
            continue
        if quote:
            rendered.append(char)
            if char == "\\" and index + 1 < len(text):
                rendered.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if slash_comments and following == "//":
            line_comment = True
            index += 2
            continue
        if slash_comments and following == "/*":
            block_comment = True
            index += 2
            continue
        if hash_comments and char == "#":
            line_comment = True
            index += 1
            continue
        rendered.append(char)
        if char in {"'", '"'} or (
            script_head in {"node", "nodejs"} and char == "`"
        ):
            quote = char
        index += 1
    return "".join(rendered)


def _script_references_required_headers(
    text: str, headers: dict[str, str], *, script_head: str
) -> list[str]:
    """Required header names absent from non-comment script text."""
    lowered = _script_without_comments(text, script_head).lower()
    if _REQUIRED_HEADER_ENV_ALL.lower() in lowered:
        return []
    missing: list[str] = []
    for name in headers:
        env_name = _REQUIRED_HEADER_ENV_PREFIX + re.sub(r"[^A-Za-z0-9]", "_", name).upper()
        if name.lower() in lowered or env_name.lower() in lowered:
            continue
        missing.append(name)
    return missing


_SCRIPT_HTTP_LIBRARY_RE = re.compile(
    r"(?:\brequests\.(?:request|get|post|put|patch|delete|head|options)\s*\("
    r"|\burllib\.request\b|\baxios\s*[.(]|\bfetch\s*\("
    r"|\bNet::HTTP\b|\bcurl_init\s*\(|\bLWP::UserAgent\b)",
    re.IGNORECASE,
)


def _python_program_request_urls(program: str) -> tuple[list[str], bool]:
    """Return literal request URLs and whether recognized calls remain dynamic."""
    try:
        tree = ast.parse(program)
    except (SyntaxError, ValueError):
        return [], False

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".", 1)[0]
                aliases[bound] = alias.name if alias.asname else bound
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def dotted_name(node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            owner = dotted_name(node.value)
            return f"{owner}.{node.attr}" if owner else None
        if isinstance(node, ast.Call):
            return dotted_name(node.func)
        return None

    request_methods = {
        "delete", "get", "head", "options", "patch", "post", "put",
        "request", "urlopen",
    }
    http_roots = {"aiohttp", "http", "httpx", "requests", "urllib", "urllib3"}
    http_schemes = ("http://", "https://")
    request_urls: list[str] = []
    dynamic = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        called = dotted_name(node.func)
        if not called:
            continue
        parts = called.split(".")
        if parts[0] in http_roots and parts[-1].lower() in request_methods:
            schemes = http_schemes
        elif _python_websocket_handshake_call(parts):
            # The handshake is an HTTP request to the URL's host.
            schemes = ("ws://", "wss://", *http_schemes)
        else:
            continue
        literal_url = False
        for argument in [
            *node.args,
            *(keyword.value for keyword in node.keywords),
        ]:
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                value = argument.value.strip()
                if value.lower().startswith(schemes):
                    request_urls.append(value)
                    literal_url = True
            elif isinstance(argument, ast.JoinedStr):
                dynamic = True
        if not literal_url:
            dynamic = True
    return request_urls, dynamic


def _python_websocket_handshake_call(parts: list[str]) -> bool:
    """True for a call that opens a WebSocket: websocket-client, websockets, aiohttp."""
    root, leaf = parts[0], parts[-1]
    if root == "websocket":
        return leaf in {"create_connection", "WebSocketApp", "connect"}
    if root == "websockets":
        return leaf == "connect"
    # aiohttp's ``ClientSession.ws_connect`` is reached through a session object.
    return leaf == "ws_connect"


def _mask_non_python_literals_and_comments(head: str, program: str) -> str:
    """Blank inert text while retaining executable call names and punctuation."""
    slash_comments = head in {"node", "nodejs", "php"}
    hash_comments = head in {"perl", "php", "ruby"}
    backtick_strings = head in {"node", "nodejs"}
    masked: list[str] = []
    index = 0
    quote = ""
    line_comment = False
    block_comment = False
    while index < len(program):
        char = program[index]
        following = program[index : index + 2]
        if line_comment:
            if char == "\n":
                line_comment = False
                masked.append(char)
            else:
                masked.append(" ")
            index += 1
            continue
        if block_comment:
            if following == "*/":
                masked.extend((" ", " "))
                block_comment = False
                index += 2
            else:
                masked.append("\n" if char == "\n" else " ")
                index += 1
            continue
        if quote:
            if char == "\\" and index + 1 < len(program):
                masked.extend((" ", " "))
                index += 2
                continue
            masked.append(" ")
            if char == quote:
                quote = ""
            index += 1
            continue
        if slash_comments and following == "//":
            masked.extend((" ", " "))
            line_comment = True
            index += 2
            continue
        if slash_comments and following == "/*":
            masked.extend((" ", " "))
            block_comment = True
            index += 2
            continue
        if hash_comments and char == "#":
            masked.append(" ")
            line_comment = True
            index += 1
            continue
        if char in {"'", '"'} or (backtick_strings and char == "`"):
            quote = char
            masked.append(" ")
            index += 1
            continue
        masked.append(char)
        index += 1
    return "".join(masked)


def _script_program_requests_http(head: str, program: str) -> bool:
    if _is_python_interpreter(head):
        request_urls, dynamic = _python_program_request_urls(program)
        return bool(request_urls) or dynamic
    executable_text = _mask_non_python_literals_and_comments(head, program)
    return bool(_SCRIPT_HTTP_LIBRARY_RE.search(executable_text))


_NON_PYTHON_LITERAL_REQUEST_RES: dict[str, tuple[re.Pattern[str], ...]] = {
    "node": (
        re.compile(
            r"\bfetch\s*\(\s*(?P<quote>['\"])(?P<url>https?://[^'\"]+)(?P=quote)",
            re.IGNORECASE,
        ),
        re.compile(
            r"\baxios\.(?:request|get|post|put|patch|delete|head|options)\s*"
            r"\(\s*(?P<quote>['\"])(?P<url>https?://[^'\"]+)(?P=quote)",
            re.IGNORECASE,
        ),
    ),
    "ruby": (
        re.compile(
            r"\bNet::HTTP\.(?:get|get_response|post_form)\s*\(\s*"
            r"(?:URI(?:\.parse)?\s*\(\s*)?(?P<quote>['\"])"
            r"(?P<url>https?://[^'\"]+)(?P=quote)",
            re.IGNORECASE,
        ),
    ),
    "perl": (
        re.compile(
            r"\bLWP::UserAgent\b[^;\n]*?->(?:get|post|request)\s*\(\s*"
            r"(?P<quote>['\"])(?P<url>https?://[^'\"]+)(?P=quote)",
            re.IGNORECASE,
        ),
    ),
    "php": (
        re.compile(
            r"\bcurl_init\s*\(\s*(?P<quote>['\"])"
            r"(?P<url>https?://[^'\"]+)(?P=quote)",
            re.IGNORECASE,
        ),
    ),
}
_NON_PYTHON_LITERAL_REQUEST_RES["nodejs"] = _NON_PYTHON_LITERAL_REQUEST_RES[
    "node"
]


def _script_request_urls(text: str, script_head: str) -> tuple[list[str], bool]:
    """Return statically attributable request URLs and a dynamic-call marker."""
    if script_head in _SHELL_BINARIES:
        urls = scope_lib._request_urls([script_head, "-c", text])
        return urls, any("$" in value or "{" in value for value in urls)
    if _is_python_interpreter(script_head):
        return _python_program_request_urls(text)

    masked = _mask_non_python_literals_and_comments(script_head, text)
    urls: list[str] = []
    for pattern in _NON_PYTHON_LITERAL_REQUEST_RES.get(script_head, ()):
        for match in pattern.finditer(text):
            if masked[match.start()].isspace():
                continue
            urls.append(match.group("url"))
    dynamic = _script_program_requests_http(script_head, text) and not urls
    return urls, dynamic


def _script_target_classification(
    text: str, engagement_dir: Path, *, script_head: str
) -> str:
    """Classify whether literal script URLs reach a declared authorization root.

    This is deliberately a narrow lexical predicate for the ROE attribution
    header gate, not an outbound firewall. A dynamic URL cannot prove that the
    request targets an authorization root, while a literal admitted URL can.
    """
    try:
        scope = scope_lib.load_scope(str(engagement_dir))
        allow = scope_lib.scope_entries(scope)
        deny = scope_lib.out_of_scope_entries(scope)
    except (OSError, ValueError, SystemExit):
        return "unknown_dynamic_target"
    request_urls, dynamic = _script_request_urls(text, script_head)
    for raw_url in request_urls:
        if "$" in raw_url or "{" in raw_url:
            dynamic = True
            continue
        host = scope_lib.host_from_token(raw_url.rstrip(").,;"))
        if host and scope_lib.host_admitted(host, allow, deny):
            return "in_scope"
    return "unknown_dynamic_target" if dynamic else "not_applicable_no_in_scope_url"


# wafw00f's ``-H/--headers`` names a FILE whose ``Name: Value`` lines REPLACE its
# default header set, so the file Vigil writes carries that set too (mirrored
# from wafw00f 2.4.2 ``lib/evillib.py`` ``def_headers``, the runtime image's
# version) and the run keeps wafw00f's own request shape. wafw00f keeps a line
# only when it splits into exactly two parts on ``:``, so a value holding a colon
# cannot ride it.
_WAFW00F_DEFAULT_HEADERS: dict[str, str] = {
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,"
        "image/apng,*/*;q=0.8,application/signed-exchange;v=b3"
    ),
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:130.0) "
        "Gecko/20100101 Firefox/130.0"
    ),
    "Accept-Language": "en-US,en;q=0.5",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "cross-site",
    "Priority": "u=0, i",
    "DNT": "1",
}
_WAFW00F_HEADER_FLAGS = ("-H", "--headers")
# Where Vigil writes the files a run needs to carry the attribution headers.
_ATTRIBUTION_FILES_DIR = ("scans", "kali", "required-headers")


def _engagement_argv_path(
    host_path: Path, root: Path, *, container_paths: bool
) -> str:
    """The argv spelling of an engagement file: its container path, or the host path."""
    if container_paths:
        return f"/engagements/{root.name}/{host_path.relative_to(root).as_posix()}"
    return str(host_path)


def _wafw00f_header_lines(text: str) -> dict[str, str]:
    """The headers wafw00f itself reads from a headers file (``main.getheaders``)."""
    headers: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 2:
            headers[parts[0].strip()] = parts[1].strip()
    return headers


def _attribute_wafw00f(
    cmd: list[str],
    *,
    root: Path,
    headers: dict[str, str],
    execution_cwd: Path | None,
    container_paths: bool,
) -> str:
    """Carry ``headers`` on a wafw00f run through the headers file it reads.

    An operator headers file is kept: its headers stay first and the required
    ones are added (required values win a name collision). Returns
    ``"injected"`` or ``"already_present"``; refuses a header wafw00f's file format would
    silently drop, and an operator file Vigil cannot read beneath the engagement.
    """
    uncarriable = sorted(name for name, value in headers.items() if ":" in value)
    if uncarriable:
        raise scope_lib.ScopePolicyError(
            "wafw00f reads extra headers from a file and keeps a line only when it "
            "has a single colon, so the program-required header(s) "
            f"{', '.join(uncarriable)} (whose values contain ':') cannot ride it. "
            "Fingerprint the WAF with `vigil assess kali httpx` or `kali curl`, where "
            "Vigil injects them as -H."
        )
    flag_index = next(
        (index for index, token in enumerate(cmd[:-1]) if token in _WAFW00F_HEADER_FLAGS),
        None,
    )
    base = dict(_WAFW00F_DEFAULT_HEADERS)
    if flag_index is not None:
        supplied = cmd[flag_index + 1]
        path = scope_lib.execution_script_path(
            supplied, root, execution_cwd=execution_cwd, container_paths=container_paths
        )
        try:
            text = path.read_text(encoding="utf-8") if path is not None else None
        except OSError:
            text = None
        if text is None:
            raise scope_lib.ScopePolicyError(
                f"wafw00f headers file '{supplied}' is not readable beneath the "
                "engagement, so Vigil cannot add the program-required header(s) "
                f"{', '.join(sorted(headers))} to it. Store it under the engagement "
                "(for example scans/headers.txt) and pass that path."
            )
        base = _wafw00f_header_lines(text)
        if all(base.get(name) == value for name, value in headers.items()):
            return "already_present"
    merged = {**base, **headers}
    body = "".join(f"{name}: {value}\n" for name, value in merged.items())
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
    target = root.joinpath(*_ATTRIBUTION_FILES_DIR, f"wafw00f-{digest}.txt")
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.is_file():
        target.write_text(body, encoding="utf-8")
    argv_path = _engagement_argv_path(target, root, container_paths=container_paths)
    if flag_index is not None:
        cmd[flag_index + 1] = argv_path
    else:
        cmd.extend(["-H", argv_path])
    return "injected"


def _attributed_script_copy(
    cmd: list[str], script: str, path: Path, text: str, headers: dict[str, str]
) -> str:
    """Run a shell script FILE as a copy whose curl/wget carry ``headers``.

    The copy is written beside the original (content-addressed, so a re-run
    reuses it) and keeps its directory, so ``$0``-relative paths still resolve;
    the original is never edited. Returns the injector status: ``"injected"``
    when ``cmd`` now runs the copy, ``"already_present"`` when every request already carries
    the headers, ``"none"`` when the script has no request the injector can reach.
    """
    status, attributed = _inject_headers_into_script(text, headers)
    if status != "injected":
        return status
    digest = hashlib.sha256(attributed.encode("utf-8")).hexdigest()[:12]
    copy = path.with_name(f".{path.stem}.attributed-{digest}{path.suffix}")
    if not copy.is_file():
        copy.write_text(attributed, encoding="utf-8")
        copy.chmod(path.stat().st_mode & 0o777)
    index = cmd.index(script)
    directory, _name = os.path.split(script)
    cmd[index] = os.path.join(directory, copy.name) if directory else copy.name
    print(
        f"required headers: running attributed copy {cmd[index]} of {script} "
        f"(curl/wget there carry {', '.join(sorted(headers))}).",
        file=sys.stderr,
    )
    return "injected"


def _inline_program(cmd: list[str]) -> tuple[str, str] | None:
    """``(interpreter, source)`` when ``cmd`` runs inline program text, else ``None``."""
    effective = scope_lib._unwrap_launcher_argv([str(token) for token in cmd])
    if not effective:
        return None
    head = scope_lib.interpreter_head(effective[0])
    if head in _SHELL_BINARIES:
        index = _wrapped_shell_script_index(cmd)
        return (head, cmd[index]) if index is not None else None
    flags = scope_lib._INTERPRETER_INLINE_SOURCE_FLAGS.get(head, frozenset())
    for index in range(1, len(effective) - 1):
        if effective[index] in flags:
            return head, str(effective[index + 1])
    return None


def _shell_requests_are_dynamic(text: str) -> bool:
    """True when a curl/wget-style request in shell ``text`` takes an expanded word.

    ``curl "$u"`` inside a loop over target URLs names no literal URL, so the
    lexical classification sees no in-scope request; the expansion is what says
    the request target is decided at run time.
    """
    for match in _SHELL_SUBCMD_HEAD_RE.finditer(text):
        segment = text[match.end("cmd") : _shell_segment_end(text, match.end("cmd"))]
        if "$" in segment or "`" in segment:
            return True
    return False


def _program_attribution(
    text: str, root: Path, *, script_head: str, headers: dict[str, str]
) -> tuple[str, list[str]]:
    """Attribution status for program text the run executes (file or inline).

    Returns ``(status, missing)``. ``not_applicable_no_in_scope_url`` when every
    literal request names a host outside the declaration and none is built at
    run time; otherwise ``referenced_in_script`` when the text names every
    required header (or its env carrier), ``in_scope`` for a literal request to a
    declared target without them (``missing`` names them), and
    ``unknown_dynamic_target`` for a run-time target.
    """
    classification = _script_target_classification(text, root, script_head=script_head)
    if (
        classification == "not_applicable_no_in_scope_url"
        and script_head in _SHELL_BINARIES
        and _shell_requests_are_dynamic(text)
    ):
        classification = "unknown_dynamic_target"
    if classification == "not_applicable_no_in_scope_url":
        return classification, []
    missing = _script_references_required_headers(text, headers, script_head=script_head)
    if not missing:
        return "referenced_in_script", []
    return classification, missing


def _refuse_unattributed_program(label: str, missing: list[str]) -> None:
    raise scope_lib.ScopePolicyError(
        f"{label} never references the program-required attribution header(s) "
        f"{', '.join(sorted(missing))}, while it contains a literal request form for "
        "a declared target. ROE makes attribution mandatory on every request. Add the "
        f"headers to each request (the values are exported as ${_REQUIRED_HEADER_ENV_ALL} "
        f"and ${_REQUIRED_HEADER_ENV_PREFIX}<NAME> for this run), or send the requests "
        "with curl/wget, where Vigil injects them."
    )


def _verify_required_headers_in_script(
    cmd: list[str],
    *,
    engagement_dir: Path,
    headers: dict[str, str],
    tool_name: str,
    execution_cwd: Path | None = None,
    container_paths: bool = True,
    attributed_copy: bool = True,
) -> str:
    """Resolve a ``warned`` required-header outcome against what the run executes.

    wafw00f gets a headers file. A shell script FILE runs as an attributed copy
    when its curl/wget can carry the headers. Other program text — a script file
    or an inline ``-c``/``-e`` program — is read: one that references every
    required header proceeds as ``referenced_in_script``, a literal request to a
    declared target without them refuses, and the rest is classified
    (``not_applicable_no_in_scope_url`` / ``unknown_dynamic_target``). A file
    that cannot be read is ``unknown_script_unreadable``, and a run with no text
    to read stays ``warned``; :func:`_require_attribution` decides those.
    """
    root = Path(engagement_dir).resolve()
    effective = scope_lib._unwrap_launcher_argv([str(token) for token in cmd])
    script_head = scope_lib.interpreter_head(effective[0]) if effective else ""
    if script_head == "wafw00f" and tool_name.lower() == "wafw00f":
        return _attribute_wafw00f(
            cmd, root=root, headers=headers,
            execution_cwd=execution_cwd, container_paths=container_paths,
        )
    script = interpreter_script_argv(cmd)
    if not script:
        inline = _inline_program(cmd)
        if inline is None:
            return "warned"
        head, text = inline
        status, missing = _program_attribution(
            text, root, script_head=head, headers=headers
        )
        if status == "in_scope":
            _refuse_unattributed_program("the inline program", missing)
        if head in _SHELL_BINARIES and status != "referenced_in_script":
            # A ``-c`` body that runs a program of its own (``python3 login.py``)
            # is held to the same check as running that program directly.
            # Its file is checked as written; the body is not rewritten to run
            # an attributed copy, so a shell script there must carry the headers.
            nested, _ambiguous = _simple_commands([head, "-c", text])
            for words in nested:
                if not (interpreter_script_argv(words) or "/" in words[0]):
                    continue
                nested_status = _verify_required_headers_in_script(
                    words, engagement_dir=root, headers=headers,
                    tool_name=os.path.basename(words[0]),
                    execution_cwd=execution_cwd, container_paths=container_paths,
                    attributed_copy=False,
                )
                if nested_status in _UNATTRIBUTED_HEADER_STATUSES:
                    return nested_status
        return status
    path = scope_lib.execution_script_path(
        script,
        root,
        execution_cwd=execution_cwd,
        container_paths=container_paths,
    )
    text = None
    if path is not None:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = None
    if path is None or text is None:
        return "unknown_script_unreadable"
    status, missing = _program_attribution(
        text, root, script_head=script_head, headers=headers
    )
    if (
        attributed_copy
        and script_head in _SHELL_BINARIES
        and status in {"in_scope", "unknown_dynamic_target"}
    ):
        # A shell script that reaches a declared target, or builds its targets
        # at run time, runs as a copy whose curl/wget carry the headers. One
        # whose literal requests all leave the declaration is not rewritten, so
        # the program handle never reaches a third party.
        copied = _attributed_script_copy(cmd, script, path, text, headers)
        if copied in {"injected", "already_present"}:
            return copied
    if status == "in_scope":
        _refuse_unattributed_program(f"the script '{script}'", missing)
    return status


# Outcomes where the run's requests would leave without the required headers.
_UNATTRIBUTED_HEADER_STATUSES = frozenset(
    {"warned", "unknown_dynamic_target", "unknown_script_unreadable"}
)
_NO_TARGET_REQUESTS_FLAG = "--no-target-requests"


def _recognized_target(cmd: list[str], tool_name: str) -> str:
    """The first target the argv itself names (a request URL), or a target-facing tool."""
    urls = scope_lib._request_urls([str(token) for token in cmd])
    if urls:
        return urls[0]
    observed, _ambiguous = scope_lib._argv_tool_analysis([str(token) for token in cmd])
    tools = sorted((set(observed) | {tool_name.lower()}) & scope_lib._TARGET_FACING_TOOLS)
    return f"target-facing tool '{tools[0]}'" if tools else ""


def _require_attribution(
    status: str,
    cmd: list[str],
    *,
    tool_name: str,
    headers: dict[str, str],
    no_target_requests: str,
    report: dict | None,
) -> str:
    """Refuse a run whose requests cannot carry the required headers.

    ``no_target_requests`` is the caller's statement that the run sends no
    request to a declared target; it is recorded on the audit row and refused
    when the argv itself names a target.
    """
    if status not in _UNATTRIBUTED_HEADER_STATUSES:
        return status
    names = ", ".join(sorted(headers))
    reason = str(no_target_requests or "").strip()
    if reason:
        target = _recognized_target(cmd, tool_name)
        if target:
            raise scope_lib.ScopePolicyError(
                f"{_NO_TARGET_REQUESTS_FLAG} says this run sends no request to a "
                f"declared target, but its argv names {target}; the program requires "
                f"{names} on every request. Send it with a tool Vigil injects the "
                "headers into (curl, httpx, nuclei, ffuf, whatweb, ...)."
            )
        if report is not None:
            report["no_target_requests_reason"] = reason
        return "declared_no_target_requests"
    effective = scope_lib._unwrap_launcher_argv([str(token) for token in cmd])
    head = scope_lib.interpreter_head(effective[0]) if effective else ""
    warned = (
        f"'{head}' runs no script file Vigil can identify in its argv (inline, module "
        "or stdin source Vigil cannot read, or an interpreter option Vigil does not "
        "parse before the script path; name the script directly after the "
        "interpreter, or move that option into the environment)"
        if head in scope_lib._SCRIPT_FILE_EXECUTORS
        else (
            f"tool '{tool_name}' has no header option Vigil can fill and no program "
            "text Vigil can read"
        )
    )
    why = {
        "warned": warned,
        "unknown_dynamic_target": (
            "the program builds its request targets at run time, so Vigil cannot "
            "tell whether they reach a declared target, and it never references the headers"
        ),
        "unknown_script_unreadable": (
            "the script it runs is not readable beneath the engagement, so Vigil "
            "cannot check its requests"
        ),
    }[status]
    raise scope_lib.ScopePolicyError(
        f"the program requires attribution header(s) {names} on every request, and "
        f"this run cannot be shown to carry them: {why}. Send target requests with "
        "curl/wget or a kali verb that takes -H (Vigil injects them), or add the "
        f"headers to each request in a script stored under the engagement (they are "
        f"exported as ${_REQUIRED_HEADER_ENV_ALL} and ${_REQUIRED_HEADER_ENV_PREFIX}<NAME>). "
        "If this run sends no request to a declared target, re-run it with "
        f"{_NO_TARGET_REQUESTS_FLAG} '<why>'; the audit row records that statement."
    )


def prepare_execution_command(
    cmd: list[str],
    *,
    tool_name: str,
    engagement_dir: Path,
    execution_cwd: Path | None = None,
    container_paths: bool = True,
    identity: str | None = None,
    identity_scope: str = "",
    identity_target: str = "",
    nuclei_oob_explicit: bool = False,
    prepared_auth_context: str | None = None,
    identity_probe: bool = False,
    no_target_requests: str = "",
    report: dict | None = None,
) -> str:
    """Apply shared identity, attribution, and OOB preparation for sync/jobs.

    Returns the audit ``auth_context``. Program-required attribution headers are
    injected when the tool supports them. A readable script with a literal
    in-scope request but no header reference is refused, and so is a run whose
    requests cannot be shown to carry them (an uninspectable, unreadable or
    dynamic shape, :func:`_require_attribution`) unless ``no_target_requests``
    states that it sends no request to a declared target.

    ``identity_target`` names the tool whose header convention the argv actually
    follows, for the case where the derived tool name is not one Vigil knows
    (a wrapper binary, a renamed client). It is only honoured when it can
    genuinely reach the wire — see :func:`_identity_injection_tool`.

    ``identity_probe=True`` is reserved for the AUTH liveness probe
    (``auth status --probe``): it may replay a ``dead`` identity, because a
    probe is how a dead verdict gets re-tested.

    ``report`` is an optional out-dict for facts the caller needs but that do not
    belong in the return value: ``required_header_status`` (a key of
    ``kali_output.REQUIRED_HEADER_STATUSES``), ``no_target_requests_reason`` when
    the caller declared one, and ``identity_injected_requests`` (how many
    requests ``--identity`` rewrote). It is an out-parameter rather than a
    widened return type because the string return is a contract several callers
    monkeypatch.
    """
    _apply_nuclei_oob_safety(cmd, explicit_oob=nuclei_oob_explicit)
    path_as_is = apply_curl_path_as_is(cmd)
    if path_as_is:
        print(
            f"note: added --path-as-is to {path_as_is} curl request(s) whose URL has a "
            "literal ./.. path segment, so the path is sent as written instead of "
            "being collapsed by curl (see resolved_argv).",
            file=sys.stderr,
        )
    multi_arm = curl_multi_arm_warning(cmd)
    if multi_arm:
        print(multi_arm, file=sys.stderr)
    if identity is None:
        _warn_handwritten_auth_headers(cmd)
    prepared = str(prepared_auth_context or "").strip()
    auth_context = prepared if prepared and prepared != "anonymous" else "anonymous"
    required = _required_headers(engagement_dir)
    header_status = "none_required"
    if required:
        header_status = _apply_required_headers(cmd, tool_name, required)
        if header_status == "warned":
            header_status = _verify_required_headers_in_script(
                cmd,
                engagement_dir=engagement_dir,
                headers=required,
                tool_name=tool_name,
                execution_cwd=execution_cwd,
                container_paths=container_paths,
            )
        header_status = _require_attribution(
            header_status,
            cmd,
            tool_name=tool_name,
            headers=required,
            no_target_requests=no_target_requests,
            report=report,
        )
    if report is not None:
        report["required_header_status"] = header_status
    if identity is not None:
        identity_name, material = (
            resolve_identity(engagement_dir, identity, scope_key=identity_scope)
            if identity_scope
            else resolve_identity(engagement_dir, identity)
        )
        if not material:
            raise scope_lib.ScopePolicyError(
                f"requested identity '{identity}' was not found in the credential "
                f"store, so tool '{tool_name}' has nothing to inject; refusing to "
                "run anonymously. List what IS stored with `vigil assess auth "
                "list` (add --include-dead to see probe-proven-dead sessions)."
            )
        else:
            status = _apply_identity_material(
                cmd,
                _identity_injection_tool(
                    cmd, tool_name=tool_name, identity_target=identity_target
                ),
                material,
                probe=identity_probe,
                report=report,
            )
            if status == "injected":
                auth_context = identity_name or auth_context
            elif status == "already_present":
                # Every credential this identity carries is already written on
                # the command, so none of the identity's own would reach the wire.
                raise scope_lib.ScopePolicyError(
                    f"requested identity '{identity}' could not be applied to tool "
                    f"'{tool_name}': the command already sets every header it carries "
                    f"({', '.join(_identity_header_names(material, cmd, tool_name))}), "
                    "for example with -b/--cookie or -H, so the run would not send "
                    "the identity's credentials. Drop the hand-set value to run as "
                    "the identity, or drop --identity to send yours (it is then "
                    "recorded as auth_context=anonymous)."
                )
            elif status == "no_head":
                # The credential is FINE; the argv has nowhere to put it. That
                # needs the opposite remedy from a stale session, so say so.
                raise scope_lib.ScopePolicyError(
                    f"requested identity '{identity}' could not be applied to tool "
                    f"'{tool_name}'; refusing to run anonymously because "
                    f"{identity_argv_shape_detail(str(identity), tool_name, cmd)}."
                )
            else:
                # Say WHY: state + age + the exact recovery command. A bare
                # "could not be applied" pushed operators onto the anonymous
                # `-H "Cookie: ..."` workaround, which mislabels the audit row.
                raise scope_lib.ScopePolicyError(
                    f"requested identity '{identity}' could not be applied to tool "
                    f"'{tool_name}'; refusing to run anonymously because "
                    f"{identity_refusal_detail(str(identity), material)}."
                )

    return auth_context


# Program-mandated attribution-header classifier + injector
# (``_REQUIRED_HEADER_INJECTABLE`` / ``_REQUIRED_HEADER_SKIP`` /
# ``_apply_required_headers`` / ``_existing_header_names``) now live in
# ``kali_output`` and are imported above, so BOTH this container path
# (``kali_exec``) and the audited host path (the recon host-dispatch wrappers in
# commands/web_discovery.py / dns_discovery.py) apply the SAME rules. The names
# are re-exported from this module for back-compat with existing importers.


def _audit_execution_policy_refusal(
    *,
    cfg: Config,
    eng_key: str,
    eng_dir: Path,
    cmd: list[str],
    tool_name: str,
    technique: str,
    intent: str,
    probe_kind: str,
    phase: str,
    destructive: bool,
    agent_name: str,
    timeout: int,
    run_uuid: str,
    stdout_path: Path,
    stderr_path: Path,
    started_at_iso: str,
    scope_version: str,
    auth_context: str,
    reason: str,
) -> None:
    """Best-effort durable evidence for a policy-denied, never-started run."""
    policy = {"policy_refusal": reason}
    client = AssessmentClient(cfg.base_url, eng_key)
    run_id = None
    try:
        row = _post_pre_exec_row(
            client,
            cmd=cmd,
            technique=technique,
            intent=intent,
            probe_kind=probe_kind,
            phase=phase,
            destructive=destructive,
            agent_name=agent_name,
            engagement_dir=eng_dir,
            container_name="",
            timeout=timeout,
            force=False,
            started_at_iso=started_at_iso,
            stdout_path=str(stdout_path),
            stderr_path=str(stderr_path),
            working_dir=f"/engagements/{eng_key}",
            scope_version=scope_version,
            auth_context=auth_context,
            tool_name=tool_name,
            run_uuid=run_uuid,
            execution_policy=policy,
        )
        run_id = row.get("id")
        if run_id is not None:
            _patch_finalize(
                client,
                run_id=int(run_id),
                run_uuid=run_uuid,
                status="failed",
                return_code=None,
                ended_at_iso=_utcnow_iso(),
                duration_ms=0,
                stdout_preview="",
                stderr_preview=reason,
                timed_out=False,
                partial_results=False,
                peak_rss_bytes=None,
                cpu_user_seconds=None,
                cpu_system_seconds=None,
                # The refusal is already decided: one attempt, then the saved
                # record, rather than holding it through the retry schedule.
                retry_delays=(),
            )
    except Exception as exc:  # noqa: BLE001 - refusal still blocks if audit is unavailable
        if isinstance(exc, FinalizeUndelivered) and run_id is not None:
            _keep_undelivered_finalize(
                eng_dir, run_id=int(run_id), run_uuid=run_uuid, exc=exc
            )
        print(f"warning: could not audit execution-policy refusal: {exc}", file=sys.stderr)
        _write_failed_audit_marker(eng_dir, run_uuid=run_uuid, error=str(exc))
    finally:
        client.close()


def _keep_undelivered_finalize(
    eng_dir: Path, *, run_id: int, run_uuid: str, exc: FinalizeUndelivered
) -> None:
    """Save a terminal outcome the backend never accepted and say how it replays."""
    payload = exc.payload
    outcome = (
        f"status={payload.get('status')} return_code={payload.get('return_code')}"
    )
    path = write_undelivered_finalize(
        eng_dir, run_id=run_id, run_uuid=run_uuid, payload=payload, error=str(exc)
    )
    if path is None:
        print(
            f"warning: finalize PATCH for command run {run_id} failed after "
            f"{exc.attempts} attempt(s): {exc}. The row stays running, and its "
            f"outcome ({outcome}) could not be saved for replay; it is in this "
            "run's JSON result. `vigil assess kali sweep-orphans` will finalize "
            "the row as lost with its output recovered.",
            file=sys.stderr,
        )
        return
    if not exc.transient:
        print(
            f"warning: the backend refused the finalize PATCH for command run "
            f"{run_id} ({exc}); it was not retried. The row stays running for now; "
            f"its true outcome ({outcome}) is saved in {path}. `vigil assess kali "
            "sweep-orphans` replays it once more and, if it is refused again, "
            "finalizes the row lost with this refusal and the saved outcome in its "
            "stderr preview, at any row age.",
            file=sys.stderr,
        )
        return
    print(
        f"warning: finalize PATCH for command run {run_id} failed after "
        f"{exc.attempts} attempt(s): {exc}. The row stays running for now; its "
        f"true outcome ({outcome}) is saved in {path}. Run `vigil assess kali "
        "sweep-orphans` once the backend answers: it replays that outcome as the "
        "row's terminal status, at any row age.",
        file=sys.stderr,
    )


def _rotate_failed_attempt(stdout_path: Path, stderr_path: Path) -> None:
    """Move an abandoned attempt's output aside so the retry owns the run's files.

    The audit row's ``stdout_path``/``stderr_path`` are written ONCE, pre-exec,
    and are load-bearing downstream: the finalize PATCH hashes exactly those
    files, ``record_command_run`` registers them in the artifact index, and
    ``sweep-orphans`` parses ``run_uuid`` back out of the stdout name. If the
    CR-36 retry streamed into a second, differently-named file, the row would
    end up naming one attempt while carrying another's bytes, preview and
    verdict — incoherent evidence, which is worse than none because a later
    reader cannot tell it is wrong. So the retry re-runs into the SAME files and
    the losing attempt is preserved next to them as ``<run_uuid>.attempt1.*``.

    Preservation is best-effort: the rotated attempt ended in http=000, so it
    holds no HTTP answer, and nothing references it. A rotate that fails must
    never fail the run — the retry simply truncates it.
    """
    for path in (stdout_path, stderr_path):
        try:
            os.replace(path, path.with_name(f"{path.stem}.attempt1{path.suffix}"))
        except OSError:
            pass


def kali_exec(
    cmd: list[str],
    *,
    technique: str,
    intent: str,
    probe_kind: str,
    phase: str,
    destructive: bool = False,
    timeout: int,
    agent_name: str | None = None,
    engagement_dir: Path | None = None,
    force: bool = False,
    container_name: str | None = None,
    config: Config | None = None,
    tool_name: str | None = None,
    identity: str | None = None,
    identity_scope: str = "",
    identity_target: str = "",
    identity_env=None,
    identity_probe: bool = False,
    nuclei_oob_explicit: bool = False,
    prepared_auth_context: str | None = None,
    no_target_requests: str = "",
    run_uuid: str | None = None,
) -> KaliResult:
    """Run `cmd` inside the runtime container with full audit recording.

    The pre-exec audit row is written before docker-exec starts so a crash
    leaves a `running` row that can be reaped by orphan-sweep tooling.
    Stdout/stderr stream to disk from line 1 — never buffered in memory.

    ``run_uuid`` lets a caller that must signal this run while it is still
    executing (dns-discovery's stall watchdog) know the id of its in-container
    PID file up front; omitted, a fresh one is generated.
    """
    # Resolve the container name at call time (not import time) so a
    # VIGIL_RUNTIME_CONTAINER set after this module was imported — or by a test
    # via monkeypatch.setenv — is honoured. Default stays "vigil" when unset.
    container_name = container_name or default_runtime_container()
    # When the caller passes engagement_dir explicitly (typically via
    # --engagement-dir hoisted by assess.cli), forward it to load_config so
    # config resolution doesn't fall back to env/cwd and erroneously
    # SystemExit with "Cannot resolve engagement directory."
    cfg = config or load_config(str(engagement_dir) if engagement_dir else None)
    eng_dir = _resolve_engagement_dir(engagement_dir, cfg)
    eng_key = eng_dir.name
    resolved_agent = _resolve_agent_name(agent_name)
    technique = normalize_technique(technique)
    probe_kind = normalize_probe_kind(probe_kind)
    if phase:
        phase = audit_phase_tag(phase)
    _validate_inputs(
        technique=technique,
        intent=intent,
        probe_kind=probe_kind,
        phase=phase,
        timeout=timeout,
        agent_name=resolved_agent,
    )

    if run_uuid is not None and not _RUN_UUID_RE.fullmatch(run_uuid):
        raise AssessError(f"run_uuid {run_uuid!r} must be 1-64 characters of [A-Za-z0-9_-]")
    run_uuid = run_uuid or uuid.uuid4().hex
    out_dir = eng_dir / "scans" / "kali"
    out_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = out_dir / f"{run_uuid}.out"
    stderr_path = out_dir / f"{run_uuid}.err"

    started_at_iso = _utcnow_iso()
    started_monotonic = time.monotonic()
    scope_version = _scope_version(eng_dir)
    auth_context = "anonymous"

    if os.environ.get(_KALI_NOOP_ENV):
        # Test-only short-circuit. Returns a synthetic result so argparse
        # smoke tests work without a real container or backend.
        return KaliResult(
            run_id=None,
            status="completed",
            return_code=0,
            stdout_path=str(stdout_path),
            stderr_path=str(stderr_path),
            duration_ms=0,
            peak_rss_bytes=None,
            stdout_preview="",
            stderr_preview="",
            timed_out=False,
            partial_results=False,
            resolved_argv=list(cmd),
        )

    derived_tool_name = tool_name or _derive_tool_name(cmd)
    prepare_report: dict = {}
    try:
        # Resolved BEFORE the argv is mutated so a missing or unusable identity
        # in any lane refuses before a single request leaves the runtime.
        # Required attribution headers ride in as env too, so a script FILE can
        # actually satisfy the check below instead of being refused by it.
        required_header_pairs = required_header_env_pairs(_required_headers(eng_dir))
        identity_env_pairs, identity_env_names = resolve_identity_env(
            identity_env,
            engagement_dir=eng_dir,
            tool_name=derived_tool_name,
            cmd=cmd,
            identity_scope=identity_scope,
        )
        auth_context = prepare_execution_command(
            cmd,
            tool_name=derived_tool_name,
            engagement_dir=eng_dir,
            identity=identity,
            identity_scope=identity_scope,
            identity_target=identity_target,
            nuclei_oob_explicit=nuclei_oob_explicit,
            prepared_auth_context=prepared_auth_context,
            identity_probe=identity_probe,
            no_target_requests=no_target_requests,
            report=prepare_report,
        )
        # The row must name EVERY identity the run carried, or a two-identity
        # access-control proof is credited as a single-identity probe.
        auth_context = merge_auth_context(auth_context, *identity_env_names)
        execution_policy = scope_lib.enforce_execution_policy(
            cmd,
            tool_name=derived_tool_name,
            engagement_dir=eng_dir,
            target_host=_extract_target_anchor(derived_tool_name, cmd)[0],
            execution_phase=phase,
        )
        execution_policy.update(prepare_report)
    except scope_lib.ScopePolicyError as exc:
        _audit_execution_policy_refusal(
            cfg=cfg,
            eng_key=eng_key,
            eng_dir=eng_dir,
            cmd=cmd,
            tool_name=derived_tool_name,
            technique=technique,
            intent=intent,
            probe_kind=probe_kind,
            phase=phase,
            destructive=destructive,
            agent_name=resolved_agent,
            timeout=timeout,
            run_uuid=run_uuid,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            started_at_iso=started_at_iso,
            scope_version=scope_version,
            auth_context=auth_context,
            reason=str(exc),
        )
        raise AssessError(str(exc)) from exc

    _check_container_running(container_name)

    # CR-36 — host-resolve + --resolve IP-pin. On macOS Docker Desktop the
    # container resolver flaps (I-013), so a container HTTP probe can return
    # http=000 for a name that resolves fine on the host. Pin the host-resolved
    # IP into the argv (curl ONLY — httpx/nuclei/katana/ffuf reject the
    # curl-style --resolve flag and abort; see kali_resolve.RESOLVE_PIN_TOOLS) so
    # target HTTP never depends on the broken container resolver. Transparent
    # no-op off Docker Desktop and when the operator opts out
    # (VIGIL_NO_RESOLVE_PIN) — pinning is idempotent (skipped if a --resolve for
    # this host is already present).
    pinned_ip: str | None = None
    pin_host, pin_port = kali_resolve.target_host_port(derived_tool_name, cmd)
    _pin_eligible = (
        kali_resolve.is_pin_eligible_runtime()
        and not kali_resolve.pinning_disabled()
    )
    if pin_host and pin_port and _pin_eligible:
        _pin_ips = kali_resolve.resolve_host_ips(pin_host)
        pinned_ip = kali_resolve.apply_resolve_pin(
            cmd, derived_tool_name, ips=_pin_ips
        )
        if pinned_ip is not None:
            kali_resolve.warn_resolved_pin(
                pin_host, pin_port, pinned_ip, all_ips=_pin_ips
            )

    container_working_dir = f"/engagements/{eng_key}"
    docker_argv = _build_docker_exec(
        cmd,
        container_name=container_name,
        run_uuid=run_uuid,
        working_dir=container_working_dir,
        engagement_key=eng_key,
        env_pairs=[*required_header_pairs, *identity_env_pairs],
    )

    client = AssessmentClient(cfg.base_url, eng_key)
    run_id: int | None = None
    superseded_by_id: int | None = None
    audit_failed = False
    # I-163 state. ``kali exec`` owns a RECORDER process (this one) and a WORKER
    # process (docker exec, spawned into its own session). Every cleanup path —
    # the audit finalize, the kill cascade, the pid-file removal — hangs off the
    # recorder's normal control flow, so a kill from outside strands both at
    # once. These three names are what the signal handler below needs to close
    # that window: the live worker, whether the row is still ours to finalize,
    # and the handlers to put back.
    active_process: subprocess.Popen | None = None
    finalized = False
    previous_signal_handlers: dict[int, Any] = {}
    try:
        try:
            row = _post_pre_exec_row(
                client,
                cmd=cmd,
                technique=technique,
                intent=intent,
                probe_kind=probe_kind,
                phase=phase,
                destructive=destructive,
                agent_name=resolved_agent,
                engagement_dir=eng_dir,
                container_name=container_name,
                timeout=timeout,
                force=force,
                started_at_iso=started_at_iso,
                stdout_path=str(stdout_path),
                stderr_path=str(stderr_path),
                working_dir=container_working_dir,
                scope_version=scope_version,
                auth_context=auth_context,
                tool_name=derived_tool_name,
                run_uuid=run_uuid,
                execution_policy=execution_policy,
            )
            run_id = int(row.get("id")) if row.get("id") is not None else None
            superseded_by_id = row.get("superseded_by_id")
            if superseded_by_id and not force:
                # Warn-and-continue: parallel specialists racing on the same
                # wildcard list inside the dedup window should not be hard-
                # blocked. The backend has already inserted a fresh row and
                # linked it to the predecessor via ``superseded_by_id``; the
                # finalize PATCH below targets that NEW row's id.
                # ``--force`` suppresses the warning entirely (and also tells
                # the backend to skip the supersede link).
                print(
                    f"warning: dedup hit — equivalent command-run id={superseded_by_id} "
                    f"is still in flight.",
                    file=sys.stderr,
                )
            if not force:
                emit_prior_identical_run(row)
        except AssessError as exc:
            print(
                f"warning: pre-exec audit POST failed: {exc}; refusing target execution.",
                file=sys.stderr,
            )
            _write_failed_audit_marker(eng_dir, run_uuid=run_uuid, error=str(exc))
            raise AssessError(
                "required pre-exec audit record was not created; refusing execution"
            ) from exc

        # I-163 — own the window between the pre-exec POST (there is now a row
        # to finalize) and the terminal finalize (there no longer is one). An
        # outer SIGTERM used to kill this recorder outright: the finalize never
        # ran, the row sat at status=running with 0 bytes forever, and the
        # container worker kept running against a live tenant — including the
        # --destructive runs whose trapped EXIT restore is the only thing that
        # puts a mutated fixture back.
        signal_handled = False

        def _on_terminating_signal(signum, _frame):  # pragma: no cover - see tests
            nonlocal signal_handled
            if signal_handled:
                # A second signal while we are still cleaning up: stop trying and
                # die. A handler that swallows a repeated Ctrl-C is worse than
                # the bug it fixes.
                signal.signal(signum, signal.SIG_DFL)
                os.kill(os.getpid(), signum)
                return
            signal_handled = True
            name = getattr(signal.Signals(signum), "name", str(signum))
            elapsed = int(time.monotonic() - started_monotonic)
            print(
                f"warning: {name} received after {elapsed}s; killing the container "
                "run and finalizing its audit row before exiting.",
                file=sys.stderr,
            )
            signal_return_code: int | None = None
            if active_process is not None and active_process.poll() is None:
                signal_return_code = _terminate_container_run(
                    active_process,
                    container_name=container_name,
                    run_uuid=run_uuid,
                    reason=f"caller sent {name}",
                )
            if run_id is not None and not audit_failed and not finalized:
                try:
                    _patch_finalize(
                        client,
                        run_id=run_id,
                        run_uuid=run_uuid,
                        status="killed",
                        return_code=signal_return_code,
                        ended_at_iso=_utcnow_iso(),
                        duration_ms=elapsed * 1000,
                        stdout_preview=_read_safely(stdout_path, run_id=run_id),
                        stderr_preview=(
                            f"killed by caller signal {name} after {elapsed}s"
                        ),
                        timed_out=False,
                        partial_results=False,
                        peak_rss_bytes=None,
                        cpu_user_seconds=None,
                        cpu_system_seconds=None,
                        stdout_path=stdout_path,
                        stderr_path=stderr_path,
                        # We are already dying: one attempt, then the record.
                        retry_delays=(),
                    )
                except Exception as exc:  # noqa: BLE001 — we are already dying
                    if isinstance(exc, FinalizeUndelivered):
                        _keep_undelivered_finalize(
                            eng_dir, run_id=int(run_id), run_uuid=run_uuid, exc=exc
                        )
                    print(
                        f"warning: finalize PATCH after {name} failed: {exc}; "
                        "the row needs `vigil assess kali sweep-orphans`.",
                        file=sys.stderr,
                    )
                    _write_failed_audit_marker(
                        eng_dir,
                        run_uuid=run_uuid,
                        error=f"killed by {name}; finalize PATCH failed: {exc}",
                    )
            # Restore the default disposition and re-raise, so the exit status
            # honestly reports "killed by <signal>" instead of a clean 0.
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)

        for _sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            try:
                previous_signal_handlers[_sig] = signal.signal(
                    _sig, _on_terminating_signal
                )
            except (ValueError, OSError, AttributeError):
                # Not the main thread, or no such signal on this platform. The
                # pre-existing (unhandled) behaviour is the fallback.
                pass

        if execution_policy.get("target_facing"):
            emit_foreign_lane_recency(client, current_agent=resolved_agent)

        # One docker-exec attempt + full telemetry snapshot. Factored into a
        # nested closure so the CR-36 false-negative guard can run it a SECOND
        # time (a single host-resolved pinned-IP retry) without duplicating the
        # kill-cascade / rusage / preview logic. Every attempt streams to the
        # SAME {run_uuid}.{out,err} the pre-exec audit row already names — see
        # ``_rotate_failed_attempt`` for why the retry must not invent a second
        # name.
        def _execute_and_snapshot() -> SimpleNamespace:
            nonlocal active_process
            # Open output files BEFORE Popen so streaming starts at line 1.
            with stdout_path.open("wb") as out_fh, stderr_path.open("wb") as err_fh:
                try:
                    process = subprocess.Popen(  # noqa: S603 — controlled argv
                        docker_argv,
                        shell=False,
                        stdin=subprocess.DEVNULL,
                        stdout=out_fh,
                        stderr=err_fh,
                        start_new_session=True,
                    )
                    # The signal handler installed below reaps through this
                    # reference; the worker is in its own session, so nothing
                    # else can reach it.
                    active_process = process
                except FileNotFoundError as exc:
                    # ``docker`` binary missing on PATH. The pre-exec POST already
                    # wrote a status=running audit row; without this finalize the
                    # row stays "running" forever and confuses sweep-orphans +
                    # operator audit. PATCH it to failed before raising so the row
                    # reflects what actually happened.
                    if run_id is not None and not audit_failed:
                        try:
                            _patch_finalize(
                                client,
                                run_id=run_id,
                                run_uuid=run_uuid,
                                status="failed",
                                return_code=None,
                                ended_at_iso=_utcnow_iso(),
                                duration_ms=0,
                                stdout_preview="",
                                stderr_preview=f"docker not found: {exc}",
                                timed_out=False,
                                partial_results=False,
                                peak_rss_bytes=None,
                                cpu_user_seconds=None,
                                cpu_system_seconds=None,
                            )
                        except AssessError as patch_exc:
                            # Belt-and-braces: if the PATCH also fails, drop a
                            # failed-audit marker so sweep-orphans can pick it up.
                            _write_failed_audit_marker(
                                eng_dir,
                                run_uuid=run_uuid,
                                error=(
                                    f"docker not found AND finalize PATCH failed: "
                                    f"{patch_exc}"
                                ),
                            )
                    raise AssessError(f"docker not found: {exc}") from exc
                a_timed_out = False
                a_partial = False
                a_return_code: int | None = None
                try:
                    a_return_code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    a_timed_out = True
                    a_return_code = _terminate_container_run(
                        process,
                        container_name=container_name,
                        run_uuid=run_uuid,
                        reason=f"--timeout {timeout}s expired",
                    )

            # Clean up the pid file on the happy path too so /tmp doesn't grow
            # unboundedly.
            if not a_timed_out:
                _cleanup_container_pid_file(container_name, run_uuid)

            # Resource snapshot. getrusage(RUSAGE_CHILDREN) accumulates across
            # all waited-for children; for a single-shot CLI call the values are
            # accurate. _read_proc_peak_rss overrides if available (more precise).
            try:
                usage = resource.getrusage(resource.RUSAGE_CHILDREN)
                a_cpu_user = float(usage.ru_utime)
                a_cpu_system = float(usage.ru_stime)
                a_peak_rss: int | None = _peak_rss_kilobytes_to_bytes(int(usage.ru_maxrss))
            except OSError:
                a_cpu_user = None
                a_cpu_system = None
                a_peak_rss = None

            proc_peak = _read_proc_peak_rss(process.pid)
            if proc_peak is not None:
                a_peak_rss = proc_peak

            a_stdout_preview = _read_safely(stdout_path, run_id=run_id)
            a_stderr_preview = _read_safely(stderr_path, run_id=run_id)

            if a_timed_out and (a_stdout_preview or a_stderr_preview):
                a_partial = True

            return SimpleNamespace(
                return_code=a_return_code,
                timed_out=a_timed_out,
                partial_results=a_partial,
                cpu_user_seconds=a_cpu_user,
                cpu_system_seconds=a_cpu_system,
                peak_rss_bytes=a_peak_rss,
                stdout_preview=a_stdout_preview,
                stderr_preview=a_stderr_preview,
            )

        snap = _execute_and_snapshot()

        # CR-36 — HARD false-negative guard. A container HTTP probe that ends in
        # the http=000 / connection-failed / DNS-resolution-failure signature
        # produced NO real HTTP answer, so its terminal status MUST NOT be read
        # as a target verdict (404/patched/gated). On Docker Desktop this is most
        # often the I-013 container-resolver flap, so we auto-retry ONCE with a
        # host-resolved pinned IP before letting the result stand. On native
        # Linux / remote Docker the container resolver is the real resolver and a
        # clean connection-refused IS a legitimate verdict — so the guard only
        # arms on Docker Desktop (no over-flagging elsewhere).
        transport_error = False
        transport_error_detail = ""
        if (
            is_http_prober(derived_tool_name)
            and output_describes_one_exchange(cmd)
            and kali_resolve.is_pin_eligible_runtime()
            # A run `kali stop` ended is not a transport failure to retry.
            and not run_stop_marker(stdout_path).is_file()
        ):
            is_te, te_detail = detect_transport_error(
                tool_name=derived_tool_name,
                return_code=snap.return_code,
                stdout_preview=snap.stdout_preview,
                stderr_preview=snap.stderr_preview,
                timed_out=snap.timed_out,
            )
            if is_te:
                retried = False
                # Already pinned on the pre-flight pass and STILL http=000 → a real
                # transport failure, not a resolver flap. Don't retry (it would
                # just fail again); keep the run flagged as a transport error.
                can_retry = not kali_resolve.pinning_disabled() and pinned_ip is None
                print(
                    "RUNTIME ERROR: http=000/connection-failed — this is NOT a "
                    "target verdict; "
                    + (
                        "retrying with host-resolved pinned IP."
                        if can_retry
                        else "already host-pinned, not retrying."
                    ),
                    file=sys.stderr,
                )
                if can_retry:
                    retry_ips = kali_resolve.resolve_host_ips(pin_host) if pin_host else []
                    new_pin = kali_resolve.apply_resolve_pin(
                        cmd, derived_tool_name, ips=retry_ips
                    )
                    if new_pin is not None:
                        retried = True
                        pinned_ip = new_pin
                        kali_resolve.warn_resolved_pin(
                            pin_host, pin_port, new_pin, all_ips=retry_ips
                        )
                        # Rebuild docker_argv so it carries the freshly injected
                        # --resolve, rotate the losing attempt aside, then re-run
                        # into the same files the audit row already names.
                        docker_argv = _build_docker_exec(
                            cmd,
                            container_name=container_name,
                            run_uuid=run_uuid,
                            working_dir=container_working_dir,
                            engagement_key=eng_key,
                            env_pairs=[*required_header_pairs, *identity_env_pairs],
                        )
                        _rotate_failed_attempt(stdout_path, stderr_path)
                        snap = _execute_and_snapshot()
                        is_te, te_detail = detect_transport_error(
                            tool_name=derived_tool_name,
                            return_code=snap.return_code,
                            stdout_preview=snap.stdout_preview,
                            stderr_preview=snap.stderr_preview,
                            timed_out=snap.timed_out,
                        )
                    else:
                        # apply_resolve_pin() returned None for one of two distinct
                        # reasons; name the real one so the operator isn't told
                        # "resolution failed" when the tool simply takes no --resolve
                        # pin (e.g. wafw00f/nikto are http probers but NOT in
                        # RESOLVE_PIN_TOOLS). Message-only — control flow unchanged.
                        exe_name = kali_resolve._exe_name(cmd)
                        if exe_name not in kali_resolve.RESOLVE_PIN_TOOLS:
                            # Name the argv head: for a shell-wrapped curl the
                            # derived tool is curl, but the pin would land on
                            # the shell's argv, which takes none.
                            print(
                                f"RUNTIME ERROR: {exe_name} takes no --resolve "
                                "pin (not in the pinnable tool set), so the http=000 result "
                                "cannot be retried with a host-resolved IP — leaving run "
                                "flagged as a transport error (NOT a target verdict). Check "
                                "reachability with `vigil assess egress-check --hosts "
                                f"{pin_host or '<host>'}` and repeat the request with curl, "
                                "which takes the pin, before any negative disposition.",
                                file=sys.stderr,
                            )
                        else:
                            print(
                                "RUNTIME ERROR: host resolution returned no address for "
                                f"{pin_host or 'target'}; cannot pin — leaving run flagged "
                                "as a transport error (NOT a target verdict).",
                                file=sys.stderr,
                            )
                # After any retry, a still-true is_te means a real transport error.
                if is_te:
                    transport_error = True
                    transport_error_detail = te_detail
                    print(
                        "RUNTIME ERROR: http=000/connection-failed "
                        + ("persisted after the host-resolved retry" if retried else "(not retried)")
                        + " — recording this run as a TRANSPORT "
                        "ERROR, not a target verdict (404/patched/gated). Check "
                        "reachability with `vigil assess egress-check --hosts "
                        f"{pin_host or '<host>'}` before any negative disposition.",
                        file=sys.stderr,
                    )

        # W1 — WAF / bot-challenge guard. A real HTTP exchange (rc usually 0,
        # status 200/403) can come back with the WAF's interstitial/bot-challenge
        # body instead of the origin app's response (Cloudflare "Just a moment",
        # Akamai "Access Denied", Imperva "Pardon Our Interruption", or a renamed
        # marker whose SHAPE is a JS-only shell behind a CDN/edge). That body is
        # NOT a target verdict (404/patched/gated). Surfaced exactly like the
        # http=000 guard: out-of-band on the KaliResult + a loud stderr line +
        # an agent-facing status='waf_challenge', and the auto-emitted probe row
        # is recorded ``blocked`` so it credits no coverage. Runs whenever the
        # command executes an HTTP client (directly, in a shell body or pipeline,
        # or behind a launcher) regardless of runtime (a WAF challenge is not
        # Docker-Desktop-specific), but never on a transport error (no real body
        # to inspect) and never on a run that executes no HTTP client — in
        # particular NOT on the ``browser`` recovery verb, so re-rendering a
        # flagged surface can never self-flag into a loop. The run is labelled
        # only when its output is ONE response: a signature inside a crawl, a
        # list run or a multi-arm request belongs to one response among several,
        # so it is reported (stderr + ``waf_challenge_detail``) without
        # relabelling the run or withholding the other responses.
        waf_challenge = False
        waf_challenge_detail = ""
        if http_response_clients(derived_tool_name, cmd) and not transport_error:
            # Thread the REAL response headers when the probe surfaced them
            # (httpx -json carries them in its stdout JSON; curl -i/-D prepends a
            # header block) so header-only vendor markers (Akamai _abck /
            # AkamaiGHost, Imperva x-iinfo) and the status-shape heuristic are not
            # blind. A bare ``curl -sS`` probe emits no headers, so this is None
            # and the body-only fail-safe stands.
            probe_headers = extract_probe_response_headers(
                derived_tool_name, cmd, snap.stdout_preview
            )
            is_waf, waf_detail = detect_waf_challenge(
                snap.stdout_preview, snap.stderr_preview, probe_headers
            )
            if is_waf and output_describes_one_response(derived_tool_name, cmd):
                waf_challenge = True
                waf_challenge_detail = waf_detail
                print(
                    "warning: WAF/challenge/edge-block response detected "
                    f"({waf_detail}) — this is NOT a target verdict. Inspect the "
                    "recorded response shape: use `vigil assess kali browser <url>` "
                    "only for a JS/bot interstitial; a hard signature or edge block "
                    "requires a route, request-shape, or egress correction before "
                    "any negative disposition.",
                    file=sys.stderr,
                )
            elif is_waf:
                waf_challenge_detail = (
                    f"not attributed to the run (its output carries several target "
                    f"responses): {waf_detail}"
                )
                print(
                    f"note: a WAF/challenge signature ({waf_detail}) appears in this "
                    "run's output, which carries several target responses, so the run "
                    "is not labelled waf_challenge and the other responses stand. "
                    f"Find the affected response in {stdout_path} and re-probe that "
                    "URL alone (one request) before reading its result as a target "
                    "verdict.",
                    file=sys.stderr,
                )

        # Bind the (possibly retried) attempt's telemetry into the names the
        # finalize/return path below already uses.
        return_code = snap.return_code
        timed_out = snap.timed_out
        partial_results = snap.partial_results
        cpu_user_seconds = snap.cpu_user_seconds
        cpu_system_seconds = snap.cpu_system_seconds
        peak_rss_bytes = snap.peak_rss_bytes
        stdout_preview = snap.stdout_preview
        stderr_preview = snap.stderr_preview

        ended_at_iso = _utcnow_iso()
        duration_ms = int((time.monotonic() - started_monotonic) * 1000)

        if return_code is None or run_stop_marker(stdout_path).is_file():
            terminal_status = "killed"
        elif timed_out:
            terminal_status = "timed_out"
        elif return_code != 0:
            terminal_status = "failed"
        else:
            terminal_status = "completed"

        # The backend command-run status enum is {completed,failed,timed_out,
        # killed,lost,running} — it has NO 'transport_error' / 'waf_challenge'
        # member, so backend_status keeps the real terminal value (a WAF
        # challenge is a completed exchange; a connection failure already exits
        # non-zero, and 'failed' never counts as 'tested'/covered in the depth
        # ledger). The CR-36 / W1 distinctions are carried on the KaliResult
        # flags + loud stderr lines rather than overloading the backend status
        # enum. A WAF observation is also written separately after finalization,
        # bound to the command-run id and retained output artifact. The
        # agent-facing status of a completed exchange is overridden so it cannot
        # be confused with a real terminal verdict; a process that FAILED keeps
        # ``failed`` (and its non-zero exit) and carries the WAF flag beside it.
        backend_status = terminal_status
        if transport_error and backend_status == "failed":
            terminal_status = "transport_error"
        elif waf_challenge and backend_status == "completed":
            terminal_status = "waf_challenge"

        if run_id is not None and not audit_failed:
            try:
                _patch_finalize(
                    client,
                    run_id=run_id,
                    run_uuid=run_uuid,
                    status=backend_status,
                    return_code=return_code,
                    ended_at_iso=ended_at_iso,
                    duration_ms=duration_ms,
                    stdout_preview=stdout_preview,
                    stderr_preview=stderr_preview,
                    timed_out=timed_out,
                    partial_results=partial_results,
                    peak_rss_bytes=peak_rss_bytes,
                    cpu_user_seconds=cpu_user_seconds,
                    cpu_system_seconds=cpu_system_seconds,
                    # The previews above are head+tail truncations, and only the
                    # host_exec lane spills through the backend's retention
                    # machinery — so these paths are the ONLY source of a real
                    # byte count and digest for a kali run. They are the same
                    # files the pre-exec row names — the CR-36 retry rotates the
                    # losing attempt aside instead of writing to a second name —
                    # so the row hashes exactly what it points at.
                    stdout_path=stdout_path,
                    stderr_path=stderr_path,
                )
                # Only a canonical row-bound terminal receipt proves the
                # signal handler no longer owns recovery of this run.
                finalized = True
                finalize_ok = True
            except AssessError as exc:
                # 409 races and transient 429/5xx/transport failures are
                # handled inside _patch_finalize; reaching this branch means a
                # refusal or retry exhaustion. Keep the true outcome on disk so
                # the row is not left to read running and later lost.
                finalize_ok = False
                if isinstance(exc, FinalizeUndelivered):
                    _keep_undelivered_finalize(
                        eng_dir, run_id=int(run_id), run_uuid=run_uuid, exc=exc
                    )
                else:
                    print(
                        f"warning: finalize PATCH failed: {exc}; the row stays "
                        "running until `vigil assess kali sweep-orphans` reconciles it.",
                        file=sys.stderr,
                    )

            # The probe verdict comes from this run's own exit and output, not
            # from the audit row's status, so it is recorded even when the
            # finalize did not land (the row is bound by id either way).
            # The run's single stdout file — after a CR-36 retry it holds
            # the attempt the verdict was actually derived from, so the
            # probe-run, the audit row and the artifact index all reference
            # the same bytes.
            evidence_ref = (
                f"{container_working_dir}/scans/kali/{stdout_path.name}"
            )
            _emit_probe_run(
                client,
                engagement_type=_engagement_type(eng_dir),
                technique=technique,
                probe_kind=probe_kind,
                auth_context=auth_context,
                tool_name=derived_tool_name,
                agent_name=resolved_agent,
                return_code=return_code,
                timed_out=timed_out,
                cmd=cmd,
                evidence_ref=evidence_ref,
                stdout_preview=stdout_preview,
                command_run_id=int(run_id),
                waf_challenge=waf_challenge,
            )
            if waf_challenge:
                _record_waf_observation(
                    client,
                    run_id=int(run_id),
                    reason=waf_challenge_detail,
                    evidence_ref=evidence_ref,
                    tool_name=derived_tool_name,
                    agent_name=resolved_agent,
                    cmd=cmd,
                )

        return KaliResult(
            run_id=run_id,
            status=terminal_status,
            return_code=return_code,
            stdout_path=str(stdout_path),
            stderr_path=str(stderr_path),
            duration_ms=duration_ms,
            peak_rss_bytes=peak_rss_bytes,
            stdout_preview=stdout_preview,
            stderr_preview=stderr_preview,
            timed_out=timed_out,
            partial_results=partial_results,
            audit_finalized=finalize_ok,
            transport_error=transport_error,
            transport_error_detail=transport_error_detail,
            waf_challenge=waf_challenge,
            waf_challenge_detail=waf_challenge_detail,
            # ``cmd`` has been mutated in place by the identity / required-header /
            # --resolve-pin injectors above, so it is the ACTUAL argv that ran.
            resolved_argv=list(cmd),
            required_header_status=str(
                prepare_report.get("required_header_status") or "none_required"
            ),
        )
    finally:
        for _sig, _previous in previous_signal_handlers.items():
            try:
                signal.signal(_sig, _previous)
            except (ValueError, OSError):
                pass
        client.close()


# Re-exports for callers and test mocks. These names live in this module's
# globals so:
#   1. ``from assess.lib.kali import <name>`` keeps resolving for command
#      files (kali_job.py, kali_alterx.py, etc.) that import from here.
#   2. ``monkeypatch.setattr(kali, "_check_container_running", stub)``
#      replaces the name the orchestrator code calls, since command code
#      looks up these helpers via the module globals (the imported names).
__all__ = [
    # Audit + validation (from kali_audit)
    "ALLOWED_PHASES",
    "_INTENT_MAX_LEN",
    "_extract_target_host",
    "_post_pre_exec_row",
    "_patch_finalize",
    "_resolve_agent_name",
    "_resolve_engagement_dir",
    "_validate_inputs",
    "_write_failed_audit_marker",
    # CLI scaffolding (from kali_cli)
    "ScopedErrorParser",
    "add_required_kali_flags",
    "add_passthrough_args_flag",
    "extend_cmd_with_extra_args",
    "kali_args_to_kwargs",
    "emit_result",
    "resolve_crawl_rate_limit",
    "count_list_targets",
    "parse_list_progress",
    "incomplete_list_run_warning",
    "safe_engagement_dir",
    # Output + RSS (from kali_output)
    "KaliResult",
    "KALI_EXIT_CODES",
    "_REQUIRED_HEADER_FLAG_SPECS",
    "_REQUIRED_HEADER_INJECTABLE",
    "_REQUIRED_HEADER_SKIP",
    "_apply_required_headers",
    "curl_multi_arm_warning",
    "handwritten_auth_headers",
    "interpreter_script_argv",
    "shell_script_body_gap",
    "shell_script_file_argv",
    "_auth_context",
    "_engagement_type",
    "_existing_header_names",
    "_peak_rss_kilobytes_to_bytes",
    "_read_proc_peak_rss",
    "_read_safely",
    "_required_headers",
    "_scope_version",
    "_utcnow_iso",
    "detect_transport_error",
    "detect_waf_challenge",
    "extract_http_status",
    "extract_probe_response_headers",
    "is_http_prober",
    # Runtime exec + kill cascade (from kali_runtime_exec)
    "_build_docker_exec",
    "_check_container_running",
    "_cleanup_container_pid_file",
    "_container_pid_file",
    "_kill_in_container",
    "_read_container_pid",
    # Tool-name derivation (from kali_tool_naming)
    "_SHELL_BINARIES",
    "_SHELL_KEYWORDS",
    "_analyze_tool_name",
    "_derive_tool_name",
    "_is_plausible_executable",
    "_scan_inner_for_first_exec",
    "_split_inner_pipeline_stages",
    # Re-export AssessmentClient + audit enums for tests that patch them
    "AssessmentClient",
    "default_runtime_container",
    "PROBE_KIND_ENUM",
    "TECHNIQUE_ENUM",
    "_emit_probe_run",
    "merge_auth_context",
    "required_header_env_pairs",
    "resolve_identity_env",
    # Public surface
    "kali_exec",
    "run_stop_marker",
]
