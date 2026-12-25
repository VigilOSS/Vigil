"""HTTP client with retry and connection reuse — replaces post/fetch_assessment_record.sh."""
from __future__ import annotations

import http.client
import json
import os
import re
import socket
import select
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlparse


def default_runtime_container() -> str:
    """Shared source of truth for the runtime container name.

    Lives in this lowest-level module so every assess-lib caller
    (``kali_runtime_exec``, ``kali_jobs``, ``kali_sweep_orphans``, and the
    ``kali job`` CLI via re-export) imports the same definition rather than
    hardcoding the literal independently — which previously let vigil_cli and
    the assess lib silently drift. Mirrors ``vigil_cli.paths`` so the env
    override is honoured on both sides of the contract. Default stays
    ``"vigil"``.
    """
    return os.environ.get("VIGIL_RUNTIME_CONTAINER", "vigil")


# Characters that break the URL path every per-agent_id route addresses a
# dispatch by (`dispatches/{agent_id}`, `dispatch-handoffs/{agent_id}`).
# Mirrors the backend's `state_manager/dispatches.py:addressable_agent_id_problem`;
# pinned by orchestrator/backend/tests/test_addressable_agent_id_mirror.py.
_PATH_BREAKING_AGENT_ID_CHARACTERS = frozenset("/\\?#%")


def addressable_agent_id_problem(agent_id: str) -> str:
    """Why no per-agent_id route can address ``agent_id`` (e.g. "contains '/'"), or ``""``."""
    bad = sorted({
        repr(char) for char in agent_id
        if char in _PATH_BREAKING_AGENT_ID_CHARACTERS or char.isspace() or not char.isprintable()
    })
    if bad:
        return f"contains {', '.join(bad)}"
    return "is a path segment" if agent_id in {".", ".."} else ""


class AssessError(Exception):
    """Raised on non-recoverable API errors."""
    pass


class AssessTransportError(AssessError):
    """No HTTP response arrived; ``request_sent`` says whether any attempt's request went out."""

    def __init__(self, message: str, *, request_sent: bool) -> None:
        super().__init__(message)
        self.request_sent = request_sent


# Default response budget for one request. Named because a caller that needs to
# widen it (a write whose server-side cost scales with its payload) has to be
# able to say "the default, or more" without restating the number.
DEFAULT_READ_TIMEOUT_SECONDS = 10.0

#: Response budget for the aggregate reads whose server-side cost scales with
#: the engagement (readiness, coverage and resume roll-ups over every file,
#: finding and surface). A read timeout is never re-sent, so this budget is the
#: whole wait.
AGGREGATE_READ_TIMEOUT_SECONDS = 120.0

#: Assessment endpoints that get ``AGGREGATE_READ_TIMEOUT_SECONDS``, matched on
#: the path before any query string. ``resume-brief`` composes the code coverage
#: roll-up with every other resume section; the application-unit depth ledger
#: and terminal block roll every unit's coverage up the same way; an artifact
#: search ranks the engagement's whole full-text index and re-observes each
#: returned file on disk; a `code-carry` set page judges every prior attempt of
#: the repository (``_AGGREGATE_READ_PATTERNS``, mirroring the backend's
#: `aggregate_reads.AGGREGATE_READ_ROUTES`).
_AGGREGATE_READ_ENDPOINTS = frozenset(
    {
        "report-readiness",
        "phase-readiness",
        "coverage-readiness",
        "code/readiness",
        "code/coverage",
        "resume-brief",
        "application-units/terminal-block",
        "application-units/depth-ledger",
        "artifacts/search",
    }
)
_AGGREGATE_READ_PREFIXES = ("coverage-readiness/",)
_AGGREGATE_READ_PATTERNS = (re.compile(r"code/repos/\d+/carry"),)


def _read_budget(endpoint: str) -> float:
    """The response budget for a GET of assessment ``endpoint``."""
    path = endpoint.strip("/").split("?", 1)[0]
    if (
        path in _AGGREGATE_READ_ENDPOINTS
        or path.startswith(_AGGREGATE_READ_PREFIXES)
        or any(pattern.fullmatch(path) for pattern in _AGGREGATE_READ_PATTERNS)
    ):
        return AGGREGATE_READ_TIMEOUT_SECONDS
    return DEFAULT_READ_TIMEOUT_SECONDS


def require_finding_write_response(
    response: dict[str, Any], *, finding_slug: str, operation: str
) -> dict[str, Any]:
    """Validate the finding-write envelope at its command-owned boundary.

    Finding create/update/verify responses carry ``finding.slug``. A syntactically
    valid object without that identity cannot prove which row was written; the
    mutation may nevertheless be durable, so the diagnostic forbids automatic
    retry and points at the point-read used to reconcile the outcome.
    """
    finding = response.get("finding")
    returned_slug = finding.get("slug") if isinstance(finding, dict) else None
    if returned_slug != finding_slug:
        raise AssessError(
            f"{operation}: backend did not return canonical finding {finding_slug}; "
            "the write may have committed, so inspect "
            f"`vigil assess finding get {finding_slug}` and do not retry automatically"
        )
    return response


def claim_equivalence_command(
    slug: str,
    *,
    claim_transition_id: Any = None,
    current_claim_sha256: Any = None,
) -> str:
    """The decision invocation that clears ``slug``'s pending claim review.

    The payload is the shape the backend's claim_equivalence validator accepts.
    Values the caller already knows are filled in; the rest name where they are
    read (``finding get``'s verification_audit) or what the reviewer supplies.
    """
    payload = {
        "finding_slug": slug,
        "verdict": "equivalent|changed",
        "claim_transition_id": (
            claim_transition_id
            if claim_transition_id is not None
            else "<verification_audit.claim_transition_id>"
        ),
        "new_claim_sha256": current_claim_sha256 or "<verification_audit.current_claim_sha256>",
        "verifier_dispatch_agent_id": "<separate verifier dispatch agent_id>",
        "reason": "<why the edited claim does or does not match the verified one>",
    }
    return (
        "vigil assess agent decision --kind claim_equivalence --payload-json "
        f"'{json.dumps(payload, separators=(',', ':'))}'"
    )


def _claim_review_guidance(slug: str, response: dict[str, Any]) -> str:
    finding = response.get("finding")
    audit = finding.get("verification_audit") if isinstance(finding, dict) else None
    audit = audit if isinstance(audit, dict) else {}
    command = claim_equivalence_command(
        slug,
        claim_transition_id=audit.get("claim_transition_id"),
        current_claim_sha256=audit.get("current_claim_sha256"),
    )
    lookup = (
        ""
        if audit.get("claim_transition_id") is not None and audit.get("current_claim_sha256")
        else f" (read the ids from `vigil assess finding get {slug}` verification_audit)"
    )
    return (
        "; the verdict stands, and report readiness blocks until a verifier dispatch "
        "that neither authored the finding nor made this edit records "
        f"`{command}`{lookup}. Alternatively, re-verify with fresh proof receipts"
    )


_VERDICT_EFFECT_GUIDANCE = {
    "invalidate": "; verification is unreviewed and needs a fresh proof run",
}


def verdict_effect_line(operation: str, slug: str, response: Any) -> str | None:
    """One stderr line naming what a finding write did to the verdict, if reported."""
    if not isinstance(response, dict) or not response.get("verification_effect"):
        return None
    effect = str(response["verification_effect"])
    axes = ", ".join(str(axis) for axis in response.get("changed_axes") or []) or "no change"
    guidance = (
        _claim_review_guidance(slug, response)
        if effect == "claim_review"
        else _VERDICT_EFFECT_GUIDANCE.get(effect, "")
    )
    return f"{operation}: {slug} verdict effect {effect} ({axes}){guidance}"


def canonical_artifact_path(engagement_dir: str, path_value: str, *, operation: str) -> str:
    """Canonicalise a submitted path the way the artifact index will.

    Every artifact route answers with ONE engagement-relative POSIX path, so a
    response can only be matched back to its request when the request was
    canonical to begin with: `./tools/a.md` and an absolute alias name the same
    file, and comparing the answer to either spelling reported a committed write
    as a failure. Canonicalising here also rejects an out-of-engagement path
    before a write is attempted instead of spending a round trip on a 400.

    It lives beside :func:`require_artifact_write_response` because that function
    REQUIRES its ``artifact_path`` to already be in this form; leaving the
    canonicaliser in one command module meant the precondition had no shared
    implementation to point at.

    KEEP IN SYNC with ``artifact_index._normalize_relative_path`` (authoritative).
    The backend still re-opens each component with ``O_NOFOLLOW``, so this is a
    comparison aid and an early rejection — never the read authorization.
    """
    value = str(path_value or "").strip()
    if not value:
        raise AssessError(f"{operation}: artifact path is required")
    if "://" in value and urlparse(value).scheme != "file":
        raise AssessError(f"{operation}: artifact path must be engagement-local")
    root = Path(engagement_dir).resolve()
    raw_path = Path(value)
    candidate = raw_path.expanduser() if raw_path.is_absolute() else root / raw_path
    try:
        relative = candidate.resolve(strict=False).relative_to(root)
    except ValueError as exc:
        raise AssessError(
            f"{operation}: artifact path must be inside the engagement directory ({root})"
        ) from exc
    return relative.as_posix()


_RECORDED_DISPATCH_HINT = (
    "pass your own dispatch ID (`vigil assess agent list`), or omit --agent-id for an "
    "operator registration"
)


def require_recorded_dispatch(
    client: Any, agent_id: str, *, operation: str, hint: str = _RECORDED_DISPATCH_HINT
) -> dict[str, Any]:
    """The dispatch row ``--agent-id`` names, or an error naming the unknown id.

    Attribution flags store the id as a producer that review gates compare
    against, so an id that names no recorded dispatch is refused before the
    write instead of being stored as a producer nobody can be. *hint* says
    where the caller finds the right id; a verb that has no operator form
    passes its own.
    """
    try:
        row = client.get(f"dispatches/{quote(agent_id, safe='')}")
    except AssessError as exc:
        if "HTTP 404" not in str(exc):
            raise
        row = None
    if not isinstance(row, dict):
        raise AssessError(
            f"{operation}: --agent-id {agent_id!r} names no recorded dispatch in this "
            f"engagement; {hint}"
        )
    return row


def require_artifact_write_response(
    response: dict[str, Any], *, artifact_path: str | None, operation: str
) -> dict[str, Any]:
    """Require the canonical identity of an artifact registration response.

    ``artifact_path`` must already be the canonical engagement-relative path the
    backend answers with (``artifact._canonical_artifact_path``); comparing an
    uncanonicalised spelling rejected a perfectly valid committed response.

    A response that names OUR canonical path but cannot name its row is a
    different outcome from one that identifies nothing: the write is known to have
    landed, and saying only "may have committed" understates it enough to make a
    duplicate retry look reasonable. Both stay non-retryable.
    """

    artifact_id = response.get("id")
    returned_path = response.get("relative_path")
    valid_id = (
        isinstance(artifact_id, int)
        and not isinstance(artifact_id, bool)
        and artifact_id >= 1
    )
    valid_path = isinstance(returned_path, str) and bool(returned_path.strip())
    if artifact_path is not None:
        valid_path = valid_path and returned_path == artifact_path
    if valid_id and valid_path:
        return response
    subject = artifact_path or "the submitted file"
    inspect = (
        "inspect `vigil assess artifact search --json` and do not retry automatically"
    )
    # Only a by-path write carries a canonical identity to verify against; an
    # id-addressed one (unlink-finding) cannot claim more than uncertainty.
    if valid_path and artifact_path is not None:
        raise AssessError(
            f"{operation}: committed but response invalid — the backend named "
            f"canonical artifact {subject!r} and then returned no usable artifact "
            f"id; {inspect}"
        )
    raise AssessError(
        f"{operation}: backend did not return canonical artifact "
        f"id/path for {subject!r}; the write may have committed, so {inspect}"
    )


def require_artifact_bulk_write_response(
    response: dict[str, Any], *, artifact_paths: list[str], operation: str
) -> dict[str, Any]:
    """Require a bulk registration receipt to account for every submitted path.

    The per-path outcomes are the whole point of the bulk form: they are what
    lets a caller act on a batch that landed in part. A receipt whose counts do
    not sum, whose outcomes do not line up one-for-one with what was sent, or
    whose registered rows do not name the canonical paths we submitted cannot say
    WHICH paths landed — and a batch whose membership is unknown is exactly the
    case where a retry duplicates committed work.
    """

    def unusable(reason: str) -> AssessError:
        return AssessError(
            f"{operation}: backend response {reason}; the write may have "
            "committed, so inspect durable state and do not retry automatically"
        )

    require_write_result(
        response,
        operation=operation,
        expected={"requested": len(artifact_paths)},
        nonnegative_counts=("registered", "failed"),
    )
    if response["registered"] + response["failed"] != response["requested"]:
        raise unusable("counts do not sum to the number of paths submitted")
    outcomes = response.get("outcomes")
    artifacts = response.get("artifacts")
    if not isinstance(outcomes, list) or len(outcomes) != len(artifact_paths):
        raise unusable("did not report one outcome per submitted path")
    if not isinstance(artifacts, list) or len(artifacts) != response["registered"]:
        raise unusable("returned a different number of artifact rows than it registered")
    # Each entry pairs a registered outcome with the path WE submitted at that
    # position. Checking the returned row against the outcome's own
    # ``relative_path`` would compare the response to itself and accept a receipt
    # that registered a different file than the one asked for.
    registered: list[tuple[dict[str, Any], str]] = []
    for index, (outcome, artifact_path) in enumerate(
        zip(outcomes, artifact_paths, strict=True)
    ):
        if (
            not isinstance(outcome, dict)
            or outcome.get("index") != index
            or outcome.get("path") != artifact_path
        ):
            raise unusable(
                f"outcome {index} does not name the path submitted at that position "
                f"({artifact_path!r})"
            )
        if outcome.get("outcome") == "registered":
            registered.append((outcome, artifact_path))
        elif outcome.get("outcome") != "failed" or not str(outcome.get("detail") or "").strip():
            raise unusable(
                f"outcome {index} for {artifact_path!r} reports neither a "
                "registration nor a reason it was refused"
            )
    if len(registered) != response["registered"]:
        raise unusable("registered count does not match the outcomes it reported")
    for (outcome, artifact_path), row in zip(registered, artifacts, strict=True):
        require_artifact_write_response(
            row, artifact_path=artifact_path, operation=operation
        )
        if outcome.get("artifact_id") != row.get("id"):
            raise unusable(
                f"outcome for {artifact_path!r} does not name the row it registered"
            )
    return response


def require_write_result(
    response: dict[str, Any],
    *,
    operation: str,
    expected: dict[str, Any] | None = None,
    positive_ids: tuple[str, ...] = (),
    nonnegative_counts: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Validate endpoint-owned identity/count fields after a durable write."""

    invalid: list[str] = []
    for field, value in (expected or {}).items():
        returned = response.get(field)
        if field not in response or type(returned) is not type(value) or returned != value:
            invalid.append(field)
    for field in positive_ids:
        value = response.get(field)
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 1
        ):
            invalid.append(field)
    for field in nonnegative_counts:
        value = response.get(field)
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            invalid.append(field)
    if invalid:
        fields = ", ".join(sorted(set(invalid)))
        raise AssessError(
            f"{operation}: backend response did not identify the durable result "
            f"({fields}); the write may have committed, so inspect durable state "
            "and do not retry automatically"
        )
    return response


def _require_read_shape(response: Any, *, endpoint: str, expected: type) -> Any:
    if not isinstance(response, expected):
        raise AssessError(
            f"GET {endpoint} returned malformed JSON: expected "
            f"{expected.__name__}, got {type(response).__name__}"
        )
    return response


_COMMAND_RUN_TERMINAL_STATUSES = frozenset(
    {"completed", "failed", "timed_out", "killed", "lost"}
)
_COMMAND_RUN_FINALIZE_CONFLICT = re.compile(
    r"^command run id=(?P<id>[1-9][0-9]*) already finalized with "
    r"status='(?P<status>[a-z_]+)'; refusing to overwrite$"
)
_COMMAND_RUN_ENDPOINT = re.compile(r"^command-runs/(?P<id>[1-9][0-9]*)$")
_JOB_ENDPOINT = re.compile(r"^jobs/(?P<id>[1-9][0-9]*)$")
_JOB_STATUSES = frozenset(
    {"queued", "running", "completed", "failed", "killed", "lost", "stop_failed"}
)
_JOB_TERMINAL_STATUSES = frozenset({"completed", "failed", "killed", "lost"})


def require_command_run_finalize_response(
    response: object,
    *,
    run_id: int,
    run_uuid: str,
    requested_status: str,
) -> dict[str, Any]:
    """Require a terminal command-run receipt bound to the attempted row."""

    valid_id = (
        isinstance(response, dict)
        and isinstance(response.get("id"), int)
        and not isinstance(response.get("id"), bool)
        and response.get("id") == run_id
    )
    returned_status = response.get("status") if isinstance(response, dict) else None
    raced = response.get("finalize_409") is True if isinstance(response, dict) else False
    valid_status = (
        isinstance(returned_status, str)
        and returned_status in _COMMAND_RUN_TERMINAL_STATUSES
        and (raced or returned_status == requested_status)
    )
    valid_uuid = (
        bool(run_uuid)
        and isinstance(response, dict)
        and response.get("run_uuid") == run_uuid
    )
    if not valid_id or not valid_status or not valid_uuid:
        raise AssessError(
            "finalize command run: backend response did not identify the exact "
            "terminal run id/uuid/status; the write may have committed, so inspect "
            f"`vigil assess command-run get {run_id}` and do not retry automatically"
        )
    return response


def _is_handoff_duplicate_conflict(exc: AssessError) -> bool:
    """Return True only for the backend's duplicate handoff 409.

    Only that conflict means the row exists and may be updated in place. Any
    other 409 must surface as the error it is rather than fall through to PATCH,
    which intentionally omits immutable fields such as agent_role. A handoff
    role that differs from the dispatch's is one of those other 409s: the
    backend refuses it rather than storing it, so it surfaces as that refusal
    instead of becoming a PATCH that would drop the role and report success.
    (An absent role is not a conflict: the backend stores the registered role
    and names it on the response's ``derived`` list.)
    """
    message = str(exc)
    if not message.startswith("HTTP 409"):
        return False
    _, _, body = message.partition("\n")
    candidates = [body]
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict):
        detail = payload.get("detail")
        if isinstance(detail, str):
            candidates.append(detail)
        elif isinstance(detail, dict):
            nested = detail.get("message")
            if isinstance(nested, str):
                candidates.append(nested)
    return any(
        "handoff with agent_id=" in candidate
        and "already exists; PATCH to update" in candidate
        for candidate in candidates
    )


#: Hard ceiling on pages a single paginated read will walk.
#:
#: The walk ends on a short page. A backend that serves a full page at every
#: offset -- a route that drops `offset`, or one whose window is wider than the
#: page it returns -- never ends it, and an unbounded walk turns that into a
#: command that never returns and reports nothing. The bound converts it into a
#: resumable refusal. `fetch` applies the same ceiling to its own three walks.
MAX_PAGE_WALK = 500


class AssessmentClient:
    """HTTP client for the orchestrator assessment API.

    Uses http.client.HTTPConnection for keep-alive connection reuse.
    Retry: 3 attempts with 1s/2s/4s backoff on 429, 500, 502, 503, 504 and connection
    errors for reads. A read timeout after the request was sent is never retried.
    """

    RETRYABLE_STATUSES = {429, 500, 502, 503, 504}
    # A write answered with one of these may still have committed.
    _UNCERTAIN_WRITE_STATUSES = frozenset({500, 502, 503, 504})
    MAX_RETRIES = 3
    BACKOFF_BASE = 1  # seconds

    def __init__(
        self,
        base_url: str,
        engagement_key: str,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.engagement_key = engagement_key
        parsed = urlparse(self.base_url)
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._scheme = parsed.scheme
        # Preserve any path prefix (e.g. /orchestrator from http://host/orchestrator)
        self._path_prefix = (parsed.path or "").rstrip("/")
        self._conn: http.client.HTTPConnection | None = None

    @property
    def _assessment_prefix(self) -> str:
        return f"{self._path_prefix}/engagements/{self.engagement_key}/assessment"

    @property
    def _engagement_prefix(self) -> str:
        return f"{self._path_prefix}/engagements/{self.engagement_key}"

    @property
    def _events_path(self) -> str:
        return f"{self._path_prefix}/engagements/{self.engagement_key}/events"

    def _get_conn(self, connect_timeout: float = 2.0) -> http.client.HTTPConnection:
        """Get or create a keep-alive connection."""
        if self._conn is not None:
            return self._conn
        if self._scheme == "https":
            self._conn = http.client.HTTPSConnection(
                self._host, self._port, timeout=connect_timeout
            )
        else:
            self._conn = http.client.HTTPConnection(
                self._host, self._port, timeout=connect_timeout
            )
        return self._conn

    def _reset_conn(self) -> None:
        """Close and discard the current connection."""
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def _request_raw(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        connect_timeout: float = 2.0,
        read_timeout: float = DEFAULT_READ_TIMEOUT_SECONDS,
        max_retries: int | None = None,
        accept_409: bool = False,
    ) -> tuple[int, bytes]:
        """Execute an HTTP request with retry logic and preserve response bytes.

        ``accept_409`` lets callers treat HTTP 409 as success and receive the
        canonical row payload back. The finalize PATCH on assessment
        command-runs uses 409 as a "you raced another writer; here is the
        row that won" signal — surfacing it as ``AssessError`` would force
        callers to parse exception text to recover the canonical row.
        """
        retries = max_retries if max_retries is not None else self.MAX_RETRIES
        headers = {"Content-Type": "application/json"} if body else {}

        # Reconnect reads after a reaped keep-alive socket. Once a mutation
        # starts sending, even a partial-send error or lost response cannot
        # establish whether it committed; its owner must reconcile that outcome.
        retry_safe = method.upper() in {"GET", "HEAD", "OPTIONS"}
        last_error: Exception | None = None
        stale_conn_retry_used = False
        request_sent = False
        response_budget_exceeded = False
        attempt = 0
        attempts_made = 0
        while attempt < retries:
            attempts_made += 1
            attempt_sent = False
            reused_conn = self._conn is not None
            try:
                if (not retry_safe and self._conn is not None
                        and isinstance(self._conn.sock, socket.socket)):
                    # A drained idle HTTP socket has no pending application
                    # data. Readability means EOF/close notification or an
                    # unusable connection: replace it BEFORE sending a write.
                    try:
                        idle_input = bool(select.select([self._conn.sock], [], [], 0)[0])
                    except (OSError, ValueError):
                        idle_input = True
                    if idle_input:
                        self._reset_conn()
                        reused_conn = False
                conn = self._get_conn(connect_timeout)
                if conn.sock is None:
                    conn.timeout = connect_timeout
                    conn.connect()
                conn.sock.settimeout(read_timeout)
                request_sent = attempt_sent = True
                conn.request(method, path, body=body, headers=headers)
                resp = conn.getresponse()
                resp_body = resp.read()

                if resp.status < 400:
                    return resp.status, resp_body

                if accept_409 and resp.status == 409:
                    return resp.status, resp_body

                # An explicit cooldown is longer-lived than this immediate retry
                # loop. Surface it to the caller before starting the same work again.
                retry_after = resp.getheader("Retry-After") if retry_safe and resp.status == 503 else None
                if retry_after:
                    raise AssessError(
                        f"HTTP 503 (Retry-After: {retry_after}):\n"
                        f"{resp_body.decode('utf-8', errors='replace')}"
                    )
                if retry_safe and resp.status in self.RETRYABLE_STATUSES and attempt < retries - 1:
                    self._reset_conn()
                    time.sleep(self.BACKOFF_BASE * (2 ** attempt))
                    attempt += 1
                    continue

                # Non-retryable error — report it
                if resp.status == 422:
                    msg = _format_validation_error(
                        resp_body.decode("utf-8", errors="replace")
                    )
                    raise AssessError(f"HTTP 422 validation error:\n{msg}")

                raise AssessError(
                    f"HTTP {resp.status}:\n"
                    f"{resp_body.decode('utf-8', errors='replace')}"
                    + (
                        # A server error is not proof the write failed: database
                        # contention can surface after the primary write committed.
                        "\nWrite outcome uncertain; read the row back before retrying. "
                        "If it did not land, retry the same write whole; do not split it."
                        if not retry_safe and resp.status in self._UNCERTAIN_WRITE_STATUSES
                        else ""
                    )
                )

            except AssessError:
                raise
            except http.client.InvalidURL as exc:
                # http.client validates the request line before writing a byte,
                # so this is the caller's malformed path, not a transport failure
                # or an uncertain write; retrying cannot change it.
                self._reset_conn()
                raise AssessError(
                    f"{method.upper()} {path!r}: the request path is not a valid URL "
                    f"({exc}); nothing was sent. A path holding whitespace usually "
                    "means an id list reached the command as one argument."
                ) from exc
            except (ConnectionError, socket.error, http.client.HTTPException, OSError) as exc:
                last_error = exc
                stale_keepalive_drop = reused_conn and isinstance(
                    exc,
                    (
                        BrokenPipeError,
                        ConnectionResetError,
                        ConnectionAbortedError,
                        http.client.RemoteDisconnected,
                    ),
                )
                self._reset_conn()
                if attempt_sent and isinstance(exc, TimeoutError):
                    # The request arrived and the server is still computing the
                    # answer. Re-sending a read would start the same work again
                    # beside it; re-sending a write could apply it twice.
                    response_budget_exceeded = True
                    break
                if retry_safe and stale_keepalive_drop and not stale_conn_retry_used:
                    stale_conn_retry_used = True
                    continue
                if not retry_safe and request_sent:
                    break
                if attempt < retries - 1:
                    time.sleep(self.BACKOFF_BASE * (2 ** attempt))
                    attempt += 1
                    continue
                break

        if response_budget_exceeded:
            # The backend accepted the connection and the request, so it is up;
            # pointing at `orchestrator start` would misdiagnose a slow answer.
            raise AssessTransportError(
                f"{method.upper()} {path}: no response within the {read_timeout:g} s "
                "response budget; the server received the request and may still be "
                "working on it, so it was not re-sent.\n"
                + ("Write outcome uncertain; read current state before retrying."
                   if not retry_safe else
                   "Retry once the backend is less busy, or read a narrower slice."),
                request_sent=True,
            )
        raise AssessTransportError(
            f"Failed after {attempts_made} attempts: {last_error}\n"
            + ("Write outcome uncertain; read current state before retrying.\n"
               if not retry_safe and request_sent else "")
            + self._orchestrator_hint(),
            request_sent=request_sent,
        )

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        connect_timeout: float = 2.0,
        read_timeout: float = DEFAULT_READ_TIMEOUT_SECONDS,
        max_retries: int | None = None,
        accept_409: bool = False,
    ) -> tuple[int, str]:
        """Execute a text API request, decoding only after preserving transport bytes."""

        status_code, response_body = self._request_raw(
            method,
            path,
            body=body,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            max_retries=max_retries,
            accept_409=accept_409,
        )
        return status_code, response_body.decode("utf-8", errors="replace")

    def _orchestrator_hint(self) -> str:
        return (
            "Hint: `vigil assess` backend reads/writes require the orchestrator backend, "
            "not the Kali runtime. Run `vigil orchestrator status` or "
            f"`vigil orchestrator start`, and verify ORCHESTRATOR_BASE_URL={self.base_url!r}."
        )

    def _get_json(
        self, path: str, *, read_timeout: float = DEFAULT_READ_TIMEOUT_SECONDS
    ) -> Any:
        status, body = self._request("GET", path, read_timeout=read_timeout)
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise AssessError(
                f"GET {path} returned HTTP {status} with invalid JSON. "
                "Expected an orchestrator API response; check the API URL and route "
                "(a frontend page may have been returned).\n"
                f"{self._orchestrator_hint()}"
            ) from exc

    def _decode_write_json(self, method: str, path: str, status: int, body: str) -> Any:
        """Decode a mutation response without pretending the mutation failed.

        A successful HTTP status proves only that the server accepted the request. If
        its response cannot be read, the mutation may already be durable, so callers
        must inspect state instead of retrying and potentially duplicating it.
        """
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            raise AssessError(
                f"{method} {path} returned HTTP {status} with invalid JSON; "
                "the write may have committed, so its outcome is uncertain. "
                "Inspect durable state and do not retry automatically.\n"
                f"{self._orchestrator_hint()}"
            ) from exc
        return parsed

    def _write_json_object(self, method: str, path: str, status: int, body: str) -> dict:
        parsed = self._decode_write_json(method, path, status, body)
        if not isinstance(parsed, dict):
            raise AssessError(
                f"{method} {path} returned HTTP {status}, but expected a JSON object; "
                "the write may have committed, so its outcome is uncertain. "
                "Inspect durable state and do not retry automatically."
            )
        if not parsed:
            raise AssessError(
                f"{method} {path} returned HTTP {status} with an empty JSON object, "
                "which does not identify a mutation result; the write may have committed, "
                "so its outcome is uncertain. Inspect durable state and do not retry "
                "automatically."
            )
        return parsed

    def _write_json_array(self, method: str, path: str, status: int, body: str) -> list:
        parsed = self._decode_write_json(method, path, status, body)
        if not isinstance(parsed, list):
            raise AssessError(
                f"{method} {path} returned HTTP {status}, but expected a JSON array; "
                "the write may have committed, so its outcome is uncertain. "
                "Inspect durable state and do not retry automatically."
            )
        return parsed

    def get(self, endpoint: str) -> Any:
        """GET /assessment/{endpoint}.

        An aggregate readiness or coverage read gets
        ``AGGREGATE_READ_TIMEOUT_SECONDS``; every other read the default.
        """
        return self._get_json(
            f"{self._assessment_prefix}/{endpoint}",
            read_timeout=_read_budget(endpoint),
        )

    def get_bytes(self, endpoint: str) -> bytes:
        """GET exact transport bytes from an assessment download route.

        Callers own any endpoint-specific integrity check. Sent-reply downloads,
        for example, are verified by the backend and then again by the exporter.
        """

        _status, body = self._request_raw(
            "GET", f"{self._assessment_prefix}/{endpoint}"
        )
        return body

    def post(self, endpoint: str, payload: dict, *, read_timeout: float | None = None) -> Any:
        """POST /assessment/{endpoint}.

        ``read_timeout`` widens the default 10 s response budget for a write whose
        server-side cost scales with the payload — a bulk artifact registration
        hashes every file it was handed. A timeout there is not a cheap retry: the
        rows may already be durable, so the caller can only report the batch as
        uncertain. Giving the request the time it plausibly needs is how that
        outcome stays rare enough to mean something.
        """
        path = f"{self._assessment_prefix}/{endpoint}"
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        status, resp_body = self._request(
            "POST",
            path,
            body=body,
            max_retries=1,
            **({} if read_timeout is None else {"read_timeout": read_timeout}),
        )
        # These assessment mutations have documented top-level array responses.
        # Keep the exceptions exact instead of weakening every write to accept
        # arbitrary JSON values.
        endpoint_name = endpoint.strip("/")
        if endpoint_name in {"code/modules", "code/analysis-queue/fetch"} or re.fullmatch(
            r"assessment-runs/\d+/sources", endpoint_name
        ):
            return self._write_json_array("POST", path, status, resp_body)
        return self._write_json_object("POST", path, status, resp_body)

    def put(self, endpoint: str, payload: dict) -> dict:
        """PUT /assessment/{endpoint}."""
        path = f"{self._assessment_prefix}/{endpoint}"
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        status, resp_body = self._request("PUT", path, body=body, max_retries=1)
        return self._write_json_object("PUT", path, status, resp_body)

    def patch(self, endpoint: str, payload: dict, *, accept_409: bool = False) -> dict:
        """PATCH /assessment/{endpoint}.

        When ``accept_409`` is True, an HTTP 409 from the backend is treated
        as success and the parsed body is returned. The finalize PATCH on
        command-runs uses 409 to surface the canonical row when a second
        writer races a terminal-state row — see `_patch_finalize` in
        ``lib/kali.py``.
        """
        path = f"{self._assessment_prefix}/{endpoint}"
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        status_code, resp_body = self._request(
            "PATCH", path, body=body, max_retries=1, accept_409=accept_409
        )
        parsed = self._write_json_object("PATCH", path, status_code, resp_body)
        endpoint_name = endpoint.strip("/")
        command_run_match = _COMMAND_RUN_ENDPOINT.fullmatch(endpoint_name)
        job_match = _JOB_ENDPOINT.fullmatch(endpoint_name)
        if accept_409 and status_code == 409:
            # Backend shape: {"detail": {"message": ..., "existing": <row>}}
            detail = parsed.get("detail")
            existing = detail.get("existing") if isinstance(detail, dict) else None
            message = detail.get("message") if isinstance(detail, dict) else None
            match = (
                _COMMAND_RUN_FINALIZE_CONFLICT.fullmatch(message)
                if isinstance(message, str)
                else None
            )
            if command_run_match:
                requested_id = int(command_run_match.group("id"))
                valid_existing = (
                    match is not None
                    and isinstance(existing, dict)
                    and existing.get("noop") is True
                    and isinstance(existing.get("id"), int)
                    and not isinstance(existing.get("id"), bool)
                    and existing.get("id") == requested_id
                    and int(match.group("id")) == requested_id
                    and existing.get("status") == match.group("status")
                    and existing.get("status") in _COMMAND_RUN_TERMINAL_STATUSES
                )
                if not valid_existing:
                    raise AssessError(
                        f"PATCH {path} returned HTTP 409 without the documented "
                        "already-finalized canonical row; inspect durable state and "
                        "do not retry automatically"
                    )
            elif job_match:
                requested_id = int(job_match.group("id"))
                requested_status = payload.get("status")
                valid_existing = (
                    message == "job already terminal"
                    and isinstance(existing, dict)
                    and isinstance(existing.get("id"), int)
                    and not isinstance(existing.get("id"), bool)
                    and existing.get("id") == requested_id
                    and isinstance(requested_status, str)
                    and requested_status in _JOB_TERMINAL_STATUSES
                    and existing.get("status") in _JOB_TERMINAL_STATUSES
                )
                if not valid_existing:
                    raise AssessError(
                        f"PATCH {path} returned HTTP 409 without the documented "
                        "terminal job row; inspect durable state and do not retry "
                        "automatically"
                    )
            else:
                raise AssessError(
                    f"PATCH {path} returned HTTP 409, but this is not a recognized "
                    "finalize endpoint; inspect durable state and do not retry automatically"
                )
            if isinstance(existing, dict):
                row = dict(existing)
                row["finalize_409"] = True
                return row
        if job_match:
            requested_id = int(job_match.group("id"))
            returned_id = parsed.get("id")
            returned_status = parsed.get("status")
            requested_status = payload.get("status")
            valid_status = (
                isinstance(returned_status, str)
                and returned_status in _JOB_STATUSES
                and (requested_status is None or returned_status == requested_status)
            )
            if (
                not isinstance(returned_id, int)
                or isinstance(returned_id, bool)
                or returned_id != requested_id
                or not valid_status
            ):
                raise AssessError(
                    f"PATCH {path} did not return the exact job id/status; the write "
                    "may have committed, so inspect durable state and do not retry "
                    "automatically"
                )
        return parsed

    def delete(self, endpoint: str) -> dict:
        """DELETE /assessment/{endpoint}."""
        path = f"{self._assessment_prefix}/{endpoint}"
        status, resp_body = self._request("DELETE", path, max_retries=1)
        return self._write_json_object("DELETE", path, status, resp_body)

    def get_engagement(self, endpoint: str, query: str = "") -> Any:
        """GET /engagements/{key}/{endpoint} — non-assessment scoped (intel, activity)."""
        path = f"{self._engagement_prefix}/{endpoint}"
        if query:
            path = f"{path}?{query}"
        return self._get_json(path)

    def _write_engagement(self, method: str, endpoint: str, payload: dict) -> dict:
        """One engagement-scoped write: encode, request once, enforce the shape."""
        path = f"{self._engagement_prefix}/{endpoint}"
        body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        status, resp_body = self._request(method, path, body=body, max_retries=1)
        return self._write_json_object(method, path, status, resp_body)

    def post_engagement(self, endpoint: str, payload: dict) -> dict:
        """POST /engagements/{key}/{endpoint} — non-assessment scoped (intel, activity)."""
        return self._write_engagement("POST", endpoint, payload)

    def patch_engagement(self, endpoint: str, payload: dict) -> dict:
        """PATCH /engagements/{key}/{endpoint} with uncertain-write handling."""
        return self._write_engagement("PATCH", endpoint, payload)

    def put_engagement(self, endpoint: str, payload: dict) -> dict:
        """PUT /engagements/{key}/{endpoint} — non-assessment scoped (credentials)."""
        return self._write_engagement("PUT", endpoint, payload)

    def delete_engagement(self, endpoint: str) -> None:
        """DELETE /engagements/{key}/{endpoint} — non-assessment scoped (credentials)."""
        path = f"{self._engagement_prefix}/{endpoint}"
        self._request("DELETE", path, max_retries=1)

    def record_dispatch(self, payload: dict) -> dict:
        return require_write_result(
            self.post("dispatches", payload),
            operation="record dispatch",
            expected={"agent_id": payload.get("agent_id")},
            positive_ids=("id",),
        )

    def update_dispatch(self, agent_id: str, patch: dict) -> dict:
        if addressable_agent_id_problem(agent_id):
            # No path segment carries this agent_id: write the listed row by id.
            row = self.get_dispatch(agent_id)
            if row is None:
                raise AssessError(
                    f"dispatch not found: no dispatch has agent_id {agent_id!r}; list them "
                    "with `vigil assess agent list`"
                )
            return require_write_result(
                self.patch(f"dispatches/by-id/{int(row['id'])}", patch),
                operation="update dispatch",
                expected={"id": int(row["id"]), "agent_id": agent_id},
                positive_ids=("id",),
            )
        return require_write_result(
            self.patch(f"dispatches/{agent_id}", patch),
            operation="update dispatch",
            expected={"agent_id": agent_id},
            positive_ids=("id",),
        )

    def update_dispatch_by_id(self, dispatch_id: int, patch: dict) -> dict:
        """The same write addressed by numeric id, for an agent_id no path can carry."""
        return require_write_result(
            self.patch(f"dispatches/by-id/{int(dispatch_id)}", patch),
            operation="update dispatch",
            expected={"id": int(dispatch_id)},
            positive_ids=("id",),
        )

    def _get_row(self, endpoint: str) -> dict | None:
        """One row object, or ``None`` when the backend answers 404."""
        try:
            row = self.get(endpoint)
        except AssessError as exc:
            if "HTTP 404" in str(exc):
                return None
            raise
        return _require_read_shape(row, endpoint=endpoint, expected=dict)

    def _list_rows(self, collection: str, filters: dict[str, Any]) -> list[dict]:
        """One filtered collection read, shape-enforced as a list."""
        query = _build_query(filters)
        endpoint = collection if not query else f"{collection}?{query}"
        rows = self.get(endpoint)
        return _require_read_shape(rows, endpoint=endpoint, expected=list)

    @staticmethod
    def _listed_row(rows: list[Any], field: str, value: Any) -> dict | None:
        """The listed row whose ``field`` equals ``value``.

        The read for a dispatch or handoff no per-agent_id path can address (an
        agent_id registered before such ids were refused). Callers walk the
        listing to exhaustion and this matches exactly; agent_id and id are
        unique per engagement, so at most one row matches.
        """
        for row in rows:
            if isinstance(row, dict) and row.get(field) == value:
                return row
        return None

    def get_dispatch(self, agent_id: str) -> dict | None:
        if addressable_agent_id_problem(agent_id):
            return self._listed_row(self.get_all_pages("dispatches"), "agent_id", agent_id)
        return self._get_row(f"dispatches/{agent_id}")

    def get_dispatch_by_id(self, dispatch_id: int) -> dict | None:
        """The dispatch with this numeric id (the `id` `agent list` prints), or ``None``."""
        return self._listed_row(self.get_all_pages("dispatches"), "id", int(dispatch_id))

    def list_dispatches(self, **filters: Any) -> list[dict]:
        return self._list_rows("dispatches", filters)

    # HandoffUpdate (the PATCH body) forbids `agent_id` (it's in the URL) and
    # `agent_role` (immutable once the row exists). Everything else round-trips,
    # `expected_handoff_version` included: the backend compares it against the
    # stored version and answers 409 on a mismatch, so a caller that authors it
    # and has it filtered out here does not get a weaker write — it gets an
    # UNGUARDED one, which is the single outcome the field exists to prevent.
    _HANDOFF_PATCHABLE_FIELDS = (
        "expected_handoff_version",
        "summary",
        "phase",
        "confidence",
        "finding_slugs",
        "coverage_gaps",
        "next_steps",
        "runtime_issues",
        "working_artifacts",
        "open_questions",
        "recommended_next_agent",
        "handoff_status",
        "closed_dispatch_status",
        "extras",
    )

    def record_handoff(self, payload: dict, *, upsert: bool = False) -> dict:
        """POST a handoff row.

        When ``upsert`` is True, an HTTP 409 (existing row collision on
        ``(engagement, agent_id)``) is caught and re-issued as a PATCH against
        the existing row, so callers can checkpoint the same agent_id
        repeatedly without bookkeeping. Latest write wins.
        """
        def post_handoff() -> dict:
            return require_write_result(
                self.post("dispatch-handoffs", payload),
                operation="record handoff",
                expected={"agent_id": payload.get("agent_id")},
                positive_ids=("id",),
            )

        if not upsert:
            return post_handoff()
        try:
            return post_handoff()
        except AssessError as exc:
            if not _is_handoff_duplicate_conflict(exc):
                raise
            agent_id = payload.get("agent_id")
            if not agent_id:
                # Backend ought never to 409 without an agent_id, but if the
                # caller forgot it the upsert can't address the prior row.
                raise
            # PATCH only with the patchable fields; HandoffUpdate forbids
            # agent_id (URL-bound) and agent_role (immutable). Omitted fields
            # leave the existing row unchanged.
            patch = {
                k: v for k, v in payload.items()
                if k in self._HANDOFF_PATCHABLE_FIELDS
            }
            return self.update_handoff(str(agent_id), patch)

    def update_handoff(self, agent_id: str, patch: dict) -> dict:
        problem = addressable_agent_id_problem(agent_id)
        if problem:
            # Handoff writes have no by-id route, so say what does reach the row
            # instead of sending a request the router cannot match.
            row = self.get_dispatch(agent_id)
            dispatch_id = row.get("id") if row else None
            target = dispatch_id if type(dispatch_id) is int else "<id from `vigil assess agent list`>"
            raise AssessError(
                f"handoff of agent_id {agent_id!r} cannot be updated: the agent_id {problem}, "
                "and every handoff write addresses it in the URL path. Close its dispatch with "
                f"`vigil assess agent close --dispatch-id {target}` (it consumes a ready or "
                "blocked handoff; add --status failed|blocked --reason \"<observed state>\" "
                "for an observed return)."
            )
        return require_write_result(
            self.patch(f"dispatch-handoffs/{agent_id}", patch),
            operation="update handoff",
            expected={"agent_id": agent_id},
            positive_ids=("id",),
        )

    def get_handoff(self, agent_id: str) -> dict | None:
        if addressable_agent_id_problem(agent_id):
            return self._listed_row(
                self.get_all_pages("dispatch-handoffs"), "agent_id", agent_id
            )
        return self._get_row(f"dispatch-handoffs/{agent_id}")

    def list_handoffs(self, **filters: Any) -> list[dict]:
        return self._list_rows("dispatch-handoffs", filters)

    def record_decision(self, payload: dict) -> dict:
        result = require_write_result(
            self.post("dispatch-decisions", payload),
            operation="record dispatch decision",
            expected={"kind": payload.get("kind")},
            positive_ids=("id",),
        )
        # The backend may add derived fields (repro_rehearsal stores
        # reproduction_sha256); every requested field must come back unchanged.
        requested = payload.get("payload", {})
        stored = result.get("payload")
        if "payload" in result and (
            not isinstance(stored, dict)
            or any(key not in stored or stored[key] != value for key, value in requested.items())
        ):
            raise AssessError(
                "record dispatch decision: backend response did not identify the "
                "requested decision payload; the write may have committed, so inspect "
                "durable state and do not retry automatically"
            )
        return result

    def update_decision(self, decision_id: int, patch: dict) -> dict:
        return require_write_result(
            self.patch(f"dispatch-decisions/{int(decision_id)}", patch),
            operation="update dispatch decision",
            expected={"id": int(decision_id)},
        )

    def list_decisions(self, **filters: Any) -> list[dict]:
        return self._list_rows("dispatch-decisions", filters)

    def list_all_decisions(self, **filters: Any) -> list[dict]:
        """Paginate ``/dispatch-decisions`` to return EVERY row matching the
        filters, not just the first page. Use for internal gating/coverage
        projections where silently dropping older decisions (the
        ``list_decisions`` default behavior, intended for paginated UI
        consumption) would let stage transitions miss previously-recorded
        scope decisions on long-running engagements.

        Pages at the backend's per-request cap (1000). Stops when a page
        returns fewer rows than the page size.
        """
        page_size = 1000
        all_rows: list[dict] = []
        offset = 0
        # Caller-supplied limit/offset would conflict with our pagination —
        # drop them so callers don't accidentally re-cap the result.
        scoped = {k: v for k, v in filters.items() if k not in ("limit", "offset")}
        while True:
            page = self.list_decisions(limit=page_size, offset=offset, **scoped)
            if not page:
                break
            all_rows.extend(page)
            if len(page) < page_size:
                break
            offset += page_size
        return all_rows

    def get_all_pages(self, endpoint: str, *, page_size: int = 5000) -> list[Any]:
        """Paginate an assessment list endpoint to completion.

        Use this for correctness-sensitive CLI/export paths where the backend's
        default bounded list responses are intentionally tuned for UI safety.
        Caller-supplied ``limit`` or ``offset`` is respected as an explicit
        request for one page.
        """
        path, _sep, raw_query = endpoint.partition("?")
        normalized_path = path.strip("/")
        query_items = parse_qsl(raw_query, keep_blank_values=True)
        if any(key in {"limit", "offset"} for key, _value in query_items):
            rows = self.get(endpoint)
            if not isinstance(rows, list):
                raise AssessError(f"Expected list response from {endpoint!r}")
            return rows

        rows: list[Any] = []
        offset = 0
        for _page_index in range(MAX_PAGE_WALK):
            paged_query_items = [
                item for item in query_items if item[0] not in {"limit", "offset"}
            ]
            paged_query_items.extend(
                [("limit", str(page_size)), ("offset", str(offset))]
            )
            page = self.get(f"{normalized_path}?{urlencode(paged_query_items)}")
            if not isinstance(page, list):
                raise AssessError(f"Expected list response from {endpoint!r}")
            rows.extend(page)
            if len(page) < page_size:
                return rows
            offset += page_size
        raise AssessError(
            f"{normalized_path}: stopped after {MAX_PAGE_WALK} pages "
            f"({len(rows)} rows) without reaching a short page, so the backend "
            f"is not advancing. Continue with ?limit={page_size}&offset={offset} "
            "once it is, rather than reading this as the whole list."
        )

    def post_event(self, payload: dict) -> dict | None:
        """POST /events. Fire-and-forget: warn on failure, never raise."""
        try:
            body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            _, resp_body = self._request(
                "POST",
                self._events_path,
                body=body,
                connect_timeout=1.0,
                read_timeout=2.0,
                max_retries=1,
            )
            return json.loads(resp_body)
        except Exception as exc:
            print(f"warning: failed to emit event: {exc}", file=sys.stderr)
            return None

    def close(self) -> None:
        """Close the underlying connection."""
        self._reset_conn()

    def __enter__(self) -> "AssessmentClient":
        return self

    def __exit__(self, *exc) -> bool:
        self.close()
        return False


def _build_query(filters: dict[str, Any]) -> str:
    """Build a URL query string from a filters dict, dropping None/empty values."""
    from urllib.parse import urlencode

    cleaned: dict[str, str] = {}
    for k, v in filters.items():
        if v is None or v == "":
            continue
        if isinstance(v, bool):
            cleaned[k] = "true" if v else "false"
        else:
            cleaned[k] = str(v)
    return urlencode(cleaned)


def _format_validation_error(resp_body: str) -> str:
    try:
        detail = json.loads(resp_body)
    except (json.JSONDecodeError, TypeError):
        return resp_body

    if isinstance(detail, dict):
        validation_items = detail.get("detail")
        if isinstance(validation_items, list):
            lines = ["Validation errors:"]
            for item in validation_items:
                if not isinstance(item, dict):
                    lines.append(f"  - {item}")
                    continue
                loc = ".".join(str(part) for part in item.get("loc", []))
                msg = str(item.get("msg", "invalid value"))
                if loc:
                    lines.append(f"  - {loc}: {msg}")
                else:
                    lines.append(f"  - {msg}")
            return "\n".join(lines)
        detail_value = detail.get("detail")
        if isinstance(detail_value, str):
            return detail_value
    return json.dumps(detail, indent=2)
