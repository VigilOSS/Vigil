"""Non-blocking activity context for target-facing executions: other lanes'
recent target-facing commands, and an earlier identical run of this command."""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode

from .run_notices import emit_once


def _parse_time(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def emit_foreign_lane_recency(
    client,
    *,
    current_agent: str,
    now: datetime | None = None,
) -> None:
    """Print all-history foreign-lane timing without blocking an execution.

    There is deliberately no implicit rolling window, rate, cooldown, or
    throttle. The operator-authored dispatch budget remains the governing
    instruction; this readout is only coordination context. The backend owns
    the all-history aggregate so this pre-command advisory never replays
    command-run list pages.

    A reading with no foreign-lane command prints nothing: there is nothing to
    coordinate with. Inside one invocation (``run_notices.notice_scope``: a
    fan-out verb, or a recon job and its stages) an unchanged reading — the same
    foreign count and latest start time — prints once, because repeating it
    adds nothing; a changed reading prints again.
    """
    try:
        payload = client.get(
            "command-runs/foreign-lane-recency?"
            + urlencode({"agent_name": str(current_agent or "")})
        )
        if not isinstance(payload, dict):
            raise ValueError("foreign-lane recency response is not an object")
        foreign_count = payload.get("foreign_count")
        if (
            not isinstance(foreign_count, int)
            or isinstance(foreign_count, bool)
            or foreign_count < 0
        ):
            raise ValueError("foreign-lane recency count is invalid")
        latest_raw = payload.get("latest_started_at")
        if latest_raw is not None and not isinstance(latest_raw, str):
            raise ValueError("foreign-lane recency timestamp is invalid")
        latest = _parse_time(latest_raw)
    except Exception as exc:  # noqa: BLE001 - coordination context never gates work
        emit_once(
            f"foreign-lane-recency-unavailable:{exc}",
            f"target concurrency advisory unavailable: {exc}; proceeding without "
            "a reservation or rate-enforcement claim",
        )
        return

    reading_key = f"foreign-lane-recency:{foreign_count}:{latest_raw}"
    if not foreign_count:
        return
    if latest is None:
        latest_text = "latest time unavailable"
    else:
        current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        latest_text = f"latest {max(0, int((current - latest).total_seconds()))}s ago"
    emit_once(
        reading_key,
        "target concurrency advisory: "
        f"{foreign_count} foreign-lane target-facing command(s) recorded (all history); "
        f"{latest_text}; advisory only; no reservation or rate enforcement",
    )


def emit_prior_identical_run(row: dict[str, Any]) -> None:
    """Say, before the run starts, that this exact command already finished
    against the same host (``prior_identical_run`` on the pre-exec row).

    Advisory only: the run proceeds. An identical command against identical
    input adds no coverage, but a verifier may re-run one for its own receipt.
    """
    prior = row.get("prior_identical_run") if isinstance(row, dict) else None
    if not isinstance(prior, dict) or prior.get("id") is None:
        return
    host = str(row.get("target_host") or "").strip()
    against = f" against {host}" if host else ""
    print(
        f"note: this exact command already ran{against} as command run {prior['id']} "
        f"({prior.get('status')}, rc={prior.get('return_code')}, "
        f"{prior.get('created_at')}, by {prior.get('agent_name') or 'unknown'}); "
        f"running it again. `vigil assess command-run get {prior['id']}` shows that result.",
        file=sys.stderr,
    )
