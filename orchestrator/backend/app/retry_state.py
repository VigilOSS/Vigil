"""Blocked-technique retry-state contract shared by storage and services."""

from __future__ import annotations


RETRY_STATES: tuple[str, ...] = (
    "pending",
    "no_retry",
    "retryable",
    "blocked",
    "blocked_on_dependency",
    "needs_authorization",
    "settled",
)

# ``settled``: the technique was spent and its question answered, so the row is
# no longer an open wall. Every other state, ``no_retry`` included, is a wall that
# still stands. Re-recording the row under its technique_key with another state
# reopens it; history keeps both events.
SETTLED_RETRY_STATES: frozenset[str] = frozenset({"settled"})


def is_open_wall(retry_state: str) -> bool:
    """Return whether a blocked-technique row still reads as a standing wall."""

    return retry_state not in SETTLED_RETRY_STATES


def map_legacy_retry_state(value: object) -> tuple[str, str]:
    """Map only reviewed values; preserve ambiguous prose for human revalidation."""

    retry_state = str(value or "")
    if retry_state in RETRY_STATES:
        return retry_state, ""
    return (
        "pending",
        f"unreviewed legacy retry_state={retry_state!r}; mapped to pending",
    )
