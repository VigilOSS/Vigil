"""Shared helpers for high-volume assessment ingestion writes."""
from __future__ import annotations

import hashlib
import sys
from typing import Any

from assess.lib.client import DEFAULT_READ_TIMEOUT_SECONDS, AssessError
from assess.lib.params import recorded_method

DEFAULT_BULK_WRITE_SIZE = 500

# The backend bound on a work item's ``queue_key`` (``WorkItemBulkInput`` and
# ``WorkItemInput`` in ``orchestrator/backend/app/api/assessment.py``).
MAX_QUEUE_KEY_LENGTH = 512
_DIGEST_MARKER = ":sha256:"


def bounded_queue_key(key: str) -> str:
    """Return ``key`` unchanged when it fits the backend bound, else a bounded twin.

    A key built from raw input (a historical URL can run to thousands of
    characters) keeps its readable head, then ``:sha256:`` and the digest of
    the WHOLE key, so two long keys that share a prefix stay distinct and the
    same input always maps to the same row. The full URL is never shortened:
    it travels in the row's own ``url`` field.
    """
    if len(key) <= MAX_QUEUE_KEY_LENGTH:
        return key
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    head = key[: MAX_QUEUE_KEY_LENGTH - len(_DIGEST_MARKER) - len(digest)]
    return f"{head}{_DIGEST_MARKER}{digest}"

# A full request-observation chunk carries every row's request and response
# body, so one chunk is routinely multi-megabyte and the backend writes a
# request variant plus an observation per row inside a single transaction.
# Coverage items are small flat rows with no bodies attached, so they need less.
_OBSERVATION_SECONDS_PER_ROW = 0.05
_COVERAGE_ITEM_SECONDS_PER_ROW = 0.03


def _scaled_write_budget(seconds_per_row: float, rows: int) -> dict[str, float]:
    """``client.post`` keyword arguments widening the budget for one chunk.

    A write whose server-side cost scales with its size outruns the flat 10 s
    default long before it commits, and a timeout on a write is not a cheap
    retry: the rows may already be durable, so the caller can only report the
    batch as uncertain. Only a chunk that plausibly needs longer asks for
    longer, the same way the code-repository refresh commit does.
    """
    budget = seconds_per_row * rows
    return {"read_timeout": budget} if budget > DEFAULT_READ_TIMEOUT_SECONDS else {}


def _positive_id(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _uncertain_receipt(operation: str, detail: str) -> AssessError:
    return AssessError(
        f"{operation}: backend response did not identify the canonical {detail}; "
        "the write may have committed, so inspect durable assessment state and "
        "do not retry automatically"
    )


def _require_observation_receipt(
    response: object,
    *,
    observation: dict[str, Any],
    operation: str,
) -> dict[str, Any]:
    if not isinstance(response, dict):
        raise _uncertain_receipt(operation, "request observation")
    variant = response.get("request_variant")
    receipt = response.get("request_observation")
    service = response.get("service")
    if variant is None and receipt is None:
        if isinstance(service, dict) and _positive_id(service.get("id")):
            return response
        raise _uncertain_receipt(operation, "request observation")
    if not isinstance(variant, dict) or not isinstance(receipt, dict):
        raise _uncertain_receipt(operation, "request observation")
    variant_id = variant.get("id")
    receipt_id = receipt.get("id")
    expected_method = recorded_method(observation.get("method"))
    if (
        not _positive_id(variant_id)
        or not _positive_id(receipt_id)
        or receipt.get("request_variant_id") != variant_id
        or receipt.get("observed_url") != observation.get("url")
        or variant.get("method") != expected_method
    ):
        raise _uncertain_receipt(operation, "request observation")
    return response


def _require_bulk_receipt(
    response: object,
    *,
    expected_count: int,
    operation: str,
    detail: str,
) -> list[object]:
    if not isinstance(response, dict):
        raise _uncertain_receipt(operation, detail)
    count = response.get("count")
    records = response.get("records")
    if (
        not isinstance(count, int)
        or isinstance(count, bool)
        or count != expected_count
        or not isinstance(records, list)
        or len(records) != expected_count
    ):
        raise _uncertain_receipt(operation, detail)
    return records


def _require_coverage_receipt(
    response: object,
    *,
    item: dict[str, Any],
    operation: str,
) -> dict[str, Any]:
    if not isinstance(response, dict):
        raise _uncertain_receipt(operation, "coverage item")
    if (
        not _positive_id(response.get("id"))
        or response.get("request_variant_id") != item.get("request_variant_id")
        or response.get("service_id") != item.get("service_id")
        or response.get("auth_context") != item.get("auth_context", "anonymous")
        or response.get("input_slot") != item.get("input_slot", "endpoint")
        or response.get("attack_family") != item.get("attack_family")
    ):
        raise _uncertain_receipt(operation, "coverage item")
    return response


def bulk_endpoint_missing(exc: AssessError) -> bool:
    """True when this backend serves no such bulk route (404/405).

    A CLI upgrades independently of the backend process, so a caller that has a
    bulk endpoint the server does not must fall back per item rather than fail.
    """
    message = str(exc)
    return message.startswith("HTTP 404") or message.startswith("HTTP 405")


def _bulk_payload_error(exc: AssessError) -> bool:
    message = str(exc)
    return (
        message.startswith("HTTP 400")
        or message.startswith("HTTP 413")
        or message.startswith("HTTP 422")
    )


def request_rejected_before_any_write(exc: AssessError) -> bool:
    """True when the backend refused the REQUEST, so nothing in it can be durable.

    404/405 mean the route never ran; 400/413/422 mean the body was rejected
    ahead of the handler. Every other failure — a 409, a 5xx, a transport error,
    a timeout after the handler started — leaves the batch's fate genuinely
    unknown, and a caller told "may have committed" for a plain 422 will go
    reconcile durable state that was never touched.
    """
    return bulk_endpoint_missing(exc) or _bulk_payload_error(exc)


def _chunks(items: list[dict[str, Any]], size: int) -> list[list[dict[str, Any]]]:
    return [items[index:index + size] for index in range(0, len(items), size)]


def post_request_observations_bulk(
    client,
    observations: list[dict[str, Any]],
    *,
    warn_prefix: str,
    fallback_individual: bool = False,
) -> list[dict[str, Any] | Exception]:
    if not observations:
        return []
    try:
        response = client.post(
            "request-observations/bulk",
            {"items": observations},
            **_scaled_write_budget(
                _OBSERVATION_SECONDS_PER_ROW, len(observations)
            ),
        )
    except AssessError as exc:
        should_retry_individually = bulk_endpoint_missing(exc) or (
            fallback_individual and _bulk_payload_error(exc)
        )
        if not should_retry_individually:
            raise
        print(
            f"WARN {warn_prefix}: request-observations bulk POST failed "
            f"({exc}); retrying {len(observations)} row(s) individually.",
            file=sys.stderr,
        )
        records: list[dict[str, Any] | Exception] = []
        for observation in observations:
            try:
                response = client.post("request-observations", observation)
                records.append(
                    _require_observation_receipt(
                        response,
                        observation=observation,
                        operation="record request observation",
                    )
                )
            except Exception as row_exc:  # noqa: BLE001 - caller decides row policy
                if not fallback_individual:
                    raise
                records.append(row_exc)
        return records
    records = _require_bulk_receipt(
        response,
        expected_count=len(observations),
        operation="record request observations",
        detail="request observations",
    )
    return [
        _require_observation_receipt(
            record,
            observation=observation,
            operation="record request observation",
        )
        for observation, record in zip(observations, records, strict=True)
    ]


def post_work_items_bulk(
    client,
    items: list[dict[str, Any]],
    *,
    warn_prefix: str,
) -> list[Exception | None]:
    """POST direct work-buffer rows in bounded chunks; one entry per item.

    A chunk the backend refused before writing anything (400/413/422) is
    retried one row at a time, so a single unacceptable row costs only itself.
    ``None`` marks a stored row and an exception marks a refused one; the caller
    reports refused rows. Any other failure leaves the chunk's fate unknown and
    propagates.
    """
    outcomes: list[Exception | None] = []
    for chunk in _chunks(items, DEFAULT_BULK_WRITE_SIZE):
        try:
            client.post("work-items/bulk", {"items": chunk})
        except AssessError as exc:
            if not request_rejected_before_any_write(exc):
                raise
            print(
                f"WARN {warn_prefix}: work-items bulk POST refused ({exc}); "
                f"retrying {len(chunk)} row(s) individually.",
                file=sys.stderr,
            )
            for item in chunk:
                try:
                    client.post("work-items/bulk", {"items": [item]})
                except AssessError as row_exc:
                    if not request_rejected_before_any_write(row_exc):
                        raise
                    outcomes.append(row_exc)
                else:
                    outcomes.append(None)
            continue
        outcomes.extend([None] * len(chunk))
    return outcomes


def post_coverage_items_bulk(client, items: list[dict[str, Any]], *, warn_prefix: str) -> None:
    if not items:
        return
    for chunk in _chunks(items, DEFAULT_BULK_WRITE_SIZE):
        try:
            response = client.post(
                "coverage-items/bulk",
                {"items": chunk},
                **_scaled_write_budget(
                    _COVERAGE_ITEM_SECONDS_PER_ROW, len(chunk)
                ),
            )
        except AssessError as exc:
            if not (bulk_endpoint_missing(exc) or _bulk_payload_error(exc)):
                print(
                    f"WARN {warn_prefix}: coverage-items bulk POST failed for "
                    f"{len(chunk)} item(s): {exc}; continuing.",
                    file=sys.stderr,
                )
                continue
            print(
                f"WARN {warn_prefix}: coverage-items bulk POST failed for "
                f"{len(chunk)} item(s): {exc}; retrying individually.",
                file=sys.stderr,
            )
        else:
            records = _require_bulk_receipt(
                response,
                expected_count=len(chunk),
                operation="record coverage items",
                detail="coverage items",
            )
            for item, record in zip(chunk, records, strict=True):
                _require_coverage_receipt(
                    record,
                    item=item,
                    operation="record coverage item",
                )
            continue
        for item in chunk:
            try:
                response = client.post("coverage-items", item)
            except Exception as exc:  # noqa: BLE001 - best-effort coverage bridge
                print(
                    f"WARN {warn_prefix}: coverage-item POST failed for "
                    f"{item.get('attack_family', 'unknown')}: {exc}; continuing.",
                    file=sys.stderr,
                )
                continue
            _require_coverage_receipt(
                response,
                item=item,
                operation="record coverage item",
            )
