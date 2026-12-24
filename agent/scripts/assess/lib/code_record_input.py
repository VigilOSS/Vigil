from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import NoReturn


LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class DuplicateJSONField(ValueError):
    pass


def fail(label: str, message: str) -> NoReturn:
    print(f"{label}: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_strict_object(
    source: str,
    *,
    label: str,
    required_fields: frozenset[str],
    optional_fields: frozenset[str] = frozenset(),
    missing_hint: str = "",
) -> dict[str, object]:
    """One strict JSON object holding every required field and nothing unknown.

    ``optional_fields`` may appear without being required; ``missing_hint`` is
    appended to the missing-fields refusal so it can name the flag that
    supplies a field instead.
    """
    from assess.lib.code_snapshot import MAX_JSON_ARTIFACT_BYTES, read_bounded_regular_file

    if source == "-":
        stream = getattr(sys.stdin, "buffer", sys.stdin)
        raw = stream.read(MAX_JSON_ARTIFACT_BYTES + 1)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if len(raw) > MAX_JSON_ARTIFACT_BYTES:
            fail(label, f"input exceeds {MAX_JSON_ARTIFACT_BYTES} bytes")
    else:
        try:
            raw = read_bounded_regular_file(
                Path(source),
                max_bytes=MAX_JSON_ARTIFACT_BYTES,
                label=f"{label} input",
            )
        except (OSError, RuntimeError, ValueError) as exc:
            fail(label, f"could not read input file: {exc}")
    if not raw:
        fail(label, "input is empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        fail(label, f"input is not UTF-8: {exc}")

    def reject_duplicate_fields(
        pairs: list[tuple[str, object]],
    ) -> dict[str, object]:
        parsed: dict[str, object] = {}
        for key, value in pairs:
            if key in parsed:
                raise DuplicateJSONField(key)
            parsed[key] = value
        return parsed

    try:
        payload = json.loads(text, object_pairs_hook=reject_duplicate_fields)
    except DuplicateJSONField as exc:
        fail(label, f"duplicate JSON field: {exc}")
    except json.JSONDecodeError as exc:
        fail(label, f"input is not valid JSON: {exc}")
    if not isinstance(payload, dict):
        fail(label, "input must contain one JSON object")
    missing = required_fields - set(payload)
    if missing:
        fail(label, f"missing required fields: {', '.join(sorted(missing))}{missing_hint}")
    unknown = set(payload) - required_fields - optional_fields
    if unknown:
        fail(label, f"unknown fields: {', '.join(sorted(unknown))}")
    return payload


def positive_integer(label: str, payload: dict[str, object], field: str) -> int:
    value = payload[field]
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        fail(label, f"{field} must be a positive integer")
    return value


def nonnegative_integer(label: str, payload: dict[str, object], field: str) -> int:
    value = payload[field]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        fail(label, f"{field} must be a non-negative integer")
    return value


def _control_characters(value: str, *, allowed: frozenset[str] = frozenset()) -> list[str]:
    return sorted(
        {f"U+{ord(c):04X}" for c in value if (ord(c) < 32 or ord(c) == 127) and c not in allowed}
    )


def bounded_string(
    label: str,
    payload: dict[str, object],
    field: str,
    *,
    maximum: int,
) -> str:
    """An identifier-like string: no surrounding whitespace, no control characters."""
    value = payload[field]
    if not isinstance(value, str) or not 1 <= len(value) <= maximum:
        fail(label, f"{field} must be 1 to {maximum} characters")
    if value != value.strip():
        fail(label, f"{field} must not have leading or trailing whitespace")
    controls = _control_characters(value)
    if controls:
        fail(
            label,
            f"{field} is a single-line identifier and contains control characters "
            f"({', '.join(controls)}); remove them",
        )
    return value


_PROSE_WHITESPACE = frozenset({"\n", "\t"})


def prose_string(
    label: str,
    payload: dict[str, object],
    field: str,
    *,
    maximum: int,
) -> str:
    """Free text that may span lines: line breaks and tabs are kept.

    Surrounding whitespace is trimmed and the trimmed text is what the payload
    carries, so the request the backend receives is canonical. Every other
    control character is refused by code point.
    """
    value = payload[field]
    if not isinstance(value, str):
        fail(label, f"{field} must be a string")
    value = value.strip()
    if not 1 <= len(value) <= maximum:
        fail(label, f"{field} must be 1 to {maximum} characters after trimming surrounding whitespace")
    controls = _control_characters(value, allowed=_PROSE_WHITESPACE)
    if controls:
        fail(
            label,
            f"{field} contains control characters other than line breaks and tabs "
            f"({', '.join(controls)}); remove them",
        )
    payload[field] = value
    return value


def sha256(label: str, payload: dict[str, object], field: str) -> str:
    value = payload[field]
    if not isinstance(value, str) or LOWER_SHA256_RE.fullmatch(value) is None:
        fail(label, f"{field} must be a lowercase SHA-256 digest")
    return value


def refuse_duplicates(label: str, field: str, values: list[str]) -> None:
    """Refuse a list naming an entry twice, by value.

    Order is the CLI's job (callers sort before sending); a repeated entry is
    the author's, because collapsing it could hide a copy-paste mistake.
    """
    seen: set[str] = set()
    repeated: set[str] = set()
    for value in values:
        if value in seen:
            repeated.add(value)
        seen.add(value)
    if repeated:
        fail(
            label,
            f"{field} lists {', '.join(repr(value) for value in sorted(repeated))} more than once; "
            "list each entry once (order does not matter: the CLI sorts the list)",
        )


def canonical_string_list(
    label: str,
    payload: dict[str, object],
    field: str,
    *,
    maximum: int,
    require_nonempty: bool = False,
) -> list[str]:
    """A list of identifiers, sorted by the CLI; duplicates are refused by value."""
    value = payload[field]
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        fail(label, f"{field} must be a JSON string array")
    if len(value) > maximum or (require_nonempty and not value):
        qualifier = "1 to" if require_nonempty else "at most"
        fail(label, f"{field} must contain {qualifier} {maximum} entries")
    for item in value:
        if (
            not item
            or item != item.strip()
            or len(item) > 256
            or _control_characters(item)
        ):
            fail(
                label,
                f"{field} entry {item!r} must be 1 to 256 characters with no surrounding "
                "whitespace or control characters",
            )
    refuse_duplicates(label, field, value)
    canonical = sorted(value)
    payload[field] = canonical
    return canonical


def bind_dispatch_from_agent_id(
    client,
    payload: dict[str, object],
    agent_id: str,
    *,
    label: str,
    operation: str,
) -> None:
    """Set ``dispatch_id`` to the row id of the dispatch ``agent_id`` names.

    The packet is captured before the backend assigns the dispatch row id, so a
    specialist cannot read its own id from the packet; the agent_id in its
    Runtime Identity names the same row. A ``dispatch_id`` the payload already
    carries must name that same row.
    """
    from assess.lib.client import require_recorded_dispatch

    row = require_recorded_dispatch(
        client, agent_id, operation=operation,
        hint="pass the agent_id from your packet's Runtime Identity",
    )
    dispatch_id = row.get("id")
    if isinstance(dispatch_id, bool) or not isinstance(dispatch_id, int) or dispatch_id < 1:
        fail(label, f"dispatch {agent_id!r} has no numeric backend id")
    supplied = payload.get("dispatch_id")
    if supplied is not None and supplied != dispatch_id:
        fail(
            label,
            f"dispatch_id {supplied} does not match dispatch {agent_id!r} "
            f"(backend id {dispatch_id}); omit dispatch_id and let --agent-id supply it",
        )
    payload["dispatch_id"] = dispatch_id


def unwrap_request_envelope(
    label: str,
    document: object,
    *,
    inner_key: str,
    identity: dict[str, tuple[object, str]],
) -> object:
    """Return the inner value of a file written as the whole request envelope.

    Verbs that build the envelope from their arguments read only its inner value
    from the file. A JSON object holding ``inner_key`` plus nothing but identity
    keys is that envelope: each identity key it carries must equal the argument
    (``identity`` maps key -> (argument value, flag spelling)), so the unwrap
    never overrides what the command line selected. Anything else is returned
    unchanged.
    """
    if (
        not isinstance(document, dict)
        or inner_key not in document
        or set(document) - {inner_key, *identity}
    ):
        return document
    for key, (expected, flag) in identity.items():
        if key in document and document[key] != expected:
            fail(
                label,
                f"the file is a request envelope whose {key} {document[key]!r} contradicts "
                f"{flag} {expected}; write only the {inner_key} value to the file (the "
                "command adds the identity from its arguments) or fix the argument.",
            )
    print(
        f"{label}: the file is a request envelope; recorded its {inner_key} value "
        "(identity keys match the arguments).",
        file=sys.stderr,
    )
    return document[inner_key]
