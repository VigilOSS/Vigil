"""The capped DESCRIPTION column the discovery catalogs share.

`list-skills`, `list-references` and the other discovery tables cap one free-text
column so a single long row does not pad every other row out to its width. A cap
cuts routing text, so the table says how many rows it cut and how to read them
whole, and a filtered read (`--grep`) prints every matching row in full.
"""
from __future__ import annotations

DESCRIPTION_CAP = 70


def column_width(values: list[str], header: str, *, full: bool) -> int:
    """Width of a free-text column: every value whole, or capped at DESCRIPTION_CAP."""
    widest = max([len(header), *(len(value) for value in values)])
    return widest if full else min(DESCRIPTION_CAP, widest)


def fit(value: str, width: int) -> str:
    """``value`` cut to ``width`` with a trailing ellipsis when it is longer."""
    return value if len(value) <= width else value[: width - 1] + "…"


def cut_footer(values: list[str], width: int, *, noun: str = "descriptions") -> str | None:
    """The footer naming how many values ``fit`` cut, or None when none were."""
    cut = sum(1 for value in values if len(value) > width)
    if not cut:
        return None
    return (
        f"{cut} of {len(values)} {noun} cut at {width} characters; "
        "`--json` prints every row in full, and `--grep <term>` prints the matching rows in full."
    )
