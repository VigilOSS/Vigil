"""JSON read output with optional local jq filtering."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys


def add_jq_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--jq",
        metavar="FILTER",
        help="Filter JSON output with jq (requires jq on PATH). Diagnostics stay on stderr.",
    )


def print_json(data: object, *, expression: str | None = None, compact: bool = False) -> None:
    indent = None if compact or expression is not None else 2
    print_json_text(
        json.dumps(data, indent=indent, ensure_ascii=False),
        expression=expression,
        compact=compact,
    )


def print_json_text(
    json_text: str, *, expression: str | None = None, compact: bool = False
) -> None:
    if expression is None:
        print(json_text)
        return

    argv = ["jq"]
    if compact:
        argv.append("-c")
    argv.extend(("--", expression))
    try:
        completed = subprocess.run(
            argv,
            input=json_text,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        print(
            "--jq: `jq` not installed; install with "
            "`brew install jq` (macOS) or `apt install jq` (Debian/Ubuntu)",
            file=sys.stderr,
        )
        raise SystemExit(1)
    except OSError as exc:
        print(f"--jq: failed to invoke jq: {exc}", file=sys.stderr)
        raise SystemExit(1)

    if completed.stderr:
        sys.stderr.write(completed.stderr)
    if completed.returncode:
        raise SystemExit(completed.returncode)
    print(completed.stdout, end="")
