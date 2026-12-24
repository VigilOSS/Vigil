"""vigil assess command-run get — fetch a single command-run record with full previews."""
from __future__ import annotations

import json
from pathlib import Path

from assess.lib.client import AssessmentClient, AssessError
from assess.lib.config import load_config
from assess.lib.finding_render import warn_untrusted_data
from assess.lib.kali_output import range_omission_lines, read_output_range

LIVE_DEFAULT_BYTES = 65_536


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "get",
        help="Fetch a single `vigil assess kali` command-run record by id, including previews and artifact refs",
    )
    p.add_argument("command_run_id", type=int, help="numeric id from `vigil assess command-run list`")
    p.add_argument("--json", dest="as_json", action="store_true", help="No-op: `command-run get` always emits JSON.")
    p.add_argument(
        "--live",
        action="store_true",
        help=(
            "Read the on-disk stdout/stderr into `live_output`: the last "
            "--max-bytes of each by default, or a range with --offset. Bytes left "
            "out are named inline with the range that reads them."
        ),
    )
    p.add_argument(
        "--offset",
        type=int,
        default=None,
        help="With --live: start reading each stream at this byte offset.",
    )
    p.add_argument(
        "--max-bytes",
        dest="max_bytes",
        type=int,
        default=None,
        help=f"With --live: bytes to read per stream (default {LIVE_DEFAULT_BYTES}).",
    )
    p.set_defaults(func=run)


def run(args) -> None:
    offset = getattr(args, "offset", None)
    max_bytes = getattr(args, "max_bytes", None)
    if not getattr(args, "live", False) and (offset is not None or max_bytes is not None):
        raise AssessError(
            "command-run get: --offset and --max-bytes read the on-disk output, so "
            "they need --live (e.g. `command-run get <id> --live --offset 0 "
            "--max-bytes 65536`)"
        )
    if offset is not None and offset < 0:
        raise AssessError("command-run get: --offset must be >= 0")
    if max_bytes is not None and max_bytes <= 0:
        raise AssessError("command-run get: --max-bytes must be > 0")
    cfg = load_config(args.engagement_dir)
    requested_id = int(args.command_run_id)
    with AssessmentClient(cfg.base_url, cfg.engagement_key) as client:
        row = client.get(f"command-runs/{requested_id}")
    returned_id = row.get("id") if isinstance(row, dict) else None
    if (
        not isinstance(returned_id, int)
        or isinstance(returned_id, bool)
        or returned_id != requested_id
    ):
        raise AssessError(
            f"command-run get: backend response did not identify requested "
            f"command run {requested_id}"
        )
    if getattr(args, "live", False):
        engagement_root = Path(cfg.engagement_dir).resolve()
        read = {
            "engagement_root": engagement_root,
            "run_id": requested_id,
            "offset": offset,
            "max_bytes": max_bytes or LIVE_DEFAULT_BYTES,
        }
        row["live_output"] = {
            "stdout": _read_live_range(row.get("stdout_path"), **read),
            "stderr": _read_live_range(row.get("stderr_path"), **read),
        }
    warn_untrusted_data()
    print(json.dumps(row, indent=2, ensure_ascii=False))


def _read_live_range(
    raw_path: object,
    *,
    engagement_root: Path,
    run_id: int,
    offset: int | None,
    max_bytes: int,
) -> str | None:
    """A byte range of one output stream, with what it left out named inline."""
    if not raw_path:
        return None
    path = Path(str(raw_path)).resolve()
    if not path.is_relative_to(engagement_root):
        return "[refused: path outside engagement]"
    allowed_roots = (
        engagement_root / "scans" / "kali",
        engagement_root / "scans" / "host-exec",
    )
    if not any(path.is_relative_to(root) for root in allowed_roots):
        return "[refused: path is not a command-output artifact]"
    try:
        data, start, size = read_output_range(path, offset=offset, max_bytes=max_bytes)
    except OSError as exc:
        return f"[unreadable: {exc}]"
    before, after = range_omission_lines(
        start=start, end=start + len(data), size=size, run_id=run_id
    )
    text = data.decode("utf-8", errors="replace")
    return "".join(
        (f"{before}\n" if before else "", text, f"\n{after}" if after else "")
    )
