"""Rotate the managed backend's combined stdout and stderr as bytes arrive."""

from __future__ import annotations

import fcntl
import os
from pathlib import Path
import signal
import sys

MAX_BYTES = 16 * 1024 * 1024
BACKUP_COUNT = 3


def _rotate(path: Path) -> None:
    for index in range(BACKUP_COUNT - 1, -1, -1):
        source = path.with_name(f"{path.name}.{index}") if index else path
        destination = path.with_name(f"{path.name}.{index + 1}")
        try:
            source.replace(destination)
        except FileNotFoundError:
            continue


def _drain(read_fd: int, path: Path) -> None:
    with path.with_suffix(".log.lock").open("ab") as lock:
        while chunk := os.read(read_fd, 64 * 1024):
            # A stopped backend's reader may still be draining when it is restarted.
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                remaining = memoryview(chunk)
                while remaining:
                    with path.open("ab", buffering=0) as output:
                        capacity = MAX_BYTES - output.tell()
                        if capacity > 0:
                            written = output.write(remaining[:capacity])
                            remaining = remaining[written:]
                    if remaining:
                        _rotate(path)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


def main() -> None:
    path = Path(sys.argv[1])
    read_fd, write_fd = os.pipe()
    if os.fork() == 0:
        # The backend group receives SIGTERM. Drain its shutdown output through EOF.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        os.close(write_fd)
        exit_code = 0
        try:
            _drain(read_fd, path)
        except OSError as exc:
            print(f"Managed backend log failed at {path}: {exc}", file=sys.stderr, flush=True)
            exit_code = 1
        finally:
            os._exit(exit_code)

    os.close(read_fd)
    os.dup2(write_fd, 1)
    os.dup2(write_fd, 2)
    os.close(write_fd)
    # Ownership, health checks and signals still refer to the Uvicorn process.
    os.execv(sys.executable, [sys.executable, *sys.argv[2:]])


if __name__ == "__main__":
    main()
