#!/usr/bin/env python3
"""Print the tail of each daemon's stderr log for a failed e2e job.

A daemon that exits with an error ends its stderr with the error line and, when
RUST_BACKTRACE is set, dozens of backtrace frames. A plain tail shows only the
frames, so the frames of a backtrace section are dropped here (the same rule as
`stderr_digest` in the daemon's test support), colour codes are removed and the
known per-start noise lines are skipped.

usage: show-daemon-stderr.py <directory> [lines]
"""
import re
import sys
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;]*m")
NOISE = (
    "resolved project execution context",
    "cache metric",
    "admitted kind schemas",
    "CAS chain",
    "kind profiles",
)
MAX_LINE = 600


def is_frame(line: str) -> bool:
    trimmed = line.lstrip()
    head, sep, _ = trimmed.partition(": ")
    return bool(sep and head.isdigit()) or trimmed.startswith("at ")


def digest(text: str, lines: int) -> str:
    kept = []
    in_backtrace = False
    for line in ANSI.sub("", text).splitlines():
        if line.strip().lower() == "stack backtrace:":
            in_backtrace = True
            continue
        if in_backtrace and is_frame(line):
            continue
        in_backtrace = False
        if any(noise in line for noise in NOISE):
            continue
        kept.append(line[:MAX_LINE])
    return "\n".join(kept[-lines:])


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    lines = int(argv[2]) if len(argv) == 3 else 30
    for log in sorted(Path(argv[1]).glob("*.stderr.log")):
        text = log.read_text(errors="replace")
        print(f"== {log} ({len(text.splitlines())} lines)")
        print(digest(text, lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
