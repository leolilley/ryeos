#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:22Z:7577dca96e2e8954810477275f92344d70da9b65fdfeed03c35dcebf48808e18:ed25519.TTCRx9OzhJjvVn9ijUmLAPK/9Ig+pYKv7kCp3Q1vXj9ZyHSiVhBmxHoJgicV8ispk873I5NuvTgegSlwq7aPCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Merge the measured test-seconds file mechanically.

workspace-test-binary-seconds.yaml holds one measured number per test binary,
and every branch that adds, renames or regroups a binary edits it, so parallel
branches conflict there. The entries merge by key against the merge base:

  - a key either side added is kept;
  - a key either side removed is dropped (its binary no longer exists on the
    merged tree);
  - the `source:` note after the table follows the side that changed it (the
    side merged into when both did);
  - a key both sides kept takes the one changed value, or the larger when both
    changed it (a later measurement replaces an earlier one).

  merge BASE INCOMING INTO prints the merged file body (comments from INTO, the
                           side merged into) on stdout
  resolve                  in a git working tree in the middle of a merge: when
                           this file is the only unmerged path, writes the
                           merged body over it and stages it; any other
                           conflict is left alone and the command fails. The
                           caller re-signs the file and runs the signature
                           check afterwards.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

SECONDS_FILE = ".ryeos/tools/ryeos/development/runner-host/lib/workspace-test-binary-seconds.yaml"


def parse(text: str) -> tuple[list[str], dict[str, str], str]:
    """The comment lines before `seconds:` (the signature line excluded), the entries,
    and the one-line `source:` note that follows the table (empty when absent)."""
    comments: list[str] = []
    entries: dict[str, str] = {}
    source = ""
    in_table = False
    for line in text.splitlines():
        if line.startswith(("<<<<<<<", "=======", ">>>>>>>")):
            raise ValueError("conflict markers in input")
        if not in_table:
            if line == "seconds:":
                in_table = True
            elif line.startswith("#") and not line.startswith("# ryeos:signed:"):
                comments.append(line)
            continue
        if not line.strip():
            continue
        if line.startswith("source: "):
            source = line
            continue
        key, sep, value = line.strip().rpartition(": ")
        if not sep or not line.startswith("  "):
            raise ValueError(f"unreadable entry: {line!r}")
        float(value)
        entries[key] = value
    if not in_table:
        raise ValueError("no `seconds:` table")
    return comments, entries, source


def merge_entries(base: dict[str, str], ours: dict[str, str], theirs: dict[str, str]) -> dict[str, str]:
    merged: dict[str, str] = {}
    for key in sorted(set(ours) | set(theirs)):
        if key in base and (key not in ours or key not in theirs):
            continue
        if key in ours and key in theirs:
            a, b = ours[key], theirs[key]
            if a == b:
                merged[key] = a
            elif key in base and a == base[key]:
                merged[key] = b
            elif key in base and b == base[key]:
                merged[key] = a
            else:
                merged[key] = a if float(a) >= float(b) else b
        else:
            merged[key] = ours.get(key, theirs.get(key))
    return merged


def render(comments: list[str], entries: dict[str, str], source: str) -> str:
    return "\n".join([*comments, "seconds:", *(f"  {k}: {v}" for k, v in entries.items()), *([source] if source else [])]) + "\n"


def merge_texts(base: str, incoming: str, into: str) -> str:
    """`incoming` is the side being merged in, `into` the side merged into (git's HEAD)."""
    _, b, bs = parse(base)
    _, o, os_ = parse(incoming)
    comments, t, ts = parse(into)
    # The `source:` note says where the numbers were measured: the side that
    # changed it wins; when both did, the side merged into keeps its own.
    source = ts if ts != bs or os_ == bs else os_
    return render(comments, merge_entries(b, o, t), source)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def resolve() -> int:
    unmerged = sorted({line.split("\t", 1)[1] for line in git("ls-files", "-u").splitlines()})
    if unmerged != [SECONDS_FILE]:
        print(f"merge-seconds: refusing: the unmerged paths are not this file alone: {unmerged}", file=sys.stderr)
        return 1
    stage = {n: git("show", f":{n}:{SECONDS_FILE}") for n in (1, 2, 3)}
    # Stage 2 is HEAD (merged into), stage 3 the branch being merged in.
    Path(SECONDS_FILE).write_text(merge_texts(stage[1], stage[3], stage[2]))
    git("add", "--", SECONDS_FILE)
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 5 and argv[1] == "merge":
        sys.stdout.write(merge_texts(*(Path(a).read_text() for a in argv[2:5])))
        return 0
    if len(argv) == 2 and argv[1] == "resolve":
        return resolve()
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
