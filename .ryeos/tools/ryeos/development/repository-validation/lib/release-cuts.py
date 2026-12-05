#!/usr/bin/env python3
# ryeos:signed:2026-12-05T03:16:10Z:a286a95fbbcf7841ff24e3420067638091e3bb36deaf7fc76b98b96e6854b661:e/slfIe4PcUIeu9mw1r9l7J969cUVONKNTQR7iYYZ8DjzGhoR1nCEmaZwO5q7m7lap20sT04aIBbf50vR4z3DA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""A release refuses cuts since the last release that have no release-notes entry.

    release-cuts.py report --to REF [--version X.Y.Z[-rc.N]]
    release-cuts.py check  --to REF  --version X.Y.Z[-rc.N]

A cut is read from `git diff <start> <REF>`, where start is the last release
tag reachable from REF: for a stable vX.Y.Z the previous stable tag (so the
cuts of X.Y.Z's release candidates count again), for vX.Y.Z-rc.N the newest
stable or rc tag below it, and with no version the newest release tag. Only
vX.Y.Z and vX.Y.Z-rc.N are releases; the version being released is never its
own start. Cut ids:

- `version <file>::<NAME>[#n]`, printed with its values over the range
  (`<old>-><new>`, `added <v>` or `removed <v>`), which are not part of the id:
  a Rust constant in a non-test source under crates/ whose name ends in
  VERSION, EPOCH or SCHEMA and whose value is an integer, or a string ending in
  a version marker (/vN, .vN, -vN). This covers the runtime epoch
  (RUNTIME_OPERATOR_SCHEMA_EPOCH) and every schema and format version. A shape
  change with no constant change is not detected.
- `kind-schema <bundle>/<kind>`: a change under bundles/*/.ryeos/node/engine/kinds/.
- `node-policy profile <file>`: a change under bundles/.ryeos/node/init/profiles/.
- `node-policy section <file>`: a change under a node_policy/sections/ directory.
- `bundle-resign <bundle>`: a signed file under bundles/<bundle>/ whose signed
  content hash changed, or that was added or removed (one id per bundle).

Each cut id needs an entry in the notes at REF: `release-notes/pending.md`,
`release-notes/v<version>.md` (pending's content moves there at release), and
for a stable version also every `release-notes/v<version>-rc.<n>.md`. Entries
live under the `## Cuts` heading of those files (other sections, such as known
issues, are free text and never read as entries). An entry is a heading `### <id>` with a
`Detector:` line and an `Operator steps:` line followed by at least one step
(`- ...` or `1. ...`, or text on the same line). "None: <reason>" is a valid
step. The `Detector:` line names how `ryeos node upgrade` detects the cut on an
existing node: one or more of D2, D3, D3b, D4, D4b, D5, D6, D7 separated by ", ",
or `fresh-install-only`, or `none: <reason>` (the cut needs nothing on an
existing node; the reason is free text and not empty). `check` exits 1 naming
each cut with no entry, no steps or no valid detector; `report` lists the same
and exits 0.
Entries naming no current cut are listed as stale (never refused).

A clean-cut release (every node reinstalls fresh; no upgrade path) may carry
one `### clean-cut` entry with the reinstall steps in place of per-id entries,
and only for a stable version whose major or minor differs from the start
tag's (0.5.19 to 0.6.0). For an rc or a patch range the clean-cut entry is
reported as not applicable to this range and never refused; every cut there
needs its own entry.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

RELEASE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$")
VERSION_ARG = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$")
CONST = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*[^=;]+?=\s*([^;]+?)\s*;", re.S)
CUT_NAME = re.compile(r"(VERSION|EPOCH|SCHEMA)$")
INTEGER = re.compile(r"^(\d[\d_]*)(?:[ui](?:8|16|32|64|128|size))?$")
VERSIONED_STRING = re.compile(r'^"([^"\\]*[/.\-]v\d+)"$')
HEADER = re.compile(r"^\s*(?:#|<!--)\s*ryeos:signed:(.*?)(?:-->)?\s*$")
KINDS = re.compile(r"^bundles/([^/]+)/\.ryeos/node/engine/kinds/([^/]+)/")
PROFILES = re.compile(r"^bundles/\.ryeos/node/init/profiles/(.+)$")
SECTIONS = re.compile(r"(?:^|/)node_policy/sections/(.+)$")
BUNDLE = re.compile(r"^bundles/([^/]+)/")
PENDING = "release-notes/pending.md"
CUTS_SECTION = "Cuts"
CLEAN_CUT = "clean-cut"
DETECTORS = ("D2", "D3", "D3b", "D4", "D4b", "D5", "D6", "D7", "fresh-install-only")
DETECTOR_HELP = (", ".join(DETECTORS) + ", or `none: <reason>` (a non-empty reason); "
                 "several may be joined with \", \" except `none:`")
NOTES_DIR = "release-notes"


def git(*args: str) -> str:
    result = subprocess.run(["git", *args], capture_output=True)
    if result.returncode != 0:
        raise SystemExit(f"error: git {' '.join(args)}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode(errors="replace")


def show(ref: str, path: str) -> str | None:
    result = subprocess.run(["git", "show", f"{ref}:{path}"], capture_output=True)
    return result.stdout.decode(errors="replace") if result.returncode == 0 else None


# -------------------------------------------------------------------- the range

def order(groups: tuple) -> tuple:
    major, minor, patch, rc = groups
    return (int(major), int(minor), int(patch), int(rc) if rc is not None else float("inf"))


def start_tag(to: str, version: str | None) -> str:
    target = None
    if version is not None:
        match = VERSION_ARG.match(version)
        if not match:
            raise SystemExit(f"error: {version} is not X.Y.Z or X.Y.Z-rc.N")
        target = order(match.groups())
    best = None
    for tag in git("tag", "--merged", to, "--list", "v*").split():
        match = RELEASE_TAG.match(tag)
        if not match:
            continue
        key = order(match.groups())
        if target is not None:
            if key >= target:
                continue
            if target[3] == float("inf") and key[3] != float("inf"):
                continue  # a stable release starts at the previous stable tag
        if best is None or key > best[0]:
            best = (key, tag)
    if best is None:
        raise SystemExit(f"error: no earlier release tag is reachable from {to}")
    return best[1]


# ----------------------------------------------------------------- cut readers

def strip_test_code(text: str) -> str:
    """Remove `#[cfg(test)] mod name { ... }` blocks."""
    out, i = [], 0
    pattern = re.compile(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")
    while True:
        match = pattern.search(text, i)
        if not match:
            out.append(text[i:])
            return "".join(out)
        out.append(text[i:match.start()])
        depth, j = 1, match.end()
        while j < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[j], 0)
            j += 1
        i = j


def is_test_source(path: str) -> bool:
    parts = path.split("/")
    name = parts[-1]
    return (any(p in ("tests", "benches", "examples") for p in parts[:-1])
            or name == "tests.rs" or name.endswith("_tests.rs") or name.endswith("_test.rs"))


def cut_constants(text: str | None) -> dict[str, str]:
    found: dict[str, str] = {}
    if text is None:
        return found
    seen: dict[str, int] = {}
    for match in CONST.finditer(strip_test_code(text)):
        name, value = match.group(1), " ".join(match.group(2).split())
        if not CUT_NAME.search(name):
            continue
        integer = INTEGER.match(value)
        string = VERSIONED_STRING.match(value)
        if not integer and not string:
            continue
        seen[name] = seen.get(name, 0) + 1
        key = name if seen[name] == 1 else f"{name}#{seen[name]}"
        found[key] = integer.group(1).replace("_", "") if integer else string.group(1)
    return found


def signed_hash(text: str | None) -> str | None:
    if text is None:
        return None
    lines = text.split("\n")
    for idx in ((1, 0) if lines and lines[0].startswith("#!") else (0,)):
        if idx < len(lines):
            match = HEADER.match(lines[idx].rstrip("\r"))
            if match:
                fields = match.group(1).rsplit(":", 3)
                if len(fields) == 4:
                    return fields[1].strip()
    return None


CHANGES: dict[str, str] = {}  # version cut id -> its old->new values over the range, for the report


def cuts(start: str, to: str) -> dict[str, list[str]]:
    """Cut id -> the changed paths behind it. A version cut's id names the constant
    only; its values over the range go to CHANGES, so an entry written for one
    bump still matches when the range starts elsewhere or holds several bumps."""
    found: dict[str, list[str]] = {}
    raw = git("diff", "--name-status", "-z", "--no-renames", start, to).split("\0")
    changes = [(raw[i], raw[i + 1]) for i in range(0, len(raw) - 1, 2)]
    for status, path in changes:
        old = None if status == "A" else show(start, path)
        new = None if status == "D" else show(to, path)
        if path.startswith("crates/") and path.endswith(".rs") and not is_test_source(path):
            before, after = cut_constants(old), cut_constants(new)
            for name in sorted(set(before) | set(after)):
                if before.get(name) == after.get(name):
                    continue
                if name not in before:
                    change = f"added {after[name]}"
                elif name not in after:
                    change = f"removed {before[name]}"
                else:
                    change = f"{before[name]}->{after[name]}"
                cut = f"version {path}::{name}"
                CHANGES[cut] = change
                found.setdefault(cut, []).append(path)
        for pattern, label in ((KINDS, "kind-schema"), (PROFILES, "node-policy profile"),
                               (SECTIONS, "node-policy section")):
            match = pattern.search(path)
            if match:
                subject = "/".join(match.groups()) if pattern is KINDS else match.group(1)
                found.setdefault(f"{label} {subject}", []).append(path)
        bundle = BUNDLE.match(path)
        if bundle and signed_hash(old) != signed_hash(new):
            found.setdefault(f"bundle-resign {bundle.group(1)}", []).append(path)
    return found


def crosses_minor(start: str, version: str | None) -> bool:
    """A stable version whose major or minor differs from the start tag's."""
    if version is None:
        return False
    target, begin = VERSION_ARG.match(version), RELEASE_TAG.match(start)
    if target.group(4) is not None:
        return False
    return target.group(1, 2) != begin.group(1, 2)


# ---------------------------------------------------------------------- notes

def notes_files(to: str, version: str | None) -> dict[str, str]:
    files = {PENDING: show(to, PENDING)}
    if version:
        files[f"{NOTES_DIR}/v{version}.md"] = show(to, f"{NOTES_DIR}/v{version}.md")
        if "-rc." not in version:
            listing = subprocess.run(["git", "ls-tree", "--name-only", f"{to}:{NOTES_DIR}"], capture_output=True)
            for name in listing.stdout.decode().split():
                if re.fullmatch(re.escape(f"v{version}-rc.") + r"\d+\.md", name):
                    files[f"{NOTES_DIR}/{name}"] = show(to, f"{NOTES_DIR}/{name}")
    return {path: text for path, text in files.items() if text is not None}


def detector_problem(value: str | None) -> str | None:
    """Why a `Detector:` value is not acceptable, or None when it is."""
    if value is None:
        return "no `Detector:` line"
    value = value.strip()
    if not value:
        return "the `Detector:` line is empty"
    if value.lower().startswith("none:"):
        return None if value[5:].strip() else "`Detector: none:` needs a reason"
    for token in (t.strip() for t in value.split(",")):
        if token not in DETECTORS:
            return f"unknown detector `{token}`" if token else "empty detector token"
    return None


def entries(files: dict[str, str]) -> tuple[dict[str, bool], dict[str, str | None]]:
    """Entry id -> whether it carries operator steps, and entry id -> the problem
    with its `Detector:` line (None when it has a valid one). An id written in
    several notes files is valid when any of its entries is."""
    found: dict[str, bool] = {}
    problems: dict[str, str | None] = {}
    for text in files.values():
        current, steps, awaiting, in_cuts, detector = None, False, False, False, None
        for line in text.splitlines() + ["### "]:
            heading = re.match(r"^(#{1,3})\s+(.*?)\s*$", line)
            if heading:
                if current is not None:
                    found[current] = found.get(current, False) or steps
                    problem = detector_problem(detector)
                    problems[current] = None if problems.get(current, "x") is None else problem
                if heading.group(1) != "###":
                    in_cuts = heading.group(1) == "##" and heading.group(2) == CUTS_SECTION
                current = heading.group(2) if heading.group(1) == "###" and heading.group(2) and in_cuts else None
                steps = awaiting = False
                detector = None
                continue
            if current is None:
                continue
            labelled = re.match(r"^Detector:\s*(.*)$", line)
            if labelled and detector is None:
                detector = labelled.group(1)
                continue
            label = re.match(r"^Operator steps:\s*(.*)$", line)
            if label:
                awaiting = True
                steps = steps or bool(label.group(1).strip())
            elif awaiting and re.match(r"^\s*(?:-|\d+\.)\s+\S", line):
                steps = True
    return found, problems


def detail(cut: str) -> str:
    return f" ({CHANGES[cut]})" if cut in CHANGES else ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=("report", "check"))
    parser.add_argument("--to", required=True)
    parser.add_argument("--version")
    args = parser.parse_args()
    if args.command == "check" and not args.version:
        parser.error("check needs --version")
    to = git("rev-parse", "--verify", f"{args.to}^{{commit}}").strip()
    start = start_tag(to, args.version)
    found = cuts(start, to)
    files = notes_files(to, args.version)
    have, detector_problems = entries(files)
    print(f"cuts from {start} to {to[:12]} (notes read: {', '.join(files) or 'none'}):")
    clean_cut, refusals = False, []
    if CLEAN_CUT in have:
        allowed = crosses_minor(start, args.version)
        if not allowed:
            print(f"  {CLEAN_CUT}: not applicable to this range ({start} to {args.version or 'this commit'}); it "
                  "applies only at a stable minor or major release, so every cut below needs its own entry")
        elif not have[CLEAN_CUT]:
            refusals.append(f"the `### {CLEAN_CUT}` entry has no operator steps")
        elif detector_problems.get(CLEAN_CUT):
            refusals.append(f"the `### {CLEAN_CUT}` entry: {detector_problems[CLEAN_CUT]}; "
                            f"allowed: {DETECTOR_HELP}")
        else:
            clean_cut = True
            print(f"  {CLEAN_CUT}: entry covers every cut below (stable {args.version} after {start}, every node reinstalls)")
    missing, undetected = [], []
    for cut in sorted(found):
        if clean_cut and not have.get(cut):
            print(f"  {cut}: covered by {CLEAN_CUT}{detail(cut)}")
            continue
        state = "entry" if have.get(cut) else ("entry has no operator steps" if cut in have else "NO ENTRY")
        print(f"  {cut}: {state}{detail(cut)}")
        if not have.get(cut):
            missing.append(cut)
        elif detector_problems.get(cut):
            print(f"    {detector_problems[cut]}")
            undetected.append(cut)
    if not found:
        print("  none")
    for stale in sorted(set(have) - set(found) - {CLEAN_CUT}):
        print(f"  stale entry (no such cut in this range): {stale}")
    if missing:
        refusals.append(f"{len(missing)} cut(s) since {start} lack a release-notes entry with operator steps; "
                        f"add a `### <id>` entry with `Operator steps:` under `## {CUTS_SECTION}` in {PENDING}")
    for cut in undetected:
        refusals.append(f"the entry for `{cut}`: {detector_problems[cut]}; the `Detector:` line names how "
                        f"`ryeos node upgrade` detects this cut; allowed: {DETECTOR_HELP}")
    for refusal in refusals:
        print(f"{'REFUSE' if args.command == 'check' else 'would refuse'}: {refusal}")
    if refusals and args.command == "check":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
