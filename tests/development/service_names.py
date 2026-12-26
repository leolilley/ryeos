#!/usr/bin/env python3
"""A test that names a service by string names one that exists (X-165).

Every `"service:<name>` string literal in Rust test code that runs against the shipped bundles
(`tests/` and `crates/bin/daemon/tests/`) must name a service item under `bundles/*/.ryeos/services/`,
or carry a `service-name-not-an-item: <reason>` comment (the reason must be there) on its line or the line above, for a test that
plants or refuses a name on purpose. A stale name compiles (it is a string) and fails only when the test
runs, which for an ignored test is never. Prints each finding as `file:line: service:<name>` and exits 1.
Unit-test fixtures under `crates/*/src` name items they build in a temp tree and are not scanned.
"""
import re, subprocess, sys
from pathlib import Path

TOP = Path(__file__).resolve().parents[2]
SCOPES = ("tests", "crates/bin/daemon/tests")
LITERAL = re.compile(r'"service:([a-z0-9_/\-]+)')
MARKER = re.compile(r"service-name-not-an-item:\s*\S")


def tracked(pattern_roots):
    out = subprocess.run(["git", "-C", str(TOP), "ls-files", "--", *pattern_roots], capture_output=True, text=True, check=True).stdout.split()
    return sorted(out)


def service_items():
    """The ids of the shipped service items: the path under a `services/` directory, without `.yaml`."""
    ids = set()
    for f in tracked(["bundles"]):
        if not f.endswith(".yaml") or "/knowledge/" in f or "/.ryeos/services/" not in f:
            continue
        ids.add(f.split("/.ryeos/services/", 1)[1][: -len(".yaml")])
    return ids


def findings(files=None, items=None):
    items = service_items() if items is None else items
    files = tracked([f"{s}/*.rs" for s in SCOPES] + [f"{s}/**/*.rs" for s in SCOPES]) if files is None else files
    out = []
    for f in sorted(set(files)):
        lines = (TOP / f).read_text(errors="replace").splitlines()
        for number, line in enumerate(lines, 1):
            for m in LITERAL.finditer(line):
                if m.group(1) in items:
                    continue
                above = lines[number - 2] if number > 1 else ""
                if MARKER.search(line) or MARKER.search(above):
                    continue
                out.append(f"{f}:{number}: service:{m.group(1)}")
    return out


if __name__ == "__main__":
    found = findings()
    for line in found:
        print(line)
    if found:
        print(f"{len(found)} service name(s) in test code name no shipped service item", file=sys.stderr)
        sys.exit(1)
    print("every service name in the scanned test code names a shipped service item")
