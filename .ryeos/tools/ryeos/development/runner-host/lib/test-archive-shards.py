#!/usr/bin/env python3
# ryeos:signed:2026-12-01T00:10:43Z:bc459b00e7f90f601391aaddb829afa6ccfff7f12a1e0bd288e58f51889e62d8:L2X5uE0q5bsQacjW7i0hVi0KBINpheWnfkm+YSsCxJ5e/97ORwPLBYDh091Nbe5uiDU2/yE/LXLe2qxnC3BEDA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Split the workspace test archive into one archive per test shard.

Every workspace test shard used to download the whole nextest archive (about
18 GiB) and run a hash partition of its tests, so all eight shards needed every
binary. Shards are now cut by test binary: each shard's archive holds only its
own binaries, and the shard runs every test in it.

  groups    prints the consumer group names in workspace-archive-groups.yaml
  group     prints one group's filterset and run-ignored mode, tab-separated
  plan      reads `cargo nextest list --list-type binaries-only` JSON and, per
            consumer group, the `cargo nextest list -E <filterset>` JSON; writes
            shard-<k>.filterset and shard-<k>.binaries for k in 1..N and
            groups.json (group name -> shard index). A consumer group's
            binaries stay on one shard, so a job that runs that group downloads
            one shard's archive. Groups go first, then the rest of the
            binaries, heaviest first onto the least-loaded shard. Shards 1..N-1
            name their binaries; shard N is every binary the others do not
            name, so a binary the plan never saw still runs.
  seconds   reads nextest run output and prints per-binary test seconds in the
            form of workspace-test-binary-seconds.yaml

A binary's weight is its measured test seconds (the mean of the measured
binaries when it has none) plus a download share proportional to its size.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
SECONDS_FILE = HERE / "workspace-test-binary-seconds.yaml"
GROUPS_FILE = HERE / "workspace-archive-groups.yaml"
# Test-seconds charged per MiB of binary: a shard runs its tests on about four
# threads and fetches a test binary at roughly 1/5 of its size compressed, so
# a 480 MiB binary costs about as much shard time as 12 test-seconds.
SECONDS_PER_MIB = 0.025
RUN_IGNORED = ("default", "only", "all")
RESULT_LINE = re.compile(
    r"\b(PASS|FAIL|TIMEOUT|SIGSEGV|SIGABRT|SIGKILL|LEAK(?:-FAIL)?)\s+\[\s*([0-9.]+)s\]\s+(?:\(\s*\d+/\d+\)\s+)?(\S+)\s+\S+"
)


class Fault(Exception):
    pass


def load_groups(path: Path = GROUPS_FILE) -> dict[str, dict[str, str]]:
    data = yaml.safe_load(path.read_text()) or {}
    groups = data.get("groups")
    if not isinstance(groups, dict) or not groups:
        raise Fault(f"{path.name} names no groups")
    for name, spec in groups.items():
        if not re.fullmatch(r"[a-z][a-z0-9-]*", name):
            raise Fault(f"group name {name!r} is not lower-case letters, digits and dashes")
        if not isinstance(spec, dict) or not isinstance(spec.get("filterset"), str) or not spec["filterset"].strip():
            raise Fault(f"group {name} has no filterset")
        if spec.get("run_ignored", "default") not in RUN_IGNORED:
            raise Fault(f"group {name}: run_ignored must be one of {RUN_IGNORED}")
    return groups


def load_seconds(path: Path = SECONDS_FILE) -> dict[str, float]:
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text()) or {}
    return {str(k): float(v) for k, v in (data.get("seconds") or {}).items()}


def test_binaries(listing: dict) -> dict[str, Path | None]:
    """Binary id -> binary path for every test binary in a binaries-only listing."""
    binaries = listing.get("rust-binaries")
    if not isinstance(binaries, dict) or not binaries:
        raise Fault("the binaries listing has no rust-binaries")
    out: dict[str, Path | None] = {}
    for binary_id, info in binaries.items():
        if info.get("binary-id", binary_id) != binary_id:
            raise Fault(f"binary {binary_id} lists itself as {info.get('binary-id')!r}")
        path = info.get("binary-path")
        out[binary_id] = Path(path) if path else None
    return out


def matching_binaries(listing: dict) -> set[str]:
    """Binaries with at least one test a group's filterset selects."""
    suites = listing.get("rust-suites")
    if not isinstance(suites, dict):
        raise Fault("a group listing has no rust-suites")
    found = set()
    for binary_id, suite in suites.items():
        for case in (suite.get("testcases") or {}).values():
            if (case.get("filter-match") or {}).get("status") == "matches":
                found.add(binary_id)
                break
    return found


def binary_filterset(ids: list[str]) -> str:
    for binary_id in ids:
        if not re.fullmatch(r"[A-Za-z0-9_:./-]+", binary_id):
            raise Fault(f"binary id {binary_id!r} has a character a filterset cannot carry")
    return " | ".join(f"binary_id(={b})" for b in sorted(ids))


def plan(
    binaries: dict[str, float],
    group_members: dict[str, set[str]],
    shards: int,
) -> tuple[list[list[str]], dict[str, int]]:
    """Assign weighted binaries to shards; returns (shard binary lists, group -> 1-based shard)."""
    if shards < 2:
        raise Fault("at least two shards are needed")
    for name, members in group_members.items():
        unknown = sorted(members - set(binaries))
        if unknown:
            raise Fault(f"group {name} matched binaries the listing does not have: {unknown}")
        if not members:
            raise Fault(f"group {name} matched no binary: its job would run nothing")
    # Groups that share a binary must land on the same shard: merge them.
    units: list[tuple[set[str], set[str]]] = []  # (group names, binaries)
    for name in sorted(group_members):
        names, members = {name}, set(group_members[name])
        for unit in [u for u in units if u[1] & members]:
            units.remove(unit)
            names |= unit[0]
            members |= unit[1]
        units.append((names, members))
    grouped = set().union(*(u[1] for u in units)) if units else set()
    for binary in sorted(set(binaries) - grouped):
        units.append((set(), {binary}))
    weight = lambda unit: sum(binaries[b] for b in unit[1])  # noqa: E731
    loads = [0.0] * shards
    assigned: list[list[str]] = [[] for _ in range(shards)]
    where: dict[str, int] = {}
    # Grouped units first (so their shards are known), then the rest; each
    # heaviest first onto the least-loaded shard, ties to the lower index.
    ordered = sorted(units, key=lambda u: (not u[0], -weight(u), sorted(u[1])[0]))
    for unit in ordered:
        index = min(range(shards), key=lambda i: (loads[i], i))
        assigned[index].extend(sorted(unit[1]))
        loads[index] += weight(unit)
        for name in unit[0]:
            where[name] = index + 1
    return [sorted(a) for a in assigned], where


def weights(paths: dict[str, Path | None], seconds: dict[str, float]) -> dict[str, float]:
    known = [seconds[b] for b in paths if b in seconds]
    mean = sum(known) / len(known) if known else 1.0
    out = {}
    for binary, path in paths.items():
        size_mib = path.stat().st_size / 2**20 if path is not None and path.is_file() else 0.0
        out[binary] = seconds.get(binary, mean) + SECONDS_PER_MIB * size_mib
    return out


def write_plan(out_dir: Path, assigned: list[list[str]], where: dict[str, int], all_ids: list[str]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    named = [b for group in assigned[:-1] for b in group]
    if len(named) != len(set(named)):
        raise Fault("a binary is named by two shards")
    rest = sorted(set(all_ids) - set(named))
    if rest != assigned[-1]:
        raise Fault("the last shard's binaries are not exactly those the other shards leave")
    count = len(assigned)
    for k, group in enumerate(assigned, start=1):
        if k < count:
            if not group:
                raise Fault(f"shard {k} has no binary")
            expr = binary_filterset(group)
        else:
            expr = f"not ({binary_filterset(named)})"
        (out_dir / f"shard-{k}.filterset").write_text(expr + "\n")
        (out_dir / f"shard-{k}.binaries").write_text("".join(f"{b}\n" for b in group))
    (out_dir / "groups.json").write_text(json.dumps(where, sort_keys=True) + "\n")


def parse_seconds(texts: list[str]) -> dict[str, float]:
    table: dict[str, float] = {}
    for text in texts:
        for line in text.splitlines():
            match = RESULT_LINE.search(re.sub(r"\x1b\[[0-9;]*m", "", line))
            if match:
                table[match.group(3)] = table.get(match.group(3), 0.0) + float(match.group(2))
    return table


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("groups")
    g = sub.add_parser("group")
    g.add_argument("name")
    p = sub.add_parser("plan")
    p.add_argument("--binaries", required=True, help="binaries-only nextest list JSON")
    p.add_argument("--group-listing", action="append", default=[], metavar="NAME=FILE")
    p.add_argument("--shards", type=int, required=True)
    p.add_argument("--out-dir", required=True)
    s = sub.add_parser("seconds")
    s.add_argument("logs", nargs="+")
    args = parser.parse_args(argv)
    try:
        if args.command == "groups":
            print("\n".join(sorted(load_groups())))
            return 0
        if args.command == "group":
            groups = load_groups()
            if args.name not in groups:
                raise Fault(f"no group named {args.name!r}")
            spec = groups[args.name]
            print(f"{spec['filterset']}\t{spec.get('run_ignored', 'default')}")
            return 0
        if args.command == "seconds":
            table = parse_seconds([Path(p).read_text(errors="replace") for p in args.logs])
            if not table:
                raise Fault("no nextest result line in the given output")
            print(yaml.safe_dump({"seconds": {b: round(table[b], 1) for b in sorted(table)}}, sort_keys=True), end="")
            return 0
        groups = load_groups()
        paths = test_binaries(json.loads(Path(args.binaries).read_text()))
        listings = {}
        for item in args.group_listing:
            name, _, file = item.partition("=")
            if name not in groups:
                raise Fault(f"listing given for unknown group {name!r}")
            listings[name] = matching_binaries(json.loads(Path(file).read_text()))
        missing = sorted(set(groups) - set(listings))
        if missing:
            raise Fault(f"no listing for group(s) {missing}")
        weight = weights(paths, load_seconds())
        assigned, where = plan(weight, listings, args.shards)
        write_plan(Path(args.out_dir), assigned, where, sorted(paths))
        for k, group in enumerate(assigned, start=1):
            print(f"shard {k}: {len(group)} binaries, weight {sum(weight[b] for b in group):.0f}")
        for name in sorted(where):
            print(f"group {name}: shard {where[name]}")
        return 0
    except (Fault, OSError, ValueError) as fault:
        print(f"FAIL: {fault}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
