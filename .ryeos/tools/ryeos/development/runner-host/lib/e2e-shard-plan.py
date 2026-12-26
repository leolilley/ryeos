#!/usr/bin/env python3
# ryeos:signed:2026-12-26T09:26:06Z:1c1b87cd902cb195d3a61921a974296fd2077ca906e1bfe19aee67e2cec381c7:ed25519.IyiynPFjYLYPjeI7F0iLR9YhwOuhqIEcLF1fzaiuP+WsrM8LssLPsm5tzZdMJbWJsD41678p6Y7WtonKaJHRDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""Place the daemon e2e tests of one gate run on its shards by measured seconds.

The e2e shard jobs used to take `--partition hash:k/n`, which spreads tests by
name and not by cost, so one shard ran far longer than another. Every shard now
reads the same nextest listing of the selected tests, places each unit of it on
a shard the same way, and runs only its own units.

A unit is a test binary's module: the first path segment of a test name (a test
with no `::` is a unit of its own). Units go heaviest first onto the
least-loaded shard, ties to the lower shard, like the workspace shards
(test-archive-shards.py). A unit's weight is its measured seconds in
daemon-e2e-test-seconds.yaml; a unit the table does not hold is weighed at the
median of the table's values, so it is placed and is listed on stderr, never
dropped.

  shard    reads the `cargo nextest list --message-format json` output of the
           selected tests; prints the filterset of one shard (--shard k of
           --shards n). Before it prints, it plans every shard and refuses
           unless each selected test is on exactly one of them.
  seconds  reads nextest run output and prints the table in the form of
           daemon-e2e-test-seconds.yaml (a unit's seconds summed over its
           tests; several logs add up).
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
SECONDS_FILE = HERE / "daemon-e2e-test-seconds.yaml"
RESULT_LINE = re.compile(
    r"\b(PASS|FAIL|TIMEOUT|SIGSEGV|SIGABRT|SIGKILL|LEAK(?:-FAIL)?)\s+\[\s*([0-9.]+)s\]\s+(?:\(\s*\d+/\d+\)\s+)?(\S+)\s+(\S+)"
)
SAFE = re.compile(r"[A-Za-z0-9_:./-]+")


class Fault(Exception):
    pass


def unit_of(binary_id: str, test: str) -> str:
    """The unit a test belongs to, as a table key: `<binary id> <module>`."""
    return f"{binary_id} {test.split('::', 1)[0]}"


def selected_tests(listing: dict) -> dict[str, list[str]]:
    """Unit -> the selected tests in it, from a nextest JSON listing."""
    suites = listing.get("rust-suites")
    if not isinstance(suites, dict):
        raise Fault("the listing has no rust-suites")
    units: dict[str, list[str]] = {}
    for binary_id, suite in suites.items():
        for name, case in (suite.get("testcases") or {}).items():
            if (case.get("filter-match") or {}).get("status") == "matches":
                units.setdefault(unit_of(binary_id, name), []).append(name)
    if not units:
        raise Fault("the listing selects no test")
    return units


def load_seconds(path: Path = SECONDS_FILE) -> dict[str, float]:
    data = yaml.safe_load(path.read_text()) or {}
    return {str(k): float(v) for k, v in (data.get("seconds") or {}).items()}


def weights(units: list[str], seconds: dict[str, float]) -> tuple[dict[str, float], list[str]]:
    """Each unit's weight, and the units the table lacks (weighed at the table's median)."""
    if not seconds:
        raise Fault("the seconds table is empty")
    median = statistics.median(seconds.values())
    missing = sorted(u for u in units if u not in seconds)
    return {u: seconds.get(u, median) for u in units}, missing


def plan(weight: dict[str, float], shards: int) -> list[list[str]]:
    if shards < 1:
        raise Fault("at least one shard is needed")
    loads = [0.0] * shards
    placed: list[list[str]] = [[] for _ in range(shards)]
    for unit in sorted(weight, key=lambda u: (-weight[u], u)):
        index = min(range(shards), key=lambda i: (loads[i], i))
        placed[index].append(unit)
        loads[index] += weight[unit]
    return [sorted(p) for p in placed]


def filterset(units: dict[str, list[str]], placed: list[str]) -> str:
    """A nextest filterset selecting exactly the tests of the placed units."""
    by_binary: dict[str, list[str]] = {}
    for unit in placed:
        binary_id, module = unit.rsplit(" ", 1)
        by_binary.setdefault(binary_id, []).append(module)
    parts = []
    for binary_id in sorted(by_binary):
        names = [binary_id] + by_binary[binary_id]
        for text in names:
            if not SAFE.fullmatch(text):
                raise Fault(f"{text!r} has a character a filterset cannot carry")
        modules, bare = [], []
        for module in sorted(by_binary[binary_id]):
            tests = units[f"{binary_id} {module}"]
            if any("::" in t for t in tests):
                modules.append(re.escape(module))
            else:
                bare.extend(tests)
        tests_expr = []
        if modules:
            tests_expr.append("test(/^(" + "|".join(modules) + ")::/)")
        tests_expr.extend(f"test(={t})" for t in sorted(bare))
        parts.append(f"(binary_id(={binary_id}) & ({' | '.join(tests_expr)}))")
    return " | ".join(parts) if parts else "none()"


def plan_all(listing: dict, seconds: dict[str, float], shards: int):
    """Every shard's placement, refusing unless each selected test is on exactly one."""
    units = selected_tests(listing)
    weight, missing = weights(sorted(units), seconds)
    placed = plan(weight, shards)
    every = [u for shard in placed for u in shard]
    if sorted(every) != sorted(units) or len(every) != len(set(every)):
        raise Fault("the shards do not hold each selected unit exactly once")
    return units, placed, weight, missing


def command_shard(args) -> int:
    listing = json.loads(Path(args.list).read_text())
    seconds = load_seconds(Path(args.seconds)) if args.seconds else load_seconds()
    if not 1 <= args.shard <= args.shards:
        raise Fault(f"shard {args.shard} is outside 1..{args.shards}")
    units, placed, weight, missing = plan_all(listing, seconds, args.shards)
    total = sum(len(t) for t in units.values())
    mine = sum(len(units[u]) for u in placed[args.shard - 1])
    loads = [sum(weight[u] for u in shard) for shard in placed]
    print(
        f"e2e shard {args.shard}/{args.shards}: {mine} of {total} selected tests in {len(placed[args.shard - 1])} units; "
        f"planned seconds per shard {', '.join(f'{x:.0f}' for x in loads)}",
        file=sys.stderr,
    )
    if missing:
        print(f"units not in the seconds table, weighed at its median: {', '.join(missing)}", file=sys.stderr)
    print(filterset(units, placed[args.shard - 1]))
    return 0


def command_seconds(args) -> int:
    totals: dict[str, float] = {}
    for log in args.logs:
        for line in Path(log).read_text(errors="replace").splitlines():
            found = RESULT_LINE.search(line)
            if found:
                key = unit_of(found.group(3), found.group(4))
                totals[key] = totals.get(key, 0.0) + float(found.group(2))
    if not totals:
        raise Fault("the logs hold no nextest result line")
    print("# Measured test seconds per daemon e2e unit (a binary's module), summed over its tests.")
    print("# The e2e shard jobs place the selected tests on their shards by these; refresh this file")
    print("# with `e2e-shard-plan.py seconds <shard logs>` from a full gate run.")
    print("seconds:")
    for key in sorted(totals):
        print(f"  {key}: {totals[key]:.1f}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    shard = sub.add_parser("shard")
    shard.add_argument("--list", required=True)
    shard.add_argument("--seconds")
    shard.add_argument("--shard", type=int, required=True)
    shard.add_argument("--shards", type=int, required=True)
    shard.set_defaults(run=command_shard)
    seconds = sub.add_parser("seconds")
    seconds.add_argument("logs", nargs="+")
    seconds.set_defaults(run=command_seconds)
    args = parser.parse_args()
    try:
        return args.run(args)
    except Fault as fault:
        print(f"e2e-shard-plan: {fault}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
