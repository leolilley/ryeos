#!/usr/bin/env python3
# ryeos:signed:2026-12-26T10:17:13Z:e13f5d7573f0a8cad6a97482ad21a2be0e3b8245b78b39ddf959f156e69a71c6:ed25519.DQYJXfIch1yCgTvGqRiAUyr+bh7S35ti20puqRFoZ01DN/coxEw3gjORoJ+zRHdgaWranVNGqZAYc/aRaCDGBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
"""The one placement rule the CI shard planners share.

Units go heaviest first onto the least-loaded shard, ties to the lower shard
(and to the lower name among equal weights). A unit the seconds table does not
hold is weighed at the median of the table's values, so it is placed and is
named, never dropped.

Also here: the cutting of one test binary's tests into parts of near-equal
measured seconds (`cut_parts`), used where a single binary is too heavy for
one shard.
"""
from __future__ import annotations

import re
import statistics

SAFE_TEST_NAME = re.compile(r"[A-Za-z0-9_:]+")


class Fault(Exception):
    pass


def weigh(units: list[str], seconds: dict[str, float]) -> tuple[dict[str, float], list[str]]:
    """Each unit's weight, and the units the table lacks (weighed at the table's median)."""
    if not seconds:
        raise Fault("the seconds table is empty")
    median = statistics.median(seconds.values())
    missing = sorted(u for u in units if u not in seconds)
    return {u: seconds.get(u, median) for u in units}, missing


def place(weight: dict[str, float], shards: int) -> list[list[str]]:
    """Place weighted units on `shards` shards; each shard's units sorted by name."""
    if shards < 1:
        raise Fault("at least one shard is needed")
    loads = [0.0] * shards
    placed: list[list[str]] = [[] for _ in range(shards)]
    for unit in sorted(weight, key=lambda u: (-weight[u], u)):
        index = min(range(shards), key=lambda i: (loads[i], i))
        placed[index].append(unit)
        loads[index] += weight[unit]
    return [sorted(p) for p in placed]


def _children(prefix: tuple[str, ...], tests: list[str]) -> dict[tuple[str, ...], list[str]]:
    """Group tests under `prefix` by their next path segment (a test with no further segment is its own)."""
    groups: dict[tuple[str, ...], list[str]] = {}
    for name in tests:
        parts = name.split("::")
        key = tuple(parts[: len(prefix) + 1]) if len(parts) > len(prefix) + 1 else tuple(parts)
        groups.setdefault(key, []).append(name)
    return groups


def cut_parts(
    tests: list[str], seconds: dict[str, float], parts: int
) -> tuple[list[list[tuple[str, str]]], list[str]]:
    """Cut one binary's tests into `parts` parts of near-equal measured seconds.

    Returns (parts, median-weighted tests). A part is a list of (kind, text):
    ("module", "a::b") selects every test whose name starts `a::b::`, and
    ("test", "a::b::t") selects that one test. Units are modules (the first
    path segment, then the next, and so on down to single tests) and a module
    heavier than the binary's total divided by `parts` is opened into its
    children, so the heavy ones are cut down to the smallest piece that fits.
    A test the table lacks is weighed at the median of the table's values for
    this binary's tests and is named. Every test is in exactly one part.
    """
    if parts < 1:
        raise Fault("at least one part is needed")
    if len(set(tests)) != len(tests):
        raise Fault("a test is listed twice")
    for name in tests:
        if not SAFE_TEST_NAME.fullmatch(name):
            raise Fault(f"test name {name!r} has a character a filterset cannot carry")
    known = [seconds[t] for t in tests if t in seconds]
    if not known:
        raise Fault("the seconds table holds no test of this binary")
    median = statistics.median(known)
    weight = {t: seconds.get(t, median) for t in tests}
    missing = sorted(t for t in tests if t not in seconds)
    target = sum(weight.values()) / parts

    units: dict[str, tuple[str, str, float]] = {}

    def add(prefix: tuple[str, ...], members: list[str]) -> None:
        total = sum(weight[t] for t in members)
        if len(members) == 1 and members[0].split("::") == list(prefix):
            units[f"t:{members[0]}"] = ("test", members[0], total)
        elif total > target and any(len(t.split("::")) > len(prefix) for t in members):
            for key, group in sorted(_children(prefix, members).items()):
                add(key, group)
        else:
            name = "::".join(prefix)
            if all(t == name for t in members):
                units[f"t:{name}"] = ("test", name, total)
            else:
                units[f"m:{name}"] = ("module", name, total)

    for key, group in sorted(_children((), tests).items()):
        add(key, group)
    placed = place({k: v[2] for k, v in units.items()}, parts)
    return [[units[k][:2] for k in shard] for shard in placed], missing


def part_filter(part: list[tuple[str, str]]) -> str:
    """A nextest test() filterset selecting exactly the part's tests; `none()` for an empty part."""
    modules = sorted(text for kind, text in part if kind == "module")
    tests = sorted(text for kind, text in part if kind == "test")
    expr = []
    if modules:
        expr.append("test(/^(" + "|".join(re.escape(m) for m in modules) + ")::/)")
    expr.extend(f"test(={t})" for t in tests)
    return " | ".join(expr) if expr else "none()"


def part_selects(part: list[tuple[str, str]], name: str) -> bool:
    """What `part_filter` selects, evaluated in Python: the plan's own coverage check."""
    return any(
        (kind == "module" and name.startswith(text + "::")) or (kind == "test" and name == text)
        for kind, text in part
    )
