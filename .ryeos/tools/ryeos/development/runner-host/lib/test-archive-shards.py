#!/usr/bin/env python3
# ryeos:signed:2026-12-21T09:52:12Z:62f4a81922a8e1d7c0e176fb2ceb6df28476524f93c59a7b1f2b2c9c85ffbd08:ed25519.VpCw1NkzcSmE4zXHNN1eKCZQuw2f/qQemFTbp31xgxxdXtnQy5kftNEAOb95nsVvSqo2CHiskFwrW3OHIi+uBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
            With --select (the classifier's test_packages JSON) the plan covers
            only the binaries that selection runs: consumer groups keep their
            selected members (a group with none is dropped), every shard names
            its binaries (there is no shard that takes the rest, so an
            unselected binary is in no shard), and a shard the selection leaves
            empty gets an empty filterset file, which its job skips.
  seconds   reads nextest run output and prints per-binary test seconds in the
            form of workspace-test-binary-seconds.yaml
  verify    reads the binaries an archive actually holds (its
            binaries-metadata.json, streamed out of the archive without
            extracting the binaries) and refuses unless it holds every binary
            its plan names; a named shard (1..N-1) must hold exactly those, the
            last shard may hold more (binaries the plan never saw)
  union     refuses unless the shard archives together hold exactly the
            binaries of the whole-workspace listing

A binary's weight is its measured test seconds (the mean of the measured
binaries when it has none) plus a download share proportional to its size.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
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


def selected_ids(ids: list[str], entries: list[dict]) -> set[str]:
    """The binary ids the classifier's test_packages entries run, with the classifier's meaning.

    A package with no narrowing argument runs every one of its binaries; `--test t` is `pkg::t`, `--lib` is `pkg`,
    `--bins` is every `pkg::bin/*`; `--no-tests=pass` narrows nothing; any other argument leaves the whole package."""
    chosen: set[str] = set()
    for entry in entries:
        package, args = entry["package"], list(entry.get("args") or [])
        whole = {b for b in ids if b == package or b.startswith(f"{package}::")}
        if not args:
            chosen |= whole
            continue
        narrowed: set[str] = set()
        i, widened = 0, False
        while i < len(args):
            arg = args[i]
            if arg == "--test" and i + 1 < len(args):
                narrowed.add(f"{package}::{args[i + 1]}")
                i += 2
                continue
            if arg == "--lib":
                narrowed.add(package)
            elif arg == "--bins":
                narrowed |= {b for b in ids if b.startswith(f"{package}::bin/")}
            elif arg != "--no-tests=pass":
                widened = True
                break
            i += 1
        chosen |= whole if widened else narrowed & set(ids)
    return chosen


def binary_filterset(ids: list[str]) -> str:
    for binary_id in ids:
        if not re.fullmatch(r"[A-Za-z0-9_:./-]+", binary_id):
            raise Fault(f"binary id {binary_id!r} has a character a filterset cannot carry")
    return " | ".join(f"binary_id(={b})" for b in sorted(ids))


def plan(
    binaries: dict[str, float],
    group_members: dict[str, set[str]],
    shards: int,
    allow_empty: bool = False,
) -> tuple[list[list[str]], dict[str, int]]:
    """Assign weighted binaries to shards; returns (shard binary lists, group -> 1-based shard)."""
    if shards < (1 if allow_empty else 2):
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


def write_plan(
    out_dir: Path,
    assigned: list[list[str]],
    where: dict[str, int],
    all_ids: list[str],
    selected: bool = False,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    if selected:
        # A selection names every binary it runs on exactly one shard; nothing is left for a last shard to take.
        every = [b for group in assigned for b in group]
        if len(every) != len(set(every)):
            raise Fault("a binary is named by two shards")
        if sorted(every) != sorted(all_ids):
            raise Fault("the shards do not name exactly the selected binaries")
        for k, group in enumerate(assigned, start=1):
            (out_dir / f"shard-{k}.filterset").write_text(binary_filterset(group) + "\n" if group else "")
            (out_dir / f"shard-{k}.binaries").write_text("".join(f"{b}\n" for b in group))
        (out_dir / "groups.json").write_text(json.dumps(where, sort_keys=True) + "\n")
        return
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


def archive_listing(archive: Path) -> dict:
    """The binaries-only listing an archive carries, read with tar and zstd."""
    proc = subprocess.run(
        ["tar", "--zstd", "-xOf", str(archive), "--wildcards", "--no-anchored", "binaries-metadata.json"],
        capture_output=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise Fault(f"{archive}: no binaries-metadata.json could be read ({proc.stderr.decode(errors='replace').strip()[:200]})")
    try:
        return json.loads(proc.stdout)
    except ValueError as error:
        raise Fault(f"{archive}: binaries-metadata.json is not JSON: {error}") from error


def archive_ids(listing: dict) -> set[str]:
    """The binary ids an archive's listing names; an archive may hold none."""
    binaries = listing.get("rust-binaries")
    if not isinstance(binaries, dict):
        raise Fault("the archive's binaries listing has no rust-binaries map")
    return set(binaries)


def verify_ids(planned: list[str], present: set[str], rest: bool) -> list[str]:
    """Faults of one shard archive against its plan."""
    faults = [f"planned binary {b} is missing from the archive" for b in planned if b not in present]
    if not rest:
        faults += [f"binary {b} is in the archive but not in this shard's plan" for b in sorted(present - set(planned))]
    return faults


def union_faults(all_ids: set[str], per_archive: dict[str, set[str]]) -> list[str]:
    held = set().union(*per_archive.values()) if per_archive else set()
    faults = [f"binary {b} is in no shard archive" for b in sorted(all_ids - held)]
    faults += [f"binary {b} is in a shard archive but not in the workspace listing" for b in sorted(held - all_ids)]
    seen: dict[str, str] = {}
    for name, ids in sorted(per_archive.items()):
        for b in sorted(ids):
            if b in seen:
                faults.append(f"binary {b} is in two shard archives ({seen[b]}, {name})")
            seen[b] = name
    return faults


def selection(ids: set[str], file: str) -> set[str]:
    entries = json.loads(Path(file).read_text())
    if not isinstance(entries, list) or not all(isinstance(e, dict) and isinstance(e.get("package"), str) for e in entries):
        raise Fault(f"{file} is not a list of test_packages entries")
    chosen = selected_ids(sorted(ids), entries)
    if not chosen:
        raise Fault(f"{file} selects no test binary of the listing")
    return chosen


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
    p.add_argument("--select", help="the classifier's test_packages JSON: plan only the binaries it runs")
    p.add_argument("--out-dir", required=True)
    s = sub.add_parser("seconds")
    s.add_argument("logs", nargs="+")
    v = sub.add_parser("verify")
    v.add_argument("--archive", required=True)
    v.add_argument("--planned", required=True, help="the shard's planned binaries, one id per line")
    v.add_argument("--rest", action="store_true", help="the last shard: more than the plan is allowed")
    u = sub.add_parser("union")
    u.add_argument("--binaries", required=True, help="binaries-only nextest list JSON of the whole workspace")
    u.add_argument("--select", help="the classifier's test_packages JSON: the archives must hold exactly its binaries")
    u.add_argument("archives", nargs="+")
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
        if args.command == "verify":
            planned = [l.strip() for l in Path(args.planned).read_text().splitlines() if l.strip()]
            present = archive_ids(archive_listing(Path(args.archive)))
            faults = verify_ids(planned, present, args.rest)
            if faults:
                raise Fault(f"{args.archive}: " + "; ".join(faults))
            print(f"verified {args.archive}: holds all {len(planned)} planned binaries"
                  + (f" ({len(present - set(planned))} more on the last shard)" if args.rest else ", and no other"))
            return 0
        if args.command == "union":
            all_ids = set(test_binaries(json.loads(Path(args.binaries).read_text())))
            if args.select:
                all_ids = selection(all_ids, args.select)
            per = {a: archive_ids(archive_listing(Path(a))) for a in args.archives}
            faults = union_faults(all_ids, per)
            if faults:
                raise Fault("; ".join(faults))
            print(f"verified: the {len(per)} shard archives hold exactly the {len(all_ids)} workspace test binaries")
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
        if args.select:
            chosen = selection(set(paths), args.select)
            paths = {b: p for b, p in paths.items() if b in chosen}
            listings = {n: m & chosen for n, m in listings.items()}
            listings = {n: m for n, m in listings.items() if m}
        weight = weights(paths, load_seconds())
        assigned, where = plan(weight, listings, args.shards, allow_empty=bool(args.select))
        write_plan(Path(args.out_dir), assigned, where, sorted(paths), selected=bool(args.select))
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
