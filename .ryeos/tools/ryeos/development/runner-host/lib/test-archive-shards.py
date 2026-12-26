#!/usr/bin/env python3
# ryeos:signed:2026-12-26T10:17:13Z:9ff8a522acf9654692815afc3ca7aeb3b1bb264a7f427fee1c30fc23aba26369:ed25519.Y01MWmGxQAl9ntK2Fslx6imTpBV5yH76mCDCMsOEZL9TCwRsMjiez5kxV64LNPaob3Qs4B9T2UYJpuyadrKDDA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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

A binary too heavy for one shard is run in parts. A binary named in workspace-test-seconds.yaml is planned in
`ceil(its seconds / (all binaries' seconds / shards))` parts (none when that is 1, or when a consumer group holds
it). The parts are cut from the listing of the very archive the shards run (`plan --split-listing`, a `cargo
nextest list` of the named binaries from the same build), so no test can exist at run time that the plan never
saw. The unit is a module (the first path segment, then the next, down to one test) and a module heavier than a
part's share is opened into its children; a test the table lacks is weighed at the median of the binary's known
tests and is named in the planner's output and the step summary. Before it writes anything the plan checks, from
the filters it will write, that every listed test of a split binary is selected by exactly one part. Each part
enters the binary plan as a unit of its own, the binary is in the archive of every shard that holds a part
(shard-<k>.binaries), and `shard-<k>.run-filterset` is what the shard runs: its whole binaries, and for a split
binary only its parts. The last shard's catch-all (`not (...)`) excludes every split binary and adds back only
the parts the last shard holds.

A binary's weight is its measured test seconds (the mean of the measured
binaries when it has none) plus a download share proportional to its size.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
# The placement rule every shard planner shares lives in shard_plan.py beside this file; `python3 -I`
# leaves a script's own folder off the import path, so it is loaded by path.
_spec = importlib.util.spec_from_file_location("shard_plan", HERE / "shard_plan.py")
shard_plan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(shard_plan)
SECONDS_FILE = HERE / "workspace-test-binary-seconds.yaml"
GROUPS_FILE = HERE / "workspace-archive-groups.yaml"
# Measured seconds per test for the binaries that are too heavy for one shard; a binary this file names is
# run in parts when its seconds, divided by the shard's fair share, say it must be.
TEST_SECONDS_FILE = HERE / "workspace-test-seconds.yaml"
# Test-seconds charged per MiB of binary: a shard runs its tests on about four
# threads and fetches a test binary at roughly 1/5 of its size compressed, so
# a 480 MiB binary costs about as much shard time as 12 test-seconds.
SECONDS_PER_MIB = 0.025
RUN_IGNORED = ("default", "only", "all")
RESULT_LINE = re.compile(
    r"\b(PASS|FAIL|TIMEOUT|SIGSEGV|SIGABRT|SIGKILL|LEAK(?:-FAIL)?)\s+\[\s*([0-9.]+)s\]\s+(?:\(\s*\d+/\d+\)\s+)?(\S+)\s+(\S+)"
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


def load_test_seconds(path: Path = TEST_SECONDS_FILE) -> dict[str, dict[str, float]]:
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text()) or {}
    return {
        str(binary): {str(t): float(v) for t, v in (tests or {}).items()}
        for binary, tests in (data.get("tests") or {}).items()
    }


def split_binaries() -> list[str]:
    """The binaries workspace-test-seconds.yaml names, which the split listing must cover."""
    return sorted(load_test_seconds())


def part_counts(
    present: set[str],
    seconds: dict[str, float],
    test_seconds: dict[str, dict[str, float]],
    shards: int,
    held: set[str],
) -> dict[str, int]:
    """Parts per split binary: ceil(binary seconds / (total seconds / shards)), at most one per shard."""
    if shards < 2 or not seconds:
        return {}
    share = sum(seconds.values()) / shards
    counts = {}
    for binary in sorted(test_seconds):
        if binary not in present or binary in held or binary not in seconds:
            continue
        parts = min(shards, math.ceil(seconds[binary] / share))
        if parts >= 2:
            counts[binary] = parts
    return counts


def cut_binary(
    binary: str, names: list[str], test_seconds: dict[str, float], parts: int
) -> tuple[list[list[tuple[str, str]]], list[str]]:
    """The parts of one binary, refusing unless every listed test is selected by exactly one part."""
    cut, missing = shard_plan.cut_parts(names, test_seconds, parts)
    for name in names:
        hits = sum(1 for part in cut if shard_plan.part_selects(part, name))
        if hits != 1:
            raise Fault(f"{binary}: test {name} is selected by {hits} parts, not exactly one")
    return cut, missing


def listed_tests(listing: dict) -> dict[str, list[str]]:
    """Binary id -> the tests a full `cargo nextest list` of the split binaries selected."""
    suites = listing.get("rust-suites")
    if not isinstance(suites, dict):
        raise Fault("the split listing has no rust-suites")
    out: dict[str, list[str]] = {}
    for binary_id, suite in suites.items():
        names = [
            name
            for name, case in (suite.get("testcases") or {}).items()
            if (case.get("filter-match") or {}).get("status") == "matches"
        ]
        if names:
            out[binary_id] = sorted(names)
    return out


def run_expr(whole: list[str], parts: dict[str, str], rest_excluding: list[str] | None) -> str:
    """What a shard runs: its whole binaries and, for a split binary, only its part's tests.

    The last shard (`rest_excluding` is the binaries it must not take whole) runs every binary no other shard
    names, so the catch-all excludes every split binary and the parts it holds are added back."""
    pieces = []
    if rest_excluding is not None:
        pieces.append(f"not ({binary_filterset(rest_excluding)})")
    else:
        pieces.extend(f"binary_id(={b})" for b in sorted(whole))
    pieces.extend(f"(binary_id(={b}) & ({parts[b]}))" for b in sorted(parts))
    return " | ".join(pieces)


def write_plan(
    out_dir: Path,
    assigned: list[list[str]],
    where: dict[str, int],
    all_ids: list[str],
    selected: bool = False,
    parts: list[dict[str, str]] | None = None,
) -> None:
    """Write the plan. `parts[k]` maps a split binary to the filter of the part shard k+1 runs; a split binary
    is named by every shard that holds a part, and by no one as a whole binary."""
    out_dir.mkdir(parents=True, exist_ok=True)
    parts = parts or [{} for _ in assigned]
    split = sorted({b for shard in parts for b in shard})
    for k, shard_parts in enumerate(parts):
        stray = sorted(set(shard_parts) - set(assigned[k]))
        if stray:
            raise Fault(f"shard {k + 1} runs a part of {stray} but does not hold the binary")
    (out_dir / "split.json").write_text(
        json.dumps({b: sum(1 for shard in parts if b in shard) for b in split}, sort_keys=True) + "\n"
    )
    if selected:
        # A selection names every binary it runs on exactly one shard; nothing is left for a last shard to take.
        every = [b for group in assigned for b in group if b not in split]
        if len(every) != len(set(every)):
            raise Fault("a binary is named by two shards")
        if sorted(set(every) | set(split)) != sorted(all_ids):
            raise Fault("the shards do not name exactly the selected binaries")
        for k, group in enumerate(assigned, start=1):
            (out_dir / f"shard-{k}.filterset").write_text(binary_filterset(group) + "\n" if group else "")
            (out_dir / f"shard-{k}.binaries").write_text("".join(f"{b}\n" for b in group))
            whole = [b for b in group if b not in split]
            run = run_expr(whole, parts[k - 1], None)
            (out_dir / f"shard-{k}.run-filterset").write_text(run + "\n" if group else "")
        (out_dir / "groups.json").write_text(json.dumps(where, sort_keys=True) + "\n")
        return
    count = len(assigned)
    last = set(assigned[-1])
    named = sorted({b for group in assigned[:-1] for b in group} - last)
    named_all = sorted({b for group in assigned[:-1] for b in group} | set(split))
    whole_named = [b for group in assigned[:-1] for b in group if b not in split]
    if len(whole_named) != len(set(whole_named)):
        raise Fault("a binary is named by two shards")
    rest = sorted(set(all_ids) - set(named))
    if rest != assigned[-1]:
        raise Fault("the last shard's binaries are not exactly those the other shards leave")
    for k, group in enumerate(assigned, start=1):
        if k < count:
            if not group:
                raise Fault(f"shard {k} has no binary")
            expr = binary_filterset(group)
            run = run_expr([b for b in group if b not in split], parts[k - 1], None)
        else:
            expr = f"not ({binary_filterset(named)})"
            run = run_expr([], parts[k - 1], named_all)
        (out_dir / f"shard-{k}.filterset").write_text(expr + "\n")
        (out_dir / f"shard-{k}.binaries").write_text("".join(f"{b}\n" for b in group))
        (out_dir / f"shard-{k}.run-filterset").write_text(run + "\n")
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


def union_faults(all_ids: set[str], per_archive: dict[str, set[str]], split: dict[str, int] | None = None) -> list[str]:
    """Faults of the archives together: every binary in at least one, none unknown, and a binary in several
    only when it is a split binary, in as many archives as it has shards with a part."""
    split = split or {}
    held = set().union(*per_archive.values()) if per_archive else set()
    faults = [f"binary {b} is in no shard archive" for b in sorted(all_ids - held)]
    faults += [f"binary {b} is in a shard archive but not in the workspace listing" for b in sorted(held - all_ids)]
    holders: dict[str, list[str]] = {}
    for name, ids in sorted(per_archive.items()):
        for b in sorted(ids):
            holders.setdefault(b, []).append(name)
    for b, names in sorted(holders.items()):
        allowed = split.get(b, 1)
        if len(names) != allowed and not (b not in split and len(names) == 1):
            if b in split:
                faults.append(f"binary {b} is in {len(names)} shard archives, its plan has {allowed} parts")
            else:
                faults.append(f"binary {b} is in two shard archives ({names[0]}, {names[1]})")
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


def parse_test_seconds(texts: list[str], binaries: set[str]) -> dict[str, dict[str, float]]:
    """Binary id -> test -> seconds, for the named binaries; a test seen twice keeps the later reading."""
    table: dict[str, dict[str, float]] = {}
    for text in texts:
        for line in text.splitlines():
            match = RESULT_LINE.search(re.sub(r"\x1b\[[0-9;]*m", "", line))
            if match and match.group(3) in binaries:
                table.setdefault(match.group(3), {})[match.group(4)] = float(match.group(2))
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
    p.add_argument("--split-listing", help="`cargo nextest list` JSON of the binaries `split-binaries` names, from the same build")
    p.add_argument("--out-dir", required=True)
    sub.add_parser("split-binaries", help="prints the binary ids workspace-test-seconds.yaml names, one per line")
    ts = sub.add_parser("test-seconds", help="prints per-test seconds of the named binaries in the form of workspace-test-seconds.yaml")
    ts.add_argument("--binary", action="append", required=True)
    ts.add_argument("logs", nargs="+")
    s = sub.add_parser("seconds")
    s.add_argument("logs", nargs="+")
    v = sub.add_parser("verify")
    v.add_argument("--archive", required=True)
    v.add_argument("--planned", required=True, help="the shard's planned binaries, one id per line")
    v.add_argument("--rest", action="store_true", help="the last shard: more than the plan is allowed")
    u = sub.add_parser("union")
    u.add_argument("--binaries", required=True, help="binaries-only nextest list JSON of the whole workspace")
    u.add_argument("--select", help="the classifier's test_packages JSON: the archives must hold exactly its binaries")
    u.add_argument("--split", help="plan/split.json: a split binary is held by one archive per shard with a part of it")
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
        if args.command == "split-binaries":
            print("\n".join(split_binaries()))
            return 0
        if args.command == "test-seconds":
            table = parse_test_seconds([Path(p).read_text(errors="replace") for p in args.logs], set(args.binary))
            if not table:
                raise Fault("no nextest result line of the named binaries in the given output")
            print("tests:")
            for binary in sorted(table):
                print(f"  {binary}:")
                for name in sorted(table[binary]):
                    print(f"    {name}: {round(table[binary][name], 1)}")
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
            split = json.loads(Path(args.split).read_text()) if args.split else {}
            faults = union_faults(all_ids, per, split)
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
        seconds = load_seconds()
        weight = weights(paths, seconds)
        split_parts = {}
        test_seconds = load_test_seconds()
        counts = part_counts(
            set(paths), seconds, test_seconds, args.shards, set().union(*listings.values()) if listings else set()
        )
        if counts:
            if not args.split_listing:
                raise Fault(f"{sorted(counts)} must be split but --split-listing was not given")
            tests = listed_tests(json.loads(Path(args.split_listing).read_text()))
            summary = []
            for binary, count in sorted(counts.items()):
                if binary not in tests:
                    raise Fault(f"{binary} must be split but the split listing selects none of its tests")
                cut, median_weighted = cut_binary(binary, tests[binary], test_seconds[binary], count)
                part_seconds = [sum(test_seconds[binary].get(t, 0.0) for t in tests[binary] if shard_plan.part_selects(part, t)) for part in cut]
                mib = weight[binary] - seconds.get(binary, 0.0)
                del weight[binary]
                for index, part in enumerate(cut):
                    weight[f"{binary}#{index + 1}"] = part_seconds[index] + mib
                    split_parts[f"{binary}#{index + 1}"] = (binary, shard_plan.part_filter(part))
                summary.append(f"{binary}: {count} parts of {', '.join(f'{x:.0f}' for x in part_seconds)} test-seconds")
                if median_weighted:
                    summary.append(f"{binary}: {len(median_weighted)} tests weighed at the median: {', '.join(median_weighted)}")
            print("split binaries: " + "; ".join(summary))
            summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_file:
                with open(summary_file, "a") as out:
                    out.write("### Split test binaries\n" + "".join(f"- {line}\n" for line in summary))
        assigned, where = plan(weight, listings, args.shards, allow_empty=bool(args.select))
        shard_parts: list[dict[str, str]] = []
        filtered = []
        for group in assigned:
            mine: dict[str, list[str]] = {}
            names = []
            for unit in group:
                if unit in split_parts:
                    binary, expr = split_parts[unit]
                    mine.setdefault(binary, []).append(expr)
                    names.append(binary)
                else:
                    names.append(unit)
            shard_parts.append({b: " | ".join(exprs) for b, exprs in mine.items()})
            filtered.append(sorted(set(names)))
        for binary in counts:
            if sum(1 for sp in shard_parts if binary in sp) < 1:
                raise Fault(f"{binary} was split but no shard holds a part")
        units_assigned, assigned = assigned, filtered
        write_plan(Path(args.out_dir), assigned, where, sorted(paths), selected=bool(args.select), parts=shard_parts)
        for k, group in enumerate(assigned, start=1):
            print(f"shard {k}: {len(group)} binaries, weight {sum(weight[u] for u in units_assigned[k - 1]):.0f}")
        for name in sorted(where):
            print(f"group {name}: shard {where[name]}")
        return 0
    except (Fault, OSError, ValueError) as fault:
        print(f"FAIL: {fault}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
