#!/usr/bin/env python3
# ryeos:signed:2027-01-01T00:00:14Z:ea1f9f254fbdc865919f28a4c9a92dda8619f220d1ef6fc64c72ba8ffb8328d1:ed25519.w/K8qqJmI1nUZTaPlDVa8v7p8uMCaE6J35LaaCWcJHiGSS5BVc570J1YqgYHwKwrymRCp5TnO+EPpK+bZnKuBQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
# Decide whether a merge-gate CI run may use the UI-only gate (full on any doubt).
"""Decide whether a merge-gate run may use the UI-only gate.

Prints `mode=ui-only` or `mode=full` (the form a GitHub Actions output file
takes), followed by the changed paths and the reason on stderr-style lines
prefixed with `#`. The workflow appends stdout to its output file and the run
summary.

The result is `ui-only` only when the merge base with the base ref exists, at
least one path changed, and EVERY changed path is under a declared UI path.
Any doubt yields `full`: an unknown path, a missing merge base, an empty diff,
a git failure, an unexpected exception. The script never exits non-zero for
those, so a classification fault cannot fail the run or skip the full gate.

It also prints `test_legs=<json>` (the same packages cut into the jobs
that run them side by side) and `test_packages=<json>`: the cargo packages whose tests the
merge gate must run for this branch (see `touched_packages`), plus the
workspace source guards whenever any Rust file under crates/ changed (see
`add_source_guards`). A fault yields
`test_packages=ERROR`, which the workflow treats as a failure, never as "none".
And `test_sharded=true|false`: whether those packages' measured test seconds
(workspace-test-binary-seconds.yaml) exceed [merge_gate] sharded_budget_seconds
in the coverage map, in which case the merge gate runs the workspace archive
and its shards instead of the changed-crates job; any fault yields `true`.

It also prints `e2e_tests=<json>` and `e2e_shards=<json>`: the daemon
end-to-end test binaries the merge gate must build and run, chosen from the
coverage map `crates/bin/daemon/tests/e2e-coverage.toml` (see
`select_e2e_tests`), and the shard indexes to split them across. A fault
yields `e2e_tests=ERROR`. Changed packages that no map entry covers are
listed in `e2e_uncovered=<json>`, which the workflow prints as warnings.

  --check-e2e-coverage
                   check the coverage map against the test files and the
                   workspace instead of classifying; exits 1 on a fault and
                   reports workspace packages no test covers

  --delta-since OLD
                   answer a different question: the branch's merge gate was
                   green on OLD, and the branch has since re-merged the base
                   ref; must it be gated again? Run with HEAD at the re-merged
                   tip. Prints `regate=true` or `regate=false`, then `#
                   delta-since:` lines naming each finding and the case that
                   applied. OLD must be a full 40-hex commit id (a symbolic
                   name or short id answers `true`). It answers `false` only
                   when every commit since OLD is an automatic two-parent merge
                   that keeps OLD on its first-parent line (the same tree in
                   either parent order), and the base ref's new commits: leave
                   the gate's own wiring (workflow, composite actions, lint and
                   deny config, CI scripts, static test discovery, Dockerfiles,
                   the dependency set) alone; leave the workspace source guard
                   tests alone whenever the branch changes Rust; share no
                   package, no workspace dependency path in either direction,
                   no daemon e2e test, no full-CI suite and no bundle refresh
                   with what the branch's own diff selects. A side whose
                   selection is empty, or a branch with no changed paths,
                   answers `true`; the one allowance is a base-ref delta of
                   documentation files only (.md or .txt outside crates,
                   bundles and .ryeos), which carries the earlier gate. Any
                   doubt, fault or unreadable ref answers `true`; the exit
                   code is 0 either way

  --base-ref REF   the ref the branch will merge into (default origin/next)
  --root DIR       repository to classify (default: this checkout)
  --rule RULE      `wide` (default): every package whose files changed, or
                   `narrow`: only packages whose test code changed
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kind_packages  # noqa: E402  (sibling module of this signed tool)

# Prefixes (directories end in "/") whose changes cannot affect anything the
# skipped jobs check: the client crates, the UI daemon crate, the UI bundle and
# the UI development notes. A change under bundles/ryeos-ui/ still needs the
# branch's own bundle refresh before tests; BUNDLE_PREFIXES marks that case.
UI_PREFIXES = (
    "crates/clients/",
    "crates/daemon/ryeos-ui/",
    "bundles/ryeos-ui/",
    ".ryeos/knowledge/ryeos/development/ui-",
)
BUNDLE_PREFIXES = ("bundles/",)

# The bundle bins in the restored bundle state are built from next. A branch
# that changes a crate any of them is built from must refresh the bundles from
# its own sources, or its tests run next's binaries. The bin packages are the
# `cargo_package` entries of the signed payload ownership; a change to a build
# input every package shares (the lock file, the root manifest, the toolchain,
# cargo configuration) counts as a change to all of them.
PAYLOAD_OWNERSHIP = "bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml"
CARGO_PACKAGE_LINE = re.compile(r"^\s*(?:- )?cargo_package:\s*[\"']?([A-Za-z0-9_-]+)[\"']?\s*$", re.M)
SHARED_BUILD_INPUTS = ("Cargo.lock", "Cargo.toml", "rust-toolchain", "rust-toolchain.toml")
SHARED_BUILD_PREFIXES = (".cargo/",)
DEPENDENCY_TABLES = ("dependencies", "build-dependencies")

# Workspace source guards are found from their source, not listed. A test file
# under a package's tests/ whose name ends in `guard` or `guards`, or that sits
# in a directory so named, is a guard. Its reach is read from the file:
#   - it reads no file at all: a behaviour test, nothing to place;
#   - it steps outside its package (`workspace_root(`, `ancestors(`, any `..`
#     path step, or a `.parent()` call), apart from the relative path
#     of an include_str!/include_bytes! whose path stays inside its own package: it can break on any
#     Rust change under crates/, so its test binary runs whenever one changes;
#   - it reads only through CARGO_MANIFEST_DIR or include_str!/include_bytes!
#     with no such step: its own package's tests already cover it;
#   - it reads files and shows neither: the classifier fails, naming the file.
# A reader of shipped data that builds its path at run time (format!, a
# constant joined elsewhere) shows no literal path and is not found; a path has
# to be written out in the test, as a literal or a join("bundles") chain.
GUARD_STEM = re.compile(r"(?:^|_)guards?$")
FILE_READS = re.compile(r"read_to_string|read_dir|fs::read|std::fs|File::open|include_str!|include_bytes!|rust_source_text")
INCLUDE_OWN = re.compile(r"include_(?:str|bytes)!\s*\(\s*\"([^\"]*)\"\s*\)")
WORKSPACE_REACH = re.compile(r"workspace_root\s*\(|\.ancestors\s*\(|[\"/]\.\.[\"/]|\.parent\s*\(")
OWN_REACH = re.compile(r"CARGO_MANIFEST_DIR|include_(?:str|bytes)!")


def without_own_includes(text: str, test_file: Path, package_dir: Path) -> str:
    """`text` with the include_str!/include_bytes! calls whose literal path, resolved
    from the test file, stays under the package directory taken out."""
    package = Path(os.path.normpath(package_dir))

    def inside(match: re.Match) -> str:
        target = Path(os.path.normpath(test_file.parent / match.group(1)))
        return "" if target == package or package in target.parents else match.group(0)

    return INCLUDE_OWN.sub(inside, text)


class GuardReachError(RuntimeError):
    """A guard reads files but its source does not show where from."""


def git(root: str, *args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", root, *args], check=True, capture_output=True
    ).stdout


# Crates the UI-only gate's own job already tests; listing them again would
# only compile and run them twice.
UI_GATE_PACKAGES = ("ryeos-client-base", "ryeos-client-terminal", "ryeos-ui")

# The daemon package's `tests/` directory holds the end-to-end binaries that
# need populated bundle state and spawn real daemons. The wide rule runs that
# package's lib and bin tests only; the narrow rule runs just the touched
# top-level test binaries.
HEAVY_E2E_PACKAGES = ("ryeosd",)
LIB_AND_BIN_ARGS = ["--lib", "--bins", "--no-tests=pass"]


def read_package(manifest: Path) -> tuple[str | None, bool]:
    """Return (package name or None, whether the manifest declares a workspace)."""
    try:
        doc = tomllib.loads(manifest.read_text())
    except Exception:
        return None, False
    package = doc.get("package")
    name = package.get("name") if isinstance(package, dict) else None
    return (name if isinstance(name, str) else None), "workspace" in doc


def owning_package(root: Path, rel: str) -> tuple[str, str, str | None] | None:
    """Map a repository path to (package name, package dir, manifest or None).

    Walks up from the path to the nearest Cargo.toml that names a [package].
    The manifest is None for a member of the root workspace and otherwise the
    manifest of the separate workspace that owns the package (the Rune
    workspace), which cargo must be pointed at explicitly.
    """
    directory = (root / rel).parent
    while True:
        manifest = directory / "Cargo.toml"
        if manifest.is_file():
            name, _ = read_package(manifest)
            if name:
                break
        if directory == root or directory == directory.parent:
            return None
        directory = directory.parent
    package_dir = directory.relative_to(root).as_posix()
    # A workspace root other than the repository root owns its packages.
    walk = directory
    while walk != root:
        manifest = walk / "Cargo.toml"
        if manifest.is_file() and read_package(manifest)[1]:
            return name, package_dir, manifest.relative_to(root).as_posix()
        walk = walk.parent
    try:
        members = tomllib.loads((root / "Cargo.toml").read_text()).get("workspace", {}).get("members", [])
    except Exception:
        return None
    if package_dir != "." and package_dir not in members:
        return None  # not a root workspace member: `cargo test -p` could not select it
    return name, package_dir, None


def mask_rust(src: str) -> str:
    """Blank comments, string and char literals, keeping length and newlines."""
    out = list(src)
    n, i = len(src), 0

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c == "r" and re.match(r'r#*"', src[i : i + 40]) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            hashes = len(re.match(r"r(#*)", src[i:]).group(1))
            end = src.find('"' + "#" * hashes, i + 2 + hashes)
            j = n if end < 0 else end + 1 + hashes
            blank(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i, j + 1)
            i = j + 1
        elif c == "'":
            m = re.match(r"'(\\[^']*|[^\\'])'", src[i : i + 14])
            if m:
                blank(i, i + m.end())
                i += m.end()
            else:
                i += 1  # a lifetime
        else:
            i += 1
    return "".join(out)


TEST_ATTR = re.compile(r"#\s*!?\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
TEST_MOD = re.compile(r"\bmod\s+tests\b")


def test_ranges(src: str) -> list[tuple[int, int]]:
    """Return 1-based inclusive line ranges of test code in a Rust source.

    Test code is an item gated by `#[cfg(test)]`, a `mod tests`, or the whole
    file when it carries an inner `#![cfg(test)]`.
    """
    masked = mask_rust(src)
    starts = [0] + [m.end() for m in re.finditer("\n", masked)]

    def line_of(offset: int) -> int:
        lo, hi = 0, len(starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    total = masked.count("\n") + 1
    ranges: list[tuple[int, int]] = []

    def item_end(pos: int) -> int:
        depth = 0
        while pos < len(masked):
            ch = masked[pos]
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif ch == "{":
                nest = 1
                pos += 1
                while pos < len(masked) and nest:
                    nest += {"{": 1, "}": -1}.get(masked[pos], 0)
                    pos += 1
                return pos
            elif ch == ";" and depth <= 0:
                return pos + 1
            pos += 1
        return len(masked)

    for match in TEST_ATTR.finditer(masked):
        if "!" in match.group(0):
            return [(1, total)]
        ranges.append((line_of(match.start()), line_of(item_end(match.end()) - 1)))
    for match in TEST_MOD.finditer(masked):
        ranges.append((line_of(match.start()), line_of(item_end(match.end()) - 1)))
    return ranges


def is_test_file(rel_in_package: str) -> bool:
    """A file that is test code by location or name, whatever its content."""
    parts = rel_in_package.split("/")
    name = parts[-1]
    stem = name.rsplit(".", 1)[0]
    return (
        parts[0] == "tests"
        or "tests" in parts[:-1]
        or (name.endswith(".rs") and (stem == "tests" or stem.endswith("_tests") or stem.endswith("_test")))
    )


def hunks(root: str, base: str, path: str) -> list[tuple[int, int, int, int]]:
    """Return (old_start, old_count, new_start, new_count) for every hunk."""
    out = git(root, "diff", "-U0", "--no-renames", base, "HEAD", "--", path).decode(errors="replace")
    found = []
    for match in re.finditer(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", out, re.M):
        old_start, old_count, new_start, new_count = match.groups()
        found.append((int(old_start), int(old_count or 1), int(new_start), int(new_count or 1)))
    return found


def show(root: str, rev: str, path: str) -> str:
    try:
        return git(root, "show", f"{rev}:{path}").decode(errors="replace")
    except Exception:
        return ""


def touches_test_module(root: str, base: str, path: str) -> bool:
    """Whether the diff of a Rust file changes lines inside test code."""
    new_ranges = test_ranges(show(root, "HEAD", path))
    old_ranges = test_ranges(show(root, base, path))

    def overlaps(ranges: list[tuple[int, int]], start: int, count: int) -> bool:
        # A pure insertion or deletion sits between lines: count it against
        # the line it follows and the line it precedes.
        lo, hi = (start, start + count - 1) if count else (start, start + 1)
        return any(a <= hi and lo <= b for a, b in ranges)

    return any(
        overlaps(new_ranges, ns, nc) or overlaps(old_ranges, os_, oc)
        for os_, oc, ns, nc in hunks(root, base, path)
    )


def touched_packages(root: str, base: str, paths: list[str], rule: str) -> list[dict]:
    """Return the packages whose tests a merge gate must run.

    `narrow`: packages with changed test code (files under a tests/ directory
    or in test-named files, or Rust files whose diff touches a `#[cfg(test)]`
    item or `mod tests`). `wide`: every package any of whose files changed,
    apart from documentation. Each entry is
    {"package", "manifest", "args"}: `manifest` is null for the root workspace
    and the Cargo.toml path otherwise; `args` are extra test-runner arguments
    that narrow the run of the heavy daemon e2e package.
    """
    top = Path(root).resolve()
    found: dict[str, dict] = {}
    e2e_targets: dict[str, set[str]] = {}
    e2e_whole: set[str] = set()
    for path in paths:
        if path.startswith("vendor/"):
            continue
        owner = owning_package(top, path)
        if owner is None:
            continue
        name, package_dir, manifest = owner
        rel = path[len(package_dir) + 1 :] if package_dir != "." else path
        if rule == "wide":
            selected = not path.endswith((".md", ".txt"))
        else:
            selected = is_test_file(rel) or (path.endswith(".rs") and touches_test_module(root, base, path))
        if not selected:
            continue
        found.setdefault(name, {"package": name, "manifest": manifest, "args": []})
        if name in HEAVY_E2E_PACKAGES and rule == "narrow":
            # A top-level tests/<name>.rs is one test binary and a
            # tests/<family>/<file>.rs builds the family binary; any other test
            # file (shared helpers, fixtures) may feed all of them.
            parts = rel.split("/")
            if len(parts) == 2 and parts[0] == "tests" and parts[1].endswith(".rs"):
                e2e_targets.setdefault(name, set()).add(parts[1][:-3])
            elif (
                len(parts) == 3
                and parts[0] == "tests"
                and parts[2].endswith(".rs")
                and (Path(root) / package_dir / "tests" / parts[1] / "main.rs").is_file()
            ):
                e2e_targets.setdefault(name, set()).add(parts[1])
            elif rel.startswith("tests/"):
                e2e_whole.add(name)
    for name, entry in found.items():
        if name not in HEAVY_E2E_PACKAGES:
            continue
        if rule == "wide":
            entry["args"] = list(LIB_AND_BIN_ARGS)
        elif name not in e2e_whole:
            entry["args"] = [a for t in sorted(e2e_targets.get(name, ())) for a in ("--test", t)] + LIB_AND_BIN_ARGS
    return [found[name] for name in sorted(found)]

def discover_guards(root: Path) -> list[tuple[str, str, str, str]]:
    """Every guard test file as (package, test binary, repo path, reach).

    Reach is "workspace" or "own". A file that reads files and shows neither
    raises GuardReachError naming it, so no guard is skipped unseen.
    """
    found = []
    for package, directory in sorted(workspace_packages(root).items()):
        tests = root / directory / "tests"
        if not tests.is_dir():
            continue
        for rs in sorted(tests.rglob("*.rs")):
            parts = rs.relative_to(tests).parts
            if parts[-1] == "main.rs" or "target" in parts:
                continue
            if not (GUARD_STEM.search(rs.stem) or any(GUARD_STEM.search(d) for d in parts[:-1])):
                continue
            rel = rs.relative_to(root).as_posix()
            text = rs.read_text(errors="replace")
            if not FILE_READS.search(text):
                continue
            if WORKSPACE_REACH.search(without_own_includes(text, rs, root / directory)):
                reach = "workspace"
            elif OWN_REACH.search(text):
                reach = "own"
            else:
                raise GuardReachError(f"guard test {rel} reads files but its source shows no root it reads from")
            if len(parts) == 1:
                binary = rs.stem
            else:
                binary = parts[0]
                if not (tests / binary / "main.rs").is_file():
                    raise GuardReachError(f"guard test {rel} sits in {binary}/ which has no main.rs, so it is no test binary")
            found.append((package, binary, rel, reach))
    return found


def add_source_guards(root: str, paths: list[str], packages: list[dict]) -> list[dict]:
    """Add the workspace source guards when any Rust file under crates/ changed.

    A package already selected whole (no narrowing args) runs its guards
    anyway. A guard whose reach cannot be read raises, so it is a classifier
    error, never a silently skipped check.
    """
    if not any(p.startswith("crates/") and p.endswith(".rs") for p in paths):
        return packages
    by_name = {p["package"]: p for p in packages}
    for package, binary, _, reach in discover_guards(Path(root).resolve()):
        if reach != "workspace":
            continue
        entry = by_name.get(package)
        if entry is None:
            entry = by_name[package] = {"package": package, "manifest": None, "args": ["--test", binary]}
            packages.append(entry)
        elif entry["args"] and binary not in entry["args"]:
            entry["args"] = entry["args"] + ["--test", binary]
    return sorted(packages, key=lambda p: p["package"])


def add_authority_packages(root: str, base: str, paths: list[str], packages: list[dict]) -> list[dict]:
    """Add the authority packages when the change touches operator authority.

    A package already selected keeps its entry. A named package that is not a
    root-workspace member raises, so a rename is a classifier error.
    """
    chosen = select_authority(root, base, paths)
    if not chosen["selected"]:
        return packages
    members = workspace_packages(Path(root).resolve())
    have = {p["package"] for p in packages}
    for package in chosen["packages"]:
        if package not in members:
            raise RuntimeError(f"authority package {package} is not a workspace member")
        if package not in have:
            packages.append({"package": package, "manifest": None, "args": []})
    return sorted(packages, key=lambda p: p["package"])


# Readers of a changed file that live in other crates are found, not listed.
#   `[readers] fixture_globs` in the coverage map: shared test fixtures (a
#                  crate's test_support). A change to one selects every
#                  workspace package that depends on the package owning it
#                  (normal, dev or build dependency).
#   Shipped data: a Rust file with a test in it (a tests/ file, or one holding
#                  a #[test] or #[cfg(test)]) that names a repo path under
#                  bundles/ or .ryeos/ in a string literal, or in a chain of
#                  join("...") calls from "bundles", reads it. When a changed
#                  path is that path, inside it, or (for a path that starts
#                  with .ryeos/, which a bundle holds) the same path inside a
#                  bundle, the file's package is selected.
READER_DEPENDENCY_KINDS = ("dependencies", "dev-dependencies", "build-dependencies")
DATA_LITERAL = re.compile(r'"(?:\.\./)*((?:bundles|\.ryeos)/[^"\s{}*]*)"')
DATA_JOIN_CHAIN = re.compile(r'join\("bundles"\)((?:\s*\.join\("[^"{}]*"\))*)')
DATA_JOIN_SEGMENT = re.compile(r'\.join\("([^"{}]*)"\)')
HAS_TEST = re.compile(r"#\[(?:\w+::)?test\]|#\[cfg\(test\)\]")


def load_readers(root: Path) -> dict:
    doc = tomllib.loads((root / E2E_COVERAGE).read_text())
    table = doc.get("readers")
    if table is None:
        return {"fixture_globs": []}
    if not isinstance(table, dict) or not set(table) <= {"fixture_globs"}:
        raise ValueError("[readers] may hold only fixture_globs: shipped-data readers are found from their source")
    globs = table.get("fixture_globs", [])
    if not isinstance(globs, list) or not all(isinstance(g, str) and g for g in globs):
        raise ValueError("[readers].fixture_globs must be a list of non-empty strings")
    return {"fixture_globs": globs}


def data_paths_named(text: str) -> set[str]:
    """The repo paths under bundles/ or .ryeos/ that a Rust file names."""
    named = {m.group(1).strip("/") for m in DATA_LITERAL.finditer(text)}
    for chain in DATA_JOIN_CHAIN.finditer(text):
        named.add("/".join(["bundles", *(seg.strip("/") for seg in DATA_JOIN_SEGMENT.findall(chain.group(1)))]).strip("/"))
    return {n for n in named if "/" in n}


def reads_changed_path(named: str, changed: str) -> bool:
    """Whether a file naming `named` reads the repo file `changed`."""
    if changed == named or changed.startswith(named + "/") or named.startswith(changed + "/"):
        return True
    return named.startswith(".ryeos/") and changed.startswith("bundles/") and f"/{named}/" in f"/{changed}/"


def data_reader_paths(root: Path, members: dict[str, str], changed: list[str]) -> dict[str, str]:
    """Workspace packages with a test file that names a path one of `changed` is or sits in, each with the first such changed path."""
    wanted = [c for c in changed if c.startswith(("bundles/", ".ryeos/"))]
    found: dict[str, str] = {}
    if not wanted:
        return found
    for name, directory in members.items():
        for rs in (root / directory).rglob("*.rs"):
            relative = rs.relative_to(root / directory).parts
            if "target" in relative:
                continue
            try:
                text = rs.read_text(errors="replace")
            except OSError:
                continue
            if relative[0] != "tests" and not HAS_TEST.search(text):
                continue
            named = data_paths_named(text)
            hit = next((c for c in wanted if any(reads_changed_path(n, c) for n in named)), None)
            if hit is not None:
                found[name] = hit
                break
    return found


def data_readers(root: Path, members: dict[str, str], changed: list[str]) -> set[str]:
    """Workspace packages with a test file that names a path one of `changed` is or sits in."""
    return set(data_reader_paths(root, members, changed))


def add_reader_packages(root: str, paths: list[str], packages: list[dict]) -> list[dict]:
    """Add the packages that read a changed shared fixture or shipped data.

    A package already selected only for its source guards (`--test ...`
    arguments) would skip the library tests that read the changed data, so a
    reader of a changed shipped path runs whole: its arguments are cleared. The
    heavy daemon package runs its lib and bin tests only (its e2e binaries are
    the coverage map's to select).
    """
    top = Path(root).resolve()
    readers = load_readers(top)
    members = workspace_packages(top)
    wanted: set[str] = set()
    fixture_res = [glob_regex(g) for g in readers["fixture_globs"]]
    owners = set()
    for path in paths:
        if any(r.match(path) for r in fixture_res):
            owner = owning_package(top, path)
            if owner is not None:
                owners.add(owner[0])
    if owners:
        edges = workspace_edges(top, READER_DEPENDENCY_KINDS)
        wanted |= {name for name, deps in edges.items() if deps & owners}
    shipped_readers = data_readers(top, members, paths)
    wanted |= shipped_readers
    for entry in packages:
        if entry["package"] in shipped_readers:
            entry["args"] = list(LIB_AND_BIN_ARGS) if entry["package"] in HEAVY_E2E_PACKAGES else []
    have = {p["package"] for p in packages}
    for name in sorted(wanted - have):
        args = list(LIB_AND_BIN_ARGS) if name in HEAVY_E2E_PACKAGES else []
        packages.append({"package": name, "manifest": None, "args": args})
    return sorted(packages, key=lambda p: p["package"])


# The coverage map of the daemon's end-to-end test binaries. Each
# `[tests.<binary>]` table names a test and may carry path globs (`paths`) for
# files no package closure reaches. A package in the daemon's whole closure
# (`whole_closure`) selects every binary; there is no per-test package list.
E2E_PACKAGE = "ryeosd"
# Where a test that needs more than the ordinary e2e shards runs (its coverage
# entry's `isolation`): "process_scope" is the process-scope e2e job.
E2E_ISOLATIONS = {"process_scope"}
BUNDLE_SETS = "scripts/pkg/bundle-sets.sh"
E2E_COVERAGE = "crates/bin/daemon/tests/e2e-coverage.toml"
# Paths inside the daemon package that feed every test binary: its own
# sources, its manifest and the shared test helpers and fixtures. A change
# there selects all of them.
E2E_EVERYTHING_PREFIXES = ("src/", "build.rs", "Cargo.toml")
# Fewest binaries per shard before another shard is worth its setup.
E2E_SHARD_STEPS = ((8, 1), (30, 2))
E2E_MAX_SHARDS = 4
DOC_SUFFIXES = (".md", ".txt")


def glob_regex(pattern: str) -> re.Pattern:
    """Compile a path glob: `**` crosses directories, `*` and `?` do not."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


FAMILY_MOD = re.compile(r"^mod ([a-z0-9_]+);")


def family_modules(main_text: str) -> list[str]:
    """The test modules a family's main.rs declares: `mod x;` lines without a
    #[path] attribute (those load shared helpers from elsewhere, not test files)."""
    names, after_path = [], False
    for line in main_text.splitlines():
        stripped = line.strip()
        match = FAMILY_MOD.match(stripped)
        if match and not after_path:
            names.append(match.group(1))
        if stripped.startswith("#["):
            after_path = after_path or stripped.startswith("#[path")
        elif stripped:
            after_path = False
    return names


def e2e_layout(root: Path) -> dict[str, str | None]:
    """Every daemon test file: its own binary (None) or the family it is a module of.

    A test file is either tests/<name>.rs, its own binary, or
    tests/<family>/<name>.rs declared `mod <name>;` in tests/<family>/main.rs,
    a module of the family binary. Membership is read from each family's
    main.rs, never kept in a second list.
    """
    tests = (root / E2E_COVERAGE).parent
    layout: dict[str, str | None] = {p.stem: None for p in tests.glob("*.rs")}
    for main in sorted(tests.glob("*/main.rs")):
        family = main.parent.name
        for name in family_modules(main.read_text()):
            layout[name] = family
    return layout


def e2e_test_names(root: Path) -> list[str]:
    """The daemon's test files, by name: standalone binaries and family modules."""
    return sorted(e2e_layout(root))


def e2e_binaries_and_filter(layout: dict[str, str | None], selected: list[str]) -> tuple[list[str], str]:
    """The test binaries to build for `selected` and the nextest filterset that runs only them.

    A standalone test is `binary(name)`; family modules are
    `binary(family) & test(/^(a|b)::/)`, so a family binary runs only the
    selected modules' tests.
    """
    binaries: set[str] = set()
    by_family: dict[str, list[str]] = {}
    terms: list[str] = []
    for name in sorted(selected):
        family = layout.get(name)
        if family is None:
            binaries.add(name)
            terms.append(f"binary({name})")
        else:
            binaries.add(family)
            by_family.setdefault(family, []).append(name)
    for family, names in sorted(by_family.items()):
        terms.append(f"(binary({family}) & test(/^({'|'.join(names)})::/))")
    return sorted(binaries), " | ".join(terms)


def load_e2e_coverage(root: Path) -> dict[str, dict]:
    """Read the coverage map as {binary: {"paths": [...], "authority": bool}}.

    Raises ValueError on any shape fault, so a broken map is an error, never
    an empty selection. The `[authority]` table is read by `load_authority`.
    """
    doc = tomllib.loads((root / E2E_COVERAGE).read_text())
    tests = doc.get("tests")
    if not isinstance(tests, dict) or not set(doc) <= {"tests", "full_ci", "authority", "readers", "merge_gate"}:
        raise ValueError(f"{E2E_COVERAGE} must hold only [tests.<binary>], [full_ci.<suite>], [authority], [readers] and [merge_gate] tables")
    out: dict[str, dict] = {}
    for name, entry in tests.items():
        if not isinstance(entry, dict) or not set(entry) <= {"paths", "authority", "bundle_set", "isolation", "synthetic_bins", "cli_bin"}:
            raise ValueError(f"[tests.{name}] may have `paths`, `authority`, `bundle_set`, `isolation`, `synthetic_bins` and `cli_bin`, nothing else (`covers` is gone: every test is selected by the daemon's whole closure)")
        lists = {}
        for key in ("paths",):
            value = entry.get(key, [])
            if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
                raise ValueError(f"[tests.{name}].{key} must be a list of non-empty strings")
            lists[key] = value
        if "authority" in entry and entry["authority"] is not True:
            raise ValueError(f"[tests.{name}].authority must be true when present")
        lists["authority"] = entry.get("authority") is True
        bundle_set = entry.get("bundle_set")
        if bundle_set is not None and (not isinstance(bundle_set, str) or not bundle_set):
            raise ValueError(f"[tests.{name}].bundle_set must be a bundle set name")
        isolation = entry.get("isolation")
        if isolation is not None and isolation not in E2E_ISOLATIONS:
            raise ValueError(f"[tests.{name}].isolation must be one of {sorted(E2E_ISOLATIONS)}")
        if "synthetic_bins" in entry and entry["synthetic_bins"] is not True:
            raise ValueError(f"[tests.{name}].synthetic_bins must be true when present")
        if "cli_bin" in entry and entry["cli_bin"] is not True:
            raise ValueError(f"[tests.{name}].cli_bin must be true when present")
        lists["bundle_set"] = bundle_set
        lists["isolation"] = isolation
        lists["synthetic_bins"] = entry.get("synthetic_bins") is True
        lists["cli_bin"] = entry.get("cli_bin") is True
        out[name] = lists
    return out


FULL_CI_SUITES = ("process_scope", "crash", "init")


def crash_chain_binaries(root: Path) -> set[str]:
    """The test binaries the crash qualification phases run, as scripts/gate.sh lists them."""
    if not (root / "scripts/gate.sh").is_file():
        return set()  # no gate script, no crash chain to run anything
    done = subprocess.run(
        ["bash", str(root / "scripts/gate.sh"), "--list-crash-binaries"],
        capture_output=True, text=True,
    )
    if done.returncode != 0:
        raise RuntimeError(f"scripts/gate.sh --list-crash-binaries failed: {done.stderr.strip()}")
    return set(done.stdout.split())


def known_bundle_sets(root: Path) -> set[str]:
    """The bundle set names scripts/pkg/bundle-sets.sh defines."""
    done = subprocess.run(
        ["bash", "-c", 'source "$1" && ryeos_bundle_set_ids', "bash", str(root / BUNDLE_SETS)],
        capture_output=True, text=True,
    )
    if done.returncode != 0:
        raise RuntimeError(f"{BUNDLE_SETS}: could not list the bundle sets: {done.stderr.strip()}")
    return set(done.stdout.split())


def routed_groups(coverage: dict[str, dict], names: list[str]) -> list[dict]:
    """The routed tests among `names`, grouped by (bundle_set, isolation).

    A test whose coverage entry names a bundle_set or an isolation does not run
    in the ordinary e2e shards: it runs in a job that populates that bundle set
    (development when unnamed) and, for isolation "process_scope", in the
    process-scope e2e job, which provides the per-scope contract. A group holding
    a test whose entry says `synthetic_bins = true` or `cli_bin = true` carries that
    flag.
    """
    groups: dict[tuple[str, str], list[str]] = {}
    for name in sorted(names):
        entry = coverage.get(name, {})
        if entry.get("bundle_set") is None and entry.get("isolation") is None:
            continue
        key = (entry.get("bundle_set") or "development", entry.get("isolation") or "none")
        groups.setdefault(key, []).append(name)
    out = []
    for (b, i), t in sorted(groups.items()):
        group = {"bundle_set": b, "isolation": i, "tests": t}
        if any(coverage[n].get("synthetic_bins") for n in t):
            # The routed job builds the synthetic fixture executables first.
            group["synthetic_bins"] = True
        if any(coverage[n].get("cli_bin") for n in t):
            # The routed job builds the ryeos CLI the tests run as an operator.
            group["cli_bin"] = True
        out.append(group)
    return out


def routed_names(coverage: dict[str, dict]) -> set[str]:
    return {n for n, e in coverage.items() if e.get("bundle_set") is not None or e.get("isolation") is not None}


def load_full_ci(root: Path) -> dict[str, dict]:
    """Read [full_ci.<suite>] as {suite: {"reason": str, "paths": [globs]}}.

    These suites run only in a full CI (hours long), so a merge gate runs them
    only when the branch changes a path that declares it can break them.
    Raises ValueError on any shape fault.
    """
    doc = tomllib.loads((root / E2E_COVERAGE).read_text())
    table = doc.get("full_ci")
    if not isinstance(table, dict) or set(table) != set(FULL_CI_SUITES):
        raise ValueError(f"{E2E_COVERAGE} needs exactly [full_ci.{'], [full_ci.'.join(FULL_CI_SUITES)}]")
    out: dict[str, dict] = {}
    for name, entry in table.items():
        if not isinstance(entry, dict) or not {"reason", "paths"} <= set(entry) or not set(entry) <= {"reason", "paths", "tokens", "closure_of"}:
            raise ValueError(f"[full_ci.{name}] needs `reason` and `paths`, and may hold `tokens` and `closure_of`, nothing else")
        if not isinstance(entry["reason"], str) or not entry["reason"]:
            raise ValueError(f"[full_ci.{name}].reason must be a non-empty string")
        paths = entry["paths"]
        if not isinstance(paths, list) or not paths or not all(isinstance(v, str) and v for v in paths):
            raise ValueError(f"[full_ci.{name}].paths must be a non-empty list of strings")
        tokens = entry.get("tokens", [])
        if not isinstance(tokens, list) or not all(isinstance(v, str) and v for v in tokens):
            raise ValueError(f"[full_ci.{name}].tokens must be a list of non-empty strings")
        closure_of = entry.get("closure_of")
        if closure_of is not None and (not isinstance(closure_of, str) or not closure_of):
            raise ValueError(f"[full_ci.{name}].closure_of must be a package name")
        out[name] = {"reason": entry["reason"], "paths": paths, "tokens": tokens, "closure_of": closure_of}
    return out


def names_token(root: str, path: str, token: str) -> bool:
    """Whether the changed Rust file at `path` names `token` anywhere in its text."""
    if not path.endswith(".rs"):
        return False
    try:
        return token in (Path(root) / path).read_text(errors="replace")
    except OSError:
        return False


def select_full_ci_suites(root: str, paths: list[str]) -> dict[str, tuple[bool, str]]:
    """Return {suite: (selected, reason)} for the full-CI-only suites.

    A suite is selected when a changed path matches one of its globs. No
    changed path at all is doubt and selects both; a fault in the map raises.
    A suite also selects when a changed Rust file's text names one of its
    `tokens` (the constructors a test fixture builds a policy through), so a
    new fixture needs no hand entry in `paths`. A suite that names `closure_of`
    (the package its job builds) also selects when a changed file belongs to a
    workspace package in that package's dependency closure, so the files the
    built binary is made of need no entry either. A `closure_of` that is not a
    workspace package raises.
    """
    top = Path(root).resolve()
    coverage = load_full_ci(top)
    closures: dict[str, set[str]] = {}
    for name in FULL_CI_SUITES:
        package = coverage[name]["closure_of"]
        if package is not None:
            edges = workspace_edges(top)
            if package not in edges:
                raise ValueError(f"[full_ci.{name}].closure_of {package!r} is not a root-workspace package")
            closures[name] = package_closure(edges, package)
    out: dict[str, tuple[bool, str]] = {}
    for name in FULL_CI_SUITES:
        patterns = [(g, glob_regex(g)) for g in coverage[name]["paths"]]
        if not paths:
            out[name] = (True, "no changed paths")
            continue
        hit = next(((p, g) for p in paths for g, r in patterns if r.match(p)), None)
        if hit:
            out[name] = (True, f"{hit[0]} matches {hit[1]}")
            continue
        named = next(((p, t) for p in paths for t in coverage[name]["tokens"] if names_token(root, p, t)), None)
        if named:
            out[name] = (True, f"{named[0]} names {named[1]}")
            continue
        built = next(((p, o[0]) for p in paths if p.startswith("crates/") and (o := owning_package(top, p)) and o[2] is None and o[0] in closures.get(name, ())), None)
        out[name] = (True, f"{built[0]} is in {built[1]}, which the job builds from {coverage[name]['closure_of']}") if built else (False, "no changed path matches its declared paths")
    return out


def load_authority(root: Path) -> dict | None:
    """Read the `[authority]` table, or None when the map has none.

    paths:    globs naming the operator-authority and trust-store sources.
    tokens:   identifiers searched in the changed lines of changed Rust files
              (a comment or a test module counts; over-selecting is cheap).
    packages: extra test packages a matching change adds to the gate.
    smoke:    {suite, test}: the one real-isolation test a matching change runs.
    """
    doc = tomllib.loads((root / E2E_COVERAGE).read_text())
    table = doc.get("authority")
    if table is None:
        return None
    if not isinstance(table, dict) or not set(table) <= {"paths", "tokens", "packages", "smoke"}:
        raise ValueError("[authority] may hold only paths, tokens, packages and smoke")
    out: dict = {}
    for key in ("paths", "tokens", "packages"):
        value = table.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            raise ValueError(f"[authority].{key} must be a list of non-empty strings")
        out[key] = value
    smoke = table.get("smoke")
    if smoke is not None:
        if not isinstance(smoke, dict) or set(smoke) != {"suite", "test"} or not all(
            isinstance(v, str) and v for v in smoke.values()
        ):
            raise ValueError("[authority.smoke] needs `suite` and `test`, both non-empty strings")
    out["smoke"] = smoke
    return out


def changed_rust_lines(root: str, base: str, path: str) -> list[str]:
    """The added and removed lines of one Rust file's diff (no context lines)."""
    if not path.endswith(".rs"):
        return []
    diff = git(root, "diff", "-U0", "--no-renames", base, "HEAD", "--", path).decode(errors="replace")
    return [
        line[1:]
        for line in diff.splitlines()
        if line[:1] in "+-" and not line.startswith(("+++", "---"))
    ]


def select_authority(root: str, base: str, paths: list[str]) -> dict:
    """Decide whether the change touches operator authority or the trust store.

    Returns {"selected", "reason", "tests", "packages", "suites"}. A change
    selects when a changed path matches an `[authority].paths` glob, or a
    changed line of a changed Rust file holds an `[authority].tokens`
    identifier. Documentation never selects. When it selects, `tests` are the
    binaries tagged `authority = true`, `packages` the extra test packages and
    `suites` the one real-isolation smoke test.
    """
    top = Path(root).resolve()
    authority = load_authority(top)
    none = {"selected": False, "reason": "no authority change", "tests": [], "packages": [], "suites": []}
    if authority is None:
        return none
    patterns = [glob_regex(g) for g in authority["paths"]]
    token_re = re.compile("|".join(re.escape(t) for t in authority["tokens"])) if authority["tokens"] else None
    reason = None
    for path in paths:
        if path.startswith("vendor/") or path.endswith(DOC_SUFFIXES):
            continue
        if any(p.match(path) for p in patterns):
            reason = f"{path} is a named authority path"
            break
        if token_re is not None:
            for line in changed_rust_lines(root, base, path):
                hit = token_re.search(line)
                if hit:
                    reason = f"{path} changes a line naming {hit.group(0)}"
                    break
            if reason:
                break
    if reason is None:
        return none
    coverage = load_e2e_coverage(top)
    suites = [authority["smoke"]] if authority["smoke"] else []
    return {
        "selected": True,
        "reason": reason,
        "tests": sorted(name for name, entry in coverage.items() if entry["authority"]),
        "packages": sorted(authority["packages"]),
        "suites": suites,
    }


def workspace_packages(root: Path) -> dict[str, str]:
    """Root workspace members as {package name: package dir}."""
    members = tomllib.loads((root / "Cargo.toml").read_text()).get("workspace", {}).get("members", [])
    found = {}
    for member in members:
        for directory in sorted(root.glob(member)):
            name, _ = read_package(directory / "Cargo.toml")
            if name:
                found[name] = directory.relative_to(root).as_posix()
    return found


def bundle_bin_packages(root: Path) -> list[str]:
    """The Cargo packages the signed payload ownership builds bundle bins from."""
    text = (root / PAYLOAD_OWNERSHIP).read_text()
    packages = CARGO_PACKAGE_LINE.findall(text)
    if not packages:
        raise ValueError(f"{PAYLOAD_OWNERSHIP} names no cargo_package")
    if len(packages) != text.count("cargo_package:"):
        raise ValueError(f"{PAYLOAD_OWNERSHIP} has a cargo_package entry this cannot read")
    return sorted(set(packages))


def workspace_edges(root: Path, kinds: tuple[str, ...] = DEPENDENCY_TABLES) -> dict[str, set[str]]:
    """Map every root-workspace package to the workspace packages it depends on (by default normal and build)."""
    members = workspace_packages(root)
    by_dir = {directory: name for name, directory in members.items()}
    workspace_deps = tomllib.loads((root / "Cargo.toml").read_text()).get("workspace", {}).get("dependencies", {})
    edges = {}
    for name, directory in members.items():
        doc = tomllib.loads((root / directory / "Cargo.toml").read_text())
        tables = [doc]
        tables.extend(t for t in doc.get("target", {}).values() if isinstance(t, dict))
        found = set()
        for table in tables:
            for kind in kinds:
                for key, spec in table.get(kind, {}).items():
                    if not isinstance(spec, dict):
                        continue
                    if spec.get("workspace") is True:
                        shared = workspace_deps.get(key)
                        if not isinstance(shared, dict) or "path" not in shared:
                            continue
                        target = (root / shared["path"])
                    elif "path" in spec:
                        target = root / directory / spec["path"]
                    else:
                        continue
                    rel = target.resolve().relative_to(root.resolve()).as_posix()
                    if rel in by_dir:
                        found.add(by_dir[rel])
        edges[name] = found
    return edges


def package_closure(edges: dict[str, set[str]], package: str) -> set[str]:
    """The package and every workspace package it is built from."""
    seen: set[str] = set()
    stack = [package]
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        stack.extend(sorted(edges.get(name, ())))
    return seen


def bundle_bin_closure(root: Path) -> dict[str, str]:
    """Map every root-workspace package a bundle bin is built from to the bin package it feeds."""
    members = workspace_packages(root)
    edges = workspace_edges(root)
    feeds: dict[str, str] = {}
    for bin_package in bundle_bin_packages(root):
        if bin_package not in members:
            raise ValueError(f"bundle bin package {bin_package} is not a root workspace member")
        for name in sorted(package_closure(edges, bin_package)):
            feeds.setdefault(name, bin_package)
    return feeds


ALWAYS_JOB_ROOTS = {
    "browser_policy": ("ryeos-client-runtime", "ryeos-client-base"),
    "ui_assets": ("ryeos-ui",),
    "dockerfile_apt": (),
    "socket_authority": ("ryeos-app", "ryeos-codex-runtime-verifier", "ryeos-external-candidate-connector"),
}
ALWAYS_JOB_DEPENDENCY_TABLES = ("dependencies", "build-dependencies", "dev-dependencies")


def select_always_jobs(root: str, paths: list[str]) -> dict[str, tuple[bool, str]]:
    """Return {job: (runs, reason)} for the four jobs a Rust-only change cannot break.

    The browser renderer job, the browser asset registry job, the Dockerfile
    apt-retry job and the ignored socket-authority tests run on a merge gate only when they can fail. A job is left out
    only when every changed path is a file of a root-workspace package that is
    not the job's own package and not one it is built from (normal, build and
    dev dependencies). Anything else turns all four on: no changed path, a
    path under .github/, the gate's own wiring (this classifier, the helpers,
    Dockerfiles), Cargo.lock and the other shared build inputs, a path outside
    crates/, a package of another workspace (the browser renderer), and any path
    no package owns. A fault raises, and the caller reads that as on.
    """
    names = tuple(ALWAYS_JOB_ROOTS)
    if not paths:
        return {n: (True, "no changed paths") for n in names}
    top = Path(root).resolve()
    owners: set[str] = set()
    for path in paths:
        if path.startswith(".github/") or is_gate_wiring(path) or path in SHARED_BUILD_INPUTS or path.startswith(SHARED_BUILD_PREFIXES):
            return {n: (True, f"{path} is gate wiring or a shared build input") for n in names}
        owner = owning_package(top, path) if path.startswith("crates/") else None
        if owner is None or owner[2] is not None:
            return {n: (True, f"{path} is not a file of a root-workspace package") for n in names}
        owners.add(owner[0])
    edges = workspace_edges(top, ALWAYS_JOB_DEPENDENCY_TABLES)
    out: dict[str, tuple[bool, str]] = {}
    for name in names:
        built_from: set[str] = set()
        for package in ALWAYS_JOB_ROOTS[name]:
            if package in edges:
                built_from |= package_closure(edges, package)
        if name == "browser_policy":
            built_from |= {p for p in edges if (workspace_packages(top).get(p) or "").startswith("crates/clients/")}
        hit = sorted(owners & built_from)
        out[name] = (True, f"changes {hit[0]}, which it is built from") if hit else (False, "only crates it is not built from change")
    return out


def bundle_bin_change(root: str, paths: list[str]) -> str | None:
    """Why the branch's changes reach a bundle bin, or None when they cannot.

    Raises when the answer cannot be computed; the caller treats that as a
    change, never as none.
    """
    for path in paths:
        if path in SHARED_BUILD_INPUTS or path.startswith(SHARED_BUILD_PREFIXES):
            return f"{path} is a build input of every bundle bin"
    top = Path(root)
    owners = []
    for path in paths:
        owner = owning_package(top, path)
        if owner is not None and owner[2] is None:
            owners.append((path, owner[0]))
    if not owners:
        return None
    feeds = bundle_bin_closure(top)
    for path, package in owners:
        if package in feeds:
            return f"{path} is in {package}, which bundle bin package {feeds[package]} is built from"
    return None


def e2e_shard_count(selected: int) -> int:
    for limit, shards in E2E_SHARD_STEPS:
        if selected <= limit:
            return shards
    return E2E_MAX_SHARDS


FN_START = re.compile(r"^[ \t]*(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)


def function_bodies(text: str) -> dict[str, str]:
    """Every `fn name` in `text` with the source up to the next `fn` at any depth (an over-read, never an under-read)."""
    starts = list(FN_START.finditer(text))
    return {m.group(1): text[m.start() : starts[i + 1].start() if i + 1 < len(starts) else len(text)] for i, m in enumerate(starts)}


PATH_ATTRIBUTE = re.compile(r"#\[path\s*=\s*\"([^\"]+)\"\s*\]")


def support_files(root: Path, declaring: Path, text: str) -> list[Path]:
    """The files `#[path = "..."]` attributes in `text` load, relative to the declaring file."""
    return [f for f in ((declaring.parent / rel).resolve() for rel in PATH_ATTRIBUTE.findall(text)) if f.is_file()]


CLI_BINARY_TOKENS = ("ryeos_binary(", "RYEOS_TEST_CLI_BINARY")


def names_prepared_cli(root: Path, path: Path) -> bool:
    """Whether a test file, or a file a `#[path]` attribute loads from it (transitively), runs the
    prepared ryeos CLI."""
    seen: set[Path] = set()
    queue = [path]
    while queue:
        f = queue.pop()
        if f in seen or not f.is_file():
            continue
        seen.add(f)
        text = f.read_text()
        if any(token in text for token in CLI_BINARY_TOKENS):
            return True
        queue += support_files(root, f, text)
    return False


def test_sources(root: Path) -> dict[str, str]:
    """Each daemon test's source: its own file, plus the body of every function it calls
    (transitively) that is defined in the same file, the family's other modules, a file a
    `#[path]` attribute loads, or the shared helpers under tests/common/. A planting function is
    one that signs; what a daemon starts with is planted by functions that do not, so the
    harness's start is not read as a plant."""
    tests = (root / E2E_COVERAGE).parent
    layout = e2e_layout(root)

    def bodies(files: list[Path]) -> dict[str, str]:
        out: dict[str, str] = {}
        for f in files:
            for fn, body in function_bodies(f.read_text()).items():
                out[fn] = out.get(fn, "") + "\n" + body
        return out

    common = bodies(sorted((tests / "common").glob("*.rs")))
    sources = {}
    for name, family in layout.items():
        path = tests / (f"{name}.rs" if family is None else f"{family}/{name}.rs")
        text = path.read_text() if path.is_file() else ""
        files = [] if family is None else sorted((tests / family).glob("*.rs"))
        reach = [path, *files]
        support: list[Path] = []
        for f in reach:
            if f.is_file():
                support += support_files(root, f, f.read_text())
        defined = {**common, **bodies(support), **bodies([f for f in files if f != path])}
        own = function_bodies(text)
        seen: set[str] = set()
        queue, gathered = [text], [text]
        while queue:
            for called in set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", queue.pop())):
                if called in defined and called not in own and called not in seen:
                    seen.add(called)
                    gathered.append(defined[called])
                    queue.append(defined[called])
        sources[name] = "\n".join(gathered)
    return sources


def derived_reach(root: Path) -> tuple[dict[str, set[str]], dict[str, list[str]]]:
    """Per daemon test: the packages its planted item kinds run through, and the kinds it plants.

    Returns ({test: packages}, {test: sorted kinds}). Raises `kind_packages.KindError` when a
    planted kind or the binaries it runs through cannot be resolved.
    """
    directories = kind_packages.kind_directories(root)
    members = workspace_packages(root)
    edges = workspace_edges(root)
    per_kind: dict[str, set[str]] = {}
    reach: dict[str, set[str]] = {}
    planted: dict[str, list[str]] = {}
    for name, text in sorted(test_sources(root).items()):
        kinds = sorted(directories[d] for d in kind_packages.planted_directories(text, set(directories)))
        packages: set[str] = set()
        for kind in kinds:
            if kind not in per_kind:
                per_kind[kind] = kind_packages.kind_packages(root, kind, PAYLOAD_OWNERSHIP, members, edges, package_closure)
            packages |= per_kind[kind]
        reach[name] = packages
        planted[name] = kinds
    return reach, planted


SUPPORT_TEXT_GLOBS = ("crates/bin/daemon/src/**/*.rs", "crates/bin/daemon/tests/**/*.rs", ".ryeos/config/development/**/*.yaml")


def support_binary_packages(root: Path) -> set[str]:
    """Workspace packages whose binary the daemon's own sources, its tests or the signed product
    configs name: a test runs them (the installed CLI, a host hook) without the daemon linking them."""
    members = workspace_packages(root)
    names: dict[str, set[str]] = {}
    for package, directory in members.items():
        doc = tomllib.loads((root / directory / "Cargo.toml").read_text())
        found = {b["name"] for b in doc.get("bin", []) if isinstance(b, dict) and b.get("name")}
        if (root / directory / "src" / "main.rs").is_file():
            found.add(package)
        for name in found:
            names.setdefault(name, set()).add(package)
    text = "\n".join(f.read_text(errors="replace") for g in SUPPORT_TEXT_GLOBS for f in sorted(root.glob(g)) if f.is_file())
    out: set[str] = set()
    for name, packages in names.items():
        if re.search(rf"CARGO_BIN_EXE_{re.escape(name)}\b|\"{re.escape(name)}\"|executable:\s*{re.escape(name)}\b", text):
            out |= packages
    return out - {E2E_PACKAGE}


def inert_path(root: Path, path: str, whole: set[str]) -> bool:
    """Whether a changed file selects every daemon test through the whole closure already."""
    owner = owning_package(root, path)
    return owner is not None and owner[2] is None and owner[0] in whole


def whole_closure(root: Path) -> set[str]:
    """Every package a daemon test can exercise: the daemon's closure (normal, build and dev
    dependencies), the closure of each package the signed payload ownership builds a bundle bin
    from, and the closure of each support binary the tests name. A change to any of them selects
    every daemon test: the map keeps no hand list of which package a test drives."""
    edges = workspace_edges(root, ("dependencies", "build-dependencies", "dev-dependencies"))
    reach: set[str] = set()
    for package in [E2E_PACKAGE, *bundle_bin_packages(root), *sorted(support_binary_packages(root))]:
        reach |= package_closure(edges, package)
    return reach


def select_e2e_tests(root: str, paths: list[str]) -> tuple[list[str], list[str], str]:
    """Return (selected binaries, uncovered packages, reason).

    - A changed daemon source, manifest, or test file outside a top-level
      tests/<name>.rs (shared helpers, fixtures) selects every binary.
    - A changed tests/<name>.rs selects that binary, if it still exists.
    - Any other non-documentation change in a root-workspace package selects
      every binary when the package is in the daemon's whole closure
      (`whole_closure`), plus the binaries whose derived kind reach or `paths`
      glob matches. A package with such a change that selects nothing is
      reported as uncovered.
    """
    top = Path(root).resolve()
    layout = e2e_layout(top)
    names = sorted(layout)
    coverage = load_e2e_coverage(top)
    patterns = {name: [glob_regex(g) for g in entry["paths"]] for name, entry in coverage.items()}
    derived = derived_reach(top)[0]
    whole = whole_closure(top)
    selected: set[str] = set()
    uncovered: set[str] = set()
    for path in paths:
        if path.startswith("vendor/") or path.endswith(DOC_SUFFIXES):
            continue
        owner = owning_package(top, path)
        if owner is None:
            # Outside every package (a `#[path]` module of a daemon test, say): only a
            # `paths` glob of the map can say which binaries it feeds.
            selected |= {name for name, entry in patterns.items() if any(p.match(path) for p in entry)}
            continue
        if owner[2] is not None:
            continue  # not a root-workspace package: no daemon binary links it
        package, package_dir, _ = owner
        rel = path[len(package_dir) + 1 :] if package_dir != "." else path
        if package == E2E_PACKAGE:
            parts = rel.split("/")
            if len(parts) == 2 and parts[0] == "tests" and parts[1].endswith(".rs"):
                if parts[1][:-3] in names:
                    selected.add(parts[1][:-3])
                continue
            if len(parts) == 3 and parts[0] == "tests" and parts[2].endswith(".rs"):
                family, stem = parts[1], parts[2][:-3]
                members = [n for n, f in layout.items() if f == family]
                if members and stem == "main":
                    selected.update(members)  # the family's module list changed
                    continue
                if layout.get(stem) == family:
                    selected.add(stem)
                    continue
                if members and not (top / path).exists():
                    continue  # a module file removed with its `mod` line
                # any other file in a family directory is a helper: every binary
            if rel == E2E_COVERAGE[len(package_dir) + 1 :]:
                continue  # the map itself; the lint checks it
            if rel.startswith("tests/") or rel.startswith(E2E_EVERYTHING_PREFIXES):
                return names, [], f"{path} feeds every daemon test binary"
            continue  # benches, examples, docs inside the daemon package
        hits = {
            name
            for name, entry in coverage.items()
            if package in whole or package in derived.get(name, ()) or any(p.match(path) for p in patterns[name])
        }
        if hits:
            selected |= hits
        else:
            uncovered.add(package)
    selected &= set(names)
    reason = f"{len(selected)} of {len(names)} daemon test binaries selected by the coverage map"
    return sorted(selected), sorted(uncovered), reason


def check_e2e_coverage(root: str) -> tuple[list[str], list[str]]:
    """Return (faults, packages no test covers) for the coverage map."""
    top = Path(root).resolve()
    faults: list[str] = []
    try:
        coverage = load_e2e_coverage(top)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        return [f"{E2E_COVERAGE}: {error}"], []
    # The gate's shard settings are read at classification and a fault there falls back to the
    # whole-workspace form, so a missing or bad key would cost every gate silently: fail it here.
    try:
        sharded_budget(top)
        shard_policy(top)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        faults.append(f"{E2E_COVERAGE}: {error}")
    layout = e2e_layout(top)
    names = set(layout)
    packages = workspace_packages(top)
    tests_dir = (top / E2E_COVERAGE).parent
    # A test's reach is derived from the kinds it plants; a kind that does not resolve, or an item
    # planted through a path the scan cannot read, fails here instead of selecting nothing.
    try:
        derived_reach(top)
        for name, text in sorted(test_sources(top).items()):
            for line in kind_packages.hidden_plants(text, set(kind_packages.kind_directories(top))):
                faults.append(f"[tests.{name}] plants an item through a path built at run time ({line!r}); name the item directory in the test so the coverage map can see which kind it plants")
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        faults.append(f"{E2E_COVERAGE}: planted kinds: {error}")

    def file_of(name: str) -> str:
        family = layout.get(name)
        return f"tests/{name}.rs" if family is None else f"tests/{family}/{name}.rs"

    for main in sorted(tests_dir.glob("*/main.rs")):
        family = main.parent.name
        declared = set(family_modules(main.read_text()))
        for module in sorted(p.stem for p in main.parent.glob("*.rs") if p.name != "main.rs"):
            if module not in declared:
                faults.append(f"tests/{family}/{module}.rs is not declared `mod {module};` in tests/{family}/main.rs, so it never builds or runs")
        for module in sorted(declared):
            if not (main.parent / f"{module}.rs").is_file():
                faults.append(f"tests/{family}/main.rs declares `mod {module};` but tests/{family}/{module}.rs does not exist")
    # A top-level tests/<name>.rs is a binary of its own only for a reason, which
    # its [[test]] entry in the daemon's Cargo.toml states; any other test file
    # belongs in a family.
    manifest = tests_dir.parent / "Cargo.toml"
    declared_tests = set()
    if manifest.is_file():
        for entry in tomllib.loads(manifest.read_text()).get("test", []):
            if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                declared_tests.add(entry["path"])
    for name in sorted(n for n, family in layout.items() if family is None):
        if f"tests/{name}.rs" not in declared_tests:
            faults.append(f"tests/{name}.rs is its own test binary but has no [[test]] entry (with its reason) in the daemon's Cargo.toml: put it in a family or declare it")
    for name in sorted(names - set(coverage)):
        faults.append(f"{file_of(name)} has no [tests.{name}] entry in {E2E_COVERAGE}")
    routed = sorted(routed_names(coverage))
    if routed:
        try:
            sets = known_bundle_sets(top)
        except (OSError, RuntimeError) as error:
            faults.append(str(error))
            sets = None
        for name in routed:
            entry = coverage[name]
            if layout.get(name) is not None:
                faults.append(f"[tests.{name}] names bundle_set or isolation but is a module of family {layout[name]}: a routed test must be its own binary")
            if sets is not None and entry["bundle_set"] is not None and entry["bundle_set"] not in sets:
                faults.append(f"[tests.{name}].bundle_set {entry['bundle_set']!r} is not a set {BUNDLE_SETS} defines")
            if not entry["cli_bin"] and names_prepared_cli(top, tests_dir / f"{name}.rs"):
                faults.append(f"[tests.{name}] runs the prepared ryeos CLI but its entry lacks `cli_bin = true`, so the routed job would not build it")
    for name in sorted(set(coverage) - names):
        faults.append(f"[tests.{name}] names no test file (expected tests/{name}.rs or a family module {name})")
    files = [f for f in git(root, "ls-files", "-z").decode().split("\0") if f]
    by_path: set[str] = set()
    try:
        whole = whole_closure(top)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        faults.append(f"the daemon's whole closure cannot be read: {error}")
        whole = set()
    for name, entry in sorted(coverage.items()):
        for pattern in entry["paths"]:
            regex = glob_regex(pattern)
            matched = [f for f in files if regex.match(f)]
            if not matched:
                faults.append(f"[tests.{name}] path glob {pattern!r} matches no tracked file")
            if matched and all(inert_path(top, f, whole) for f in matched):
                faults.append(f"[tests.{name}] path glob {pattern!r} matches only files of packages in the daemon's whole closure, which already select every test: delete it")
            by_path |= {p for p, d in packages.items() if any(f.startswith(d + "/") for f in matched)}
    try:
        for suite, entry in sorted(load_full_ci(top).items()):
            for pattern in entry["paths"]:
                regex = glob_regex(pattern)
                if not any(regex.match(f) for f in files):
                    faults.append(f"[full_ci.{suite}] path glob {pattern!r} matches no tracked file")
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        faults.append(f"{E2E_COVERAGE}: {error}")
    try:
        authority = load_authority(top)
    except (ValueError, tomllib.TOMLDecodeError) as error:
        return faults + [f"{E2E_COVERAGE}: {error}"], []
    if authority is not None:
        for pattern in authority["paths"]:
            regex = glob_regex(pattern)
            if not any(regex.match(f) for f in files):
                faults.append(f"[authority] path glob {pattern!r} matches no tracked file")
        for package in authority["packages"]:
            if package not in packages:
                faults.append(f"[authority] packages names unknown package {package!r}")
        smoke = authority["smoke"]
        if smoke is not None:
            suite, test = smoke["suite"], smoke["test"]
            source = tests_dir / file_of(suite)[len("tests/"):]
            if suite not in coverage:
                faults.append(f"[authority.smoke] suite {suite!r} has no [tests.{suite}] entry")
            elif not coverage[suite]["authority"]:
                faults.append(f"[authority.smoke] smoke suite {suite!r} is not tagged authority = true")
            if not source.is_file() or not re.search(rf"\bfn {re.escape(test)}\b", source.read_text()):
                faults.append(f"[authority.smoke] smoke test {test!r} is not a function in {file_of(suite)}")
    try:
        readers = load_readers(top)
    except (ValueError, tomllib.TOMLDecodeError) as error:
        faults.append(f"{E2E_COVERAGE}: {error}")
        readers = {"fixture_globs": []}
    for pattern in readers["fixture_globs"]:
        if not any(glob_regex(pattern).match(f) for f in files):
            faults.append(f"[readers] fixture glob {pattern!r} matches no tracked file")
    covered = whole | by_path
    gaps = sorted(set(packages) - covered - {E2E_PACKAGE})
    return faults, gaps


def bundles_reason(root: str, paths: list[str]) -> str | None:
    """Why the branch needs its own bundle refresh, or None when next's state serves."""
    sources = [p for p in paths if p.startswith(BUNDLE_PREFIXES)]
    if sources:
        return f"bundle sources changed, first: {sources[0]}"
    try:
        return bundle_bin_change(root, paths)
    except Exception as error:  # a fault must not read as "next's bins serve"
        return f"could not decide whether a bundle bin is affected ({error})"


TEST_SECONDS = ".ryeos/tools/ryeos/development/runner-host/lib/workspace-test-binary-seconds.yaml"


def binary_test_seconds(root: Path) -> dict[str, float]:
    """Measured test seconds per test binary key: `<pkg>` (lib unit tests),
    `<pkg>::<test binary>` and `<pkg>::bin/<binary>`."""
    seconds: dict[str, float] = {}
    for line in (root / TEST_SECONDS).read_text().splitlines():
        m = re.fullmatch(r"\s+([A-Za-z0-9_.:/-]+):\s*([0-9]+(?:\.[0-9]+)?)\s*", line)
        if m:
            seconds[m.group(1)] = float(m.group(2))
    if not seconds:
        raise ValueError(f"{TEST_SECONDS} holds no measured seconds")
    return seconds


def selected_keys(entry: dict, keys: list[str]) -> list[str] | None:
    """The measured keys one test_packages entry runs, or None when its whole
    package runs (no args, or an argument this does not narrow by)."""
    package, args = entry["package"], list(entry.get("args") or [])
    if not args:
        return None
    chosen: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--test" and i + 1 < len(args):
            chosen.append(f"{package}::{args[i + 1]}")
            i += 2
            continue
        if arg == "--lib":
            chosen.append(package)
        elif arg == "--bins":
            chosen += [k for k in keys if k.startswith(f"{package}::bin/")]
        elif arg != "--no-tests=pass":
            return None
        i += 1
    return chosen


def sharded_budget(root: Path) -> float:
    """[merge_gate] sharded_budget_seconds: the changed-crates job's selection above which a merge gate shards."""
    table = merge_gate_table(root)
    budget = table["sharded_budget_seconds"]
    if isinstance(budget, bool) or not isinstance(budget, (int, float)) or budget <= 0:
        raise ValueError("[merge_gate] sharded_budget_seconds must be a positive number")
    return float(budget)


MERGE_GATE_KEYS = {"sharded_budget_seconds", "shard_target_seconds", "shard_count_min", "shard_count_max"}
# The whole-workspace form's shard count, used only when the shard policy cannot be read (a fault runs the form
# that runs everything, as before).
FALLBACK_TEST_SHARDS = 8


def merge_gate_table(root: Path) -> dict:
    table = tomllib.loads((root / E2E_COVERAGE).read_text()).get("merge_gate")
    if not isinstance(table, dict) or "sharded_budget_seconds" not in table or not set(table) <= MERGE_GATE_KEYS:
        raise ValueError(f"{E2E_COVERAGE} needs a [merge_gate] table of sharded_budget_seconds, shard_target_seconds, shard_count_min and shard_count_max")
    return table


def shard_policy(root: Path) -> tuple[float, int, int]:
    """[merge_gate] (shard_target_seconds, shard_count_min, shard_count_max): the measured test seconds one shard of a
    sharded selection should hold, and the fewest and most shards. Each is required; a missing or bad one names its key."""
    table = merge_gate_table(root)
    for key in ("shard_target_seconds", "shard_count_min", "shard_count_max"):
        if key not in table:
            raise ValueError(f"[merge_gate] needs {key}")
    target, low, high = table["shard_target_seconds"], table["shard_count_min"], table["shard_count_max"]
    if isinstance(target, bool) or not isinstance(target, (int, float)) or target <= 0:
        raise ValueError("[merge_gate] shard_target_seconds must be a positive number")
    for key, value in (("shard_count_min", low), ("shard_count_max", high)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"[merge_gate] {key} must be a whole number of at least 1")
    if low > high:
        raise ValueError("[merge_gate] shard_count_min is above shard_count_max")
    return float(target), low, high


def whole_repository(paths: list[str]) -> str | None:
    """Why a change is whole-repository (every test binary can be affected), or None.

    A change to a build input every package shares (the lock file, the root
    manifest, the toolchain files, cargo configuration) counts as a change to
    all of them (SHARED_BUILD_INPUTS). The size of the selection never names it.
    """
    for path in paths:
        if path in SHARED_BUILD_INPUTS or path.startswith(SHARED_BUILD_PREFIXES):
            return f"{path} is a build input every package shares"
    return None


def test_shard_count(selected_seconds: float, policy: tuple[float, int, int]) -> int:
    """How many shard jobs a sharded selection needs: its seconds over the per-shard target, within the policy's range.

    With nothing measured the most shards (the safe, whole-sized form)."""
    target, low, high = policy
    if selected_seconds <= 0:
        return high
    return max(low, min(high, math.ceil(selected_seconds / target)))


def selected_test_seconds(root: Path, entries: list[dict]) -> tuple[float, float]:
    """(selected, total): the measured seconds of the test binaries the entries select, and of the workspace.

    An entry with no args (or an argument this does not narrow by) counts its
    whole package; a selected binary, or a package, with no measurement counts
    as the mean measured package, and the total grows by the same."""
    seconds = binary_test_seconds(root)
    keys = list(seconds)
    packages: dict[str, float] = {}
    for key, value in seconds.items():
        name = key.split("::", 1)[0]
        packages[name] = packages.get(name, 0.0) + value
    mean = sum(packages.values()) / len(packages)
    selected, unmeasured = 0.0, 0
    for entry in entries:
        chosen = selected_keys(entry, keys)
        if chosen is None:
            if entry["package"] in packages:
                selected += packages[entry["package"]]
            else:
                selected += mean
                unmeasured += 1
            continue
        for key in chosen:
            if key in seconds:
                selected += seconds[key]
            else:
                selected += mean
                unmeasured += 1
    return selected, sum(packages.values()) + mean * unmeasured


def test_sharding(root: Path, entries: list[dict]) -> tuple[bool, str]:
    """Whether the merge gate runs the sharded jobs instead of the changed-crates job:
    the measured seconds of the test binaries the entries select above the budget.
    Returns the decision and its reason."""
    budget = sharded_budget(root)
    selected, total = selected_test_seconds(root, entries)
    sharded = selected > budget
    reason = (f"{selected:.0f} s of measured tests selected, budget {budget:.0f} s, "
              f"{100 * selected / total:.0f}% of the workspace's {total:.0f} s: "
              f"{'the sharded jobs' if sharded else 'the changed-crates job'}")
    return sharded, reason


def classify(root: str, base_ref: str) -> tuple[str, list[str], str, bool, str]:
    """Return (mode, changed paths, reason, bundles_changed, bundles reason)."""
    if not base_ref or base_ref.startswith("-"):
        return "full", [], f"unusable base ref {base_ref!r}", True, "no usable base ref"
    try:
        base = git(root, "merge-base", "HEAD", base_ref).decode().strip()
    except Exception as error:  # missing ref, no common ancestor, git failure
        return "full", [], f"no merge base with {base_ref} ({error})", True, "no merge base"
    if not base:
        return "full", [], f"no merge base with {base_ref}", True, "no merge base"
    out = git(root, "diff", "--name-only", "--no-renames", "-z", base, "HEAD")
    paths = sorted(name for name in out.decode().split("\0") if name)
    if not paths:
        return "full", paths, "no changed paths", True, "no changed paths"
    why = bundles_reason(root, paths)
    bundles_changed = why is not None
    why = why or "no changed path reaches a bundle source or bundle bin"
    outside = [p for p in paths if not p.startswith(UI_PREFIXES)]
    if outside:
        return "full", paths, f"paths outside the UI set, first: {outside[0]}", bundles_changed, why
    try:
        top = Path(root).resolve()
        readers = data_reader_paths(top, workspace_packages(top), paths)
    except BaseException as error:  # a fault in finding readers is doubt: full
        return "full", paths, f"readers of the changed data not found ({error})", bundles_changed, why
    unrun = {name: path for name, path in readers.items() if name not in UI_GATE_PACKAGES}
    if unrun:
        name = sorted(unrun)[0]
        return "full", paths, f"{name} reads {unrun[name]}, and the UI-only gate does not run {name}", bundles_changed, why
    return "ui-only", paths, "every changed path is in the UI set", bundles_changed, why


def test_legs(packages: list[dict] | None) -> str:
    """The changed-crates job's legs, as JSON: each leg is a job that runs its entries.

    The packages with no narrowing arguments, and any other workspace's
    packages, share one leg; each package that carries its own arguments (the
    daemon's tests, the guard binaries added for a Rust change) is a leg of its
    own, so the guards run beside the rest, not after it. An unreadable
    selection is one leg that says ERROR, which fails the job.
    """
    if packages is None:
        return json.dumps([{"name": "ERROR", "packages": "ERROR"}], separators=(",", ":"))
    shared = [p for p in packages if p["manifest"] is not None or not p["args"]]
    legs = [{"name": "crates", "packages": shared}] if shared else []
    legs += [{"name": p["package"], "packages": [p]} for p in packages if p["manifest"] is None and p["args"]]
    return json.dumps(legs or [{"name": "none", "packages": []}], separators=(",", ":"))


def selection(
    root: str, base_ref: str, paths: list[str], mode: str, rule: str, reason: str, base: str | None = None
) -> dict:
    """Compute what the merge gate runs for the changed `paths`.

    `base` is the revision the paths are measured from; when None it is the
    merge base of HEAD and `base_ref`. Every part fails closed on its own:
    a fault leaves that part as "ERROR" (and its parsed form as None) rather
    than as "nothing to run". `guard_only` names the packages present only
    because the workspace source guards were added. `reason` is extended when package detection
    fails and returned in the result.
    """
    try:
        if not paths and reason != "no changed paths":
            raise RuntimeError(reason)
        pkg_base = base
        if pkg_base is None:
            pkg_base = git(root, "merge-base", "HEAD", base_ref).decode().strip() if paths else ""
        packages = touched_packages(root, pkg_base, paths, rule)
        if mode == "ui-only":
            packages = [p for p in packages if p["package"] not in UI_GATE_PACKAGES]
        before_guards = {p["package"] for p in packages}
        packages = add_source_guards(root, paths, packages)
        guard_only = {p["package"] for p in packages} - before_guards
        packages = add_authority_packages(root, pkg_base, paths, packages)
        packages = add_reader_packages(root, paths, packages)
        test_packages = json.dumps(packages, separators=(",", ":"))
    except BaseException as error:  # a fault must not read as "no tests to run"
        packages, test_packages, guard_only = None, "ERROR", set()
        reason += f"; test package detection failed: {error}"
    try:
        if test_packages == "ERROR":
            raise RuntimeError("no package list")
        on, sharding_reason = test_sharding(Path(root).resolve(), json.loads(test_packages))
        test_sharded = "true" if on else "false"
    except BaseException as error:  # a fault shards, never the single job that runs past its limit
        test_sharded, sharding_reason = "true", f"sharding decision failed ({error}): the workspace archive and shards"
    # Whole-repository: a shared build input changed; any fault reads as whole,
    # the form that runs everything. Otherwise a sharded selection gets as many
    # shards as its measured seconds need.
    try:
        why_whole = whole_repository(paths)
        test_whole = "true" if why_whole else "false"
        policy = shard_policy(Path(root).resolve())
        if why_whole:
            test_shard_total, whole_reason = policy[2], why_whole
        else:
            if test_packages == "ERROR":
                raise RuntimeError("no package list")
            picked, _ = selected_test_seconds(Path(root).resolve(), json.loads(test_packages))
            test_shard_total = test_shard_count(picked, policy)
            whole_reason = f"{picked:.0f} s selected over {test_shard_total} shards"
    except BaseException as error:
        test_whole, test_shard_total, whole_reason = "true", FALLBACK_TEST_SHARDS, f"whole-repository decision failed ({error})"
    if test_whole == "true":
        # Whatever made the run whole (a shared build input has no owning package, so the selection is empty; or a
        # fault above): it runs the whole workspace in the sharded jobs, never the changed-crates job over a
        # selection that cannot be trusted.
        test_sharded = "true"
    try:
        if not paths and reason != "no changed paths":
            raise RuntimeError(reason)
        e2e, uncovered, e2e_reason = select_e2e_tests(root, paths)
        auth_base = base
        if auth_base is None:
            auth_base = git(root, "merge-base", "HEAD", base_ref).decode().strip()
        authority = select_authority(root, auth_base, paths)
        suites = authority["suites"]
        if authority["selected"]:
            e2e = sorted(set(e2e) | set(authority["tests"]) & set(e2e_test_names(Path(root).resolve())))
            e2e_reason += f"; authority change: {authority['reason']}"
        process_scope_suites = json.dumps(suites, separators=(",", ":"))
        top = Path(root).resolve()
        coverage = load_e2e_coverage(top)
        routed = routed_names(coverage)
        layout = e2e_layout(top)
        e2e_routed = json.dumps(routed_groups(coverage, e2e), separators=(",", ":"))
        e2e_routed_all = json.dumps(routed_groups(coverage, sorted(layout)), separators=(",", ":"))
        # The ordinary shards never run a routed test (each is its own binary).
        e2e_exclude = " | ".join(f"binary({n})" for n in sorted(routed & set(layout)))
        e2e_names = list(e2e)
        e2e = [n for n in e2e if n not in routed]
        e2e_tests = json.dumps(e2e, separators=(",", ":"))
        binaries, e2e_filter = e2e_binaries_and_filter(layout, e2e)
        e2e_binaries = json.dumps(binaries, separators=(",", ":"))
        # Never empty: a matrix with no values is a workflow error even when the job is skipped.
        e2e_shards = json.dumps(list(range(1, e2e_shard_count(len(e2e)) + 1)))
        e2e_uncovered = json.dumps(uncovered, separators=(",", ":"))
    except BaseException as error:  # a fault must not read as "no e2e tests"
        e2e_names = None
        e2e_tests, e2e_shards, e2e_uncovered = "ERROR", "[1]", "[]"
        e2e_binaries, e2e_filter = "ERROR", "ERROR"
        e2e_routed, e2e_routed_all, e2e_exclude = "ERROR", "ERROR", "ERROR"
        process_scope_suites, authority = "ERROR", {"selected": False, "packages": []}
        e2e_reason = f"e2e selection failed: {error}"
    try:
        if not paths and reason != "no changed paths":
            raise RuntimeError(reason)
        suites = select_full_ci_suites(root, paths)
        # A selected e2e binary the crash chain runs compiles empty in the ordinary shards, so
        # selecting it without the chain would run it nowhere: the chain follows the selection.
        chain_binaries = crash_chain_binaries(Path(root).resolve())
        picked = sorted(set(json.loads(e2e_binaries) if e2e_binaries != "ERROR" else []) & chain_binaries)
        if picked and not suites["crash"][0]:
            suites["crash"] = (True, "the e2e selection names binaries the crash chain runs: " + ", ".join(picked))
        suite_values = {n: ("true" if on else "false") for n, (on, _) in suites.items()}
        suite_reasons = {n: why for n, (_, why) in suites.items()}
    except BaseException as error:  # a fault must not read as "the suite is not needed"
        suites = None
        suite_values = {n: "ERROR" for n in FULL_CI_SUITES}
        suite_reasons = {n: f"selection failed: {error}" for n in FULL_CI_SUITES}
    try:
        always = select_always_jobs(root, paths)
        always_values = {n: ("true" if on else "false") for n, (on, _) in always.items()}
        always_reasons = {n: why for n, (_, why) in always.items()}
    except BaseException as error:  # a fault must not read as "the job cannot fail"
        always_values = {n: "ERROR" for n in ALWAYS_JOB_ROOTS}
        always_reasons = {n: f"selection failed: {error}" for n in ALWAYS_JOB_ROOTS}
    return {
        "always_values": always_values,
        "always_reasons": always_reasons,
        "reason": reason,
        "packages": packages,
        "guard_only": guard_only,
        "test_packages": test_packages,
        "test_legs": test_legs(packages),
        "test_sharded": test_sharded,
        "sharding_reason": sharding_reason,
        "test_whole": test_whole,
        "test_shard_total": test_shard_total,
        "whole_reason": whole_reason,
        "e2e_names": e2e_names,
        "e2e_tests": e2e_tests,
        "e2e_shards": e2e_shards,
        "e2e_uncovered": e2e_uncovered,
        "e2e_binaries": e2e_binaries,
        "e2e_filter": e2e_filter,
        "e2e_routed": e2e_routed,
        "e2e_routed_all": e2e_routed_all,
        "e2e_exclude": e2e_exclude,
        "e2e_reason": e2e_reason,
        "process_scope_suites": process_scope_suites,
        "suite_values": suite_values,
        "suite_reasons": suite_reasons,
    }


GATE_WIRING_FILES = (
    ".github/workflows/ci.yml",
    E2E_COVERAGE,
    PAYLOAD_OWNERSHIP,
    BUNDLE_SETS,
    "Cargo.toml",
    "Cargo.lock",
    "Cargo.lock.freeze",
    "clippy.toml",
    "deny.toml",
    ".gitleaks.toml",
    ".ryeos/PUBLISHER_TRUST.toml",
)
GATE_WIRING_PREFIXES = (
    ".github/actions/",
    ".ryeos/tools/ryeos/development/repository-validation/",
    ".ryeos/tools/ryeos/development/runner-host/",
    ".ryeos/tools/ryeos/development/dev-host/",
    # Maintainer helpers the static job runs (official claims, signing checks).
    ".ryeos/tools/ryeos/development/maintainer/",
    ".ryeos/tools/ryeos/development/browser-assets-production/",
    ".ryeos/tools/ryeos/development/release-rollover/",
    ".ryeos/config/development/",
    "rust-toolchain",
    ".cargo/",
    "scripts/",
    # The whole of deploy/: the gate runs its install test, and a matrix
    # label names the directory.
    "deploy/",
    # The static job's unittest discovery runs everything under tests/.
    "tests/",
    # The static job installs and tests the MCP integration on every gate.
    "integrations/",
)
# Files the workspace source guards read besides the Rust sources under
# crates/ and tests/.
GUARD_INPUT_FILES = ("crates/daemon/ryeos-app/src/seat_authority.rs",)
FULL_COMMIT_ID = re.compile(r"[0-9a-f]{40}")


def is_gate_wiring(path: str) -> bool:
    """Whether a path is part of how the merge gate itself runs."""
    return (
        path in GATE_WIRING_FILES
        or path.startswith(GATE_WIRING_PREFIXES)
        or path.rsplit("/", 1)[-1].startswith("Dockerfile")
    )


# Repository paths the workflow names that are selected by other rules rather
# than being part of how the gate itself runs.
CI_PATH_EXEMPTIONS = {
    "crates/": "selected by the package rules",
    "bundles/": "selected by the bundle rules",
}
CI_TOKEN_SPLIT = re.compile(r"""[\s"'`=:,;()<>|&\[\]]+|\$\{\{|\}\}""")




# A mapping that holds one of these keys is a job or a step, so its `name:` is
# a label; anywhere else (matrix entries, `with`, `env`) a `name:` is a value.
CI_LABEL_SIBLINGS = ("steps", "runs-on", "run", "uses")
# A variable that starts a path: `$VAR/`, `${VAR}/` or `${{ expression }}/`.
CI_VARIABLE_PREFIX = re.compile(r"(?<![\w/.\-])(?:\$\{\{[^}]*\}\}|\$\{\w+\}|\$\w+)/+")
CI_PYTHON_MODULE = re.compile(r"(?:^|\s)-m\s+([A-Za-z_][\w.]*)")


def ci_path_strings(node) -> list[str]:
    """Every string value in the workflow except job and step `name:` labels
    (where prose lives); a path reached through a matrix, an `if:` or an
    output is read like one in a `run:`."""
    out: list[str] = []
    if isinstance(node, dict):
        label = any(key in node for key in CI_LABEL_SIBLINGS)
        for key, value in node.items():
            if key == "name" and label:
                continue
            out += ci_path_strings(value)
    elif isinstance(node, list):
        for value in node:
            out += ci_path_strings(value)
    elif isinstance(node, str):
        out.append(node)
    return out


def ci_named_paths(text: str, tracked: list[str]) -> list[str]:
    """Every token in the workflow's run-or-point-at-files values that names a
    tracked repository path.

    A token counts when it equals a tracked file or is a directory that
    contains tracked files; globs and variables cut it at their first
    wildcard. A leading variable prefix is dropped first. A token with a `/`
    that names nothing tracked (a generated file, a cut glob) resolves to its
    nearest tracked ancestor directory, never the repository root. A
    `python -m a.b` module is read as the path `a/b`.
    """
    import yaml

    files = set(tracked)
    directories = {f.rsplit("/", 1)[0] + "/" for f in tracked if "/" in f}
    for directory in list(directories):
        parts = directory.rstrip("/").split("/")
        directories.update("/".join(parts[:i]) + "/" for i in range(1, len(parts)))
    found = set()

    def resolve(bare: str, module: bool = False) -> None:
        if bare in files:
            found.add(bare)
            return
        if bare and bare + "/" in directories:
            found.add(bare + "/")
            return
        if "/" not in bare:
            return
        parts = bare.split("/")
        for i in range(len(parts), 0, -1):
            prefix = "/".join(parts[:i])
            if module and i == len(parts) and prefix + ".py" in files:
                found.add(prefix + ".py")
                return
            if prefix in files:
                found.add(prefix)
                return
            if prefix + "/" in directories:
                found.add(prefix + "/")
                return

    for value in ci_path_strings(yaml.safe_load(text)):
        for module in CI_PYTHON_MODULE.findall(value):
            resolve(module.replace(".", "/"), module=True)
        stripped = value
        while True:
            again = CI_VARIABLE_PREFIX.sub("", stripped)
            if again == stripped:
                break
            stripped = again
        for raw in CI_TOKEN_SPLIT.split(stripped):
            token = re.split(r"[*{$]", raw)[0]
            token = token.rstrip("\\")
            while token.startswith("./"):
                token = token[2:]
            token = token.rstrip(".,;)")
            if not token or token.startswith("/"):
                continue
            resolve(token.rstrip("/"))
    return sorted(found)


def unlisted_ci_paths(text: str, tracked: list[str]) -> list[str]:
    """Named paths that are neither gate wiring nor selected by another rule."""
    return [
        path for path in ci_named_paths(text, tracked)
        if not is_gate_wiring(path) and not path.startswith(tuple(CI_PATH_EXEMPTIONS))
    ]


def named_by_ci(path: str, named: list[str]) -> bool:
    """Whether a path is, or is under, a file or directory the workflow names.
    The bare `crates/` and `bundles/` roots are selected by the package and
    bundle rules, so only entries deeper than them count."""
    for entry in named:
        if entry in CI_PATH_EXEMPTIONS:
            continue
        if path == entry or (entry.endswith("/") and path.startswith(entry)):
            return True
    return False


def guard_files(root: str, paths: list[str]) -> list[str]:
    """The paths the workspace source guards are made of or read besides crates/ Rust."""
    top = Path(root).resolve()
    members = workspace_packages(top)
    directories = set()
    for package, binary, rel, reach in discover_guards(top):
        if reach == "workspace":
            tests = f"{members[package]}/tests/"
            directories.add(f"{tests}{binary}/" if rel != f"{tests}{binary}.rs" else rel)
    return sorted(p for p in paths if p.startswith(tuple(directories)) or p in GUARD_INPUT_FILES)


def git_ok(root: str, *args: str) -> bool:
    return subprocess.run(["git", "-C", root, *args], capture_output=True).returncode == 0


def automatic_tree(root: str, first: str, second: str) -> str:
    made = subprocess.run(["git", "-C", root, "merge-tree", "--write-tree", first, second], capture_output=True, text=True)
    return made.stdout.split("\n", 1)[0].strip() if made.returncode == 0 else ""


def delta_since(root: str, old: str, base_ref: str) -> tuple[bool, list[str], str]:
    """Decide whether a re-merged branch needs a fresh gate.

    The branch's gate was green at `old`; HEAD is the tip after re-merging
    `base_ref`. Returns (regate, finding lines, case). It answers False only
    when HEAD differs from `old` by nothing but automatic merges of the base
    ref and the new base commits touch none of what the branch's own diff
    selects, directly or through a workspace dependency. Every doubt returns
    True.
    """
    found: list[str] = []

    def again(reason: str) -> tuple[bool, list[str], str]:
        found.append(reason)
        return True, found, f"re-gate: {reason}"

    if not base_ref or base_ref.startswith("-"):
        return again("unusable base ref")
    if not FULL_COMMIT_ID.fullmatch(old or ""):
        return again("old tip must be a full commit id")
    verified = subprocess.run(["git", "-C", root, "rev-parse", "--verify", f"{old}^{{commit}}"], capture_output=True, text=True)
    if verified.returncode != 0 or verified.stdout.strip() != old:
        return again("old tip is not a commit")
    short = old[:10]
    if not git_ok(root, "merge-base", "--is-ancestor", old, "HEAD"):
        return again("old tip is not an ancestor")
    own = git(root, "rev-list", f"{old}..HEAD", "--not", base_ref).decode().split()
    loose = []
    for commit in own:
        parents = git(root, "rev-list", "--parents", "-n", "1", commit).decode().split()[1:]
        if len(parents) < 2:
            loose.append(commit[:10])
            continue
        if len(parents) > 2:
            return again(f"merge {commit[:10]} has more than two parents")
        if not git_ok(root, "merge-base", "--is-ancestor", old, parents[0]):
            return again(f"merge {commit[:10]} does not keep the old tip on its first-parent line")
        actual = git(root, "rev-parse", f"{commit}^{{tree}}").decode().strip()
        forward = automatic_tree(root, parents[0], parents[1])
        reverse = automatic_tree(root, parents[1], parents[0])
        if not forward or forward != actual or reverse != actual:
            return again(f"merge {commit[:10]} differs from the automatic merge")
    if loose:
        return again(f"branch commits since the old tip: {' '.join(loose)}")
    mode, paths, reason, bundles_changed, _ = classify(root, base_ref)
    if not paths:
        return again(f"the branch has no changed paths ({reason})")
    out = git(root, "diff", "--name-only", "--no-renames", "-z", old, "HEAD")
    delta = sorted(name for name in out.decode().split("\0") if name)
    if not delta:
        return False, found, f"no re-gate: no paths changed since {short}"
    for path in delta:
        if is_gate_wiring(path):
            return again(f"next changed the gate's own wiring or the dependency set: {path}")
    try:
        workflow = git(root, "show", "HEAD:.github/workflows/ci.yml").decode()
        tracked = [n for n in git(root, "ls-files", "-z").decode().split("\0") if n]
        named = ci_named_paths(workflow, tracked)
    except BaseException as error:
        return again(f"the workflow's named paths could not be read: {error}")
    for path in delta:
        if named_by_ci(path, named):
            return again(f"next changed a path the gate runs or reads: {path} (named by ci.yml)")
    if all(
        p.endswith(DOC_SUFFIXES) and not p.startswith(("crates/", "bundles/", ".ryeos/")) for p in delta
    ):
        return False, found, f"no re-gate: next's commits since {short} change documentation only"
    for path in paths:
        if is_gate_wiring(path) or named_by_ci(path, named):
            return again(f"the branch changes a path the gate runs or reads: {path}")
    branch_base = git(root, "merge-base", "HEAD", base_ref).decode().strip()
    branch = selection(root, base_ref, paths, mode, "wide", reason, base=branch_base)
    since = selection(root, base_ref, delta, "full", "wide", "", base=old)
    if branch["packages"] is None or since["packages"] is None:
        return again("package selection failed on one side")
    if branch["e2e_names"] is None or since["e2e_names"] is None:
        return again("e2e selection failed on one side")
    if "ERROR" in branch["suite_values"].values() or "ERROR" in since["suite_values"].values():
        return again("full-CI suite selection failed on one side")
    since_bundles = bundles_reason(root, delta) is not None
    # The source guards run on any Rust change, so a package that is only
    # there to carry them would intersect on every pair of Rust changes.
    branch_packages = {p["package"] for p in branch["packages"]} - branch["guard_only"]
    if mode == "ui-only":
        # The UI-only gate tests these crates in its own job.
        branch_packages |= set(UI_GATE_PACKAGES)
    since_packages = {p["package"] for p in since["packages"]} - since["guard_only"]
    branch_suites = [n for n in FULL_CI_SUITES if branch["suite_values"][n] == "true"]
    since_suites = [n for n in FULL_CI_SUITES if since["suite_values"][n] == "true"]
    for side, empty in (
        ("the branch", not (branch["packages"] or branch["e2e_names"] or branch_suites or bundles_changed)),
        (f"next since {short}", not (since["packages"] or since["e2e_names"] or since_suites or since_bundles)),
    ):
        if empty:
            return again(f"the selection of {side} is empty although its paths changed")
    shared_packages = sorted(branch_packages & since_packages)
    shared_e2e = sorted(set(branch["e2e_names"]) & set(since["e2e_names"]))
    shared_suites = [n for n in branch_suites if n in since_suites]
    edges = workspace_edges(Path(root).resolve(), READER_DEPENDENCY_KINDS)
    linked = []
    for mine in sorted(branch_packages):
        for theirs in sorted((package_closure(edges, mine) & since_packages) - {mine}):
            linked.append(f"{mine} (branch) depends on {theirs} (next)")
    for theirs in sorted(since_packages):
        for mine in sorted((package_closure(edges, theirs) & branch_packages) - {theirs}):
            linked.append(f"{theirs} (next) depends on {mine} (branch)")
    guards_next = guard_files(root, delta)
    guards_branch = guard_files(root, paths)
    rust_branch = any(p.startswith("crates/") and p.endswith(".rs") for p in paths)
    rust_next = any(p.startswith("crates/") and p.endswith(".rs") for p in delta)
    if guards_next and rust_branch:
        found.append(f"next changed a source guard test ({guards_next[0]}) and the branch changes crates Rust")
    if guards_branch and rust_next:
        found.append(f"the branch changed a source guard test ({guards_branch[0]}) and next changes crates Rust")
    if shared_packages:
        found.append(f"packages in both selections: {', '.join(shared_packages)}")
    found.extend(linked)
    if shared_e2e:
        found.append(f"e2e tests in both selections: {', '.join(shared_e2e)}")
    if shared_suites:
        found.append(f"full-CI suites on in both: {', '.join(shared_suites)}")
    if bundles_changed and since_bundles:
        found.append("both refresh bundles")
    found.append(
        f"selection sizes: branch {len(branch_packages)} packages, {len(set(branch['e2e_names']))} e2e tests;"
        f" next since {short} {len(since_packages)} packages, {len(set(since['e2e_names']))} e2e tests"
        f" ({len(delta)} paths)"
    )
    if len(found) > 1:
        return True, found, f"re-gate: {found[0]}"
    return False, found, f"no re-gate: next's commits since {short} touch none of the branch's selection"


def print_delta_since(root: str, old: str, base_ref: str) -> None:
    try:
        regate, found, case = delta_since(root, old, base_ref)
    except BaseException as error:  # any fault means a fresh gate
        regate, found, case = True, [f"classifier error: {error}"], f"re-gate: classifier error: {error}"
    print(f"regate={'true' if regate else 'false'}")
    for line in found:
        print(f"# delta-since: {line}")
    print(f"# delta-since: case: {case}")
    sys.stdout.flush()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-ref", default="origin/next")
    parser.add_argument("--root", default=".")
    parser.add_argument("--rule", choices=("wide", "narrow"), default="wide")
    parser.add_argument("--check-e2e-coverage", action="store_true")
    parser.add_argument("--delta-since", metavar="OLD")
    args = parser.parse_args()
    if args.delta_since is not None:
        print_delta_since(args.root, args.delta_since, args.base_ref)
        return
    if args.check_e2e_coverage:
        faults, gaps = check_e2e_coverage(args.root)
        for fault in faults:
            print(f"error: {fault}")
        print(f"{len(gaps)} workspace package(s) no daemon e2e test covers (a report, not a failure):")
        for gap in gaps:
            print(f"  {gap}")
        sys.exit(1 if faults else 0)
    try:
        mode, paths, reason, bundles_changed, bundles_why = classify(args.root, args.base_ref)
    except BaseException as error:  # any fault means the full gate
        mode, paths, reason, bundles_changed = "full", [], f"classifier error: {error}", True
        bundles_why = "classifier error"
    sel = selection(args.root, args.base_ref, paths, mode, args.rule, reason)
    reason = sel["reason"]
    test_packages, e2e_tests, e2e_shards = sel["test_packages"], sel["e2e_tests"], sel["e2e_shards"]
    test_sharded, sharding_reason = sel["test_sharded"], sel["sharding_reason"]
    e2e_uncovered, e2e_binaries, e2e_filter = sel["e2e_uncovered"], sel["e2e_binaries"], sel["e2e_filter"]
    e2e_routed, e2e_routed_all, e2e_exclude = sel["e2e_routed"], sel["e2e_routed_all"], sel["e2e_exclude"]
    e2e_reason, process_scope_suites = sel["e2e_reason"], sel["process_scope_suites"]
    suite_values, suite_reasons = sel["suite_values"], sel["suite_reasons"]
    print(f"test_packages={test_packages}")
    print(f"test_legs={sel['test_legs']}")
    print(f"test_sharded={test_sharded}")
    print(f"test_whole_repository={sel['test_whole']}")
    print(f"test_shard_count={sel['test_shard_total']}")
    print(f"e2e_tests={e2e_tests}")
    print(f"e2e_binaries={e2e_binaries}")
    print(f"e2e_filter={e2e_filter}")
    print(f"e2e_routed={e2e_routed}")
    print(f"e2e_routed_all={e2e_routed_all}")
    print(f"e2e_exclude={e2e_exclude}")
    print(f"e2e_shards={e2e_shards}")
    print(f"e2e_uncovered={e2e_uncovered}")
    for name in FULL_CI_SUITES:
        print(f"{name}={suite_values[name]}")
    print(f"process_scope_suites={process_scope_suites}")
    for name in ALWAYS_JOB_ROOTS:
        print(f"{name}={sel['always_values'][name]}")
    print(f"mode={mode}")
    print(f"bundles_changed={'true' if bundles_changed else 'false'}")
    print(f"# classification: {mode} ({reason})")
    print(f"# bundles: {'refresh from the branch' if bundles_changed else 'restore next'} ({bundles_why})")
    print(f"# changed crates' tests: {sharding_reason}")
    print(f"# whole-repository: {sel['test_whole']} ({sel['whole_reason']})")
    print(f"# daemon e2e: {e2e_reason}")
    for name in FULL_CI_SUITES:
        print(f"# full-CI suite {name}: {suite_values[name]} ({suite_reasons[name]})")
    for name in ALWAYS_JOB_ROOTS:
        print(f"# always-job {name}: {sel['always_values'][name]} ({sel['always_reasons'][name]})")
    for package in json.loads(e2e_uncovered):
        print(f"# daemon e2e: no coverage-map entry covers changed package {package}")
    print(f"# changed paths ({len(paths)}):")
    for path in paths:
        print(f"#   {path}")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
