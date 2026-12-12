#!/usr/bin/env python3
# ryeos:signed:2026-12-12T05:23:13Z:724b0ea0157f513e3769e1ca0339c7f092b87c5670e66112bc5905a4063c25fe:ojdXfb7ubIJr5+5LGhluePQ8WeCoNIOVMG1HcyzdIXCZTzPCl2q6ueREq0eTIS2hkMNX+L5wX/WcHJw4Tz+PAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Count the crates each native binary links, from Cargo.lock.

    link-counts.py [--drop-edge PACKAGE:DEPENDENCY]... [--package NAME]...

A binary is a workspace package with a `src/main.rs` or a `[[bin]]` table.
The count is the transitive closure over the `dependencies` lists Cargo.lock
records, so it includes optional and target-specific dependencies that a
particular build may not link: an upper bound, not a linker map. `--drop-edge`
removes one dependency edge from the graph before counting, which is how the
"after" figure of a planned edge removal is read. `--package` adds a row for
a library package.
"""

import argparse
import pathlib
import sys
import tomllib


def load_lock(root):
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    graph = {}
    sources = {}
    for package in lock["package"]:
        name = package["name"]
        graph.setdefault(name, set()).update(
            dependency.split(" ")[0] for dependency in package.get("dependencies", [])
        )
        sources.setdefault(name, set()).add(package.get("source"))
    return graph, sources


def workspace_binaries(root):
    names = {}
    for manifest in sorted(root.glob("**/Cargo.toml")):
        if any(part in ("target", ".git", "vendor") for part in manifest.parts):
            continue
        data = tomllib.loads(manifest.read_text())
        package = data.get("package")
        if not package:
            continue
        names[package["name"]] = (
            (manifest.parent / "src" / "main.rs").exists() or "bin" in data
        )
    return names


def closure(graph, start):
    seen, stack = set(), [start]
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        stack.extend(graph.get(name, ()))
    seen.discard(start)
    return seen


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--drop-edge", action="append", default=[])
    parser.add_argument("--package", action="append", default=[])
    arguments = parser.parse_args()
    root = pathlib.Path.cwd()
    graph, sources = load_lock(root)
    for edge in arguments.drop_edge:
        package, dependency = edge.split(":", 1)
        graph[package].discard(dependency)
    workspace = workspace_binaries(root)
    rows = [name for name, is_bin in workspace.items() if is_bin]
    rows += [name for name in arguments.package if name not in rows]
    print("| package | kind | workspace crates | external crates |")
    print("|---|---|---|---|")
    for name in sorted(rows):
        linked = closure(graph, name)
        local = [dep for dep in linked if dep in workspace]
        external = [dep for dep in linked if dep not in workspace]
        kind = "binary" if workspace.get(name) else "library"
        print(f"| {name} | {kind} | {len(local)} | {len(external)} |")


if __name__ == "__main__":
    sys.exit(main())
