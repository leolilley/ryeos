#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:21Z:6f0cad5b31642854fd95a9a3d74e84a6427306131c63103d8249600edd3b977c:ed25519.56uU7q1RhnQfPnfChWgmKaHIW1glU2d2VZoY0ETH8hJlv8HP3Nmd52DPbWCRDB497PtYaIbC8XtP9zpG9RiCDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Count the crates each native binary links, from Cargo.lock.

    link-counts.py [--drop-edge PACKAGE:DEPENDENCY]... [--package NAME]...

A binary is a workspace package with a `src/main.rs` or a `[[bin]]` table.
The count is the transitive closure over the `dependencies` lists Cargo.lock
records, so it includes optional and target-specific dependencies that a
particular build may not link: an upper bound, not a linker map. Crates are
counted by distinct name (two versions of one crate count once). A package
that has no entry in Cargo.lock is printed as "not in this lock", never as 0.
A binary row is marked "bundle" when a bundle's items name one of its binaries
(`binary_ref:` or `command: bin:`). `--drop-edge`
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


def bundle_binary_names(root):
    names = set()
    for item in (root / "bundles").glob("**/.ryeos/**/*"):
        if not item.is_file() or item.suffix not in (".yaml", ".yml"):
            continue
        for line in item.read_text(errors="ignore").splitlines():
            line = line.strip()
            if line.startswith("binary_ref:"):
                names.add(line.split(":", 1)[1].strip().strip("\"").split("/")[-1])
            elif line.startswith("command:") and "bin:" in line:
                names.add(line.split("bin:", 1)[1].strip().strip("\""))
    return names


def packages_of_binaries(root, binaries):
    owners = set()
    for manifest in sorted(root.glob("**/Cargo.toml")):
        if any(part in ("target", ".git", "vendor") for part in manifest.parts):
            continue
        data = tomllib.loads(manifest.read_text())
        package = data.get("package")
        if not package:
            continue
        declared = {package["name"]} | {b["name"] for b in data.get("bin", [])}
        if declared & binaries:
            owners.add(package["name"])
    return owners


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
    shipping = packages_of_binaries(root, bundle_binary_names(root))
    print("| package | kind | named by a bundle | workspace crates | external crates |")
    print("|---|---|---|---|---|")
    for name in sorted(rows):
        kind = "binary" if workspace.get(name) else "library"
        ships = "bundle" if name in shipping else "-"
        if name not in graph:
            print(f"| {name} | {kind} | {ships} | not in this lock | not in this lock |")
            continue
        linked = closure(graph, name)
        local = [dep for dep in linked if dep in workspace]
        external = [dep for dep in linked if dep not in workspace]
        print(f"| {name} | {kind} | {ships} | {len(local)} | {len(external)} |")


if __name__ == "__main__":
    sys.exit(main())
