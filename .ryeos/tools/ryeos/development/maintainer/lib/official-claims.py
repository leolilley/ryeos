#!/usr/bin/env python3
# ryeos:signed:2026-12-05T03:35:46Z:e44523cb7a49cb40c4589ec9972ced2d5af0e6ba9786f1ec7a5df845da20cbb8:caNy4W0tB3E5O/gggQ6sxU3XxSvC4UkGUN9DsKycuyAvIO5UsuTSeCvphqUXfVEu7IoB0gFKNk9s6m3PhXiEDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
#
# Generates the UNSIGNED body of the official publisher's namespace claims
# document, the YAML that `ryeos init` reads from
# <source>/.ryeos/node/init/publisher-claims/official.yaml and verifies under
# the compiled-in official key (ryeos_engine::trust::PublisherClaimsDoc). This
# helper never signs and never writes into the tree: the release path signs
# the generated body with the official key.
#
# Only git-tracked bundles at the tree's HEAD are members; an untracked
# directory under bundles/ is refused (exit 3), never skipped.
#
# Each bundle under <root>/bundles/<dir>/.ryeos/manifest.source.yaml claims
# the first `/`-separated segment of its manifest `name` as a namespace, and
# each runtime-authority family its manifest declares (a non-empty list or
# map, a present state_home, operator_vault true) as that namespace's kind.
#
# Usage (from the repository root):
#   official-claims.py generate --root <tree> --out <file> [--fingerprint <hex>]
#   official-claims.py check    --root <tree> [--fingerprint <hex>]
# The fingerprint defaults to OFFICIAL_PUBLISHER_FP in
# <root>/crates/daemon/ryeos-node/src/init.rs.
# `check` compares what the manifests declare with the namespaces and
# runtime_authority in <root>/bundles/.ryeos/PUBLISHER_TRUST.toml and exits 1
# naming every difference.
import argparse
import os
import re
import subprocess
import sys
import tomllib

import yaml

INIT_RS = "crates/daemon/ryeos-node/src/init.rs"
TRUST_TOML = "bundles/.ryeos/PUBLISHER_TRUST.toml"
CLAIMS_DIR = ".ryeos/node/init/publisher-claims"
SEGMENT = re.compile(r"^[a-z0-9][a-z0-9-]*$")

# Declaration order of ryeos_engine::trust::RuntimeAuthorityKind, which is the
# order the claims document lists a namespace's kinds in.
KIND_ORDER = [
    "runtime_vault",
    "bundle_events",
    "state_home",
    "item_authoring",
    "project_snapshots",
    "route_capabilities",
    "operator_vault",
]


def fail(message):
    print(f"official-claims: {message}", file=sys.stderr)
    sys.exit(2)


def declared_kinds(authority, where):
    if authority is None:
        return set()
    if not isinstance(authority, dict):
        fail(f"{where}: runtime_authority is not a map")
    unknown = sorted(set(authority) - set(KIND_ORDER))
    if unknown:
        fail(f"{where}: unknown runtime_authority families {unknown}")
    kinds = set()
    for kind in KIND_ORDER:
        if kind not in authority:
            continue
        value = authority[kind]
        if kind == "state_home":
            present = value is not None and value is not False
        elif kind == "operator_vault":
            present = value is True
        else:
            present = bool(value)
        if present:
            kinds.add(kind)
    return kinds


def tracked_members(root):
    """Bundle directory names with a manifest tracked at the tree's HEAD."""
    result = subprocess.run(
        ["git", "-C", root, "ls-tree", "-r", "--name-only", "-z", "HEAD", "--", "bundles"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        fail(f"cannot list tracked bundles at HEAD of {root}: {result.stderr.strip()}")
    members = set()
    for name in result.stdout.split("\0"):
        parts = name.split("/")
        if len(parts) == 4 and parts[2:] == [".ryeos", "manifest.source.yaml"]:
            members.add(parts[1])
    return members


def read_bundles(root):
    """Return {namespace: set(kinds)} for every bundle under <root>/bundles."""
    bundles = os.path.join(root, "bundles")
    if not os.path.isdir(bundles):
        fail(f"no bundles directory under {root}")
    members = tracked_members(root)
    strays = sorted(
        entry
        for entry in os.listdir(bundles)
        if not entry.startswith(".")
        and os.path.isdir(os.path.join(bundles, entry))
        and entry not in members
    )
    if strays:
        print(
            "official-claims: not release members (untracked at HEAD), refusing: "
            + ", ".join(f"bundles/{entry}" for entry in strays),
            file=sys.stderr,
        )
        sys.exit(3)
    claims = {}
    for entry in sorted(members):
        directory = os.path.join(bundles, entry)
        path = os.path.join(directory, ".ryeos", "manifest.source.yaml")
        if not os.path.isfile(path):
            fail(f"member bundle {entry} has no .ryeos/manifest.source.yaml")
        with open(path, encoding="utf-8") as handle:
            manifest = yaml.safe_load(handle)
        name = manifest.get("name") if isinstance(manifest, dict) else None
        if not isinstance(name, str) or not name:
            fail(f"{path}: no bundle name")
        if name != entry:
            fail(f"{path}: name {name!r} differs from its directory {entry!r}")
        segment = name.split("/")[0]
        if not SEGMENT.match(segment):
            fail(f"{path}: namespace {segment!r} is not a lowercase segment")
        claims.setdefault(segment, set()).update(
            declared_kinds(manifest.get("runtime_authority"), path)
        )
    return claims


def official_fingerprint(root, override):
    if override:
        fingerprint = override
    else:
        path = os.path.join(root, INIT_RS)
        with open(path, encoding="utf-8") as handle:
            found = re.search(
                r'OFFICIAL_PUBLISHER_FP:\s*&str\s*=\s*"([0-9a-f]{64})"', handle.read()
            )
        if not found:
            fail(f"OFFICIAL_PUBLISHER_FP not found in {path}")
        fingerprint = found.group(1)
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        fail(f"fingerprint {fingerprint!r} is not 64 lowercase hex digits")
    return fingerprint


def render(fingerprint, claims):
    """The PublisherClaimsDoc body: fingerprint, namespaces, runtime_authority."""
    lines = [f"fingerprint: {fingerprint}"]
    namespaces = sorted(claims)
    if namespaces:
        lines.append("namespaces:")
        lines += [f"- {segment}" for segment in namespaces]
    else:
        lines.append("namespaces: []")
    granted = [s for s in namespaces if claims[s]]
    if granted:
        lines.append("runtime_authority:")
        for segment in granted:
            lines.append(f"  {segment}:")
            lines += [
                f"  - {kind}" for kind in KIND_ORDER if kind in claims[segment]
            ]
    else:
        lines.append("runtime_authority: {}")
    return "\n".join(lines) + "\n"


def read_trust(root):
    path = os.path.join(root, TRUST_TOML)
    with open(path, "rb") as handle:
        doc = tomllib.load(handle)
    namespaces = set(doc.get("namespaces", []))
    authority = {
        segment: set(kinds)
        for segment, kinds in doc.get("runtime_authority", {}).items()
        if kinds
    }
    return namespaces, authority


def differences(claims, namespaces, authority):
    problems = []
    generated = set(claims)
    for segment in sorted(generated - namespaces):
        problems.append(f"namespace {segment}: bundle present, not in {TRUST_TOML}")
    for segment in sorted(namespaces - generated):
        problems.append(f"namespace {segment}: in {TRUST_TOML}, no bundle under bundles/")
    wanted = {s: k for s, k in claims.items() if k}
    for segment in sorted(set(wanted) | set(authority)):
        have = wanted.get(segment, set())
        listed = authority.get(segment, set())
        for kind in sorted(have - listed):
            problems.append(f"runtime_authority {segment}: manifest declares {kind}, {TRUST_TOML} does not")
        for kind in sorted(listed - have):
            problems.append(f"runtime_authority {segment}: {TRUST_TOML} lists {kind}, manifest does not declare it")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0] if __doc__ else None)
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--root", required=True)
    gen.add_argument("--out", required=True)
    gen.add_argument("--fingerprint")
    chk = sub.add_parser("check")
    chk.add_argument("--root", required=True)
    chk.add_argument("--fingerprint")
    args = parser.parse_args()

    claims = read_bundles(args.root)
    if args.command == "generate":
        out = os.path.realpath(args.out)
        claims_dir = os.path.realpath(os.path.join(args.root, CLAIMS_DIR))
        if os.path.commonpath([out, claims_dir]) == claims_dir:
            fail("refusing to write inside the tree's publisher-claims directory")
        text = render(official_fingerprint(args.root, args.fingerprint), claims)
        with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        return 0
    namespaces, authority = read_trust(args.root)
    problems = differences(claims, namespaces, authority)
    for problem in problems:
        print(problem)
    if problems:
        return 1
    print(f"official-claims: {len(claims)} namespaces match {TRUST_TOML}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
