# ryeos:signed:2026-12-26T05:27:11Z:41ebc54593ce3a4345ed7eb01976aa940f421095fd99738a9da8d085c3766970:ed25519.G+zye0tnSNKf6U2cfIvkVB5ddqrjaYwSBITcdjUufyVjECvxWnhBfanD4etZdkTnDSWJQykHlUNW1XmRLnZpAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
"""Which Cargo packages an item kind runs through, and which kinds a daemon test plants.

The merge gate's daemon test map names, per test binary, the packages whose
change must select it. A test that plants an item of some kind runs that
item through the kind's parser, composer, launch preparer and runtime, so the
packages those binaries are built from belong in its reach whether or not a
hand-written list remembers them. This module derives them from the shipped
items, never from a second list:

- a kind schema (`bundles/*/.ryeos/node/engine/kinds/<kind>/<kind>.kind-schema.yaml`)
  names its item directory (`location.directory`) and every `parser:` and
  `handler:` item it uses;
- a runtime item (`bundles/*/.ryeos/runtimes/*.yaml`) with `serves: <kind>` adds
  its own binary and the handlers it names (the launch preparer);
- a parser item names the handler that reads it;
- a handler or runtime item's `binary_ref` names a binary, and the signed
  payload ownership says which Cargo package builds it;
- the package and every workspace package it is built from is the reach.

Anything that does not resolve raises `KindError`: an unresolvable kind fails
the lint, it never selects nothing.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

KIND_SCHEMAS = "bundles/*/.ryeos/node/engine/kinds/*/*.kind-schema.yaml"
RUNTIMES = "bundles/*/.ryeos/runtimes/*.yaml"
ITEM_REF = re.compile(r"\b(handler|parser):([A-Za-z0-9_][A-Za-z0-9_/.-]*)")
SERVES = re.compile(r"^serves:\s*(\S+)\s*$", re.M)
BINARY_REF = re.compile(r"^binary_ref:\s*\S*?([A-Za-z0-9_.-]+)\s*$", re.M)
LOCATION_DIRECTORY = re.compile(r"^location:\s*\n\s+directory:\s*(\S+)\s*$", re.M)
TARGET_KIND = re.compile(r"\btarget_kind:\s*(\S+)")
PAYLOAD_BINARY = re.compile(r"binary:\s*(\S+)\s*\n\s*cargo_package:\s*(\S+)\s*\n\s*build_class:\s*\S+\s*\n\s*cargo_features:\s*\[([^\]]*)\]")
# Where a test writes an item: the path of the item directory under `.ryeos`.
DYNAMIC_ITEM_DIRECTORY = re.compile(r"\.ryeos/\{")


class KindError(ValueError):
    """A kind, item or binary the derivation cannot resolve."""


def read_kinds(root: Path) -> dict[str, dict]:
    """Every kind schema as {kind: {"directory", "text", "path"}}."""
    kinds: dict[str, dict] = {}
    for path in sorted(root.glob(KIND_SCHEMAS)):
        kind = path.name[: -len(".kind-schema.yaml")]
        text = path.read_text()
        match = LOCATION_DIRECTORY.search(text)
        if match is None:
            raise KindError(f"{path.relative_to(root)} names no location.directory")
        kinds[kind] = {"directory": match.group(1), "text": text, "path": path.relative_to(root).as_posix()}
    return kinds  # a tree with no kind schema has no kind to plant


def kind_directories(root: Path) -> dict[str, str]:
    """Map each item directory to its kind."""
    out: dict[str, str] = {}
    for kind, info in read_kinds(root).items():
        if info["directory"] in out:
            raise KindError(f"item directory {info['directory']} belongs to two kinds: {out[info['directory']]} and {kind}")
        out[info["directory"]] = kind
    return out


def binary_packages(root: Path, ownership: str) -> dict[str, tuple[str, tuple[str, ...]]]:
    """Map each shipped native binary to (the Cargo package that builds it, the features it is built with)."""
    text = (root / ownership).read_text()
    out = {}
    for name, package, features in PAYLOAD_BINARY.findall(text):
        out[name.strip("\"'")] = (package.strip("\"'"), tuple(f.strip().strip("\"'") for f in features.split(",") if f.strip()))
    if len(out) != text.count("binary:"):
        raise KindError(f"{ownership} has a payload entry this cannot read")
    return out


def enabled_dependencies(root: Path, package_dir: str, features: tuple[str, ...]) -> set[str]:
    """Names of the dependencies a package pulls in with `features` and no default features:
    every non-optional one and each optional one a selected feature turns on."""
    doc = tomllib.loads((root / package_dir / "Cargo.toml").read_text())
    table = doc.get("features", {})
    on: set[str] = set()
    stack = list(features)
    while stack:
        feature = stack.pop()
        for item in table.get(feature, [feature] if feature in doc.get("dependencies", {}) else []):
            if item.startswith("dep:"):
                on.add(item[4:])
            elif item in table:
                stack.append(item)
            else:
                on.add(item.split("/")[0].rstrip("?"))
    deps = set()
    for key, spec in doc.get("dependencies", {}).items():
        if not (isinstance(spec, dict) and spec.get("optional") is True) or key in on:
            deps.add(key)
    return deps


def item_file(root: Path, directory: str, ref: str) -> Path:
    """The one file that holds item `ref` of the kind stored in `directory`."""
    found = sorted(root.glob(f"bundles/*/.ryeos/{directory}/{ref}.yaml"))
    if len(found) != 1:
        raise KindError(f"{directory[:-1]}:{ref} resolves to {len(found)} items, not one")
    return found[0]


def handler_binaries(root: Path, text: str, seen: set[str]) -> set[str]:
    """Every binary named by the parser and handler items `text` refers to, transitively."""
    binaries: set[str] = set()
    for word, ref in ITEM_REF.findall(text):
        if (word, ref) in seen:
            continue
        seen.add((word, ref))  # type: ignore[arg-type]
        body = item_file(root, "parsers" if word == "parser" else "handlers", ref).read_text()
        match = BINARY_REF.search(body)
        if match:
            binaries.add(match.group(1))
        binaries |= handler_binaries(root, body, seen)  # type: ignore[arg-type]
    return binaries


def kind_binaries(root: Path, kind: str, kinds: dict[str, dict] | None = None, seen_kinds: set[str] | None = None) -> set[str]:
    """The native binaries items of `kind` run through."""
    kinds = kinds if kinds is not None else read_kinds(root)
    seen_kinds = seen_kinds if seen_kinds is not None else set()
    if kind not in kinds:
        raise KindError(f"kind {kind} has no kind schema")
    if kind in seen_kinds:
        return set()
    seen_kinds.add(kind)
    texts = [kinds[kind]["text"]]
    binaries: set[str] = set()
    for path in sorted(root.glob(RUNTIMES)):
        body = path.read_text()
        serves = SERVES.search(body)
        if serves and serves.group(1) == kind:
            texts.append(body)
            named = BINARY_REF.search(body)
            if named:
                binaries.add(named.group(1))
    seen: set = set()
    for text in texts:
        binaries |= handler_binaries(root, text, seen)
        for target in TARGET_KIND.findall(text):
            if target in kinds:
                binaries |= kind_binaries(root, target, kinds, seen_kinds)
    return binaries


def kind_packages(root: Path, kind: str, ownership: str, members: dict[str, str], edges: dict[str, set[str]], closure) -> set[str]:
    """Cargo packages items of `kind` run through: each binary's package built with the features
    the payload ownership gives it, and every workspace package that is built from."""
    owners = binary_packages(root, ownership)
    packages: set[str] = set()
    for binary in sorted(kind_binaries(root, kind)):
        if binary not in owners:
            raise KindError(f"kind {kind} runs through binary {binary}, which the payload ownership does not list")
        package, features = owners[binary]
        if package not in members:
            raise KindError(f"binary {binary} is built from {package}, which is not a workspace member")
        packages.add(package)
        for dep in enabled_dependencies(root, members[package], features) & set(members):
            packages |= closure(edges, dep)
    return packages


SIGNING = re.compile(r"sign_content|sign_item|sign_dev|sign_yaml|sign_markdown|\bsigner\b|SigningKey")
FN_SPLIT = re.compile(r"^(?=[ \t]*(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?fn\s)", re.M)


def signing_chunks(text: str) -> list[str]:
    """The functions of a test source that sign something: the only places an item is planted,
    since an unsigned item is refused before it runs."""
    return [chunk for chunk in FN_SPLIT.split(text) if SIGNING.search(chunk)]


def planted_directories(text: str, directories: set[str]) -> set[str]:
    """Item directories a test source plants: named as `.ryeos/<dir>` or `.join("<dir>")` in a function that signs."""
    found: set[str] = set()
    for chunk in signing_chunks(text):
        for directory in directories:
            quoted = re.escape(directory)
            if re.search(rf"\.ryeos/{quoted}(?![A-Za-z0-9_-])", chunk) or re.search(rf"\.join\(\s*\"{quoted}\"\s*\)", chunk):
                found.add(directory)
    return found


DYNAMIC_FORMS = (
    DYNAMIC_ITEM_DIRECTORY,
    re.compile(r"\.ryeos/\"(?:\.\w+\(\))?\s*\+"),  # ".ryeos/" + a variable
    re.compile(r"\"\.ryeos\"\s*\)+\s*\.join\(\s*[^\"\s)]"),  # .join(".ryeos").join(dir), Path::new(".ryeos").join(dir)
)


def hidden_plants(text: str, directories: set[str] | None = None) -> list[str]:
    """Lines of a signing function that put a directory under `.ryeos` that is not a literal: built
    from a variable (`".ryeos/{dir}"`, `".ryeos/" + dir`, `.join(".ryeos").join(dir)`). Comments are not code.
    `directories` is unused and kept so callers can pass what they know."""
    found = []
    for chunk in signing_chunks(text):
        for line in chunk.splitlines():
            code = line.split("//", 1)[0]
            if any(form.search(code) for form in DYNAMIC_FORMS):
                found.append(line.strip())
    return found
