#!/usr/bin/env python3
# ryeos:signed:2026-12-27T08:40:18Z:630df115c0254ae9067d0f3b997ba113434c2b2563c3eaf93bb934db68cda898:ed25519.QRMb41hIVP7IwQISqroSK47mLaOrlK6Y6CGnugitLRjWBU7Zw/OsbUcXUVtRflUmhya6thqavRJf0xnZN4VpDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""A release refuses cuts since the last release that have no release-notes entry.

    release-cuts.py report --to REF [--version X.Y.Z[-rc.N]]
    release-cuts.py check  --to REF  --version X.Y.Z[-rc.N]
    release-cuts.py notes-body --to REF --version X.Y.Z[-rc.N]

A cut is read from `git diff <start> <REF>`, where start is the last release
tag reachable from REF: for a stable vX.Y.Z the previous stable tag (so the
cuts of X.Y.Z's release candidates count again), for vX.Y.Z-rc.N the newest
stable or rc tag below it, and with no version the newest release tag. Only
vX.Y.Z and vX.Y.Z-rc.N are releases; the version being released is never its
own start. Cut ids:

- `version <file>::<KEY>`, printed with its values over the range
  (`<old>-><new>`, `added <v>` or `removed <v>`), which are not part of the id:
  a Rust constant in a non-test source under crates/ whose name ends in
  VERSION, EPOCH or SCHEMA and whose value is an integer, or a string ending in
  a version marker (/vN, .vN, -vN). KEY is NAME for a top-level constant and
  `<Scope>::NAME` inside named scopes, nested scopes joined (`outer::Foo::NAME`):
  the innermost enclosing `impl <Type>` (the type's last path segment, generics
  stripped: `impl<T> Foo<T>` and `impl Trait for Foo` give Foo), `mod <name>`,
  `trait <Name>` or `fn <name>`, found by scanning braces outside comments and
  string and char literals. Never an ordinal, so inserting a same-name constant
  elsewhere does not rename an existing id. Two cut constants with one KEY in a
  file have no stable id: report and check fail naming the file and KEY. This covers the runtime epoch
  (RUNTIME_OPERATOR_SCHEMA_EPOCH) and every schema and format version. A shape
  change with no constant change is not detected.
- `runtime-epoch fragment <slug>` and `runtime-epoch freeze <N>`: a fragment or a
  freeze marker added under `crates/daemon/ryeos-app/runtime-epoch/`. The runtime
  epoch is derived from them at build time, so no constant holds it and the scan
  above cannot see it move; each added file is the cut instead. A file already
  there that is edited or removed is not a cut.
- `kind-schema <bundle>/<kind>`: a change under bundles/*/.ryeos/node/engine/kinds/.
- `node-policy profile <file>`: a change under bundles/.ryeos/node/init/profiles/.
- `node-policy section <file>`: a change under a node_policy/sections/ directory.
- `bundle-resign <bundle>`: a signed file under bundles/<bundle>/ whose signed
  content hash changed, or that was added or removed (one id per bundle).

Each cut id needs an entry in the notes at REF: the files `release-notes/pending/*.md`
(one file per row, `000-carried-over.md` first; a new note goes in a new file so two
branches never edit the same lines; `check` refuses a `## ` note heading or a `### <id>`
cut entry written twice, in one file or two), `release-notes/v<version>.md` (pending's content moves there at release), and
for a stable version also every `release-notes/v<version>-rc.<n>.md`. Entries
live under the `## Cuts` heading of those files (other sections, such as known
issues, are free text and never read as entries). An entry is a heading `### <id>` with a
`Detector:` line and an `Operator steps:` line followed by at least one step
(`- ...` or `1. ...`, or text on the same line). "None: <reason>" is a valid
step. The `Detector:` line names how `ryeos node upgrade` detects the cut on an
existing node: one or more of D2, D3, D3b, D4, D4b, D5, D6, D7, D8 separated by ", ",
or `fresh-install-only`, or `none: <reason>` (the cut needs nothing on an
existing node; the reason is free text and not empty). `check` exits 1 naming
each cut with no entry, no steps or no valid detector; `report` lists the same
and exits 0.
Entries naming no current cut are listed as stale (never refused).

A clean-cut release (every node reinstalls fresh; no upgrade path) may carry
one `### clean-cut` entry with the reinstall steps in place of per-id entries,
and only for a stable version whose major or minor differs from the start
tag's (0.5.19 to 0.6.0). For an rc or a patch range the clean-cut entry is
reported as not applicable to this range and never refused; every cut there
needs its own entry.

`notes-body` prints the release page body for the version, read from REF: the
file `release-notes/v<version>.md` when REF has it, otherwise
the pending files read by file name then by order inside each file, each with its header
(the title and explanatory paragraphs before its first `## ` heading) dropped, every note
section in that order and the `## Cuts` entries of all files gathered into one `## Cuts` section last. The body is the title line
`# ryeos <version>` followed by everything from the first `## ` heading on. It
exits 1 naming the file when there is no such file or the body has no `## `
section, so a release never falls back to generated notes. A stable version whose rc
notes files exist at REF folds them in, oldest first, each under a
`## <version>-rc.N` heading, then the entries added since the last rc (its own
file, else pending) under `## Since <version>-rc.N`, every folded file's
headings one level deeper.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

RELEASE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$")
VERSION_ARG = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$")
CONST = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*[^=;]+?=\s*([^;]+?)\s*;", re.S)
CUT_NAME = re.compile(r"(VERSION|EPOCH|SCHEMA)$")
INTEGER = re.compile(r"^(\d[\d_]*)(?:[ui](?:8|16|32|64|128|size))?$")
VERSIONED_STRING = re.compile(r'^"([^"\\]*[/.\-]v\d+)"$')
HEADER = re.compile(r"^\s*(?:#|<!--)\s*ryeos:signed:(.*?)(?:-->)?\s*$")
KINDS = re.compile(r"^bundles/([^/]+)/\.ryeos/node/engine/kinds/([^/]+)/")
PROFILES = re.compile(r"^bundles/\.ryeos/node/init/profiles/(.+)$")
SECTIONS = re.compile(r"(?:^|/)node_policy/sections/(.+)$")
EPOCH_FILES = re.compile(r"^crates/daemon/ryeos-app/runtime-epoch/(fragments)/([^/]+)\.md$|"
                         r"^crates/daemon/ryeos-app/runtime-epoch/(frozen)/([^/]+)\.txt$")
BUNDLE = re.compile(r"^bundles/([^/]+)/")
PENDING_DIR = "release-notes/pending"
PENDING = PENDING_DIR + "/"  # in messages: the notes of the next release are the files under this folder
CUTS_SECTION = "Cuts"
CLEAN_CUT = "clean-cut"
DETECTORS = ("D2", "D3", "D3b", "D4", "D4b", "D5", "D6", "D7", "D8", "fresh-install-only")
DETECTOR_HELP = (", ".join(DETECTORS) + ", or `none: <reason>` (a non-empty reason); "
                 "several may be joined with \", \" except `none:`")
NOTES_DIR = "release-notes"
MANY_DETECTORS = "`Detector:` lines"


def git(*args: str) -> str:
    result = subprocess.run(["git", *args], capture_output=True)
    if result.returncode != 0:
        raise SystemExit(f"error: git {' '.join(args)}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode(errors="replace")


def show(ref: str, path: str) -> str | None:
    result = subprocess.run(["git", "show", f"{ref}:{path}"], capture_output=True)
    return result.stdout.decode(errors="replace") if result.returncode == 0 else None


# -------------------------------------------------------------------- the range

def order(groups: tuple) -> tuple:
    major, minor, patch, rc = groups
    return (int(major), int(minor), int(patch), int(rc) if rc is not None else float("inf"))


def start_tag(to: str, version: str | None) -> str:
    target = None
    if version is not None:
        match = VERSION_ARG.match(version)
        if not match:
            raise SystemExit(f"error: {version} is not X.Y.Z or X.Y.Z-rc.N")
        target = order(match.groups())
    best = None
    for tag in git("tag", "--merged", to, "--list", "v*").split():
        match = RELEASE_TAG.match(tag)
        if not match:
            continue
        key = order(match.groups())
        if target is not None:
            if key >= target:
                continue
            if target[3] == float("inf") and key[3] != float("inf"):
                continue  # a stable release starts at the previous stable tag
        if best is None or key > best[0]:
            best = (key, tag)
    if best is None:
        raise SystemExit(f"error: no earlier release tag is reachable from {to}")
    return best[1]


def next_rc(to: str, version: str) -> str | None:
    """The next rc after the newest `v<version>-rc.N` tag reachable from `to`, for a stable `version`.

    A stable range starts at the previous stable tag, where one clean-cut entry covers every cut, so
    it never asks whether each cut has its own entry. The next rc starts at that rc tag and needs one."""
    match = VERSION_ARG.match(version)
    if not match or match.group(4) is not None:
        return None
    newest = None
    for tag in git("tag", "--merged", to, "--list", f"v{version}-rc.*").split():
        found = RELEASE_TAG.match(tag)
        if found and found.group(4) is not None and (newest is None or int(found.group(4)) > newest):
            newest = int(found.group(4))
    return None if newest is None else f"{version}-rc.{newest + 1}"


# ----------------------------------------------------------------- cut readers

RAW_STRING = re.compile(r'b?r(#*)"')
CFG_ATTR = re.compile(r"#\[cfg\(")
MOD_HEAD = re.compile(r"\s*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{")
SCOPE_KEYWORD = re.compile(r"\b(impl|mod|trait|fn)\b")


def blank(out: list[str], start: int, end: int) -> None:
    for k in range(start, end):
        if out[k] != "\n":
            out[k] = " "


def mask_literals(text: str) -> str:
    """Same-length copy of Rust source with comments blanked and string and char
    literal contents blanked (quotes kept), so braces and keywords inside them
    are invisible to the scope scan."""
    out, i, n = list(text), 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(out, i, j)
            i = j
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(out, i, j)
            i = j
        elif c in "rb" and not (i and (text[i - 1].isalnum() or text[i - 1] == "_")) and RAW_STRING.match(text, i):
            match = RAW_STRING.match(text, i)
            close = '"' + match.group(1)
            j = text.find(close, match.end())
            j = n if j < 0 else j
            blank(out, match.end(), j)
            i = j + len(close)
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(out, i + 1, min(j, n))
            i = j + 1
        elif c == "'":
            if i + 1 < n and text[i + 1] == "\\":
                j = text.find("'", i + 3)
                j = n if j < 0 else j
                blank(out, i + 1, j)
                i = j + 1
            elif i + 2 < n and text[i + 2] == "'":
                blank(out, i + 1, i + 2)
                i += 3
            else:
                i += 1  # a lifetime
        else:
            i += 1
    return "".join(out)


def split_args(text: str) -> list[str]:
    args, depth, cur = [], 0, []
    for ch in text:
        if ch == "," and not depth:
            args.append("".join(cur))
            cur = []
            continue
        depth += {"(": 1, ")": -1}.get(ch, 0)
        cur.append(ch)
    args.append("".join(cur))
    return [a.strip() for a in args if a.strip()]


def requires_test(predicate: str) -> bool:
    """Whether a cfg predicate holds only when `test` is set: `test`, an `all(...)`
    with such a member; never `any(...)` (it can hold without test) or `not(...)`."""
    predicate = predicate.strip()
    if predicate == "test":
        return True
    call = re.fullmatch(r"(all|any|not)\s*\((.*)\)", predicate, re.S)
    if not call:
        return False
    args = split_args(call.group(2))
    if call.group(1) == "all":
        return any(requires_test(a) for a in args)
    if call.group(1) == "any":
        return bool(args) and all(requires_test(a) for a in args)
    return False


def strip_test_code(masked: str) -> str:
    """Blank (same length) every `#[cfg(<predicate requiring test>)] mod name { ... }`
    block of masked source."""
    out, i = list(masked), 0
    while True:
        match = CFG_ATTR.search(masked, i)
        if not match:
            return "".join(out)
        depth, j = 1, match.end()
        while j < len(masked) and depth:
            depth += {"(": 1, ")": -1}.get(masked[j], 0)
            j += 1
        module = MOD_HEAD.match(masked, j)
        if not module or not requires_test(masked[match.end():j - 1]):
            i = match.end()
            continue
        depth, k = 1, module.end()
        while k < len(masked) and depth:
            depth += {"{": 1, "}": -1}.get(masked[k], 0)
            k += 1
        blank(out, match.start(), k)
        i = k


def strip_generics(text: str) -> str:
    depth, out = 0, []
    for ch in text:
        if ch == "<":
            depth += 1
        elif ch == ">" and depth:
            depth -= 1
        elif not depth:
            out.append(ch)
    return "".join(out)


def impl_type(header: str) -> str | None:
    """The implemented type's last path segment: `impl<T> Foo<T>` and
    `impl Trait for Foo` both give Foo."""
    rest = header[SCOPE_KEYWORD.search(header).end():].lstrip()
    if rest.startswith("<"):
        depth = 0
        for k, ch in enumerate(rest):
            depth += {"<": 1, ">": -1}.get(ch, 0)
            if not depth:
                rest = rest[k + 1:]
                break
    rest = re.split(r"\bwhere\b", rest)[0]
    depth, k = 0, 0
    while k < len(rest):
        if rest[k] == "<":
            depth += 1
        elif rest[k] == ">":
            depth = max(0, depth - 1)
        elif not depth and re.match(r"\bfor\b", rest[k:]) and (k == 0 or not rest[k - 1].isalnum()):
            rest = rest[k + 3:]
            break
        k += 1
    rest = strip_generics(rest).replace("&", " ")
    words = [w for w in re.split(r"\s+", rest.strip()) if w not in ("dyn", "mut", "")]
    return words[-1].split("::")[-1] if words else None


def scope_name(header: str) -> str | None:
    """The named scope an opening brace starts, from the text since the previous
    `;`, `{` or `}`; None for any other block (if, match, closure, struct body)."""
    keyword = SCOPE_KEYWORD.search(header)
    if not keyword:
        return None
    if keyword.group(1) == "impl":
        return impl_type(header)
    named = re.match(r"\s+(\w+)", header[keyword.end():])
    return named.group(1) if named else None


def is_test_source(path: str) -> bool:
    parts = path.split("/")
    name = parts[-1]
    return (any(p in ("tests", "benches", "examples") for p in parts[:-1])
            or name == "tests.rs" or name.endswith("_tests.rs") or name.endswith("_test.rs"))


def cut_constants(text: str | None, path: str = "<source>") -> dict[str, str]:
    """Cut constants of one non-test source, keyed `NAME` at the top level or
    `Scope::NAME` inside named scopes. Two cut constants with one key are a fault."""
    found: dict[str, str] = {}
    if text is None:
        return found
    masked = strip_test_code(mask_literals(text))
    stack: list[str | None] = []
    pos = header_start = nesting = 0
    for match in CONST.finditer(masked):
        for k in range(pos, match.start()):
            ch = masked[k]
            if ch in "([":
                nesting += 1
            elif ch in ")]":
                nesting = max(0, nesting - 1)
            elif ch == "{":
                stack.append(scope_name(masked[header_start:k]))
                header_start, nesting = k + 1, 0
            elif ch == "}":
                if stack:
                    stack.pop()
                header_start, nesting = k + 1, 0
            elif ch == ";" and not nesting:
                header_start = k + 1
        pos = match.start()
        name, value = match.group(1), " ".join(text[match.start(2):match.end(2)].split())
        if not CUT_NAME.search(name):
            continue
        integer = INTEGER.match(value)
        string = VERSIONED_STRING.match(value)
        if not integer and not string:
            continue
        key = "::".join([s for s in stack if s] + [name])
        if key in found:
            raise SystemExit(f"error: {path}: two cut constants share the id `{key}`; no stable id exists for them. "
                             "Rename one, or move one into a differently named impl, mod, trait or fn")
        found[key] = integer.group(1).replace("_", "") if integer else string.group(1)
    return found


def signed_hash(text: str | None) -> str | None:
    if text is None:
        return None
    lines = text.split("\n")
    for idx in ((1, 0) if lines and lines[0].startswith("#!") else (0,)):
        if idx < len(lines):
            match = HEADER.match(lines[idx].rstrip("\r"))
            if match:
                fields = match.group(1).rsplit(":", 3)
                if len(fields) == 4:
                    return fields[1].strip()
    return None


CHANGES: dict[str, str] = {}  # version cut id -> its old->new values over the range, for the report


def cuts(start: str, to: str) -> dict[str, list[str]]:
    """Cut id -> the changed paths behind it. A version cut's id names the constant
    only; its values over the range go to CHANGES, so an entry written for one
    bump still matches when the range starts elsewhere or holds several bumps."""
    found: dict[str, list[str]] = {}
    raw = git("diff", "--name-status", "-z", "--no-renames", start, to).split("\0")
    changes = [(raw[i], raw[i + 1]) for i in range(0, len(raw) - 1, 2)]
    for status, path in changes:
        old = None if status == "A" else show(start, path)
        new = None if status == "D" else show(to, path)
        if path.startswith("crates/") and path.endswith(".rs") and not is_test_source(path):
            before, after = cut_constants(old, path), cut_constants(new, path)
            for name in sorted(set(before) | set(after)):
                if before.get(name) == after.get(name):
                    continue
                if name not in before:
                    change = f"added {after[name]}"
                elif name not in after:
                    change = f"removed {before[name]}"
                else:
                    change = f"{before[name]}->{after[name]}"
                cut = f"version {path}::{name}"
                CHANGES[cut] = change
                found.setdefault(cut, []).append(path)
        epoch_file = EPOCH_FILES.match(path)
        if epoch_file and status == "A":
            groups = [g for g in epoch_file.groups() if g]
            kind = "fragment" if groups[0] == "fragments" else "freeze"
            found.setdefault(f"runtime-epoch {kind} {groups[1]}", []).append(path)
        for pattern, label in ((KINDS, "kind-schema"), (PROFILES, "node-policy profile"),
                               (SECTIONS, "node-policy section")):
            match = pattern.search(path)
            if match:
                subject = "/".join(match.groups()) if pattern is KINDS else match.group(1)
                found.setdefault(f"{label} {subject}", []).append(path)
        bundle = BUNDLE.match(path)
        if bundle and signed_hash(old) != signed_hash(new):
            found.setdefault(f"bundle-resign {bundle.group(1)}", []).append(path)
    return found


def crosses_minor(start: str, version: str | None) -> bool:
    """A stable version whose major or minor differs from the start tag's."""
    if version is None:
        return False
    target, begin = VERSION_ARG.match(version), RELEASE_TAG.match(start)
    if target.group(4) is not None:
        return False
    return target.group(1, 2) != begin.group(1, 2)


# ---------------------------------------------------------------------- notes

def pending_files(to: str) -> list[tuple[str, str]]:
    """The pending notes at `to`: (path, text) of every `.md` file under release-notes/pending/, in the order
    the release page reads them, which is by file name (so `000-carried-over.md` comes first), then the order
    inside each file. A row adds its notes as its own file, so two branches never edit the same lines."""
    listing = subprocess.run(["git", "ls-tree", "--name-only", f"{to}:{PENDING_DIR}"], capture_output=True)
    names = sorted(n for n in listing.stdout.decode().split("\n") if n.endswith(".md")) if listing.returncode == 0 else []
    out = []
    for name in names:
        text = show(to, f"{PENDING_DIR}/{name}")
        if text is not None:
            out.append((f"{PENDING_DIR}/{name}", text))
    return out


def _sections(text: str) -> list[tuple[str, list[str]]]:
    """A notes file as (`## ` heading, its lines up to the next `## ` heading); lines before the first heading are dropped."""
    found: list[tuple[str, list[str]]] = []
    for line in text.splitlines():
        if line.startswith("## "):
            found.append((line[3:].strip(), [line]))
        elif found:
            found[-1][1].append(line)
    return found


def pending_text(to: str) -> str | None:
    """The pending notes as one notes text: every file's note sections (each `## ` section but `## Cuts`) in
    file order, each file's own order kept, then one `## Cuts` section last holding every file's cut entries
    in file order. None when there is no pending file."""
    files = pending_files(to)
    if not files:
        return None
    notes: list[str] = []
    cut_lines: list[str] = []
    for _, text in files:
        for title, lines in _sections(text):
            body = "\n".join(lines[1:] if title == CUTS_SECTION else lines).strip("\n")
            if title != CUTS_SECTION:
                notes.append(body)
            elif body:
                cut_lines += ([""] if cut_lines else []) + body.split("\n")
    chunks = notes + ([f"## {CUTS_SECTION}\n\n" + "\n".join(cut_lines)] if cut_lines else [])
    return "\n\n".join(chunks) + "\n" if chunks else ""


def pending_duplicates(to: str) -> list[str]:
    """Headings written twice across the pending files: a `## ` note heading, or a `### ` cut entry under `## Cuts`.
    A repeat inside one file counts too."""
    seen_notes: dict[str, str] = {}
    seen_cuts: dict[str, str] = {}
    problems = []
    for path, text in pending_files(to):
        for title, lines in _sections(text):
            if title == CUTS_SECTION:
                for line in lines[1:]:
                    match = re.match(r"^###\s+(.*?)\s*$", line)
                    if match and match.group(1):
                        if match.group(1) in seen_cuts:
                            problems.append(f"cut entry `### {match.group(1)}` is in {seen_cuts[match.group(1)]} and {path}")
                        seen_cuts.setdefault(match.group(1), path)
            else:
                if title in seen_notes:
                    problems.append(f"note heading `## {title}` is in {seen_notes[title]} and {path}")
                seen_notes.setdefault(title, path)
    return problems


def notes_files(to: str, version: str | None) -> dict[str, str]:
    files = {PENDING: pending_text(to)}
    if version:
        files[f"{NOTES_DIR}/v{version}.md"] = show(to, f"{NOTES_DIR}/v{version}.md")
        if "-rc." not in version:
            listing = subprocess.run(["git", "ls-tree", "--name-only", f"{to}:{NOTES_DIR}"], capture_output=True)
            for name in listing.stdout.decode().split():
                if re.fullmatch(re.escape(f"v{version}-rc.") + r"\d+\.md", name):
                    files[f"{NOTES_DIR}/{name}"] = show(to, f"{NOTES_DIR}/{name}")
    return {path: text for path, text in files.items() if text is not None}


def detector_problem(value: str | None) -> str | None:
    """Why a `Detector:` value is not acceptable, or None when it is."""
    if value is None:
        return "no `Detector:` line"
    value = value.strip()
    if not value:
        return "the `Detector:` line is empty"
    if value.lower().startswith("none:"):
        return None if value[5:].strip() else "`Detector: none:` needs a reason"
    for token in (t.strip() for t in value.split(",")):
        if token not in DETECTORS:
            return f"unknown detector `{token}`" if token else "empty detector token"
    return None


def _notes_sections(text: str) -> list[str] | None:
    """The lines from a notes file's first `## ` heading on, or None when it has none."""
    lines = text.splitlines()
    first = next((i for i, line in enumerate(lines) if line.startswith("## ")), None)
    return None if first is None else lines[first:]


def _demoted(lines: list[str]) -> str:
    """Markdown lines with every heading one level deeper, so they nest under a new `## `.

    A `#`-led line inside a fenced code block is deepened too: release notes
    keep code examples free of `#` comment lines that start a line."""
    return "\n".join("#" + line if re.match(r"^#{1,5} ", line) else line for line in lines).rstrip("\n")


def notes_body(to: str, version: str) -> str:
    """The release page body for `version` as of `to`; SystemExit when empty.

    An rc (or a version with no rc notes files) is its own notes file, or the
    pending file's entries while that file does not exist yet. A stable version
    with rc notes files folds in every rc's notes, oldest first, then the entries
    added since the last rc (its own file, else pending), each under its own
    `## ` heading with the file's headings one level deeper. For a stable version
    with rc files, a post-rc file with no `## ` section adds nothing (the rc
    notes still make a body) rather than being refused.
    """
    own = f"{NOTES_DIR}/v{version}.md"
    post_path, post = own, show(to, own)
    if post is None:
        post_path, post = PENDING, pending_text(to)
    rcs: list[tuple[int, str]] = []
    if "-rc." not in version:
        listing = subprocess.run(["git", "ls-tree", "--name-only", f"{to}:{NOTES_DIR}"], capture_output=True)
        for name in listing.stdout.decode().split():
            match = re.fullmatch(re.escape(f"v{version}-rc.") + r"(\d+)\.md", name)
            if match:
                rcs.append((int(match.group(1)), f"{NOTES_DIR}/{name}"))
        rcs.sort()
    if not rcs:
        if post is None:
            raise SystemExit(f"error: neither {own} nor {PENDING} exists at {to[:12]}; there is no release body to publish")
        lines = _notes_sections(post)
        if lines is None:
            raise SystemExit(f"error: {post_path} at {to[:12]} has no `## ` section; there is no release body to publish")
        return f"# ryeos {version}\n\n" + "\n".join(lines).rstrip("\n") + "\n"
    parts = []
    for n, path in rcs:
        lines = _notes_sections(show(to, path) or "")
        if lines is None:
            raise SystemExit(f"error: {path} at {to[:12]} has no `## ` section; an rc's notes cannot be empty")
        parts.append(f"## {version}-rc.{n}\n\n" + _demoted(lines))
    since = _notes_sections(post) if post is not None else None
    if since:
        parts.append(f"## Since {version}-rc.{rcs[-1][0]}\n\n" + _demoted(since))
    return f"# ryeos {version}\n\n" + "\n\n".join(parts) + "\n"


def entries(files: dict[str, str]) -> tuple[dict[str, bool], dict[str, str | None]]:
    """Entry id -> whether it carries operator steps, and entry id -> the problem
    with its `Detector:` line (None when it has a valid one). An id written in
    several notes files is valid when any of its entries is."""
    found: dict[str, bool] = {}
    problems: dict[str, str | None] = {}
    for text in files.values():
        current, steps, awaiting, in_cuts, detector, labels = None, False, False, False, None, 0
        for line in text.splitlines() + ["### "]:
            heading = re.match(r"^(#{1,3})\s+(.*?)\s*$", line)
            if heading:
                if current is not None:
                    found[current] = found.get(current, False) or steps
                    problem = (f"the entry has {labels} {MANY_DETECTORS}; one entry names one detector, so a note with no `### <id>` heading of its own was read into this one"
                               if labels > 1 else detector_problem(detector))
                    problems[current] = None if problems.get(current, "x") is None else problem
                if heading.group(1) != "###":
                    in_cuts = heading.group(1) == "##" and heading.group(2) == CUTS_SECTION
                current = heading.group(2) if heading.group(1) == "###" and heading.group(2) and in_cuts else None
                steps = awaiting = False
                detector, labels = None, 0
                continue
            if current is None:
                continue
            labelled = re.match(r"^Detector:\s*(.*)$", line)
            if labelled:
                labels += 1
                if detector is None:
                    detector = labelled.group(1)
                continue
            label = re.match(r"^Operator steps:\s*(.*)$", line)
            if label:
                awaiting = True
                steps = steps or bool(label.group(1).strip())
            elif awaiting and re.match(r"^\s*(?:-|\d+\.)\s+\S", line):
                steps = True
    return found, problems


def detail(cut: str) -> str:
    return f" ({CHANGES[cut]})" if cut in CHANGES else ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=("report", "check", "notes-body", "next-rc"))
    parser.add_argument("--to", required=True)
    parser.add_argument("--version")
    args = parser.parse_args()
    if args.command == "check" and not args.version:
        parser.error("check needs --version")
    if args.command == "notes-body" and not args.version:
        parser.error("notes-body needs --version")
    to = git("rev-parse", "--verify", f"{args.to}^{{commit}}").strip()
    if args.command == "next-rc":
        if not args.version:
            parser.error("next-rc needs --version")
        print(next_rc(to, args.version) or "")
        return 0
    if args.command == "notes-body":
        sys.stdout.write(notes_body(to, args.version))
        return 0
    start = start_tag(to, args.version)
    found = cuts(start, to)
    files = notes_files(to, args.version)
    have, detector_problems = entries(files)
    duplicates = pending_duplicates(to)
    print(f"cuts from {start} to {to[:12]} (notes read: {', '.join(files) or 'none'}):")
    clean_cut, refusals = False, []
    if CLEAN_CUT in have:
        allowed = crosses_minor(start, args.version)
        if not allowed:
            print(f"  {CLEAN_CUT}: not applicable to this range ({start} to {args.version or 'this commit'}); it "
                  "applies only at a stable minor or major release, so every cut below needs its own entry")
        elif not have[CLEAN_CUT]:
            refusals.append(f"the `### {CLEAN_CUT}` entry has no operator steps")
        elif detector_problems.get(CLEAN_CUT):
            refusals.append(f"the `### {CLEAN_CUT}` entry: {detector_problems[CLEAN_CUT]}; "
                            f"allowed: {DETECTOR_HELP}")
        else:
            clean_cut = True
            print(f"  {CLEAN_CUT}: entry covers every cut below (stable {args.version} after {start}, every node reinstalls)")
    missing, undetected = [], []
    for cut in sorted(found):
        if clean_cut and not have.get(cut):
            print(f"  {cut}: covered by {CLEAN_CUT}{detail(cut)}")
            continue
        state = "entry" if have.get(cut) else ("entry has no operator steps" if cut in have else "NO ENTRY")
        print(f"  {cut}: {state}{detail(cut)}")
        if not have.get(cut):
            missing.append(cut)
        elif detector_problems.get(cut):
            print(f"    {detector_problems[cut]}")
            undetected.append(cut)
    if not found:
        print("  none")
    for stale in sorted(set(have) - set(found) - {CLEAN_CUT}):
        print(f"  stale entry (no such cut in this range): {stale}")
    if missing:
        refusals.append(f"{len(missing)} cut(s) since {start} lack a release-notes entry with operator steps; "
                        f"add a `### <id>` entry with `Operator steps:` under `## {CUTS_SECTION}` in a file of its own under {PENDING}")
    for cut in undetected:
        refusals.append(f"the entry for `{cut}`: {detector_problems[cut]}; the `Detector:` line names how "
                        f"`ryeos node upgrade` detects this cut; allowed: {DETECTOR_HELP}")
    for cut, problem in sorted(detector_problems.items()):
        if problem and MANY_DETECTORS in problem and cut not in found:
            refusals.append(f"the entry for `{cut}`: {problem}")
    for duplicate in duplicates:
        refusals.append(f"a note is written twice in {PENDING}: {duplicate}")
    for refusal in refusals:
        print(f"{'REFUSE' if args.command == 'check' else 'would refuse'}: {refusal}")
    if refusals and args.command == "check":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
