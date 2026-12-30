#!/usr/bin/env python3
# ryeos:signed:2026-12-28T06:17:48Z:902bd730c6474dd14159ff8a8ea054461e8d37e9deb98a46a3e3f4db56206ea1:ed25519.SDpt6quqvOTnq0pz5BmvnHjJBWvy8ZbfpU8kthNJiDkwPbhhOZi/MHC9xVLsO0bZCPJbvk8hE2G8vOVXyC0oAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""One check a branch runs before it asks for review.

    pre-review.py BRANCH SHA [--wait] [--local-only]

Refuses unless origin/BRANCH is exactly SHA and SHA contains origin/next's
head (re-merge next first). Nothing compiles on this machine. Prints one line
per check, `PASS|FAIL|RUN <check> <detail>`:

  local, in a detached worktree of SHA (seconds):
    fmt              cargo fmt --all -- --check (rustfmt only)
    e2e-coverage     classify-merge-gate.py --check-e2e-coverage
    plan-citations   added comment lines (and added Markdown under docs/ and
                     bundles/) naming a plan row id, a decision or ruling
                     number, or a .tmp/ path; patterns from pre-review.yaml
    browser-package  the browser package's source digest and asset registry
    signed-hashes    every changed signed file's header hash matches its
                     content
  remote (dispatched together, run ids printed):
    carry-over       remote-cargo `check --workspace --all-targets
                     --all-features` (E0063 struct literals, E0592 items)
    guards           remote-cargo `test` over every tests/*guard*.rs binary
                     of the workspace (not only touched crates)
    bundle-readers   only when bundles/ or a signed .ryeos item changed: a
                     ci.yml run_tests=false dispatch on a throwaway ref
                     work/pre-review-<branch> at SHA (its own concurrency
                     group, so it cannot cancel or be cancelled by the
                     branch's merge gate), plus remote-cargo tests of the
                     crates that name a changed item, with the branch's
                     bundles; the ref is deleted as soon as the run is
                     dispatched (the run keeps its sha), and a leftover one
                     from an earlier call is deleted at start

With --wait: polls every run every 300 s, prints `DONE <id> <conclusion>` per
run, and ends with `PRE-REVIEW PASS` or
`PRE-REVIEW FAIL` (exit 0 or 1). Without --wait it prints the run ids and
exits after the local checks (exit 1 if any local check failed). It never
merges, pushes a branch other than the throwaway ref, or dispatches publish-*.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
DATA = HERE / "pre-review.yaml"
POLL_SECONDS = 300
CHECK_ARGS = "--workspace --all-targets --all-features"
SIGNED_HEADER = re.compile(r"^\s*(?:#|<!--)\s*ryeos:signed:(.*?)(?:-->)?\s*$")


class Refused(Exception):
    pass


# ── pure parts (unit-tested) ──────────────────────────────────────────


def refusal(branch: str, sha: str, tip: str, contains_next: bool) -> str | None:
    """Why the helper must not run, or None."""
    if not re.fullmatch(r"[0-9a-f]{7,40}", sha):
        return f"{sha!r} is not a commit sha"
    if not tip.startswith(sha):
        return f"origin/{branch} is {tip}, not {sha}: push first, then name the exact tip"
    if not contains_next:
        return f"{sha} does not contain origin/next's head: merge origin/next into {branch} first"
    return None


def load_data(path: Path = DATA) -> dict:
    return yaml.safe_load(path.read_text()) or {}


def citation_regex(data: dict) -> re.Pattern:
    prefixes = "|".join(re.escape(p) for p in data["plan_id_prefixes"])
    parts = [rf"\b(?:{prefixes})-\d+\b"] + list(data.get("citation_patterns") or [])
    return re.compile("|".join(f"(?:{p})" for p in parts), re.IGNORECASE)


def comment_of(line: str, marker: str) -> str | None:
    """The comment part of one source line, or None when it has none."""
    if marker == "//":
        i = line.find("//")
        j = line.find("/*")
        found = [k for k in (i, j) if k >= 0]
        if not found:
            stripped = line.lstrip()
            return stripped if stripped.startswith("*") else None
        return line[min(found):]
    m = re.search(r"(?:^|\s)#", line)
    return line[m.start():] if m else None


def scan_added(path: str, added: list[str], data: dict, rx: re.Pattern) -> list[str]:
    """Findings for one file's added lines."""
    if path in (data.get("exempt") or []) or path.startswith(".tmp/"):
        return []
    found = []
    suffix = Path(path).suffix
    prose = suffix == ".md" and any(path.startswith(r) for r in data.get("prose_roots") or [])
    marker = (data.get("comment_files") or {}).get(suffix)
    if not prose and marker is None:
        return []
    for text in added:
        part = text if prose else comment_of(text, marker)
        if part is None:
            continue
        m = rx.search(part)
        if m:
            found.append(f"{path}: {m.group(0)!r} in {text.strip()[:120]!r}")
    return found


def parse_added(diff: str) -> dict[str, list[str]]:
    """Added lines per file from `git diff -U0` output."""
    out: dict[str, list[str]] = {}
    current = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            name = line[4:]
            current = name[2:] if name.startswith("b/") else None
            if current is not None:
                out.setdefault(current, [])
        elif line.startswith("+") and current is not None:
            out[current].append(line[1:])
    return out


def signed_hash_fault(data: bytes) -> str | None:
    """Mirrors static-policy's content-hash check on one file."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = re.findall(r"[^\n]*\n|[^\n]+\Z", text)
    for idx in ((1, 0) if lines and lines[0].startswith("#!") else (0,)):
        if idx >= len(lines):
            continue
        m = SIGNED_HEADER.match(lines[idx].rstrip("\r\n"))
        if not m:
            continue
        parts = m.group(1).rsplit(":", 3)
        if len(parts) != 4:
            continue
        actual = hashlib.sha256("".join(lines[:idx] + lines[idx + 1:]).encode("utf-8")).hexdigest()
        return None if actual == parts[1] else f"header {parts[1][:12]}, content {actual[:12]}"
    return None


def guard_binaries(root: Path, data: dict) -> tuple[list[tuple[str, str]], list[str]]:
    """(package, test binary) for every guard test of the workspace, and one
    report line per guard left out (named, with where it runs)."""
    named = {e["name"]: e["runs_in"] for e in data.get("guard_exclusions") or []}
    suffix = data["guard_exclude_suffix"]
    tests = [t for t in sorted(root.glob("crates/**/tests/*.rs")) if fnmatch.fnmatch(t.name, data["guard_glob"])]
    # A guard family: tests/<dir>/main.rs whose directory name matches the
    # glob is one binary named after the directory, holding its guards as
    # modules. The family's main.rs stands for it.
    tests += [
        t
        for t in sorted(root.glob("crates/**/tests/*/main.rs"))
        if fnmatch.fnmatch(t.parent.name + ".rs", data["guard_glob"])
    ]
    for extra in data.get("guard_extras") or []:
        path = root / extra
        if not path.is_file():
            raise RuntimeError(f"named guard {extra} does not exist")
        if path not in tests:
            tests.append(path)
    found, excluded = [], []
    for test in tests:
        family = test.name == "main.rs"
        binary = test.parent.name if family else test.stem
        tests_dir = test.parent.parent if family else test.parent
        if binary in named:
            excluded.append(f"excluded guard {binary}: runs in {named[binary]}")
            continue
        if binary.endswith(suffix):
            excluded.append(f"excluded guard {binary}: runs in {data['guard_exclude_suffix_runs_in']}")
            continue
        package = package_name(tests_dir.parent / "Cargo.toml")
        if package:
            found.append((package, binary))
    return found, excluded


def package_name(manifest: Path) -> str | None:
    if not manifest.is_file():
        return None
    in_package = False
    for line in manifest.read_text().splitlines():
        s = line.strip()
        if s.startswith("["):
            in_package = s == "[package]"
        elif in_package:
            m = re.fullmatch(r'name\s*=\s*"([^"]+)"', s)
            if m:
                return m.group(1)
    return None


def guard_args(guards: list[tuple[str, str]], features: dict[str, str] | None = None) -> str:
    """remote-cargo test arguments; a package listed in `features` is built with
    those features, as CI builds it (ryeosd's guards read the composition its
    features select)."""
    packages = sorted({p for p, _ in guards})
    args = [f"-p {p}" for p in packages] + [f"--test {b}" for _, b in guards]
    wanted = [f"{p}/{f}" for p in packages for f in (features or {}).get(p, "").split(",") if f]
    if wanted:
        args.append(f"--features {','.join(wanted)}")
    return " ".join(args)


def bundle_items(paths: list[str]) -> list[str]:
    """Changed signed items: files under bundles/ or a .ryeos tree."""
    return [p for p in paths if p.startswith("bundles/") or p.startswith(".ryeos/") or "/.ryeos/" in p]


def item_key(path: str) -> str | None:
    """The part of an item path a reader names: after `.ryeos/`, no suffix."""
    i = path.find(".ryeos/")
    if i < 0:
        return None
    rest = path[i + len(".ryeos/"):]
    return str(Path(rest).with_suffix("")) if rest else None


def throwaway_ref(branch: str) -> str:
    return "work/pre-review-" + re.sub(r"[^A-Za-z0-9._-]", "-", branch.removeprefix("work/"))


# ── git and gh ────────────────────────────────────────────────────────


def run(args: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, check=check, capture_output=True, text=True)


def gh_json(args: list[str]):
    import json
    for _ in range(3):
        r = run(["gh", *args], check=False)
        if r.returncode == 0 and r.stdout.strip():
            return json.loads(r.stdout)
        time.sleep(10)
    raise RuntimeError(f"gh {' '.join(args)}: {r.stderr.strip()[:200]}")


def dispatch_remote_cargo(branch: str, command: str, label: str, bundles: str, args: str) -> str:
    before = {r["databaseId"] for r in gh_json(["run", "list", "--workflow", "remote-cargo.yml", "--branch", branch, "--limit", "20", "--json", "databaseId"])}
    run(["gh", "workflow", "run", "remote-cargo.yml", "--ref", branch,
         "-f", f"command={command}", "-f", f"label={label}", "-f", f"bundles={bundles}", "-f", f"args={args}"])
    for _ in range(40):
        time.sleep(3)
        for r in gh_json(["run", "list", "--workflow", "remote-cargo.yml", "--branch", branch, "--limit", "20", "--json", "databaseId,displayTitle"]):
            if label in r["displayTitle"] and r["databaseId"] not in before:
                return str(r["databaseId"])
    raise RuntimeError(f"no run found for {label}")


def dispatch_static(ref: str) -> str:
    before = {r["databaseId"] for r in gh_json(["run", "list", "--workflow", "ci.yml", "--branch", ref, "--limit", "20", "--json", "databaseId"])}
    run(["gh", "workflow", "run", "ci.yml", "--ref", ref, "-f", "run_tests=false"])
    for _ in range(40):
        time.sleep(3)
        for r in gh_json(["run", "list", "--workflow", "ci.yml", "--branch", ref, "--limit", "5", "--json", "databaseId"]):
            if r["databaseId"] not in before:
                return str(r["databaseId"])
    raise RuntimeError(f"no ci.yml run found on {ref}")


def delete_ref(ref: str) -> None:
    r = run(["git", "push", "-q", "origin", "--delete", ref], check=False)
    gone = run(["git", "ls-remote", "--exit-code", "origin", f"refs/heads/{ref}"], check=False).returncode == 2
    print(f"deleted {ref}" if gone else f"could not delete {ref}: {r.stderr.strip()[:160]}", flush=True)


def wait_all(ids: list[str]) -> dict[str, str]:
    done: dict[str, str] = {}
    while len(done) < len(ids):
        for rid in ids:
            if rid in done:
                continue
            r = run(["gh", "run", "view", rid, "--json", "status,conclusion", "-q", '.status+" "+.conclusion'], check=False)
            parts = r.stdout.split()
            if r.returncode == 0 and parts and parts[0] == "completed":
                done[rid] = parts[1] if len(parts) > 1 else "unknown"
                print(f"DONE {rid} {done[rid]}", flush=True)
        if len(done) < len(ids):
            time.sleep(POLL_SECONDS)
    return done


# ── the checks ────────────────────────────────────────────────────────


def local_checks(tree: Path, base: str, sha: str, data: dict) -> tuple[list[str], list[str]]:
    lines, failures = [], []

    def report(name: str, ok: bool, detail: str) -> None:
        lines.append(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())
        if not ok:
            failures.append(name)

    r = run(["cargo", "fmt", "--all", "--", "--check"], cwd=tree, check=False)
    report("fmt", r.returncode == 0, "" if r.returncode == 0 else f"({len([l for l in r.stdout.splitlines() if l.startswith('Diff in')])} files)")

    r = run([sys.executable, "-I", ".ryeos/tools/ryeos/development/repository-validation/lib/classify-merge-gate.py", "--check-e2e-coverage"], cwd=tree, check=False)
    report("e2e-coverage", r.returncode == 0, "" if r.returncode == 0 else (r.stdout + r.stderr).strip().splitlines()[-1][:200])

    diff = run(["git", "diff", "-U0", "--no-color", "--no-ext-diff", base, sha], cwd=tree).stdout
    added = parse_added(diff)
    rx = citation_regex(data)
    findings = [f for path, text in sorted(added.items()) for f in scan_added(path, text, data, rx)]
    for f in findings[:20]:
        lines.append(f"  {f}")
    report("plan-citations", not findings, f"({len(findings)} found)" if findings else "")

    faults = []
    for script in (".ryeos/tools/ryeos/development/browser-assets-production/lib/web-package-source-digest.py",
                   "crates/daemon/ryeos-ui/generate_asset_registry.py"):
        r = run([sys.executable, "-I", "-B", script, "--check"], cwd=tree, check=False)
        if r.returncode != 0:
            faults.append(f"{Path(script).name}: {(r.stdout + r.stderr).strip().splitlines()[-1][:160] if (r.stdout + r.stderr).strip() else 'failed'}")
    report("browser-package", not faults, "; ".join(faults))

    changed = run(["git", "diff", "--name-only", "--diff-filter=AM", base, sha], cwd=tree).stdout.split()
    stale = []
    for path in changed:
        p = tree / path
        if p.is_file() and not p.is_symlink():
            fault = signed_hash_fault(p.read_bytes())
            if fault:
                stale.append(f"{path} ({fault})")
    for s in stale[:20]:
        lines.append(f"  stale signature: {s}")
    report("signed-hashes", not stale, f"({len(stale)} stale)" if stale else f"({len(changed)} changed files)")

    return lines, failures


def remote_checks(branch: str, sha: str, tree: Path, base: str, data: dict) -> tuple[list[str], list[str], str | None]:
    short = f"{sha[:9]}-{time.strftime('%H%M%S')}"
    lines, ids = [], []
    rid = dispatch_remote_cargo(branch, "check", f"pr-carry-{short}", "none", CHECK_ARGS)
    lines.append(f"RUN carry-over {rid}")
    ids.append(rid)
    guards, excluded = guard_binaries(tree, data)
    rid = dispatch_remote_cargo(branch, "test", f"pr-guards-{short}", "none", guard_args(guards, data.get("guard_features")))
    lines.append(f"RUN guards {rid} ({len(guards)} binaries)")
    lines += [f"  {e}" for e in excluded]
    ids.append(rid)
    paths = run(["git", "diff", "--name-only", base, sha], cwd=tree).stdout.split()
    items = bundle_items(paths)
    ref = None
    if items:
        ref = throwaway_ref(branch)
        run(["git", "push", "-q", "--force", "origin", f"{sha}:refs/heads/{ref}"])
        print(f"pushed {ref} at {sha}", flush=True)
        try:
            rid = dispatch_static(ref)
        finally:
            # The run keeps its sha once dispatched; the ref is not needed.
            delete_ref(ref)
        lines.append(f"RUN bundle-readers static policy on {ref} at {sha}: {rid}")
        ids.append(rid)
        readers = set()
        for path in items:
            key = item_key(path)
            if not key:
                continue
            r = run(["git", "grep", "-l", "-F", key, sha, "--", "crates"], cwd=tree, check=False)
            for hit in r.stdout.split():
                file = hit.split(":", 1)[1] if ":" in hit else hit
                d = tree / file
                while d != tree and d.parent != d:
                    name = package_name(d / "Cargo.toml")
                    if name:
                        readers.add(name)
                        break
                    d = d.parent
        if readers:
            args = " ".join(f"-p {p}" for p in sorted(readers))
            rid = dispatch_remote_cargo(branch, "test", f"pr-readers-{short}", "branch", args)
            lines.append(f"RUN bundle-readers tests {rid} ({', '.join(sorted(readers))})")
            ids.append(rid)
        else:
            lines.append("PASS bundle-readers no crate names a changed item")
    else:
        lines.append("PASS bundle-readers no bundle or signed item changed")
    return lines, ids, ref


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("branch")
    parser.add_argument("sha")
    parser.add_argument("--wait", action="store_true")
    parser.add_argument("--local-only", action="store_true")
    args = parser.parse_args(argv)
    repo = Path(run(["git", "rev-parse", "--show-toplevel"]).stdout.strip())
    run(["git", "fetch", "-q", "origin", "next", args.branch], cwd=repo)
    tip = run(["git", "rev-parse", f"origin/{args.branch}"], cwd=repo).stdout.strip()
    next_head = run(["git", "rev-parse", "origin/next"], cwd=repo).stdout.strip()
    contains = run(["git", "merge-base", "--is-ancestor", next_head, tip], cwd=repo, check=False).returncode == 0
    why = refusal(args.branch, args.sha, tip, contains)
    if why:
        print(f"REFUSED: {why}", file=sys.stderr)
        return 2
    data = load_data()
    leftover = throwaway_ref(args.branch)
    if run(["git", "ls-remote", "--exit-code", "origin", f"refs/heads/{leftover}"], cwd=repo, check=False).returncode == 0:
        print(f"leftover {leftover} from an earlier run", flush=True)
        delete_ref(leftover)
    base = run(["git", "merge-base", next_head, tip], cwd=repo).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="pre-review-") as tmp:
        tree = Path(tmp) / "tree"
        run(["git", "worktree", "add", "-q", "--detach", str(tree), tip], cwd=repo)
        try:
            lines, failures = local_checks(tree, base, tip, data)
            for line in lines:
                print(line, flush=True)
            if args.local_only:
                print(f"PRE-REVIEW {'FAIL' if failures else 'PASS'} (local only)")
                return 1 if failures else 0
            rlines, ids, _ref = remote_checks(args.branch, tip, tree, base, data)
        finally:
            run(["git", "worktree", "remove", "--force", str(tree)], cwd=repo, check=False)
    for line in rlines:
        print(line, flush=True)
    print("runs: " + " ".join(ids), flush=True)
    if not args.wait:
        return 1 if failures else 0
    results = wait_all(ids)
    bad = failures + [rid for rid, c in results.items() if c != "success"]
    print(f"PRE-REVIEW {'FAIL' if bad else 'PASS'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
