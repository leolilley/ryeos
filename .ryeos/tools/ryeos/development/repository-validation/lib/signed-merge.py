#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:21Z:fc8d818cd936df5a2ea01d00cb9061c324bbf361f99c8db1e9199b7658a8c402:ed25519.Ox50HCWY9lQSyTaAGdOb24cndebLGelEtUwnd2VZDMBDdKN8XFotXSQ4J5ISVYyhQxPPktM3MUAXyMgJM7owBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Finish a merge whose only conflicts are dev-signed files' signature lines.

Two branches that edit different parts of one signed file both rewrite its
signature line, so git reports a conflict even when the bodies merge cleanly.
This helper finishes such a merge and refuses everything else:

    signed-merge.py plan    --target REF --branch REF
    signed-merge.py resolve --target REF --branch REF --message MSG

`plan` only reads. `resolve` runs in the current worktree (it must have no
tracked changes): it checks out TARGET detached, merges BRANCH, writes each
conflicted file as the three-way merge of its bodies, re-signs it with the dev
signer, runs the checks below and commits the merge. Exit 0: HEAD is the merge
commit (first parent TARGET, second BRANCH), not pushed. Exit 4: refused, the
worktree is back on TARGET with nothing changed. Exit 3: the merge has no
conflict to resolve. Exit 2: a usage or git error.

A conflicted path is resolved only when all of these hold, otherwise refused:
- git reports it as a content conflict with a base, a target and a branch side
  (no add/add, modify/delete or rename conflict);
- it lies in a dev-signed source root (`.ryeos/`, `bundles/.ryeos/`,
  `bundles/<name>/.ryeos/`), not under a tests or fixtures directory and not a
  populate output (objects/, refs/, bin/), with an extension the dev signer
  handles;
- on every side its signature line verifies over that side's own body and
  names exactly the dev key's fingerprint (the key in the target's
  .dev-keys/PUBLISHER_DEV_TRUST.toml, which must itself be the pinned
  development key DEV_FINGERPRINT or the merge refuses), so an official, third-party or
  node-signed file, an invalid signature, a stale line, or a file signed on
  only some sides refuses and is never re-signed;
- its bodies (each side minus its signature line) merge with no conflict.

The release path never trusts these signatures: the release image build
(Dockerfile.release, the compiled-publication stage) runs populate-bundles.sh
with the official publisher key over every bundle, signing each body afresh.

Checks on the merged tree before the commit (all must pass):
1. every resolved file's new signature verifies over the merged body with the
   dev key, and the signed body is exactly the merged body;
2. every tracked signed file matches its signed content hash (the static
   policy's signed-content step);
3. the browser package source digest (web-package-source-digest.py --check):
   two of its inputs are signed files, so a re-sign there makes the committed
   web-assets.json stale and refuses;
4. no tracked file pins any side's old content hash of a resolved file (a
   digest pin would go stale, and this helper does not re-derive pins).
Bundle tree digests and bundle payloads are populate outputs, not tracked; the
bundles job of next's CI derives them afresh after the merge.

Each re-signed path is printed and added to the merge commit message with its
target, branch and merged content hashes.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HEADER = re.compile(r"^\s*(?:#|<!--)\s*ryeos:signed:(.*?)(?:-->)?\s*$")
SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
TRUST = ".dev-keys/PUBLISHER_DEV_TRUST.toml"
# The known-public development key. The trust file must name exactly this key, so
# an edit to that file can never widen what this helper re-signs.
DEV_FINGERPRINT = "741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea"
SIGNER = ".ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
WEB_DIGEST = ".ryeos/tools/ryeos/development/browser-assets-production/lib/web-package-source-digest.py"
SIGNABLE = (".md", ".sh", ".py", ".yaml", ".yml", ".toml")
POPULATE_OUTPUTS = ("objects", "refs", "bin")
EXIT_RESOLVED, EXIT_USAGE, EXIT_NO_CONFLICT, EXIT_REFUSED = 0, 2, 3, 4


class Refused(Exception):
    pass


class NoConflict(Exception):
    pass


def git(*args: str, cwd: Path, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, env=env)
    if check and result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {result.stderr.decode(errors='replace').strip()}")
    return result


def blob(repo: Path, spec: str) -> bytes:
    return git("cat-file", "blob", spec, cwd=repo).stdout


# ---------------------------------------------------------------- signatures

def split_signed(data: bytes) -> tuple[list[str], bytes] | None:
    """(timestamp, hash, signature, fingerprint) and the body, or None if unsigned.

    The header is the first line, or the second after a shebang; the body is the
    file without that line (the same rule as the static policy's check)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    lines = re.findall(r"[^\n]*\n|[^\n]+\Z", text)
    for idx in ((1, 0) if lines and lines[0].startswith("#!") else (0,)):
        if idx >= len(lines):
            continue
        match = HEADER.match(lines[idx].rstrip("\r\n"))
        if not match:
            continue
        fields = [field.strip() for field in match.group(1).rsplit(":", 3)]
        if len(fields) != 4:
            continue
        return fields, "".join(lines[:idx] + lines[idx + 1:]).encode("utf-8")
    return None


class DevKey:
    def __init__(self, trust: bytes):
        text = trust.decode()
        key = re.search(r'^public_key\s*=\s*"ed25519:([A-Za-z0-9+/=]+)"', text, re.M)
        fp = re.search(r'^fingerprint\s*=\s*"([0-9a-f]{64})"', text, re.M)
        if not key or not fp:
            raise RuntimeError(f"{TRUST} has no ed25519 public_key and fingerprint")
        self.raw = base64.b64decode(key.group(1))
        self.fingerprint = fp.group(1)
        if len(self.raw) != 32 or hashlib.sha256(self.raw).hexdigest() != self.fingerprint:
            raise RuntimeError(f"{TRUST}: the fingerprint is not the sha256 of the public key")
        if self.fingerprint != DEV_FINGERPRINT:
            raise Refused(
                f"{TRUST} names key {self.fingerprint}, not the development key {DEV_FINGERPRINT}; "
                "this helper re-signs only with the development key"
            )

    def verifies(self, signed_at: str, content_hash: str, signature_field: str) -> bool:
        tag, _, signature_b64 = signature_field.partition(".")
        if tag != "ed25519":
            return False
        try:
            signature = base64.b64decode(signature_b64, validate=True)
        except ValueError:
            return False
        # The signature covers the digest of a domain-framed payload.
        payload = f"ryeos-item-line-v1\n{signed_at}\n{content_hash}\n{self.fingerprint}\ned25519\n"
        message = hashlib.sha256(payload.encode()).hexdigest()
        der = SPKI_ED25519_PREFIX + self.raw
        pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END PUBLIC KEY-----\n"
        with tempfile.TemporaryDirectory() as tmp:
            paths = {name: Path(tmp, name) for name in ("key.pem", "msg", "sig")}
            paths["key.pem"].write_bytes(pem)
            paths["msg"].write_bytes(message.encode())
            paths["sig"].write_bytes(signature)
            result = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(paths["key.pem"]),
                 "-rawin", "-in", str(paths["msg"]), "-sigfile", str(paths["sig"])],
                capture_output=True,
            )
        return result.returncode == 0


def checked_body(path: str, side: str, data: bytes, key: DevKey) -> tuple[str, bytes]:
    """The side's content hash and body, refusing anything but a valid dev signature."""
    parsed = split_signed(data)
    if parsed is None:
        raise Refused(f"{path}: the {side} side carries no ryeos signature line")
    (signed_at, content_hash, signature, fingerprint), body = parsed
    if fingerprint != key.fingerprint:
        raise Refused(
            f"{path}: the {side} side is signed by fingerprint {fingerprint}, not the dev key "
            f"{key.fingerprint}; only dev-signed files are re-signed"
        )
    actual = hashlib.sha256(body).hexdigest()
    if actual != content_hash:
        raise Refused(f"{path}: the {side} side's signature line is stale (signed {content_hash}, body {actual})")
    if not key.verifies(signed_at, content_hash, signature):
        raise Refused(f"{path}: the {side} side's signature does not verify with the dev key")
    return content_hash, body


# ------------------------------------------------------------------- the plan

def path_refusal(path: str) -> str | None:
    parts = path.split("/")
    if parts[0] == ".ryeos":
        root = 1
    elif parts[0] == "bundles" and len(parts) > 1 and parts[1] == ".ryeos":
        root = 2
    elif parts[0] == "bundles" and len(parts) > 2 and parts[2] == ".ryeos":
        root = 3
    else:
        return "outside the dev-signed source roots (.ryeos/, bundles/.ryeos/, bundles/<name>/.ryeos/)"
    if "tests" in parts or "fixtures" in parts:
        return "under a tests or fixtures directory"
    if len(parts) > root + 1 and parts[root] in POPULATE_OUTPUTS:
        return f"a populate output ({parts[root]}/)"
    if not path.endswith(SIGNABLE):
        return f"an extension the dev signer does not handle (expected {', '.join(SIGNABLE)})"
    return None


def conflicts(repo: Path, target: str, branch: str) -> dict[str, dict[int, str]]:
    """Conflicted paths and their stage blobs (1 base, 2 target, 3 branch)."""
    result = git("merge-tree", "--write-tree", "-z", target, branch, cwd=repo, check=False)
    if result.returncode == 0:
        raise NoConflict(f"{branch} merges into {target} with no conflict")
    if result.returncode != 1:
        raise RuntimeError(f"git merge-tree: {result.stderr.decode(errors='replace').strip()}")
    fields = result.stdout.split(b"\0")
    stages: dict[str, dict[int, str]] = {}
    i = 1
    while i < len(fields) and fields[i]:
        meta, _, path = fields[i].decode().partition("\t")
        _mode, oid, stage = meta.split(" ")
        stages.setdefault(path, {})[int(stage)] = oid
        i += 1
    # Informational messages: <count of paths>, the paths, <type>, <message>.
    i += 1
    while i < len(fields) and fields[i]:
        count = int(fields[i])
        paths = [f.decode() for f in fields[i + 1:i + 1 + count]]
        kind = fields[i + 1 + count].decode()
        message = fields[i + 2 + count].decode(errors="replace")
        if kind.startswith("CONFLICT") and kind != "CONFLICT (contents)":
            raise Refused(f"{', '.join(paths)}: {message.strip()} (not a content conflict)")
        i += 3 + count
    return stages


def plan(repo: Path, target: str, branch: str) -> tuple[DevKey, list[dict]]:
    key = DevKey(blob(repo, f"{target}:{TRUST}"))
    entries = []
    for path, sides in sorted(conflicts(repo, target, branch).items()):
        reason = path_refusal(path)
        if reason:
            raise Refused(f"{path}: {reason}")
        if set(sides) != {1, 2, 3}:
            raise Refused(f"{path}: the conflict is missing a base, target or branch side")
        hashes, bodies = {}, {}
        for stage, side in ((1, "base"), (2, "target"), (3, "branch")):
            hashes[side], bodies[side] = checked_body(path, side, blob(repo, sides[stage]), key)
        with tempfile.TemporaryDirectory() as tmp:
            files = {side: Path(tmp, side) for side in bodies}
            for side, body in bodies.items():
                files[side].write_bytes(body)
            merged = subprocess.run(
                ["git", "merge-file", "-p", "-L", "target", "-L", "base", "-L", "branch",
                 str(files["target"]), str(files["base"]), str(files["branch"])],
                capture_output=True,
            )
        if merged.returncode != 0:
            if merged.returncode > 0:
                raise Refused(f"{path}: the bodies conflict ({merged.returncode} hunk(s)); a hand resolution is needed")
            raise RuntimeError(f"git merge-file {path}: {merged.stderr.decode(errors='replace').strip()}")
        entries.append({"path": path, "hashes": hashes, "body": merged.stdout})
    if not entries:
        raise Refused("git reports a conflict but lists no conflicted path")
    return key, entries


# -------------------------------------------------------------------- resolve

def tree_signed_content(repo: Path) -> list[str]:
    stale = []
    names = git("ls-files", "-z", cwd=repo).stdout.decode().split("\0")
    for name in names:
        path = repo / name
        if not name or path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if b"ryeos:signed:" not in data:
            continue
        parsed = split_signed(data)
        if parsed is None:
            continue
        (_, content_hash, _, _), body = parsed
        if hashlib.sha256(body).hexdigest() != content_hash:
            stale.append(name)
    return stale


def pins(repo: Path, entries: list[dict]) -> list[str]:
    found = []
    for entry in entries:
        args = ["grep", "-n", "-I", "--cached", "-F"]
        for value in sorted(set(entry["hashes"].values())):
            args += ["-e", value]
        result = git(*args, cwd=repo, check=False)
        for line in result.stdout.decode(errors="replace").splitlines():
            name, _, rest = line.partition(":")
            _, _, text = rest.partition(":")
            if HEADER.match(text):
                continue
            found.append(f"{name} pins an old content hash of {entry['path']}")
    return found


def checks(repo: Path, key: DevKey, entries: list[dict]) -> list[str]:
    ran = []
    for entry in entries:
        parsed = split_signed((repo / entry["path"]).read_bytes())
        if parsed is None:
            raise Refused(f"{entry['path']}: the re-signed file carries no signature line")
        (signed_at, content_hash, signature, fingerprint), body = parsed
        if body != entry["body"]:
            raise Refused(f"{entry['path']}: the signer changed the merged body (a second signature-shaped line?)")
        if fingerprint != key.fingerprint or not key.verifies(signed_at, content_hash, signature):
            raise Refused(f"{entry['path']}: the new signature does not verify with the dev key")
        if hashlib.sha256(body).hexdigest() != content_hash:
            raise Refused(f"{entry['path']}: the new signature line does not match the merged body")
        entry["hashes"]["merged"] = content_hash
    ran.append("re-signed files verify with the dev key over the merged bodies")
    stale = tree_signed_content(repo)
    if stale:
        raise Refused("signed files do not match their signed content hash: " + ", ".join(stale))
    ran.append("every tracked signed file matches its signed content hash")
    if (repo / WEB_DIGEST).is_file():
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(repo / WEB_DIGEST), "--root", str(repo), "--check"],
            capture_output=True,
        )
        if result.returncode != 0:
            raise Refused("the browser package source digest is stale on the merged tree: "
                          + (result.stderr or result.stdout).decode(errors="replace").strip())
        ran.append("browser package source digest is fresh")
    else:
        ran.append(f"browser package source digest: not in this tree ({WEB_DIGEST})")
    pinned = pins(repo, entries)
    if pinned:
        raise Refused("; ".join(pinned) + " (pins are not re-derived here)")
    ran.append("no tracked file pins an old content hash of a resolved file")
    return ran


def resolve(repo: Path, target: str, branch: str, message: str) -> list[str]:
    target_sha = git("rev-parse", "--verify", f"{target}^{{commit}}", cwd=repo).stdout.decode().strip()
    branch_sha = git("rev-parse", "--verify", f"{branch}^{{commit}}", cwd=repo).stdout.decode().strip()
    key, entries = plan(repo, target_sha, branch_sha)
    if git("status", "--porcelain", "--untracked-files=no", cwd=repo).stdout.strip():
        raise RuntimeError(f"{repo} has tracked changes; resolve needs a clean worktree")
    git("checkout", "-q", "--detach", target_sha, cwd=repo)
    merging = git("merge", "-q", "--no-ff", "--no-commit", branch_sha, cwd=repo, check=False)
    try:
        if merging.returncode == 0:
            raise Refused("git merged without the conflict merge-tree reported")
        unmerged = set(git("diff", "--name-only", "-z", "--diff-filter=U", cwd=repo).stdout.decode().split("\0")) - {""}
        if unmerged != {entry["path"] for entry in entries}:
            raise Refused(f"git's conflicted paths {sorted(unmerged)} are not the planned ones")
        for entry in entries:
            (repo / entry["path"]).write_bytes(entry["body"])
        env = {k: v for k, v in os.environ.items() if k != "RYEOS_DEV_KEY"}
        signer = subprocess.run(
            ["bash", str(repo / SIGNER), *[entry["path"] for entry in entries]],
            cwd=repo, capture_output=True, env=env,
        )
        if signer.returncode != 0:
            raise Refused("the dev signer failed: " + signer.stderr.decode(errors="replace").strip())
        git("add", "--", *[entry["path"] for entry in entries], cwd=repo)
        ran = checks(repo, key, entries)
        lines = [
            f"re-signed {e['path']}: target {e['hashes']['target']} branch {e['hashes']['branch']} "
            f"-> merged {e['hashes']['merged']}"
            for e in entries
        ]
        body = "signed-merge: signature-only conflicts re-signed with the dev key\n" + "\n".join(lines)
        git("commit", "-q", "--no-verify", "-m", message, "-m", body, cwd=repo)
    except BaseException:
        git("merge", "--abort", cwd=repo, check=False)
        git("checkout", "-q", "--detach", target_sha, cwd=repo, check=False)
        raise
    parents = git("rev-parse", "HEAD^1", "HEAD^2", cwd=repo).stdout.decode().split()
    if parents != [target_sha, branch_sha]:
        raise RuntimeError(f"the merge commit's parents are {parents}, not {target_sha} {branch_sha}")
    return [f"check: {line}" for line in ran] + lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "resolve"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--target", required=True)
        cmd.add_argument("--branch", required=True)
        cmd.add_argument("--worktree", default=".")
        if name == "resolve":
            cmd.add_argument("--message", required=True)
    args = parser.parse_args()
    repo = Path(args.worktree).resolve()
    try:
        if args.command == "plan":
            _, entries = plan(repo, args.target, args.branch)
            for entry in entries:
                print(f"resolvable {entry['path']}: target {entry['hashes']['target']} branch {entry['hashes']['branch']}")
        else:
            for line in resolve(repo, args.target, args.branch, args.message):
                print(line)
        return EXIT_RESOLVED
    except NoConflict as err:
        print(f"no conflict: {err}")
        return EXIT_NO_CONFLICT
    except Refused as err:
        print(f"REFUSE: {err}")
        return EXIT_REFUSED
    except RuntimeError as err:
        print(f"error: {err}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
