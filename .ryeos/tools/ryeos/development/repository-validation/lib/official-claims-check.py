#!/usr/bin/env python3
# ryeos:signed:2026-12-05T03:34:10Z:af0122761cca084ae21c5c2dd1ecc44c4d9f967808c2c646397e4655ddea0378:yVof6jDzQkAuR/ubd8Wyc1sipJ5k1EeF4DugNpR0uh3JZqvUXCsGizDdBwElZNTRgB4lrXhJl9wji0VwNkMNAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""A release refuses a tree whose official publisher-claims document does not verify.

    official-claims-check.py check --root REPOSITORY_ROOT [--tree BUNDLE_TREE_ROOT]

The document is `<tree>/.ryeos/node/init/publisher-claims/official.yaml`;
--tree defaults to `<root>/bundles` (the source tree) and may point at a
populated tree. It must verify under the official publisher key compiled into
the node: OFFICIAL_PUBLISHER_FP and OFFICIAL_PUBLISHER_PUBKEY are read from
`<root>/crates/daemon/ryeos-node/src/init.rs` (the commit being released),
never from a trust file, variable or secret. The check refuses when:

- the constants are missing, or sha256(pubkey) is not the fingerprint;
- publisher-claims/ holds anything but the one regular file official.yaml
  (a symlink or other file type is refused; nothing is followed);
- the file lacks exactly one `# ryeos:signed:` envelope line, as its first
  line, or the body hash differs from the claimed hash;
- the signer is not the official fingerprint, or the Ed25519 signature over the
  claimed hash's ASCII does not verify under the official key.

The document is required when node init reads it, detected as the string
`publisher-claims` in a .rs file under crates/daemon/ryeos-node/src/; then its
absence is refused. When it is not required and absent the check passes; when
it is not required but present it is verified all the same.

Exit 0 pass, 1 refusal (messages start `REFUSE:`), 2 usage.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import os
import re
import stat
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HEADER = re.compile(r"# ryeos:signed:.+:([0-9a-f]{64}):([^:]+):([0-9a-f]{64})")
FP_CONST = re.compile(r'OFFICIAL_PUBLISHER_FP\s*:\s*&str\s*=\s*"([0-9a-f]{64})"\s*;')
KEY_CONST = re.compile(r"OFFICIAL_PUBLISHER_PUBKEY\s*:\s*\[\s*u8\s*;\s*32\s*\]\s*=\s*\[([^\]]*)\]\s*;")
INIT_RS = "crates/daemon/ryeos-node/src/init.rs"
NODE_SRC = "crates/daemon/ryeos-node/src"
CLAIMS_DIR = ".ryeos/node/init/publisher-claims"
MARKER = "publisher-claims"
ENVELOPE_PREFIX = b"# ryeos:signed:"


class Refusal(Exception):
    pass


def official_key(root: Path):
    path = root / INIT_RS
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as err:
        raise Refusal(f"{path}: cannot read the node init source ({err})")
    fp = FP_CONST.search(text)
    key = KEY_CONST.search(text)
    if not fp or not key:
        raise Refusal(f"{path}: OFFICIAL_PUBLISHER_FP or OFFICIAL_PUBLISHER_PUBKEY constant is missing")
    stripped = re.sub(r"//[^\n]*", "", key.group(1))
    items = [i.strip() for i in stripped.split(",") if i.strip()]
    if len(items) != 32 or not all(re.fullmatch(r"0x[0-9a-fA-F]{2}", i) for i in items):
        raise Refusal(f"{path}: OFFICIAL_PUBLISHER_PUBKEY is not 32 hex bytes")
    public = bytes(int(i, 16) for i in items)
    if hashlib.sha256(public).hexdigest() != fp.group(1):
        raise Refusal(f"{path}: sha256(OFFICIAL_PUBLISHER_PUBKEY) is not OFFICIAL_PUBLISHER_FP")
    return fp.group(1), public


def required(root: Path) -> bool:
    base = root / NODE_SRC
    for dirpath, _dirs, files in os.walk(base, followlinks=False):
        for name in files:
            if name.endswith(".rs"):
                try:
                    if MARKER in (Path(dirpath) / name).read_text(encoding="utf-8", errors="replace"):
                        return True
                except OSError:
                    continue
    return False


def verify(path: Path, fingerprint: str, public: bytes) -> None:
    try:
        raw = path.read_bytes()
    except OSError as err:
        raise Refusal(f"{path}: cannot read ({err})")
    lines = raw.splitlines(keepends=True)
    if sum(line.startswith(ENVELOPE_PREFIX) for line in lines) != 1 or not lines or not lines[0].startswith(ENVELOPE_PREFIX):
        raise Refusal(f"{path}: needs exactly one signature envelope line, as its first line")
    try:
        header = lines[0].decode("ascii").rstrip("\r\n")
    except UnicodeDecodeError:
        raise Refusal(f"{path}: signature envelope line is not ASCII")
    match = HEADER.fullmatch(header)
    if not match:
        raise Refusal(f"{path}: signature envelope line is malformed")
    claimed_hash, encoded_signature, signer = match.groups()
    if hashlib.sha256(b"".join(lines[1:])).hexdigest() != claimed_hash:
        raise Refusal(f"{path}: body hash does not match its signature envelope")
    if signer != fingerprint:
        raise Refusal(f"{path}: signer {signer} is not the official publisher {fingerprint}")
    try:
        signature = base64.b64decode(encoded_signature, validate=True)
        Ed25519PublicKey.from_public_bytes(public).verify(signature, claimed_hash.encode("ascii"))
    except (binascii.Error, ValueError, InvalidSignature):
        raise Refusal(f"{path}: signature does not verify under the official publisher key")


def check(root: Path, tree: Path) -> str:
    fingerprint, public = official_key(root)
    directory = tree / CLAIMS_DIR
    try:
        entries = sorted(os.listdir(directory))
    except FileNotFoundError:
        entries = None
    except OSError as err:
        raise Refusal(f"{directory}: cannot list ({err})")
    if entries is None or not entries:
        if required(root):
            raise Refusal(f"{directory}/official.yaml: absent, but node init reads the official publisher claims")
        return "official publisher claims: not required by this tree"
    if entries != ["official.yaml"]:
        raise Refusal(f"{directory}: must hold only official.yaml, found {entries!r}")
    path = directory / "official.yaml"
    mode = os.lstat(path).st_mode
    if not stat.S_ISREG(mode):
        raise Refusal(f"{path}: must be a regular file, not a symlink or other type")
    verify(path, fingerprint, public)
    return f"official publisher claims: {path} verifies under official publisher {fingerprint}"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="official-claims-check.py")
    sub = parser.add_subparsers(dest="command", required=True)
    one = sub.add_parser("check")
    one.add_argument("--root", required=True)
    one.add_argument("--tree")
    try:
        args = parser.parse_args(argv)
    except SystemExit as err:
        return 2 if err.code else 0
    root = Path(args.root)
    tree = Path(args.tree) if args.tree else root / "bundles"
    try:
        print(check(root, tree))
    except Refusal as err:
        print(f"REFUSE: {err}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
