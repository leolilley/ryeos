#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:20Z:1801a18f8f309fb090c23b9cea8ed388ec84ff4919c97e9bb03aa12367ed4798:ed25519.z/fpwcjJg0gBLqi01HvjShqfaCG0IAnukVJ7hS5B+LdycDoU+Jy7slulC0EQFO8nVejOH0qs/cE46KSZqYH6CA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# ryeos-tool:
#   category: ryeos/development/repository-validation
#   version: "1.0.0"
#   description: While Cargo.lock.freeze exists, fail unless the root Cargo.lock, the signed intent and the registry-inputs pin all carry the hash it records
#   executor_id: tool:ryeos/core/runtimes/python/script
#   execution_protocol: protocol:ryeos/core/opaque
#   effects: live
#   host_authority: required
#   config_schema:
#     type: object
#     properties: {}
#     additionalProperties: false

"""Hold Cargo.lock still while release products pin it.

The release products pin the exact root Cargo.lock in signed items, so while
those pins stand a changed lock invalidates them. The freeze is a file at the
repository root, `Cargo.lock.freeze`, with two lines:

    sha256 <64 lowercase hex: the sha256 of Cargo.lock>
    reason <one line: why it is frozen, and what thaws it>

While the file exists the check requires the root `Cargo.lock` to hash to that
value. A change to the lock therefore has to change the freeze file in the same
commit, which is visible in review and refused by every gate that runs this
check (a deliberate re-pin edits both; thawing deletes the file). With no
freeze file the check passes and says it is not frozen. A malformed freeze file
is a failure, never a pass.

--check       check --project-path; exit 1 on failure. While frozen it also
              requires the signed cargo-vendor-lock-intent.yaml's expected_sha256
              to equal the freeze's sha256, and registry-production's
              assemble.py to carry exactly one
              `# registry-inputs lock_sha256: <hex>` line equal to it
--self-test   alter copies and require each alteration to fail with its own
              message and the unaltered pair to pass

Usage: cargo-lock-freeze.py (--check | --self-test) [--project-path DIR]
"""

import argparse
import hashlib
import re
import sys
import tempfile
from pathlib import Path

FREEZE = "Cargo.lock.freeze"
LOCK = "Cargo.lock"
ASSEMBLE = ".ryeos/tools/ryeos/development/registry-production/assemble.py"
INTENT = "bundles/environment-qualification/.ryeos/config/development/ryeos/cargo-vendor-lock-intent.yaml"
HEX = re.compile(r"^[0-9a-f]{64}$")
EXPECTED = re.compile(r"^expected_sha256:\s*([0-9a-f]{64})\s*$", re.MULTILINE)
# Outside assemble.py's signed tool header, so the node never parses it; the
# file's signature still covers it. The re-pin step writes it from the lock
# the retained registry inputs were acquired for.
ASSEMBLE_PIN = re.compile(r"^# registry-inputs lock_sha256: ([0-9a-f]{64})$", re.MULTILINE)


def check(root: Path):
    """Return (ok, message)."""
    freeze = root / FREEZE
    if not freeze.exists():
        return True, f"{LOCK} is not frozen (no {FREEZE})"
    lines = [l for l in freeze.read_text(encoding="utf-8").splitlines() if l.strip()]
    if len(lines) != 2 or not lines[0].startswith("sha256 ") or not lines[1].startswith("reason "):
        return False, f"{FREEZE} must be exactly two lines: 'sha256 <hex>' and 'reason <text>'"
    recorded = lines[0][len("sha256 "):].strip()
    if not HEX.match(recorded):
        return False, f"{FREEZE}: the sha256 is not 64 lowercase hex digits"
    if not lines[1][len("reason "):].strip():
        return False, f"{FREEZE}: the reason is empty"
    lock = root / LOCK
    if not lock.is_file():
        return False, f"{LOCK} is missing while {FREEZE} exists"
    actual = hashlib.sha256(lock.read_bytes()).hexdigest()
    if actual != recorded:
        return False, (
            f"{LOCK} changed while frozen: it hashes to {actual}, {FREEZE} records {recorded}. "
            "The release products pin the recorded lock; a re-pin edits both files in one change, "
            f"a thaw deletes {FREEZE}"
        )
    # The signed intent pins the same lock: editing Cargo.lock and the freeze
    # together must also re-pin the intent's expected_sha256, or the signed pin
    # and the freeze drift apart.
    intent = root / INTENT
    if not intent.is_file():
        return False, f"{INTENT} is missing while {FREEZE} exists"
    found = EXPECTED.search(intent.read_text(encoding="utf-8"))
    if found is None:
        return False, f"{INTENT} has no expected_sha256 line of 64 lowercase hex digits"
    if found.group(1) != recorded:
        return False, (
            f"{INTENT} expects {found.group(1)}, {FREEZE} records {recorded}: "
            "a re-pin of the lock must re-sign the intent in the same change"
        )
    # The registry-inputs pin in assemble.py carries the lock it was acquired
    # for; the digest beside it cannot show that, so a lock re-pin that missed
    # the acquisition would leave real registry production refusing unseen.
    assemble = root / ASSEMBLE
    if not assemble.is_file():
        return False, f"{ASSEMBLE} is missing while {FREEZE} exists"
    pins = ASSEMBLE_PIN.findall(assemble.read_text(encoding="utf-8"))
    if len(pins) != 1:
        return False, (
            f"{ASSEMBLE} must carry exactly one '# registry-inputs lock_sha256: <64 lowercase hex>' "
            f"line, found {len(pins)}"
        )
    if pins[0] != recorded:
        return False, (
            f"{ASSEMBLE} registry-inputs pin was made for lock {pins[0]}, {FREEZE} records {recorded}: "
            "a re-pin of the lock must re-acquire the registry inputs and update the pin and its digest "
            "in the same change"
        )
    return True, f"{LOCK} matches {FREEZE}, the signed intent and the registry-inputs pin ({recorded[:12]})"


def self_test():
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        lock = b"# lock\n[[package]]\nname = \"a\"\n"
        (root / LOCK).write_bytes(lock)
        digest = hashlib.sha256(lock).hexdigest()
        intent = root / INTENT
        intent.parent.mkdir(parents=True)

        def write_intent(value):
            intent.write_text(f"name: x\nexpected_sha256: {value}\n", encoding="utf-8")

        write_intent(digest)
        assemble = root / ASSEMBLE
        assemble.parent.mkdir(parents=True)

        def write_assemble(*values):
            assemble.write_text(
                '"""doc"""\n' + "".join(f"# registry-inputs lock_sha256: {v}\n" for v in values) + "import os\n",
                encoding="utf-8",
            )

        write_assemble(digest)

        def case(name, freeze_text, lock_bytes, want_ok, want_text):
            f = root / FREEZE
            if freeze_text is None:
                f.unlink(missing_ok=True)
            else:
                f.write_text(freeze_text, encoding="utf-8")
            (root / LOCK).write_bytes(lock_bytes)
            ok, message = check(root)
            if ok != want_ok or want_text not in message:
                failures.append(f"{name}: got ({ok}, {message!r}), want ({want_ok}, ...{want_text}...)")

        good = f"sha256 {digest}\nreason release pins until R-5 is qualified\n"
        case("not frozen", None, lock, True, "not frozen")
        case("frozen and unchanged", good, lock, True, "matches")
        case("frozen and changed", good, lock + b"x", False, "changed while frozen")
        case("bad hash text", "sha256 xyz\nreason r\n", lock, False, "not 64 lowercase hex")
        case("uppercase hash", f"sha256 {digest.upper()}\nreason r\n", lock, False, "not 64 lowercase hex")
        case("empty reason", f"sha256 {digest}\nreason \n", lock, False, "reason is empty")
        case("extra line", good + "note\n", lock, False, "exactly two lines")
        case("missing reason line", f"sha256 {digest}\n", lock, False, "exactly two lines")
        write_intent("0" * 64)
        case("intent not re-pinned", good, lock, False, "re-sign the intent")
        write_intent("not-hex")
        case("intent hash malformed", good, lock, False, "no expected_sha256 line")
        intent.write_text("name: x\n", encoding="utf-8")
        case("intent has no pin", good, lock, False, "no expected_sha256 line")
        intent.unlink()
        case("intent missing", good, lock, False, "is missing while")
        write_intent(digest)
        case("intent re-pinned with the freeze", good, lock, True, "signed intent")
        write_assemble("0" * 64)
        case("registry-inputs pin stale", good, lock, False, "must re-acquire the registry inputs")
        write_assemble()
        case("registry-inputs pin line missing", good, lock, False, "found 0")
        write_assemble(digest, digest)
        case("registry-inputs pin line doubled", good, lock, False, "found 2")
        assemble.write_text(f"# registry-inputs lock_sha256: {digest.upper()}\n", encoding="utf-8")
        case("registry-inputs pin uppercase", good, lock, False, "found 0")
        assemble.write_text(f"#  registry-inputs lock_sha256: {digest}\n", encoding="utf-8")
        case("registry-inputs pin misspaced", good, lock, False, "found 0")
        assemble.unlink()
        case("assemble.py missing", good, lock, False, "assemble.py is missing while")
        write_assemble(digest)
        case("registry-inputs pin matches", good, lock, True, "registry-inputs pin")
        (root / LOCK).unlink()
        (root / FREEZE).write_text(good, encoding="utf-8")
        ok, message = check(root)
        if ok or "missing while" not in message:
            failures.append(f"no lock: got ({ok}, {message!r})")
    return failures


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--project-path", default=".")
    args = parser.parse_args()
    if args.self_test:
        failures = self_test()
        for f in failures:
            print("FAIL", f)
        print("cargo-lock-freeze self-test:", "FAILED" if failures else "ok")
        return 1 if failures else 0
    ok, message = check(Path(args.project_path))
    print(("ok: " if ok else "FAIL: ") + message)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
