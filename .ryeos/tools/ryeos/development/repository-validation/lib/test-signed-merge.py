#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:21Z:e2edf47245810077ba0830f89f06bba392698cf4d88dce59a357642145f35de5:ed25519.AoHwxXMxMrEr6ICSvp7HzbHrFVSrk0FHPqQq4Z8XnC8j26k9Myq13tSr6sR6vw3KYeNPGeC6gKlMvoVcHcdeBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Planted-repository tests for signed-merge.py.

Each test builds a small git repository with this checkout's dev key, trust
file and dev signer, makes a `next` and a `branch` that both change one signed
file, and runs the helper on them. Run: python3 -I -B test-signed-merge.py
"""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[5]
HELPER = HERE / "signed-merge.py"
SIGNER = ".ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
WEB_DIGEST = ".ryeos/tools/ryeos/development/browser-assets-production/lib/web-package-source-digest.py"
DOC = "bundles/demo/.ryeos/knowledge/demo/guide.md"
BODY = "".join(f"## Section {n}\n\nLine {n} of the guide.\n\n" for n in range(1, 6))


def run(*args, cwd, env=None, check=True):
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, env=env)
    if check and result.returncode != 0:
        raise AssertionError(f"{args} failed: {result.stdout}{result.stderr}")
    return result


class Repo:
    def __init__(self, tmp: Path):
        self.path = tmp / "repo"
        self.path.mkdir()
        self.git("init", "-q", "-b", "next")
        for key, value in (("user.name", "test"), ("user.email", "test@example.invalid"), ("commit.gpgsign", "false")):
            self.git("config", key, value)
        for rel in (".dev-keys/PUBLISHER_DEV.pem", ".dev-keys/PUBLISHER_DEV_TRUST.toml", SIGNER):
            (self.path / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, self.path / rel)
        self.other_key = tmp / "other.pem"
        run("openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.other_key), cwd=tmp)

    def git(self, *args, check=True):
        return run("git", *args, cwd=self.path, check=check)

    def write(self, rel: str, text: str, sign: str | None = "dev"):
        path = self.path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        if sign:
            env = dict(os.environ)
            env.pop("RYEOS_DEV_KEY", None)
            if sign == "other":
                env["RYEOS_DEV_KEY"] = str(self.other_key)
            run("bash", str(self.path / SIGNER), rel, cwd=self.path, env=env)

    def commit(self, message: str):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD").stdout.strip()

    def text(self, rel: str) -> str:
        return (self.path / rel).read_text()

    def helper(self, command="resolve"):
        args = [sys.executable, "-I", "-B", str(HELPER), command, "--target", "next", "--branch", "branch"]
        if command == "resolve":
            args += ["--message", "Merge branch into next"]
        return run(*args, cwd=self.path, check=False)


def edit(body: str, n: int, text: str) -> str:
    old = f"Line {n} of the guide.\n"
    assert body.count(old) == 1
    return body.replace(old, text, 1)


class SignedMerge(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repo = Repo(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def fork(self, path=DOC, base=BODY, ours=None, theirs=None, sign_base="dev", sign_ours="dev", sign_theirs="dev",
             on_next=None):
        """Commit base, then next (ours) and branch (theirs) each changing path."""
        r = self.repo
        r.write(path, base, sign_base)
        r.commit("base")
        r.git("branch", "branch")
        r.write(path, ours if ours is not None else edit(base, 1, "Line 1, edited on next.\n"), sign_ours)
        if on_next:
            on_next(r)
        r.commit("next edit")
        r.git("checkout", "-q", "branch")
        r.write(path, theirs if theirs is not None else edit(base, 4, "Line 4, edited on the branch.\n"), sign_theirs)
        r.commit("branch edit")
        r.git("checkout", "-q", "next")

    def assert_refused(self, result, *needles):
        self.assertEqual(result.returncode, 4, result.stdout + result.stderr)
        for needle in needles:
            self.assertIn(needle, result.stdout)
        self.assertEqual(self.repo.git("rev-parse", "HEAD").stdout, self.repo.git("rev-parse", "next").stdout)
        self.assertEqual(self.repo.git("status", "--porcelain", "--untracked-files=no").stdout, "")

    def test_signature_only_conflict_is_resolved_and_resigned(self):
        self.fork()
        self.assertEqual(self.repo.helper("plan").returncode, 0)
        next_sha = self.repo.git("rev-parse", "next").stdout.strip()
        branch_sha = self.repo.git("rev-parse", "branch").stdout.strip()
        result = self.repo.helper()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        text = self.repo.text(DOC)
        self.assertIn("Line 1, edited on next.", text)
        self.assertIn("Line 4, edited on the branch.", text)
        header, body = text.split("\n", 1)
        fields = header.removeprefix("<!-- ryeos:signed:").removesuffix(" -->").rsplit(":", 3)
        self.assertEqual(fields[1], hashlib.sha256(body.encode()).hexdigest())
        self.assertEqual(fields[3], self.dev_fingerprint())
        parents = self.repo.git("rev-parse", "HEAD^1", "HEAD^2").stdout.split()
        self.assertEqual(parents, [next_sha, branch_sha])
        message = self.repo.git("log", "-1", "--format=%B").stdout
        self.assertIn(f"re-signed {DOC}: target ", message)
        self.assertIn(f"-> merged {fields[1]}", message)
        self.assertIn(f"re-signed {DOC}: target ", result.stdout)
        self.assertIn("check: every tracked signed file matches its signed content hash", result.stdout)

    def test_body_conflict_refuses(self):
        self.fork(theirs=edit(BODY, 1, "Line 1, edited on the branch too.\n"))
        self.assert_refused(self.repo.helper(), DOC, "the bodies conflict")

    def test_official_signed_file_refuses(self):
        self.fork(sign_base="other", sign_ours="other", sign_theirs="other")
        self.assert_refused(self.repo.helper(), DOC, "not the dev key", "only dev-signed files are re-signed")

    def test_other_signer_on_one_side_refuses(self):
        self.fork(sign_theirs="other")
        self.assert_refused(self.repo.helper(), "the branch side is signed by fingerprint")

    def test_stale_line_on_one_side_refuses(self):
        def stale(r):
            path = r.path / DOC
            path.write_text(path.read_text().replace("Line 2 of", "Line 2 (unsigned edit) of", 1))
        self.fork(on_next=stale)
        self.assert_refused(self.repo.helper(), "the target side's signature line is stale")

    def test_invalid_signature_refuses(self):
        def forge(r):
            path = r.path / DOC
            header, rest = path.read_text().split("\n", 1)
            before_sig, _sig, fingerprint = header.rsplit(":", 2)
            forged = before_sig + ":" + "A" * 86 + "==" + ":" + fingerprint
            path.write_text(forged + "\n" + rest)
        self.fork(on_next=forge)
        self.assert_refused(self.repo.helper(), "the target side's signature does not verify with the dev key")

    def test_signed_on_one_side_only_refuses(self):
        self.fork(theirs="unsigned body on the branch\n" + BODY, sign_theirs=None)
        self.assert_refused(self.repo.helper(), "the branch side carries no ryeos signature line")

    def test_unsigned_conflicted_file_refuses(self):
        self.fork(theirs=edit(BODY, 1, "Line 1, edited on the branch too.\n"),
                  sign_base=None, sign_ours=None, sign_theirs=None)
        self.assert_refused(self.repo.helper(), "the base side carries no ryeos signature line")

    def test_path_outside_the_dev_signed_roots_refuses(self):
        self.fork(path="crates/demo/notes.md")
        self.assert_refused(self.repo.helper(), "outside the dev-signed source roots")

    def test_fixture_path_refuses_even_when_dev_signed(self):
        self.fork(path=".ryeos/tests/fixtures/guide.md")
        self.assert_refused(self.repo.helper(), "under a tests or fixtures directory")

    def test_pinned_content_hash_refuses(self):
        def pin(r):
            fields = r.text(DOC).split("\n", 1)[0].rsplit(":", 3)
            r.write("bundles/demo/.ryeos/config/demo/pin.yaml", f"expected_body_sha256: {fields[1]}\n")
        self.fork(on_next=pin)
        self.assert_refused(self.repo.helper(), "pin.yaml pins an old content hash of " + DOC)

    def test_stale_web_package_digest_refuses(self):
        def web(r):
            r.write(WEB_DIGEST, "import sys\nprint('stale', file=sys.stderr)\nsys.exit(1)\n", sign=None)
        self.fork(on_next=web)
        self.assert_refused(self.repo.helper(), "the browser package source digest is stale")

    def test_stale_signed_file_elsewhere_refuses(self):
        def stale_elsewhere(r):
            r.write("bundles/demo/.ryeos/config/demo/other.yaml", "a: 1\n")
            path = r.path / "bundles/demo/.ryeos/config/demo/other.yaml"
            path.write_text(path.read_text().replace("a: 1", "a: 2"))
        self.fork(on_next=stale_elsewhere)
        self.assert_refused(self.repo.helper(), "do not match their signed content hash", "other.yaml")

    def test_trust_file_naming_another_key_refuses(self):
        # The target's trust file is rewritten to another key, and every side is
        # signed with that key: the pinned development fingerprint still refuses.
        def retrust(r):
            raw = subprocess.run(["openssl", "pkey", "-in", str(r.other_key), "-pubout", "-outform", "DER"],
                                 capture_output=True, check=True).stdout[-32:]
            (r.path / ".dev-keys/PUBLISHER_DEV_TRUST.toml").write_text(
                f'public_key = "ed25519:{base64.b64encode(raw).decode()}"\n'
                f'fingerprint = "{hashlib.sha256(raw).hexdigest()}"\n'
                'owner = "planted"\n'
            )
        self.fork(sign_base="other", sign_ours="other", sign_theirs="other", on_next=retrust)
        self.assert_refused(self.repo.helper(), "PUBLISHER_DEV_TRUST.toml names key", "not the development key")

    def test_no_conflict_exits_three(self):
        r = self.repo
        r.write(DOC, BODY)
        r.commit("base")
        r.git("branch", "branch")
        r.write(DOC, edit(BODY, 1, "Line 1, edited on next.\n"))
        r.commit("next edit")
        r.git("checkout", "-q", "branch")
        r.write("bundles/demo/.ryeos/config/demo/other.yaml", "a: 1\n")
        r.commit("branch edit")
        r.git("checkout", "-q", "next")
        self.assertEqual(r.helper().returncode, 3)

    def dev_fingerprint(self) -> str:
        text = (ROOT / ".dev-keys/PUBLISHER_DEV_TRUST.toml").read_text()
        return text.split('fingerprint = "', 1)[1].split('"', 1)[0]


if __name__ == "__main__":
    unittest.main()
