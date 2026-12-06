#!/usr/bin/env python3
# ryeos:signed:2026-12-05T03:34:10Z:66ca81494186935a7ace268a8e85dcabd756ae62a290e470651afe75c21cc3f4:J9jG9vwsMJ7pMWtVb6KQL6ObKpl2kT79epvSpvyn4IIVHOf4Q9wqu5hNW89JX7UVc9SKtBc2VCPp4Fq1UpFTCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Planted-tree tests for official-claims-check.py. Run: python3 -I -B test-official-claims-check.py"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[5]
spec = importlib.util.spec_from_file_location("official_claims_check", HERE / "official-claims-check.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

BODY = b"category: publisher-claims\nclaims: []\n"


def raw_public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def envelope(body, signer_key, fingerprint):
    digest = hashlib.sha256(body).hexdigest()
    signature = base64.b64encode(signer_key.sign(digest.encode("ascii"))).decode("ascii")
    return f"# ryeos:signed:2026-01-01T00:00:00Z:{digest}:{signature}:{fingerprint}\n".encode("ascii")


class Planted(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.key = Ed25519PrivateKey.generate()
        self.fp = hashlib.sha256(raw_public(self.key)).hexdigest()
        self.write_init(self.fp, raw_public(self.key))
        self.claims = self.root / "bundles" / checker.CLAIMS_DIR
        self.run_check_calls = 0

    def write_init(self, fp, public, marker=True):
        src = self.root / checker.NODE_SRC
        src.mkdir(parents=True, exist_ok=True)
        bytes_text = ", ".join(f"0x{b:02x}" for b in public)
        (src / "init.rs").write_text(
            f'pub const OFFICIAL_PUBLISHER_FP: &str =\n    "{fp}";\n'
            f"pub const OFFICIAL_PUBLISHER_PUBKEY: [u8; 32] = [\n    {bytes_text},\n];\n"
        )
        (src / "other.rs").write_text('const X: &str = "publisher-claims";\n' if marker else "")

    def not_required(self):
        (self.root / checker.NODE_SRC / "other.rs").write_text("")

    def plant(self, data, name="official.yaml"):
        self.claims.mkdir(parents=True, exist_ok=True)
        (self.claims / name).write_bytes(data)

    def signed(self, key=None, fp=None, body=BODY):
        return envelope(body, key or self.key, fp or self.fp) + body

    def run_check(self):
        try:
            return 0, checker.check(self.root, self.root / "bundles")
        except checker.Refusal as err:
            return 1, str(err)

    def refused(self, fragment):
        code, message = self.run_check()
        self.assertEqual(code, 1, message)
        self.assertIn(fragment, message)

    def test_not_required_and_absent_passes(self):
        self.not_required()
        code, message = self.run_check()
        self.assertEqual((code, message), (0, "official publisher claims: not required by this tree"))

    def test_required_and_absent_refused(self):
        self.refused("absent")

    def test_valid_passes(self):
        self.plant(self.signed())
        self.assertEqual(self.run_check()[0], 0)

    def test_not_required_but_present_is_verified(self):
        self.not_required()
        self.plant(self.signed(key=Ed25519PrivateKey.generate()))
        self.refused("signature does not verify")

    def test_other_signer_refused(self):
        other = Ed25519PrivateKey.generate()
        self.plant(self.signed(key=other, fp=hashlib.sha256(raw_public(other)).hexdigest()))
        self.refused("is not the official publisher")

    def test_same_fingerprint_other_signature_refused(self):
        self.plant(self.signed(key=Ed25519PrivateKey.generate(), fp=self.fp))
        self.refused("signature does not verify")

    def test_tampered_body_refused(self):
        self.plant(self.signed() + b"extra: 1\n")
        self.refused("body hash")

    def test_two_envelope_lines_refused(self):
        data = self.signed()
        self.plant(data + data.splitlines(keepends=True)[0])
        self.refused("exactly one signature envelope")

    def test_symlink_refused(self):
        target = self.root / "target.yaml"
        target.write_bytes(self.signed())
        self.claims.mkdir(parents=True)
        (self.claims / "official.yaml").symlink_to(target)
        self.refused("regular file")

    def test_extra_entry_refused(self):
        self.plant(self.signed())
        self.plant(self.signed(), name="other.yaml")
        self.refused("only official.yaml")

    def test_pubkey_not_matching_fingerprint_refused(self):
        self.write_init("0" * 64, raw_public(self.key))
        self.plant(self.signed())
        self.refused("is not OFFICIAL_PUBLISHER_FP")

    def test_constants_missing_refused(self):
        (self.root / checker.INIT_RS).write_text("")
        self.refused("missing")

    def test_cli_exit_codes(self):
        self.plant(self.signed())
        self.assertEqual(checker.main(["check", "--root", str(self.root)]), 0)
        self.assertEqual(checker.main(["check", "--root", str(self.root), "--tree", str(self.root / "none")]), 1)
        self.assertEqual(checker.main([]), 2)


class RealRoot(unittest.TestCase):
    def test_real_repository_passes(self):
        self.assertEqual(checker.main(["check", "--root", str(ROOT)]), 0)


if __name__ == "__main__":
    unittest.main()
