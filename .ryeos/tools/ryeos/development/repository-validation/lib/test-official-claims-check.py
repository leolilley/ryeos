#!/usr/bin/env python3
# ryeos:signed:2026-12-18T18:30:18Z:081183cab6311aefcd117fbab4743e2384f4c58f18cd1eb53846aa02a92cbc83:ed25519.DsQcI4blURatcH65oG8UqqHgZ+BNkkPnuVotX7q+yipS120MC8xXt3qtXdCXgtWrMYNz0xo1baHyppd7BDrTAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
"""Planted-tree tests for official-claims-check.py. Run: python3 -I -B test-official-claims-check.py"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import os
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
    at = "2026-01-01T00:00:00Z"
    payload = f"ryeos-item-line-v1\n{at}\n{digest}\n{fingerprint}\ned25519\n"
    message = hashlib.sha256(payload.encode()).hexdigest()
    signature = "ed25519." + base64.b64encode(signer_key.sign(message.encode("ascii"))).decode("ascii")
    return f"# ryeos:signed:{at}:{digest}:{signature}:{fingerprint}\n".encode("ascii")


class Planted(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.key = Ed25519PrivateKey.generate()
        self.fp = hashlib.sha256(raw_public(self.key)).hexdigest()
        self.retired = Ed25519PrivateKey.generate()
        self.retired_fp = hashlib.sha256(raw_public(self.retired)).hexdigest()
        self.write_init(self.fp, raw_public(self.key))
        self.write_known_public([self.fp, self.retired_fp])
        self.bundles = self.root / "bundles"
        self.claims = self.bundles / checker.CLAIMS_DIR
        # Most cases need the document: one official-signed item is in the tree.
        self.plant_item("core/.ryeos/tools/tool.py", key=self.key, fp=self.fp, comment="#")

    def write_init(self, fp, public):
        src = self.root / Path(checker.INIT_RS).parent
        src.mkdir(parents=True, exist_ok=True)
        bytes_text = ", ".join(f"0x{b:02x}" for b in public)
        (src / "init.rs").write_text(
            f'pub const OFFICIAL_PUBLISHER_FP: &str =\n    "{fp}";\n'
            f"pub const OFFICIAL_PUBLISHER_PUBKEY: [u8; 32] = [\n    {bytes_text},\n];\n"
        )

    def write_known_public(self, fingerprints):
        path = self.root / checker.KNOWN_PUBLIC_RS
        path.parent.mkdir(parents=True, exist_ok=True)
        listed = ",\n    ".join(f'"{fp}"' for fp in fingerprints)
        path.write_text(f"pub const OFFICIAL_PUBLISHER_FINGERPRINTS: &[&str] =\n    &[{listed}];\n")

    def plant_item(self, relative, key, fp, comment="#", body=b"x = 1\n"):
        path = self.bundles / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        line = envelope(body, key, fp).decode("ascii")[len("# "):].rstrip("\n")
        closer = " -->" if comment == "<!--" else ""
        path.write_bytes(f"{comment} {line}{closer}\n".encode("ascii") + body)
        return path

    def not_required(self):
        for path in self.bundles.rglob("*"):
            if path.is_file() and checker.CLAIMS_DIR not in str(path):
                path.unlink()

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

    # The trigger: an official-key signature envelope in any file type.

    def test_official_signed_markdown_with_the_document_absent_is_refused(self):
        self.not_required()
        item = self.plant_item("docs/.ryeos/knowledge/page.md", key=self.key, fp=self.fp, comment="<!--")
        self.refused(f"{item} is signed by an official publisher key")

    def test_official_signed_python_with_the_document_absent_is_refused(self):
        self.not_required()
        item = self.plant_item("core/.ryeos/tools/helper.py", key=self.key, fp=self.fp, comment="#")
        self.refused(f"{item} is signed by an official publisher key")

    def test_a_prose_mention_of_the_official_fingerprint_does_not_require_the_document(self):
        self.not_required()
        dev = Ed25519PrivateKey.generate()
        self.plant_item("core/.ryeos/tools/dev.py", key=dev, fp=hashlib.sha256(raw_public(dev)).hexdigest())
        page = self.bundles / "docs/.ryeos/knowledge/operator-init.md"
        page.parent.mkdir(parents=True, exist_ok=True)
        page.write_text(
            f"The official publisher is {self.fp}.\n"
            f"A line may even read ryeos:signed:{self.fp} in prose.\n"
        )
        self.assertEqual(self.run_check(), (0, "official publisher claims: not required by this tree"))

    def test_a_development_signed_tree_does_not_require_the_document(self):
        self.not_required()
        dev = Ed25519PrivateKey.generate()
        self.plant_item("core/.ryeos/tools/tool.py", key=dev, fp=hashlib.sha256(raw_public(dev)).hexdigest())
        self.assertEqual(self.run_check()[0], 0)

    def test_a_mixed_tree_with_a_verifying_document_passes(self):
        dev = Ed25519PrivateKey.generate()
        self.plant_item("core/.ryeos/tools/dev.py", key=dev, fp=hashlib.sha256(raw_public(dev)).hexdigest())
        self.plant(self.signed())
        self.assertEqual(self.run_check()[0], 0)

    def test_a_development_signed_document_is_refused_whether_or_not_anything_triggers(self):
        dev = Ed25519PrivateKey.generate()
        dev_fp = hashlib.sha256(raw_public(dev)).hexdigest()
        self.plant(self.signed(key=dev, fp=dev_fp))
        self.refused("is not the official publisher")
        self.not_required()
        self.plant(self.signed(key=dev, fp=dev_fp))
        self.refused("is not the official publisher")

    def test_a_retired_official_signed_item_with_the_document_absent_is_refused(self):
        self.not_required()
        item = self.plant_item("core/.ryeos/tools/old.py", key=self.retired, fp=self.retired_fp)
        self.refused(f"{item} is signed by an official publisher key")

    def test_an_item_signed_by_the_compiled_key_counts_even_if_the_list_omits_it(self):
        self.not_required()
        self.write_known_public([self.retired_fp])
        item = self.plant_item("core/.ryeos/tools/new.py", key=self.key, fp=self.fp)
        self.refused(f"{item} is signed by an official publisher key")

    def test_an_unreadable_file_is_refused_rather_than_skipped(self):
        self.not_required()
        item = self.plant_item("core/.ryeos/tools/locked.py", key=self.key, fp=self.fp)
        item.chmod(0)
        self.addCleanup(item.chmod, 0o644)
        if os.access(item, os.R_OK):
            self.skipTest("running with privileges that read a mode-0 file")
        self.refused("cannot read to look for an official signature")

    def test_a_tree_with_files_but_no_recognised_envelope_is_refused(self):
        self.not_required()
        page = self.bundles / "docs/.ryeos/knowledge/unsigned.md"
        page.parent.mkdir(parents=True, exist_ok=True)
        page.write_text("no envelope here\n")
        self.refused("no signature envelope recognised")

    def test_a_bom_led_official_envelope_is_not_an_envelope(self):
        # The node's own signature-line parser trims whitespace but not a
        # leading U+FEFF, so it reads a BOM-led file as unsigned; this check
        # agrees, and does not require the document for such a file.
        self.not_required()
        dev = Ed25519PrivateKey.generate()
        self.plant_item("core/.ryeos/tools/dev.py", key=dev, fp=hashlib.sha256(raw_public(dev)).hexdigest())
        item = self.plant_item("core/.ryeos/tools/bom.py", key=self.key, fp=self.fp)
        item.write_bytes("\ufeff".encode("utf-8") + item.read_bytes())
        self.assertEqual(self.run_check(), (0, "official publisher claims: not required by this tree"))

    def test_the_official_fingerprint_list_missing_is_refused(self):
        self.not_required()
        (self.root / checker.KNOWN_PUBLIC_RS).write_text("")
        self.refused("OFFICIAL_PUBLISHER_FINGERPRINTS constant is missing")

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
