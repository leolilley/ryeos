#!/usr/bin/python3
"""Focused contract tests for the receipt-only substrate qualification assets."""
import io
import json
import os
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[3]
ASSET = ROOT / "bundles/bundle-release/.ryeos"
VERIFIER = ASSET / "tools/ryeos/bundle-release/lib/substrate-qualify.py"


def receipt():
    return {
        "schema": "ryeos.substrate_build_receipt.v1",
        "kind": "substrate_build_receipt",
        "substrate_image_digest": "sha256:" + "a" * 64,
        "substrate_protocol": 1,
        "target": {"kind": "triple", "triple": "x86_64-unknown-linux-gnu"},
        "core_generation_hash": "b" * 64,
    }


class SubstrateQualificationTests(unittest.TestCase):
    def run_verifier(self, product, request=None, realizations=None):
        output = io.StringIO()
        real_path = Path

        def realized_path(*parts):
            if parts == ("/ryeos/realizations/substrate-release",):
                return product
            return real_path(*parts)

        environment = {
            "RYEOS_EXTERNAL_REALIZATIONS": json.dumps(realizations if realizations is not None else [
                {"id": "python", "manifest_hash": "d" * 64},
                {"id": "subject", "manifest_hash": "c" * 64},
            ]),
            "RYE_THREAD_ID": "qualification-thread",
        }
        with patch("pathlib.Path", side_effect=realized_path), \
             patch("sys.stdin", io.StringIO(json.dumps(request or {}))), \
             patch("sys.stdout", output), patch.dict(os.environ, environment, clear=False):
            runpy.run_path(str(VERIFIER), run_name="__main__")
        return json.loads(output.getvalue())

    def make_product(self, directory, value=None):
        product = Path(directory) / "substrate-release"
        (product / ".ryeos").mkdir(parents=True)
        encoded = json.dumps(value or receipt(), sort_keys=True, separators=(",", ":")).encode()
        (product / ".ryeos/substrate-release.json").write_bytes(encoded)
        return product

    def test_assets_close_the_fixed_coordinates(self):
        policy = yaml.safe_load((ASSET / "config/bundle-release/substrate-qualification.yaml").read_text())
        products = yaml.safe_load((ASSET / "config/release-execution/substrate-build-products.yaml").read_text())
        calibration_products = yaml.safe_load((ASSET / "config/bundle-release/calibration-substrate-build-products.yaml").read_text())
        environment = yaml.safe_load((ASSET / "config/bundle-release/execution-environment-products.yaml").read_text())
        tool = yaml.safe_load((ASSET / "tools/ryeos/bundle-release/substrate-qualify.yaml").read_text())
        verifier_ref = "tool:ryeos/bundle-release/substrate-qualify"
        self.assertEqual(policy["product_qualification_policy"]["verifier_ref"], verifier_ref)
        for recipe in (products, calibration_products):
            relationships = {
                relationship["name"]: relationship
                for relationship in recipe["product_relationships"]["relationships"]
            }
            relationship = relationships["substrate_release_to_qualification"]
            qualifier_input = relationships["substrate_release_to_qualifier_input"]
            self.assertEqual(relationship["producer"]["canonical_ref"], "graph:ryeos/bundle-release/substrate-build")
            self.assertEqual(relationship["consumer"], {"canonical_ref": verifier_ref, "declaration_id": "subject"})
            self.assertEqual(relationship["qualification"]["policy_ref"], "config:bundle-release/substrate-qualification")
            self.assertEqual(qualifier_input["producer"], relationship["producer"])
            self.assertEqual(qualifier_input["consumer"], relationship["consumer"])
            self.assertEqual(qualifier_input["qualification"], {
                "policy_ref": None,
                "required_claims": [],
            })
        slots = {slot["id"]: slot for slot in tool["external_product_slots"]}
        self.assertEqual(set(slots), {"python", "subject"})
        self.assertEqual(slots["subject"]["relationship_ref"], "config:release-execution/substrate-build-products")
        self.assertEqual(slots["subject"]["relationship"], "substrate_release_to_qualifier_input")
        self.assertEqual(slots["subject"]["mount"], "substrate-release")
        self.assertEqual(slots["python"]["relationship_ref"], "config:bundle-release/execution-environment-products")
        self.assertEqual(slots["python"]["relationship"], "python_to_substrate_qualify")
        self.assertEqual(slots["python"]["mount"], "python-gnu")
        python_relationship, = [relationship for relationship in environment["product_relationships"]["relationships"]
                                if relationship["name"] == "python_to_substrate_qualify"]
        self.assertEqual(python_relationship["consumer"], {"canonical_ref": verifier_ref, "declaration_id": "python"})
        handler = (ROOT / "crates/daemon/ryeos-api/src/handlers/bundle_release.rs").read_text()
        self.assertIn(f'const SUBSTRATE_QUALIFY_TOOL_REF: &str = "{verifier_ref}";', handler)
        self.assertNotIn("SUBSTRATE_QUALIFY_GRAPH_REF", handler)
        self.assertEqual(handler.count("SUBSTRATE_QUALIFY_TOOL_REF"), 5)

    def test_canonical_receipt_only_tree_is_qualified(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_verifier(self.make_product(directory))
        self.assertEqual(result["claims"], ["substrate_release_checks_v1"])
        self.assertEqual(result["subject_manifest_hash"], "c" * 64)
        self.assertEqual(result["probe_evidence"]["receipt"], receipt())

    def test_verifier_requires_exact_python_and_subject_realizations(self):
        with tempfile.TemporaryDirectory() as directory:
            product = self.make_product(directory)
            for realizations in (
                [{"id": "subject", "manifest_hash": "c" * 64}],
                [{"id": "python", "manifest_hash": "d" * 64}],
                [
                    {"id": "python", "manifest_hash": "d" * 64},
                    {"id": "subject", "manifest_hash": "c" * 64},
                    {"id": "extra", "manifest_hash": "e" * 64},
                ],
            ):
                with self.subTest(realizations=realizations), self.assertRaisesRegex(
                    SystemExit, "exact admitted Python and substrate subject"
                ):
                    self.run_verifier(product, realizations=realizations)

    def test_noncanonical_receipt_bytes_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            product = self.make_product(directory)
            (product / ".ryeos/substrate-release.json").write_text(json.dumps(receipt(), indent=2))
            with self.assertRaisesRegex(SystemExit, "canonical JSON"):
                self.run_verifier(product)

    def test_open_receipt_and_extra_tree_entries_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            value = receipt()
            value["unreviewed"] = True
            product = self.make_product(directory, value)
            with self.assertRaisesRegex(SystemExit, "open or incomplete"):
                self.run_verifier(product)
        with tempfile.TemporaryDirectory() as directory:
            product = self.make_product(directory)
            (product / "payload").write_text("not receipt-only")
            with self.assertRaisesRegex(SystemExit, "receipt-only"):
                self.run_verifier(product)

    def test_executable_receipt_and_links_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            product = self.make_product(directory)
            receipt_path = product / ".ryeos/substrate-release.json"
            receipt_path.chmod(stat.S_IMODE(receipt_path.stat().st_mode) | 0o111)
            with self.assertRaisesRegex(SystemExit, "executable"):
                self.run_verifier(product)
        with tempfile.TemporaryDirectory() as directory:
            product = self.make_product(directory)
            (product / "alias").symlink_to(".ryeos/substrate-release.json")
            with self.assertRaisesRegex(SystemExit, "symbolic link"):
                self.run_verifier(product)


if __name__ == "__main__":
    unittest.main()
