#!/usr/bin/env python3
"""The browser asset registry refuses a manifest that carries a placeholder digest."""

import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
GENERATOR = ROOT / "crates/daemon/ryeos-ui/generate_asset_registry.py"
spec = importlib.util.spec_from_file_location("generate_asset_registry", GENERATOR)
registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registry)


class PlaceholderDigest(unittest.TestCase):
    def test_the_committed_manifest_validates(self):
        registry.validate(registry.load_manifest())

    def test_a_digest_of_zeros_is_refused_by_name(self):
        manifest = copy.deepcopy(registry.load_manifest())
        manifest["assets"][0]["sha256"] = "0" * 64
        with self.assertRaises(SystemExit) as refused:
            registry.validate(manifest)
        self.assertIn("placeholder of zeros", str(refused.exception))
        self.assertIn(manifest["assets"][0]["filename"], str(refused.exception))

    def test_a_wrong_digest_is_still_refused_as_a_mismatch(self):
        manifest = copy.deepcopy(registry.load_manifest())
        manifest["assets"][0]["sha256"] = "1" * 64
        with self.assertRaises(SystemExit) as refused:
            registry.validate(manifest)
        self.assertIn("digest mismatch", str(refused.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
