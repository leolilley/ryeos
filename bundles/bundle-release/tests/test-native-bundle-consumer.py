#!/usr/bin/env python3
"""Static acceptance checks for the purpose-owned consumer update boundary."""
from pathlib import Path
import hashlib
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[3]

class ConsumerUpdateContract(unittest.TestCase):
    def test_exact_stopped_node_coordinator(self):
        source = (ROOT / "crates/daemon/ryeos-node/src/bundle_set_update.rs").read_text()
        for required in (
            "BundleSetUpdateSelection", "expected_catalog_publication_attestation_hash",
            "operator_signing_key", "StoppedBundleSetUpdateAuthority",
            "fn prepare", "apply_stopped_bundle_set", "requires_stopped_node", "admit_journal",
        ):
            self.assertIn(required, source)
        self.assertNotIn("install_single_bundle", source)
        self.assertNotIn("legacy_ref", source)

    def test_request_fixture_is_exact_stopped_node_operation(self):
        path = ROOT / "bundles/bundle-release/.ryeos/config/bundle-release/stopped-consumer-request.yaml"
        descriptor = yaml.safe_load(path.read_text())
        self.assertEqual(descriptor["operation"], "stopped_exact_set_update")
        self.assertEqual(descriptor["selection"]["mode"], "channel")
        self.assertIn("expected_catalog_publication_attestation_hash", descriptor["selection"])
        self.assertTrue(descriptor["operator_signing_key"].startswith("/"))

    def test_operator_contract_forbids_mutable_and_live_fallbacks(self):
        doc = (ROOT / "bundles/ryeos-docs/.ryeos/knowledge/ryeos/standard/bundle-set-update.md").read_text()
        for phrase in ("no mutable-name fallback", "no mutable-name"):
            if phrase in doc.lower():
                break
        else:
            self.fail("documentation must reject mutable-name fallback")
        self.assertIn("whole prospective set", doc)
        self.assertIn("absolute private-key path", doc)
        self.assertIn("Core is substrate-owned and keep-only", doc)

    def test_exact_tree_and_registration_materializers_exist(self):
        tree = (ROOT / "crates/daemon/ryeos-app/src/bundle_publication/tree.rs").read_text()
        registration = (ROOT / "crates/daemon/ryeos-app/src/bundle_transaction.rs").read_text()
        for marker in ("materialize_bundle_tree", "safe_relative", "atomic_create_regular",
                       "inspect_bundle_tree(destination)", "root.sync_tree()"):
            self.assertIn(marker, tree)
        for marker in ("prepare_signed_bundle_registration", "lillux::crypto::load_signing_key(node_signing_key)",
                       "sign_content", '"kind": "node"'):
            self.assertIn(marker, registration)
        # The registration key is read through the key-file loader, whose one
        # file read is bounded and does not follow a link.
        key_file = (ROOT / "crates/kernel/lillux/src/crypto/key_file.rs").read_text()
        open_path = key_file.split("pub fn open_path(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("crate::read_regular_file_bounded_no_follow(path, MAX_KEY_FILE_BYTES)", open_path)
        crypto = (ROOT / "crates/kernel/lillux/src/crypto.rs").read_text()
        self.assertIn("signing_key_of(key_file::open_path(path, unlock)?)", crypto)

    def test_bootstrap_profiles_authorize_no_unmeasured_catalog(self):
        profiles = ROOT / "bundles/.ryeos/node/init/profiles"
        checked = 0
        for path in profiles.glob("*.yaml"):
            value = yaml.safe_load(path.read_text())
            section = value.get("policies", {}).get("bundle_publication")
            if section is None:
                continue
            checked += 1
            self.assertEqual(section, {"schema": 2, "catalogs": []}, str(path))
            envelope, body = path.read_bytes().split(b"\n", 1)
            self.assertTrue(envelope.startswith(b"# ryeos:signed:"), str(path))
            self.assertEqual(envelope.split(b":")[-3].decode(), hashlib.sha256(body).hexdigest(), str(path))
        self.assertGreater(checked, 0)

    def test_operational_cli_composes_remote_fetch_and_stopped_apply(self):
        cli = (ROOT / "crates/bin/cli/src/bundle_set_update.rs").read_text()
        lifecycle = (ROOT / "crates/bin/cli/src/lifecycle_commands.rs").read_text()
        remote = (ROOT / "crates/daemon/ryeos-api/src/remote/bundle_set_update.rs").read_text()
        self.assertIn('tokens: &["node", "bundle-set", "update"]', lifecycle)
        self.assertIn("update_stopped_bundle_set", cli)
        for marker in (
            "service:bundle-catalog/resolve",
            "objects_closure_get",
            "verify_exact_coordinate",
            "verify_curated_set",
            "materialize_bundle_tree",
            "prepare_signed_bundle_registration",
            "prepare_bundle_set_init_completion",
            "core is substrate-owned",
        ):
            self.assertIn(marker, remote)

    def test_catalog_high_water_refuses_rollback_unless_explicitly_allowed(self):
        consumer = (ROOT / "crates/daemon/ryeos-app/src/bundle_publication/consumer.rs").read_text()
        transaction = (ROOT / "crates/daemon/ryeos-app/src/bundle_set_transaction.rs").read_text()
        remote = (ROOT / "crates/daemon/ryeos-api/src/remote/bundle_set_update.rs").read_text()
        cli = (ROOT / "crates/bin/cli/src/bundle_set_update.rs").read_text()
        doc = (ROOT / "bundles/ryeos-docs/.ryeos/knowledge/ryeos/standard/bundle-set-update.md").read_text()
        for code in ("catalog_rollback_refused", "catalog_equivocation_refused"):
            self.assertIn(code, consumer)
            self.assertIn(code, doc)
        self.assertIn("pub catalog_high_water: BTreeMap<String, CatalogPosition>", transaction)
        self.assertIn("active_bundle_selection_schema_refused", transaction)
        self.assertIn("old_catalog_high_water.get(&request.catalog_namespace)", remote)
        self.assertIn("request.allow_catalog_rollback", remote)
        self.assertIn("allow_catalog_rollback: bool", cli)
        self.assertIn("--allow-catalog-rollback", doc)

if __name__ == "__main__":
    unittest.main()
