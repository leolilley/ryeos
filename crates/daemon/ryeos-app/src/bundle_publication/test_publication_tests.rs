use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};

use super::ReleasePolicyBinding;
use super::consumer::{self, ExactSetAction};
use super::test_publication::{
    AcceptingProof, SetSpec, TestPublisher, TestPublisherPolicy, publish_set,
};
use ryeos_bundle_publication_contract::BundleTarget;

fn tree(root: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(dir.join(".ryeos")).unwrap();
    let file = dir.join(".ryeos/item.txt");
    std::fs::write(&file, body).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    for path in [&dir, &dir.join(".ryeos")] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    dir
}

fn binding() -> ReleasePolicyBinding {
    ReleasePolicyBinding {
        catalog_namespace: "official".into(),
        bundle_publication_policy_section_digest: "8".repeat(64),
        trust_epoch: 1,
    }
}

#[test]
fn a_set_signed_in_process_verifies_end_to_end_and_plans_an_add() {
    let dir = tempfile::tempdir().unwrap();
    let cas = lillux::CasStore::new(dir.path().join("cas"));
    let publisher = TestPublisher::from_seed(7);
    let core = tree(dir.path(), "core", "core");
    let extra = tree(dir.path(), "extra", "extra");
    let published = publish_set(
        &cas,
        &SetSpec {
            publisher: &publisher,
            binding: binding(),
            set_name: "development",
            target: BundleTarget::Portable,
            substrate_protocol: 1,
            substrate_image_digest: &format!("sha256:{}", "9".repeat(64)),
            sequence: 0,
            previous_publication_attestation_hash: None,
            bundles: vec![("core", core.as_path()), ("extra", extra.as_path())],
        },
    )
    .unwrap();
    let policy = TestPublisherPolicy::trusting(&publisher);
    let verified = consumer::verify_curated_set(
        &published.coordinate.set_attestation_hash,
        &cas,
        &policy,
        &AcceptingProof,
        &AcceptingProof,
        &binding(),
    )
    .unwrap();
    assert_eq!(verified.set_hash(), published.coordinate.set_hash);
    let installed: BTreeMap<String, String> = published
        .generation_hashes
        .iter()
        .filter(|(name, _)| name == "core")
        .cloned()
        .collect();
    let plan = consumer::plan_exact_set(&verified, &installed).unwrap();
    let actions: BTreeMap<_, _> = plan
        .entries
        .iter()
        .map(|entry| (entry.bundle_name.as_str(), entry.action))
        .collect();
    assert_eq!(actions["core"], ExactSetAction::Keep);
    assert_eq!(actions["extra"], ExactSetAction::Add);
}

#[test]
fn another_publishers_set_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cas = lillux::CasStore::new(dir.path().join("cas"));
    let publisher = TestPublisher::from_seed(7);
    let core = tree(dir.path(), "core", "core");
    let published = publish_set(
        &cas,
        &SetSpec {
            publisher: &publisher,
            binding: binding(),
            set_name: "development",
            target: BundleTarget::Portable,
            substrate_protocol: 1,
            substrate_image_digest: &format!("sha256:{}", "9".repeat(64)),
            sequence: 0,
            previous_publication_attestation_hash: None,
            bundles: vec![("core", core.as_path())],
        },
    )
    .unwrap();
    let stranger = TestPublisher::from_seed(8);
    let policy = TestPublisherPolicy::trusting(&stranger);
    assert!(
        consumer::verify_curated_set(
            &published.coordinate.set_attestation_hash,
            &cas,
            &policy,
            &AcceptingProof,
            &AcceptingProof,
            &binding(),
        )
        .is_err()
    );
}
