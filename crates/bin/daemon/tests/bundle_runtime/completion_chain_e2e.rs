//! The init completion's successor chain on a real fixture node's state: a
//! successor the node signs under an operator's live apply request is walked
//! from the root at boot, a broken or foreign chain refuses, and a new root
//! ends the chain. No daemon starts: the checks are the ones `ryeos start`
//! and every stopped-node tool make before they trust a registration set.

use std::collections::BTreeMap;

use ryeos_node::offline_operation::bundle_apply::{ApplyMode, BundleApplyStagedArguments};
use ryeos_node::offline_operation::contract::{REQUEST_SCHEMA, RequestBody, SignedRequest};
use ryeosd::test_support as common;
use serde_json::json;

struct Node {
    _node_dir: tempfile::TempDir,
    _user_dir: tempfile::TempDir,
    app_root: std::path::PathBuf,
    fixture: common::fast_fixture::FastFixture,
}

fn sealed_node() -> Node {
    let (node_dir, app_root) = common::copy_core_to_temp();
    let user_dir = tempfile::tempdir().expect("temporary fixture user");
    let fixture = common::fast_fixture::populate_initialized_state_with_profile(
        &app_root,
        user_dir.path(),
        common::fast_fixture::FastFixtureProfile::Core,
    )
    .expect("prepare isolated Core fixture");
    common::fast_fixture::register_core_bundle_at_state(&app_root, &fixture)
        .expect("register prepared Core");
    common::fast_fixture::seal_initialized_state(&app_root).expect("seal the root completion");
    Node {
        _node_dir: node_dir,
        _user_dir: user_dir,
        app_root,
        fixture,
    }
}

fn completion(node: &Node) -> std::path::PathBuf {
    node.app_root
        .join(".ryeos/config/onboarding/init-completion.json")
}

fn chain_dir(node: &Node) -> std::path::PathBuf {
    node.app_root
        .join(".ryeos/config/onboarding/completion-chain")
}

/// A registration the live apply adds: its bytes only need to be a new file
/// under the registration directory, which the completion digests.
fn add_registration(node: &Node, name: &str) {
    let directory = node.app_root.join(".ryeos/node/bundles");
    std::fs::write(
        directory.join(format!("{name}.yaml")),
        format!("path: /x/{name}\n"),
    )
    .expect("write a registration");
}

fn live_request(node: &Node, name: &str) -> SignedRequest {
    let operator = lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(node.app_root.clone()).operator_signing_key_path(),
    )
    .expect("operator key");
    let head = std::fs::read(completion(node)).expect("head record");
    let mut precondition = BTreeMap::new();
    precondition.insert("init_completion".to_owned(), lillux::sha256_hex(&head));
    precondition.insert("ledger_head".to_owned(), "0".repeat(64));
    let installed: std::collections::BTreeSet<String> =
        ryeos_node::offline_operation::bundle_apply::installed_bundle_names(&node.app_root)
            .expect("installed names");
    let staged = "5".repeat(64);
    let arguments = BundleApplyStagedArguments {
        mode: ApplyMode::Live,
        name: name.to_owned(),
        staged_digest: staged.clone(),
        replace: false,
        expected_bundle_set: ryeos_node::offline_operation::bundle_apply::bundle_set_after(
            &installed, name, &staged,
        )
        .expect("bundle set"),
    };
    SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: ryeos_engine::trust::compute_fingerprint(
                &node.fixture.node.public_key(),
            ),
            signer_fingerprint: ryeos_engine::trust::compute_fingerprint(&operator.public_key()),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: "node.bundle.apply-staged".to_owned(),
            arguments: serde_json::to_value(&arguments).expect("arguments"),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition,
            issued_at: "2026-12-04T00:00:00Z".to_owned(),
            not_after: "2026-12-04T01:00:00Z".to_owned(),
        },
        &operator,
    )
    .expect("sign the request")
}

fn verification_error(node: &Node) -> String {
    format!(
        "{:#}",
        ryeos_node::init::verify_init_completion(&node.app_root)
            .expect_err("the completion is refused")
    )
}

#[test]
fn a_fresh_root_completion_verifies_with_no_chain() {
    let node = sealed_node();
    let report = ryeos_node::init::verify_init_completion(&node.app_root)
        .expect("verify")
        .expect("completion exists");
    assert!(report.bundles_verified >= 1);
    assert!(!chain_dir(&node).exists());
    let root: serde_json::Value =
        serde_json::from_slice(&std::fs::read(completion(&node)).unwrap()).unwrap();
    assert_eq!(root["body"]["schema"], "ryeos/init-completion/v6");
    assert_eq!(root["body"]["previous_completion_digest"], json!(null));
}

#[test]
fn boot_walks_a_successor_to_its_root_and_refuses_one_whose_apply_has_no_receipt() {
    let node = sealed_node();
    add_registration(&node, "docs");
    let request = live_request(&node, "docs");
    ryeos_node::init::write_test_fixture_successor(&node.app_root, &node.fixture.node, &request)
        .expect("write the successor");
    assert_eq!(std::fs::read_dir(chain_dir(&node)).unwrap().count(), 2);
    // The successor is a well-formed link, and the ledger holds no receipt of
    // the request that authorized it: the chain is broken, typed.
    let error = verification_error(&node);
    assert!(error.contains("completion_chain_broken"), "{error}");
    assert!(error.contains("no receipt"), "{error}");
}

#[test]
fn a_successor_whose_chain_directory_is_gone_has_no_root_to_stand_on() {
    let node = sealed_node();
    add_registration(&node, "docs");
    let request = live_request(&node, "docs");
    ryeos_node::init::write_test_fixture_successor(&node.app_root, &node.fixture.node, &request)
        .expect("write the successor");
    std::fs::remove_dir_all(chain_dir(&node)).expect("remove the links");
    let error = verification_error(&node);
    assert!(error.contains("completion_chain_broken"), "{error}");
}

#[test]
fn a_head_that_is_not_a_link_of_the_chain_is_refused() {
    let node = sealed_node();
    add_registration(&node, "docs");
    let request = live_request(&node, "docs");
    ryeos_node::init::write_test_fixture_successor(&node.app_root, &node.fixture.node, &request)
        .expect("write the successor");
    // Change one byte of the head: it is no longer any link of the chain.
    let mut head = std::fs::read(completion(&node)).unwrap();
    head.extend_from_slice(b"\n");
    std::fs::write(completion(&node), head).unwrap();
    let error = verification_error(&node);
    assert!(error.contains("completion_chain_head_mismatch"), "{error}");
}

/// A node with a successor whose live apply left its receipt.
fn node_with_receipted_successor() -> (Node, String) {
    let node = sealed_node();
    add_registration(&node, "docs");
    let request = live_request(&node, "docs");
    ryeos_node::init::write_test_fixture_successor(&node.app_root, &node.fixture.node, &request)
        .expect("write the successor");
    let digest = lillux::sha256_hex(&std::fs::read(completion(&node)).unwrap());
    ryeos_node::init::write_test_fixture_apply_receipt(&node.app_root, &request)
        .expect("record the apply receipt");
    (node, digest)
}

#[test]
fn a_restart_class_reseal_ends_the_chain_and_the_node_verifies_from_the_new_root() {
    let (node, successor_digest) = node_with_receipted_successor();
    ryeos_node::init::verify_init_completion(&node.app_root)
        .expect("boot accepts the chain with its receipt");
    // `ryeos init` (and every root writer) writes a new root completion.
    common::fast_fixture::seal_initialized_state(&node.app_root).expect("reseal as a new root");
    let report = ryeos_node::init::verify_init_completion(&node.app_root)
        .expect("verify")
        .expect("completion exists");
    assert!(report.bundles_verified >= 2);
    assert!(!chain_dir(&node).exists());
    let ended = node
        .app_root
        .join(".ryeos/config/onboarding/completion-chain-ended")
        .join(format!("ended-{successor_digest}"));
    assert!(
        ended.is_dir(),
        "the earlier chain is set aside by its last digest"
    );
    let root: serde_json::Value =
        serde_json::from_slice(&std::fs::read(completion(&node)).unwrap()).unwrap();
    assert_eq!(root["body"]["previous_completion_digest"], json!(null));
}

#[test]
fn a_reseal_over_a_chain_whose_link_has_no_receipt_and_none_dropped_is_refused_like_boot() {
    let node = sealed_node();
    add_registration(&node, "docs");
    let request = live_request(&node, "docs");
    ryeos_node::init::write_test_fixture_successor(&node.app_root, &node.fixture.node, &request)
        .expect("write the successor");
    let head = std::fs::read(completion(&node)).unwrap();
    let boot = verification_error(&node);
    assert!(boot.contains("no receipt"), "{boot}");
    let error = common::fast_fixture::seal_initialized_state(&node.app_root)
        .expect_err("the reseal judges the chain as boot does");
    assert!(format!("{error:#}").contains("no receipt"), "{error:#}");
    assert_eq!(std::fs::read(completion(&node)).unwrap(), head);
}

#[test]
fn a_receipt_the_ledger_dropped_by_age_is_accepted_by_boot_and_the_reseal_alike() {
    let (node, _) = node_with_receipted_successor();
    ryeos_node::init::write_test_fixture_aged_out_receipts(&node.app_root)
        .expect("rotate the ledger past the receipt");
    ryeos_node::init::verify_init_completion(&node.app_root)
        .expect("boot reads the missing receipt as dropped");
    common::fast_fixture::seal_initialized_state(&node.app_root).expect("the reseal agrees");
    let root: serde_json::Value =
        serde_json::from_slice(&std::fs::read(completion(&node)).unwrap()).unwrap();
    assert_eq!(root["body"]["previous_completion_digest"], json!(null));
}
