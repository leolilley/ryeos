//! The init completion's successor chain on a real fixture node's state: a
//! successor the node signs under a person's bundle-set update request is
//! walked from the root at boot, a broken or foreign chain refuses, and a new
//! root ends the chain. No daemon starts: the checks are the ones `ryeos start`
//! and every stopped-node tool make before they trust a registration set.

use std::collections::BTreeMap;

use lillux::crypto::{Ed25519SigningKey, signing_key_from_seed};
use ryeos_node::init::update_proof::GrantPosition;
use ryeos_node::offline_operation::contract::{REQUEST_SCHEMA, RequestBody, SignedRequest};
use ryeos_node_runtime::authority_log::trim::Retention;
use ryeos_node_runtime::authority_log::{AuthorityLog, Body};
use ryeos_node_runtime::state_lock::{StateLock, default_lock_path};
use ryeosd::test_support as common;
use serde_json::json;

const GRANT: &str = "9999999999999999999999999999999999999999999999999999999999999999";
const RETENTION: Retention = Retention {
    body_retention_secs: 30 * 86_400,
    envelope_retention_secs: 90 * 86_400,
    max_bytes: 1 << 30,
};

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

fn person() -> Ed25519SigningKey {
    signing_key_from_seed(&[9; 32])
}

/// The registration the update adds: its bytes are what the successor digests.
fn registration_bytes(name: &str) -> Vec<u8> {
    format!("path: /x/{name}\n").into_bytes()
}

/// Put the signer's grant digest in the node's authority log, as grant
/// issuance does, and say where it stands.
fn record_grant(node: &Node) -> GrantPosition {
    let lock = StateLock::acquire(&default_lock_path(&node.app_root)).expect("state lock");
    let mut log = AuthorityLog::open(&node.app_root, &lock, &node.fixture.node, &RETENTION, 1_000)
        .expect("open the authority log");
    let actor: ryeos_state::principal_id::PrincipalId =
        format!("pid:v1:{}", "01".repeat(32)).parse().unwrap();
    let envelope = log
        .append(
            &lock,
            &node.fixture.node,
            &RETENTION,
            1_000,
            "grant_issue",
            Body {
                actor,
                subject: None,
                act: json!({"grant": "issue"}),
                before: None,
                after: Some(GRANT.to_owned()),
            },
        )
        .expect("append the grant");
    GrantPosition {
        seq: envelope.seq,
        envelope_hash: envelope.hash().expect("envelope hash"),
    }
}

fn update_request(node: &Node, expected_set: &str) -> SignedRequest {
    let signer = person();
    SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: ryeos_engine::trust::compute_fingerprint(
                &node.fixture.node.public_key(),
            ),
            signer_fingerprint: ryeos_engine::trust::compute_fingerprint(&signer.public_key()),
            signer_grant_digest: Some(GRANT.to_owned()),
            signer_origin_site_id: None,
            operation: "node.bundle-set.update".to_owned(),
            arguments: json!({ "expected_bundle_set": expected_set }),
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition: BTreeMap::new(),
            issued_at: "2026-12-24T00:00:00Z".to_owned(),
            not_after: "2026-12-24T01:00:00Z".to_owned(),
        },
        &signer,
    )
    .expect("sign the request")
}

/// Write the update's successor as the head, then the registration it adds.
fn apply_update(node: &Node, name: &str) {
    let position = record_grant(node);
    let set = "b".repeat(64);
    let request = update_request(node, &set);
    let digest = lillux::sha256_hex(&registration_bytes(name));
    ryeos_node::init::write_test_fixture_update_successor(
        &node.app_root,
        &node.fixture.node,
        &request,
        person().public_key().to_tagged_string(),
        position,
        set,
        &[(name, &digest)],
    )
    .expect("write the update's successor");
    std::fs::write(
        node.app_root
            .join(".ryeos/node/bundles")
            .join(format!("{name}.yaml")),
        registration_bytes(name),
    )
    .expect("write the registration");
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
fn a_successor_whose_chain_directory_is_gone_has_no_root_to_stand_on() {
    let node = sealed_node();
    apply_update(&node, "docs");
    std::fs::remove_dir_all(chain_dir(&node)).expect("remove the links");
    let error = verification_error(&node);
    assert!(error.contains("completion_chain_broken"), "{error}");
}

#[test]
fn a_head_that_is_not_a_link_of_the_chain_is_refused() {
    let node = sealed_node();
    apply_update(&node, "docs");
    // Change one byte of the head: it is no longer any link of the chain.
    let mut head = std::fs::read(completion(&node)).unwrap();
    head.extend_from_slice(b"\n");
    std::fs::write(completion(&node), head).unwrap();
    let error = verification_error(&node);
    assert!(error.contains("completion_chain_head_mismatch"), "{error}");
}

/// A node with an update's successor as its head. No receipt is recorded:
/// the successor stands on its own proof.
fn node_with_successor() -> (Node, String) {
    let node = sealed_node();
    apply_update(&node, "docs");
    let digest = lillux::sha256_hex(&std::fs::read(completion(&node)).unwrap());
    (node, digest)
}

#[test]
fn a_restart_class_reseal_ends_the_chain_and_the_node_verifies_from_the_new_root() {
    let (node, successor_digest) = node_with_successor();
    ryeos_node::init::verify_init_completion(&node.app_root)
        .expect("boot accepts the chain with no receipt");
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
fn a_ledger_rotated_past_every_receipt_changes_nothing_for_boot_and_the_reseal() {
    let (node, _) = node_with_successor();
    ryeos_node::init::write_test_fixture_aged_out_receipts(&node.app_root)
        .expect("rotate the ledger past the receipt");
    ryeos_node::init::verify_init_completion(&node.app_root)
        .expect("boot reads no ledger for the successor");
    common::fast_fixture::seal_initialized_state(&node.app_root).expect("the reseal agrees");
    let root: serde_json::Value =
        serde_json::from_slice(&std::fs::read(completion(&node)).unwrap()).unwrap();
    assert_eq!(root["body"]["previous_completion_digest"], json!(null));
}
