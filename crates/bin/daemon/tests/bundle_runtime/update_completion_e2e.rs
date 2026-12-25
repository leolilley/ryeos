//! The init completion's successor of a `node.bundle-set.update` on a real
//! fixture node's state: boot verifies it from the document and the authority
//! log alone, with no ledger receipt and no grant file for the signer, and a
//! proof that names another set, or a grant the log never held, refuses typed.
//! No daemon starts: the checks are the ones `ryeos start` makes.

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

fn person() -> Ed25519SigningKey {
    signing_key_from_seed(&[9; 32])
}

fn fingerprint(key: &Ed25519SigningKey) -> String {
    ryeos_engine::trust::compute_fingerprint(&key.public_key())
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

fn update_request(node: &Node, expected_set: &str, grant: &str) -> SignedRequest {
    let signer = person();
    SignedRequest::sign(
        RequestBody {
            schema: REQUEST_SCHEMA.to_owned(),
            node_fingerprint: ryeos_engine::trust::compute_fingerprint(
                &node.fixture.node.public_key(),
            ),
            signer_fingerprint: fingerprint(&signer),
            signer_grant_digest: Some(grant.to_owned()),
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
fn apply_update(
    node: &Node,
    request_set: &str,
    proof_set: &str,
    grant: &str,
    position: GrantPosition,
) {
    let request = update_request(node, request_set, grant);
    let name = "docs";
    let digest = lillux::sha256_hex(&registration_bytes(name));
    ryeos_node::init::write_test_fixture_update_successor(
        &node.app_root,
        &node.fixture.node,
        &request,
        person().public_key().to_tagged_string(),
        position,
        proof_set.to_owned(),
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
fn an_update_successor_verifies_at_boot_from_its_document_and_the_log_alone() {
    let node = sealed_node();
    let position = record_grant(&node);
    let set = "b".repeat(64);
    apply_update(&node, &set, &set, GRANT, position);
    // The node holds no ledger receipt for the request and no grant file for
    // the signer: the person's key stands in the proof, and the log holds the
    // grant's position.
    let report = ryeos_node::init::verify_init_completion(&node.app_root)
        .expect("verify")
        .expect("completion exists");
    assert!(report.bundles_verified >= 2);
    // A restart reads the same head again and agrees.
    ryeos_node::init::verify_init_completion(&node.app_root)
        .expect("verify again")
        .expect("completion exists");
}

#[test]
fn a_proof_that_prepared_another_set_than_the_request_signed_is_refused() {
    let node = sealed_node();
    let position = record_grant(&node);
    apply_update(&node, &"b".repeat(64), &"c".repeat(64), GRANT, position);
    let error = verification_error(&node);
    assert!(
        error.contains("completion_successor_set_mismatch"),
        "{error}"
    );
}

#[test]
fn a_grant_the_authority_log_never_held_is_refused() {
    let node = sealed_node();
    let position = record_grant(&node);
    let set = "b".repeat(64);
    apply_update(&node, &set, &set, &"8".repeat(64), position);
    let error = verification_error(&node);
    assert!(
        error.contains("completion_successor_grant_unrecorded"),
        "{error}"
    );
}

#[test]
fn a_grant_entry_the_log_has_since_trimmed_still_boots_behind_its_checkpoint() {
    let node = sealed_node();
    let position = record_grant(&node);
    let set = "b".repeat(64);
    apply_update(&node, &set, &set, GRANT, position);
    // Years later the log keeps neither the entry's body nor its envelope; a
    // signed checkpoint covers the position, and the start does not refuse.
    {
        let lock = StateLock::acquire(&default_lock_path(&node.app_root)).expect("state lock");
        let mut log =
            AuthorityLog::open(&node.app_root, &lock, &node.fixture.node, &RETENTION, 1_000)
                .expect("open the authority log");
        let actor: ryeos_state::principal_id::PrincipalId =
            format!("pid:v1:{}", "01".repeat(32)).parse().unwrap();
        let report = log
            .trim(
                &lock,
                &node.fixture.node,
                &actor,
                Retention {
                    body_retention_secs: 1,
                    envelope_retention_secs: 1,
                    max_bytes: 1 << 30,
                },
                10_000_000_000,
            )
            .expect("trim the log");
        assert!(
            report.bodies_removed > 0,
            "the trim dropped the grant entry's body"
        );
    }
    ryeos_node::init::verify_init_completion(&node.app_root)
        .expect("a trimmed log does not refuse the start")
        .expect("completion exists");
}

fn head_path(node: &Node) -> std::path::PathBuf {
    node.app_root
        .join(".ryeos/config/onboarding/init-completion.json")
}

fn head_pin(node: &Node) -> serde_json::Value {
    let head: serde_json::Value =
        serde_json::from_slice(&std::fs::read(head_path(node)).unwrap()).unwrap();
    head["body"]["active_selection_digest"].clone()
}

#[test]
fn a_reseal_over_a_genuine_update_chain_carries_the_head_pin_exactly() {
    let node = sealed_node();
    let position = record_grant(&node);
    let set = "b".repeat(64);
    apply_update(&node, &set, &set, GRANT, position);
    let pin = head_pin(&node);
    assert_eq!(pin, json!("f".repeat(64)));
    common::fast_fixture::seal_initialized_state(&node.app_root).expect("reseal as a new root");
    let root: serde_json::Value =
        serde_json::from_slice(&std::fs::read(head_path(&node)).unwrap()).unwrap();
    assert_eq!(root["body"]["previous_completion_digest"], json!(null));
    assert_eq!(root["body"]["active_selection_digest"], pin);
}

/// Rewrite the head's pin and, when `with_link`, the chain's copy of the head
/// to match, so that only the node's signature over the body can refuse it.
fn edit_head_pin(node: &Node, with_link: bool) -> Vec<u8> {
    let old = std::fs::read(head_path(node)).unwrap();
    let mut head: serde_json::Value = serde_json::from_slice(&old).unwrap();
    head["body"]["active_selection_digest"] = json!("1".repeat(64));
    let edited = serde_json::to_vec_pretty(&head).unwrap();
    std::fs::write(head_path(node), &edited).unwrap();
    if with_link {
        let directory = node
            .app_root
            .join(".ryeos/config/onboarding/completion-chain");
        for entry in std::fs::read_dir(&directory).unwrap().flatten() {
            if std::fs::read(entry.path()).unwrap() == old {
                let name = entry.file_name().to_string_lossy().into_owned();
                let sequence = name.split('-').next().unwrap().to_owned();
                std::fs::remove_file(entry.path()).unwrap();
                std::fs::write(
                    directory.join(format!("{sequence}-{}.json", lillux::sha256_hex(&edited))),
                    &edited,
                )
                .unwrap();
            }
        }
    }
    edited
}

#[test]
fn a_reseal_over_a_head_whose_pin_was_edited_is_refused_by_the_chain_and_writes_no_root() {
    let node = sealed_node();
    let position = record_grant(&node);
    let set = "b".repeat(64);
    apply_update(&node, &set, &set, GRANT, position);
    let edited = edit_head_pin(&node, false);
    let error = common::fast_fixture::seal_initialized_state(&node.app_root)
        .expect_err("a head with an edited pin is not resealed");
    assert!(
        format!("{error:#}").contains("completion_chain_head_mismatch"),
        "{error:#}"
    );
    assert_eq!(std::fs::read(head_path(&node)).unwrap(), edited);
}

#[test]
fn a_reseal_over_an_edited_pin_in_a_consistent_chain_is_refused_by_the_signature() {
    let node = sealed_node();
    let position = record_grant(&node);
    let set = "b".repeat(64);
    apply_update(&node, &set, &set, GRANT, position);
    let edited = edit_head_pin(&node, true);
    let error = common::fast_fixture::seal_initialized_state(&node.app_root)
        .expect_err("a head with an edited pin is not resealed");
    assert!(
        format!("{error:#}").contains("apply_authority_signature_invalid"),
        "{error:#}"
    );
    assert_eq!(std::fs::read(head_path(&node)).unwrap(), edited);
    assert_eq!(head_pin(&node), json!("1".repeat(64)));
}
