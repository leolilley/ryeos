//! A key-signed apply document is judged once, when it is made: the key's
//! stored grant must hold the exact offline scope of the operation the
//! document records, and the document records the grant's digest.

use super::*;
use crate::apply_authority::{CAPABILITY_MISSING, DocumentSigner, SIGNER_UNKNOWN, judge_key};

/// The operations a key signs documents for in its own process.
const KEY_SIGNED_OPERATIONS: &[&str] = &[
    crate::init::COMPLETION_OPERATION,
    crate::init::AMENDMENT_OPERATION,
    crate::init::BUNDLE_SET_COMPLETION_OPERATION,
    "node.capacity.reissue",
    "node.capacity.repair-account",
    "node.capacity.reanchor",
];

fn regrant_without(fx: &Fixture, scope: &str) {
    let directory = authorized_keys_dir(fx.path());
    let mut content = crate::init::genesis::first_holder_content(
        &operator_identity(fx.path(), &fx.operator),
        "full",
        None,
    );
    content
        .capabilities
        .retain(|capability| capability.name != scope);
    std::fs::remove_file(directory.join(format!("{}.toml", fingerprint(&fx.operator)))).unwrap();
    crate::init::genesis::write_genesis_grant(
        &directory,
        &fx.operator.public_key(),
        &content,
        Some(ryeos_node_runtime::condition::KeyCustody::NodeVolumeFile),
        &ryeos_node_runtime::grant_body::test_identity(),
        fx.node.signing_key(),
        "2026-01-01T00:00:00Z",
        None,
    )
    .unwrap();
}

fn grant_file_digest(fx: &Fixture) -> String {
    let path = authorized_keys_dir(fx.path()).join(format!("{}.toml", fingerprint(&fx.operator)));
    lillux::sha256_hex(&std::fs::read(path).unwrap())
}

#[test]
fn the_genesis_grant_holds_every_scope_a_key_signs_documents_for() {
    let held: Vec<String> = crate::init::genesis::first_holder_offline_capabilities()
        .into_iter()
        .map(|capability| capability.name)
        .collect();
    for operation in KEY_SIGNED_OPERATIONS {
        let scope = crate::offline_operation::table::lookup(operation)
            .unwrap_or_else(|| panic!("{operation} is an offline operation"))
            .scope();
        assert!(held.contains(&scope), "the genesis grant lacks {scope}");
    }
}

#[test]
fn a_key_whose_grant_holds_the_scope_is_judged_and_the_document_records_its_grant() {
    let fx = fixture();
    let digest = grant_file_digest(&fx);
    for operation in KEY_SIGNED_OPERATIONS {
        let judged = judge_key(fx.path(), &fx.operator, operation)
            .unwrap_or_else(|error| panic!("{operation}: {error:#}"));
        assert_eq!(judged.grant_digest(), digest, "{operation}");
        let authority = DocumentSigner::Key(&judged).authority().unwrap();
        assert_eq!(
            authority,
            crate::apply_authority::Authority::Key {
                key_fingerprint: fingerprint(&fx.operator),
                grant_digest: digest.clone(),
            }
        );
    }
}

#[test]
fn a_key_whose_grant_lacks_the_scope_is_refused_naming_it() {
    let fx = fixture();
    let scope = crate::offline_operation::table::lookup("node.capacity.reissue")
        .unwrap()
        .scope();
    regrant_without(&fx, &scope);
    let refused = judge_key(fx.path(), &fx.operator, "node.capacity.reissue")
        .err()
        .expect("the key's grant lacks the scope")
        .to_string();
    assert!(refused.starts_with(CAPABILITY_MISSING), "{refused}");
    assert!(refused.contains(&scope), "{refused}");
    assert!(refused.contains(&fingerprint(&fx.operator)), "{refused}");
    // Another scope the grant still holds is judged as before.
    judge_key(fx.path(), &fx.operator, "node.capacity.reanchor").unwrap();
}

#[test]
fn a_key_with_no_grant_on_the_node_is_refused() {
    let fx = fixture();
    let stranger = Ed25519SigningKey::from_seed(&[0x44; 32]);
    let refused = judge_key(fx.path(), &stranger, crate::init::COMPLETION_OPERATION)
        .err()
        .expect("a key with no grant")
        .to_string();
    assert!(refused.starts_with(CAPABILITY_MISSING), "{refused}");
    assert!(refused.contains("holds no grant"), "{refused}");
}

#[test]
fn a_key_with_no_signer_record_is_refused_naming_the_fix() {
    let fx = fixture();
    let stranger = Ed25519SigningKey::from_seed(&[0x45; 32]);
    let refused = crate::apply_authority::require_active_signer(fx.path(), &fingerprint(&stranger))
        .expect_err("a key the registry does not record")
        .to_string();
    assert!(refused.starts_with(SIGNER_UNKNOWN), "{refused}");
    assert!(refused.contains(&fingerprint(&stranger)), "{refused}");
    assert!(refused.contains("ryeos trust pin"), "{refused}");
    crate::apply_authority::require_active_signer(fx.path(), &fingerprint(&fx.operator))
        .expect("the recorded operator is a current signer");
}

#[test]
fn a_key_the_registry_has_retired_is_refused_though_its_grant_holds() {
    let fx = fixture();
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(fx.path()),
    )
    .unwrap();
    let operator = fingerprint(&fx.operator);
    crate::trust_registry::apply_change(
        fx.path(),
        &lock,
        &crate::trust_registry::Actor {
            node_key: fx.node.signing_key(),
            operator: &operator,
            request_digest: "retire-operator",
        },
        &crate::trust_registry::Change::Retire {
            fingerprint: operator.clone(),
        },
    )
    .expect("retire the operator's signer record");
    let refused = judge_key(fx.path(), &fx.operator, crate::init::COMPLETION_OPERATION)
        .err()
        .expect("a retired signer")
        .to_string();
    assert!(refused.starts_with(SIGNER_UNKNOWN), "{refused}");
    assert!(refused.contains("retired"), "{refused}");
}
