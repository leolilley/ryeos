//! Offline admission of a local signer: a first holder's grant admits it
//! through its direct offline entries; a role alone or the wildcard does not,
//! and the grant's conditions are judged.

use super::*;

/// Replace the operator's grant with `content`, issued at genesis.
fn regrant_operator(fx: &Fixture, content: &ryeos_node_runtime::identity::GrantContent) {
    let directory = authorized_keys_dir(fx.path());
    std::fs::remove_file(directory.join(format!("{}.toml", fingerprint(&fx.operator)))).unwrap();
    crate::init::genesis::write_genesis_grant(
        &directory,
        &fx.operator.verifying_key(),
        content,
        Some(ryeos_node_runtime::condition::KeyCustody::NodeVolumeFile),
        &ryeos_node_runtime::grant_body::test_identity(),
        fx.node.signing_key(),
        "2026-01-01T00:00:00Z",
        None,
    )
    .unwrap();
}

#[test]
fn the_first_holders_grant_admits_its_local_signer_for_an_offline_operation() {
    let fx = fixture();
    fx.drop_request(&fx.sign(fx.restart_body()));
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", fx.refusals());
}

#[test]
fn a_grant_holding_only_the_role_is_refused_naming_the_missing_capability() {
    let fx = fixture();
    let mut content = crate::init::genesis::first_holder_content(
        &operator_identity(fx.path(), &fx.operator),
        "full",
        None,
    );
    content.capabilities.clear();
    regrant_operator(&fx, &content);
    fx.drop_request(&fx.sign(fx.restart_body()));
    fx.run();
    let refusals = fx.refusals();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].body.reason, RefusalReason::ScopeNotGranted);
    assert!(
        refusals[0].body.detail.contains("capability_missing"),
        "{}",
        refusals[0].body.detail
    );
}

#[test]
fn a_local_signer_holding_only_the_wildcard_is_refused() {
    let fx = fixture();
    std::fs::remove_file(
        authorized_keys_dir(fx.path()).join(format!("{}.toml", fingerprint(&fx.operator))),
    )
    .unwrap();
    fx.local_wildcard_grant_for(&fx.operator);
    fx.drop_request(&fx.sign(fx.restart_body()));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::ScopeNotGranted);
}

#[test]
fn a_local_signer_whose_custody_the_grant_does_not_accept_is_refused_condition_unmet() {
    let fx = fixture();
    let mut content = crate::init::genesis::first_holder_content(
        &operator_identity(fx.path(), &fx.operator),
        "full",
        None,
    );
    content.conditions = vec![ryeos_node_runtime::condition::Condition::Custody {
        accepted: vec![ryeos_node_runtime::condition::KeyCustody::HardwareStore],
    }];
    regrant_operator(&fx, &content);
    fx.drop_request(&fx.sign(fx.restart_body()));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::ConditionUnmet);
}

#[test]
fn a_genesis_grant_whose_key_now_acts_for_another_identity_is_refused() {
    let fx = fixture();
    // The registry resolves the operator's key to its own principal; this
    // genesis grant names another.
    let content = crate::init::genesis::first_holder_content(
        &ryeos_node_runtime::grant_body::test_identity(),
        "full",
        None,
    );
    assert_ne!(operator_identity(fx.path(), &fx.operator), content.identity);
    regrant_operator(&fx, &content);
    fx.drop_request(&fx.sign(fx.restart_body()));
    let report = fx.run();
    assert!(report.applied.is_empty());
    let refusals = fx.refusals();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].body.reason, RefusalReason::ScopeNotGranted);
    assert!(
        refusals[0].body.detail.contains("genesis_holder_moved"),
        "{}",
        refusals[0].body.detail
    );
}

/// Overwrite every signer record so the node's trust registry does not load.
fn break_the_signer_records(fx: &Fixture) {
    let signers = ryeos_engine::trust::signers_dir(fx.path());
    for entry in std::fs::read_dir(&signers).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            std::fs::write(&path, b"not a signer record").unwrap();
        }
    }
    assert!(ryeos_engine::trust::TrustStore::load_node_registry(fx.path()).is_err());
}

/// Put an event that does not read into the registry's event chain, so the
/// registry does not load while the signer records still do.
fn break_the_registry(fx: &Fixture) {
    let events = ryeos_engine::trust::events_dir(fx.path());
    std::fs::create_dir_all(&events).unwrap();
    std::fs::write(events.join("unreadable.json"), b"not a trust event").unwrap();
    assert!(ryeos_engine::trust::TrustStore::load_node_registry(fx.path()).is_err());
}

#[test]
fn with_an_unloadable_registry_the_first_holders_direct_entries_still_admit() {
    let fx = fixture();
    break_the_registry(&fx);
    // The operator's key is still found on the node's volume (its record
    // reads), so the grant's custody condition is met with no registry.
    fx.drop_request(&fx.sign(fx.restart_body()));
    let report = fx.run();
    assert_eq!(report.applied.len(), 1, "{:?}", fx.refusals());
}

#[test]
fn with_unreadable_signer_records_a_key_file_on_the_volume_is_not_found() {
    let fx = fixture();
    break_the_signer_records(&fx);
    // A key file on the node's volume counts only when the node finds it,
    // and with no operator record the node cannot tell the key is its
    // operator's: stated at genesis, it is not accepted.
    fx.drop_request(&fx.sign(fx.restart_body()));
    fx.run();
    let refusals = fx.refusals();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert_eq!(refusals[0].body.reason, RefusalReason::ConditionUnmet);
    assert!(
        refusals[0].body.detail.contains("not found by the node"),
        "{}",
        refusals[0].body.detail
    );
}

#[test]
fn with_an_unloadable_registry_a_grant_without_the_direct_entry_is_refused() {
    let fx = fixture();
    let mut content = crate::init::genesis::first_holder_content(
        &operator_identity(fx.path(), &fx.operator),
        "full",
        None,
    );
    content.capabilities.clear();
    regrant_operator(&fx, &content);
    break_the_registry(&fx);
    fx.drop_request(&fx.sign(fx.restart_body()));
    fx.run();
    let refusals = fx.refusals();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(
        refusals[0].body.detail.contains("capability_missing"),
        "{}",
        refusals[0].body.detail
    );
}

#[test]
fn with_an_unloadable_registry_an_unmet_condition_is_still_refused() {
    let fx = fixture();
    let mut content = crate::init::genesis::first_holder_content(
        &operator_identity(fx.path(), &fx.operator),
        "full",
        None,
    );
    content.conditions = vec![ryeos_node_runtime::condition::Condition::Custody {
        accepted: vec![ryeos_node_runtime::condition::KeyCustody::HardwareStore],
    }];
    regrant_operator(&fx, &content);
    break_the_registry(&fx);
    fx.drop_request(&fx.sign(fx.restart_body()));
    fx.run();
    assert_eq!(fx.only_refusal(), RefusalReason::ConditionUnmet);
}
