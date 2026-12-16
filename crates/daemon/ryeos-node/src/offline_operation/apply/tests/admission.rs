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
        &ryeos_node_runtime::grant_body::test_identity(),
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
        &ryeos_node_runtime::grant_body::test_identity(),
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
