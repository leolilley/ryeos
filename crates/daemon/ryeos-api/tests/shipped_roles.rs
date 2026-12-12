//! The roles the core bundle ships, read through the live role reader.

use ryeos_api::test_support as test_state;
use ryeos_node_runtime::condition::{Condition, KeyCustody};
use ryeos_node_runtime::grant_body::GrantScope;
use ryeos_node_runtime::role::Role;

#[test]
fn the_shipped_full_role_holds_every_capability_for_a_key_outside_a_browser_store() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store_owner, state) = test_state::build_test_state_with_bundles();
    let role = Role::read_live(&state.engine, "full", state.identity.fingerprint())
        .expect("the shipped full role verifies under the core signer and loads");
    assert_eq!(role.capabilities.len(), 1, "one wildcard entry");
    let wildcard = &role.capabilities[0];
    assert_eq!(wildcard.name, "*");
    assert_eq!(wildcard.scope, GrantScope::Any);
    assert_eq!(
        wildcard.conditions,
        vec![Condition::Custody {
            accepted: vec![
                KeyCustody::File,
                KeyCustody::HardwareStore,
                KeyCustody::NodeVolumeFile,
            ],
        }],
        "every custody but a browser's non-extractable store"
    );
    assert!(!role.expiry_required);
    assert!(role.limits.is_empty());
}
