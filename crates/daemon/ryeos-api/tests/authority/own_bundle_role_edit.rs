//! Whether a person's own bundles join a launch follows the role their grant
//! names, read fresh at each launch. A role edit that takes the own-space
//! install capability away changes neither the node's generation nor the
//! grant file, so the engine kept for the earlier outcome must not come back.

use std::sync::Arc;

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::test_support as test_state;
use ryeos_app::own_bundle_engine::{OWN_SPACE_INSTALL_CAPABILITY, engine_for_person};
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{GrantContent, GrantTerms};
use ryeos_node_runtime::own_bundle_registrations::{
    OWN_BUNDLE_REGISTRATIONS_DIR, OWN_BUNDLES_DIR, principal_directory_name,
};

const ROLE: &str = "own-installer";

fn plant_role(state: &AppState, capability: &str) {
    test_state::start_authority_log(state);
    let body = format!(
        "capabilities:\n  - name: {capability}\n    scope: any\n    pass_on: false\nlimits: {{}}\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n"
    );
    test_state::plant_node_role(
        state,
        ROLE,
        &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    );
}

fn grant_naming_the_role(state: &AppState, seed: u8) -> (String, String) {
    use base64::Engine as _;
    let key = Ed25519SigningKey::from_seed(&[seed; 32]);
    let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
    let identity = state
        .engine
        .trust_store
        .owner_for(&fingerprint)
        .expect("the key's identity")
        .principal;
    let mut content = GrantContent::direct_any(identity.clone(), "person", &[]);
    content.roles = vec![ROLE.to_owned()];
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .expect("the person's grant");
    (fingerprint, identity.as_text())
}

fn register(state: &AppState, owner: &str, name: &str) {
    let directory = principal_directory_name(owner).unwrap();
    let node = state.config.app_root.join(".ryeos/node");
    let files = node.join(OWN_BUNDLES_DIR).join(&directory).join(name);
    std::fs::create_dir_all(files.join(".ryeos")).unwrap();
    let body = serde_json::json!({
        "owner": owner,
        "path": files.canonicalize().unwrap(),
        "installed_under_grant_digest": "cd".repeat(32),
    });
    let signed = ryeos_node_runtime::node_document::render_signed_item(
        OWN_BUNDLE_REGISTRATIONS_DIR,
        name,
        &body,
        &state.identity,
    )
    .unwrap();
    let registrations = node.join(OWN_BUNDLE_REGISTRATIONS_DIR).join(&directory);
    std::fs::create_dir_all(&registrations).unwrap();
    std::fs::write(registrations.join(format!("{name}.yaml")), signed).unwrap();
}

#[test]
fn a_role_edit_that_removes_the_install_capability_lapses_the_bundles_and_restoring_it_joins_them()
{
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _store, state) = test_state::build_test_state_with_bundles();
    let state = Arc::new(state);
    plant_role(&state, OWN_SPACE_INSTALL_CAPABILITY);
    let (fingerprint, owner) = grant_naming_the_role(&state, 71);
    register(&state, &owner, "mine");
    let principal = format!("fp:{fingerprint}");
    let launch = || engine_for_person(&state, &state.engine, "", &principal).unwrap();

    let joined = launch();
    assert!(joined.registered_bundle_root("mine").is_some());

    // The role is edited: the same grant file, the same generation.
    plant_role(&state, "ryeos.execute.service.health/status");
    let lapsed = launch();
    assert!(lapsed.registered_bundle_root("mine").is_none());
    assert!(
        !Arc::ptr_eq(&joined, &lapsed),
        "the engine kept for the earlier outcome does not come back"
    );

    // The role is restored.
    plant_role(&state, OWN_SPACE_INSTALL_CAPABILITY);
    assert!(launch().registered_bundle_root("mine").is_some());
}
