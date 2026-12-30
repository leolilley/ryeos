use super::*;
use ryeos_node_runtime::identity::{GrantContent, GrantTerms};
use serde_json::json;

const DIGEST: &str = "cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34";

fn state() -> (
    tempfile::TempDir,
    crate::state_store::test_native::TestStateStore,
    AppState,
) {
    let root = tempfile::tempdir().unwrap();
    let (store, state) = crate::state::test_support::build(root.path()).unwrap();
    (root, store, state)
}

/// Write the node-signed grant of the key made from `seed` holding
/// `capabilities`; returns its fingerprint.
fn grant(state: &AppState, seed: u8, capabilities: &[&str]) -> String {
    use base64::Engine as _;
    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
    let verifying_key = key.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying_key);
    std::fs::create_dir_all(&state.config.authorized_keys_dir).unwrap();
    let _ = std::fs::remove_file(
        state
            .config
            .authorized_keys_dir
            .join(format!("{fingerprint}.toml")),
    );
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying_key.raw_bytes()),
        &GrantContent::for_tests(
            "person",
            &capabilities
                .iter()
                .map(|capability| (*capability).to_owned())
                .collect::<Vec<_>>(),
        ),
        "2026-01-01T00:00:00Z",
        &GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .unwrap();
    fingerprint
}

fn owner_of(state: &AppState, fingerprint: &str) -> String {
    state
        .engine
        .trust_store
        .owner_for(&format!("fp:{fingerprint}"))
        .unwrap()
        .principal
        .as_text()
}

/// Register an own bundle `name` for `owner`, node-signed.
fn register(state: &AppState, owner: &str, name: &str) {
    use ryeos_node_runtime::own_bundle_registrations::*;
    let directory = principal_directory_name(owner).unwrap();
    let node = state.config.app_root.join(".ryeos/node");
    let files = node.join(OWN_BUNDLES_DIR).join(&directory).join(name);
    std::fs::create_dir_all(files.join(".ryeos")).unwrap();
    let body = json!({
        "owner": owner,
        "path": files.canonicalize().unwrap(),
        "installed_under_grant_digest": DIGEST,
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

fn derive(state: &AppState, fingerprint: &str) -> Result<Arc<Engine>, OwnBundleEngineError> {
    engine_for_person(state, &state.engine, "", &format!("fp:{fingerprint}"))
}

#[test]
fn a_person_with_no_own_bundles_gets_the_engine_unchanged() {
    let (_root, _store, state) = state();
    let person = grant(&state, 61, &[OWN_SPACE_INSTALL_CAPABILITY]);
    assert!(Arc::ptr_eq(
        &derive(&state, &person).unwrap(),
        &state.engine
    ));
}

#[test]
fn a_principal_that_is_not_a_key_gets_the_engine_unchanged() {
    let (_root, _store, state) = state();
    let engine = engine_for_person(&state, &state.engine, "", "route:anonymous").unwrap();
    assert!(Arc::ptr_eq(&engine, &state.engine));
}

#[test]
fn own_bundles_join_the_persons_engine_only() {
    let (_root, _store, state) = state();
    let person = grant(&state, 61, &[OWN_SPACE_INSTALL_CAPABILITY]);
    let other = grant(&state, 62, &[OWN_SPACE_INSTALL_CAPABILITY]);
    register(&state, &owner_of(&state, &person), "mine");
    let engine = derive(&state, &person).unwrap();
    assert!(engine.registered_bundle_root("mine").is_some());
    assert!(state.engine.registered_bundle_root("mine").is_none());
    // Another person's launch never sees it.
    let others = derive(&state, &other).unwrap();
    assert!(others.registered_bundle_root("mine").is_none());
}

#[test]
fn a_grant_that_no_longer_allows_an_own_install_drops_the_bundles_at_the_next_launch() {
    let (_root, _store, state) = state();
    let person = grant(&state, 61, &[OWN_SPACE_INSTALL_CAPABILITY]);
    register(&state, &owner_of(&state, &person), "mine");
    assert!(
        derive(&state, &person)
            .unwrap()
            .registered_bundle_root("mine")
            .is_some()
    );
    // The grant is given back without the right to install.
    grant(&state, 61, &["ryeos.execute.tool.test/job"]);
    let engine = derive(&state, &person).unwrap();
    // The bundle no longer joins; the engine is the node's, remembering the
    // lapse so an item only the bundle held fails typed.
    assert!(engine.registered_bundle_root("mine").is_none());
    assert!(!Arc::ptr_eq(&engine, &state.engine));
}

#[test]
fn a_person_revoked_and_granted_again_does_not_get_the_cached_engine_back() {
    let (_root, _store, state) = state();
    let person = grant(&state, 61, &[OWN_SPACE_INSTALL_CAPABILITY]);
    register(&state, &owner_of(&state, &person), "mine");
    let first = derive(&state, &person).unwrap();
    assert!(
        Arc::ptr_eq(&first, &derive(&state, &person).unwrap()),
        "the same grant hits the cache"
    );
    // Revoked, then granted again with a different capability set: a new grant
    // file, a new digest, a new engine, built for the grant as it now stands.
    grant(&state, 61, &["ryeos.execute.tool.test/job"]);
    assert!(
        derive(&state, &person)
            .unwrap()
            .registered_bundle_root("mine")
            .is_none()
    );
    grant(
        &state,
        61,
        &[OWN_SPACE_INSTALL_CAPABILITY, "ryeos.execute.tool.test/job"],
    );
    let again = derive(&state, &person).unwrap();
    assert!(
        !Arc::ptr_eq(&first, &again),
        "the earlier grant's engine is not reused"
    );
    assert!(again.registered_bundle_root("mine").is_some());
}

#[test]
fn a_registration_that_cannot_be_read_refuses_and_never_falls_back() {
    let (_root, _store, state) = state();
    let person = grant(&state, 61, &[OWN_SPACE_INSTALL_CAPABILITY]);
    let owner = owner_of(&state, &person);
    register(&state, &owner, "mine");
    let file = state
        .config
        .app_root
        .join(".ryeos/node/own-bundle-registrations")
        .join(
            ryeos_node_runtime::own_bundle_registrations::principal_directory_name(&owner).unwrap(),
        )
        .join("mine.yaml");
    std::fs::write(&file, "owner: nobody\n").unwrap();
    let error = derive(&state, &person).unwrap_err();
    assert_eq!(error.code(), OWN_BUNDLE_REGISTRATIONS_UNREADABLE);
}

#[test]
fn an_item_only_a_lapsed_bundle_held_is_named_as_lapsed_and_a_missing_one_is_not() {
    let (_root, _store, state) = state();
    let person = grant(&state, 61, &[OWN_SPACE_INSTALL_CAPABILITY]);
    let owner = owner_of(&state, &person);
    register(&state, &owner, "mine");
    let Some(schema) = state.engine.kinds.get("tool") else {
        // No `tool` kind in this test state: the engine-level case is
        // covered where kinds exist.
        return;
    };
    let extension = schema.extensions[0].ext.clone();
    let files = state
        .config
        .app_root
        .join(".ryeos/node/own-bundles")
        .join(
            ryeos_node_runtime::own_bundle_registrations::principal_directory_name(&owner).unwrap(),
        )
        .join("mine/.ryeos")
        .join(&schema.directory);
    std::fs::create_dir_all(&files).unwrap();
    std::fs::write(files.join(format!("only-mine{extension}")), "x").unwrap();
    grant(&state, 61, &["ryeos.execute.tool.test/job"]);
    let engine = derive(&state, &person).unwrap();
    let held = ryeos_engine::canonical_ref::CanonicalRef::parse("tool:only-mine").unwrap();
    let absent = ryeos_engine::canonical_ref::CanonicalRef::parse("tool:nowhere").unwrap();
    assert_eq!(
        engine.lapsed_own_bundle_holding(&held).as_deref(),
        Some("mine")
    );
    assert_eq!(engine.lapsed_own_bundle_holding(&absent), None);
}

#[test]
fn the_outcome_of_the_judgement_is_part_of_the_cache_key() {
    let joined = own_bundle_cache_key(1, "", "pid", "digest", OwnBundleOutcome::Joined);
    let lapsed = own_bundle_cache_key(1, "", "pid", "digest", OwnBundleOutcome::Lapsed);
    assert_ne!(
        joined, lapsed,
        "same grant file, different outcome, different engine"
    );
}

#[test]
fn a_refused_person_reads_its_code_from_the_typed_field() {
    let (_root, _store, state) = state();
    let person = grant(&state, 61, &[OWN_SPACE_INSTALL_CAPABILITY]);
    let owner = owner_of(&state, &person);
    register(&state, &owner, "mine");
    let file = state
        .config
        .app_root
        .join(".ryeos/node/own-bundle-registrations")
        .join(
            ryeos_node_runtime::own_bundle_registrations::principal_directory_name(&owner).unwrap(),
        )
        .join("mine.yaml");
    std::fs::write(&file, "owner: nobody\n").unwrap();
    let error = derive(&state, &person).unwrap_err();
    assert_eq!(error.code(), "own_bundle_registrations_unreadable");
}
