//! A person installs a bundle they staged into their own space.
//!
//! The install runs through the service handler as the caller the gate judged:
//! the bundle lands in the caller's own directory and is recorded (registration
//! and log entry) as one act, only the caller's launches resolve it, the role's
//! limits hold, and an item a run does not resolve from a bundle refuses the
//! whole install, naming it, with nothing left behind.

use std::sync::Arc;

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::handlers::own_bundle_install::{Request, handle};
use ryeos_api::test_support as test_state;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::own_bundle_engine::{OWN_SPACE_INSTALL_CAPABILITY, engine_for_person};
use ryeos_app::state::AppState;
use ryeos_node::bundle_staging::{
    DeclaredFacets, SOURCE_REMOTE, STAGING_SCHEMA, StagedSource, StagingArea, StagingCaps,
    StagingRecord, TreeFile, tree_digest,
};
use ryeos_node_runtime::identity::{AuthorizedKeyPrincipalClass, GrantContent, GrantTerms};

const ROLE: &str = "own-installer";

fn plant_role(state: &AppState, count: u64, bytes: u64) {
    test_state::start_authority_log(state);
    let body = format!(
        "capabilities:\n  - name: {OWN_SPACE_INSTALL_CAPABILITY}\n    scope: own\n    pass_on: false\nlimits:\n  own_bundles_max_count: {count}\n  own_bundles_max_bytes: {bytes}\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n"
    );
    test_state::plant_node_role(
        state,
        ROLE,
        &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    );
}

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn grant_naming_the_role(state: &AppState, key: &Ed25519SigningKey) {
    use base64::Engine as _;
    let identity = state
        .engine
        .trust_store
        .owner_for(&bare(key))
        .expect("the key's identity")
        .principal;
    let mut content = GrantContent::direct_any(identity, "person", &[]);
    content.roles = vec![ROLE.to_owned()];
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(key),
        &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms::for_tests(),
        state.identity.signing_key(),
    )
    .expect("the person's grant");
}

/// Stage a bundle of `files` (paths under the tree) as `key`'s identity.
fn plant_stage(
    state: &AppState,
    name: &str,
    key: &Ed25519SigningKey,
    files: &[(&str, &[u8])],
) -> String {
    // A run reads the bundle's signed manifest, which names the bundle.
    let manifest = lillux::signature::sign_content(
        &format!(
            "name: {name}\nversion: \"1.0.0\"\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n"
        ),
        state.identity.signing_key(),
        "#",
        None,
    );
    let manifest_path = format!("{}/manifest.yaml", ryeos_engine::AI_DIR);
    let mut files: Vec<(&str, &[u8])> = files.to_vec();
    files.push((manifest_path.as_str(), manifest.as_bytes()));
    let files = files.as_slice();
    let identity = state
        .engine
        .trust_store
        .owner_for(&bare(key))
        .expect("the staging key's identity")
        .principal;
    let area = StagingArea::open(&state.config.app_root).expect("the staging area");
    let tree_files: Vec<TreeFile> = files
        .iter()
        .map(|(path, bytes)| TreeFile {
            path: (*path).into(),
            hash: lillux::sha256_hex(bytes),
            size: bytes.len() as u64,
            mode: 0o644,
        })
        .collect();
    let digest = tree_digest(name, &tree_files).expect("a tree digest");
    let record = StagingRecord {
        schema: STAGING_SCHEMA.to_owned(),
        bundle_name: name.to_owned(),
        tree_digest: digest.clone(),
        source: StagedSource {
            kind: SOURCE_REMOTE.to_owned(),
            origin: "remote:test".to_owned(),
            publication_record_hash: None,
            pinned_node: None,
            manifest_hash: None,
            index_sequence: None,
        },
        requested_by: bare(key),
        requested_by_identity: Some(identity.to_string()),
        policy_generation: "4".repeat(64),
        declared: DeclaredFacets::default(),
        file_count: files.len() as u64,
        total_bytes: files.iter().map(|(_, bytes)| bytes.len() as u64).sum(),
        evidence: Default::default(),
        staged_at: "2026-11-27T00:00:00Z".to_owned(),
    };
    let temp = area.begin().expect("a temporary stage");
    for (path, bytes) in files {
        let target = temp.tree().join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, bytes).expect("the stage's file");
    }
    let caps = StagingCaps {
        max_node_bytes: 1 << 20,
        max_node_stages: 64,
        max_owner_bytes: 1 << 20,
        max_owner_stages: 64,
    };
    area.commit(temp, record, &[], &caps, state.identity.signing_key())
        .expect("commit the stage");
    digest
}

fn context(state: &AppState, key: &Ed25519SigningKey) -> HandlerContext {
    test_state::gated(
        state,
        test_state::signed_request_context(
            format!("fp:{}", bare(key)),
            vec![OWN_SPACE_INSTALL_CAPABILITY.to_owned()],
            AuthorizedKeyPrincipalClass::LocalClient,
            b"install-own",
        ),
        OWN_SPACE_INSTALL_CAPABILITY,
    )
}

async fn install(
    state: &Arc<AppState>,
    key: &Ed25519SigningKey,
    name: &str,
    digest: &str,
) -> Result<serde_json::Value, ryeos_app::handler_error::HandlerError> {
    handle(
        Request {
            name: name.to_owned(),
            staged_digest: digest.to_owned(),
        },
        context(state, key),
        Arc::clone(state),
    )
    .await
}

fn code(error: &ryeos_app::handler_error::HandlerError) -> String {
    match error {
        ryeos_app::handler_error::HandlerError::Structured { code, .. } => code.clone(),
        other => panic!("expected a structured refusal, got {other:?}"),
    }
}

/// Run the node's boot builders over the test node's registry and seal its
/// claims, the state an installing node holds after a real boot.
fn boot(state: &AppState) {
    let kinds = &state.engine.kinds;
    let trust = &state.engine.trust_store;
    ryeos_engine::parsers::ParserRegistry::load_base(&[], trust, kinds).unwrap();
    ryeos_engine::runtime_registry::RuntimeRegistry::build_from_bundles(&[], trust, kinds).unwrap();
    ryeos_engine::handlers::HandlerRegistry::load_base_for_authoring(&[], trust, kinds).unwrap();
    ryeos_engine::protocols::ProtocolRegistry::load_base(&[], trust, kinds).unwrap();
    kinds.seal_boot_claims();
}

fn tool_dir(state: &AppState) -> String {
    state
        .engine
        .kinds
        .get("tool")
        .expect("tool kind")
        .directory
        .clone()
}

fn handler_dir(state: &AppState) -> String {
    state
        .engine
        .kinds
        .get("handler")
        .expect("handler kind")
        .directory
        .clone()
}

#[tokio::test]
async fn an_own_install_is_recorded_resolved_for_the_caller_only_and_bounded_by_the_role() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    let state = Arc::new(state);
    boot(&state);
    plant_role(&state, 2, 1 << 20);
    let (mine, theirs) = (
        Ed25519SigningKey::from_seed(&[81; 32]),
        Ed25519SigningKey::from_seed(&[82; 32]),
    );
    grant_naming_the_role(&state, &mine);
    grant_naming_the_role(&state, &theirs);
    let tool = format!("{}/ryeos/own/item.txt", tool_dir(&state));
    let relative = format!("{}/{}", ryeos_engine::AI_DIR, tool);

    let first = plant_stage(&state, "first", &mine, &[(&relative, b"x")]);
    let generation = state.engine_cache.system_install_generation();
    let answer = install(&state, &mine, "first", &first).await.unwrap();
    assert_eq!(answer["registered"], true);
    assert!(
        state.engine_cache.system_install_generation() > generation,
        "an install moves the install generation"
    );

    // Only the caller's launches resolve it.
    let own = engine_for_person(&state, &state.engine, "", &format!("fp:{}", bare(&mine))).unwrap();
    assert!(own.registered_bundle_root("first").is_some());
    let other =
        engine_for_person(&state, &state.engine, "", &format!("fp:{}", bare(&theirs))).unwrap();
    assert!(other.registered_bundle_root("first").is_none());

    // The name is taken, and the count limit (2) holds at its edge.
    let again = plant_stage(&state, "again", &mine, &[(&relative, b"y")]);
    assert_eq!(
        code(&install(&state, &mine, "first", &again).await.unwrap_err()),
        "own_bundle_shadowed"
    );
    let second = plant_stage(&state, "second", &mine, &[(&relative, b"z")]);
    install(&state, &mine, "second", &second).await.unwrap();
    let third = plant_stage(&state, "third", &mine, &[(&relative, b"w")]);
    assert_eq!(
        code(&install(&state, &mine, "third", &third).await.unwrap_err()),
        "own_bundle_count_limit"
    );
}

#[tokio::test]
async fn a_bundle_carrying_an_item_a_run_does_not_resolve_installs_nothing_and_names_it() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    let state = Arc::new(state);
    boot(&state);
    plant_role(&state, 8, 1 << 20);
    let key = Ed25519SigningKey::from_seed(&[83; 32]);
    grant_naming_the_role(&state, &key);
    let handler = format!(
        "{}/{}/ryeos/own/item.yaml",
        ryeos_engine::AI_DIR,
        handler_dir(&state)
    );
    let stage = plant_stage(&state, "bad", &key, &[(&handler, b"x")]);
    let error = install(&state, &key, "bad", &stage).await.unwrap_err();
    assert_eq!(code(&error), "own_bundle_item_not_run_resolved");
    let engine =
        engine_for_person(&state, &state.engine, "", &format!("fp:{}", bare(&key))).unwrap();
    assert!(engine.registered_bundle_root("bad").is_none());
}

#[tokio::test]
async fn the_roles_byte_limit_holds_and_zero_refuses_all() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    let state = Arc::new(state);
    boot(&state);
    plant_role(&state, 8, 0);
    let key = Ed25519SigningKey::from_seed(&[84; 32]);
    grant_naming_the_role(&state, &key);
    let relative = format!("{}/{}/x.txt", ryeos_engine::AI_DIR, tool_dir(&state));
    let stage = plant_stage(&state, "any", &key, &[(&relative, b"x")]);
    assert_eq!(
        code(&install(&state, &key, "any", &stage).await.unwrap_err()),
        "own_bundle_bytes_limit"
    );
}
