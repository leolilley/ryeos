//! A person's own bundle install and removal, judged by capability scope and
//! identity through the real `/execute` route.
//!
//! A and B each hold the install and removal capabilities at scope own; a
//! further key holds the removal capability at scope any; every grant names
//! a role carrying the own-bundle limits.
//!
//! - A installs a bundle A staged, and the install answers; the same stage by
//!   B's key answers as one that does not exist.
//! - B cannot remove A's bundle, with or without naming A, and it stays.
//! - A removes its own bundle, and the registration and directory go.
//! - A scope-any holder removes A's bundle by naming A.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_node::bundle_staging::{
    DeclaredFacets, SOURCE_REMOTE, STAGING_SCHEMA, StagedSource, StagingArea, StagingCaps,
    StagingRecord, TreeFile, tree_digest,
};
use ryeos_node_runtime::identity::{GrantCapability, GrantContent, GrantExpiry, GrantScope};
use ryeos_node_runtime::own_bundle_registrations::{
    OWN_BUNDLE_REGISTRATIONS_DIR, OWN_BUNDLES_DIR, principal_directory_name,
};
use serde_json::{Value, json};

use crate::route::{api_state, call, request_body};
use crate::shapes::{Planted, fingerprint, key, planted_node, write_grant};

const INSTALL: &str = "bundle/install-own";
const REMOVE: &str = "bundle/remove-own";
const ROLE: &str = "own-installer";
const STACK_BYTES: usize = 64 << 20;
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

struct Own {
    api: ApiState,
    a: Ed25519SigningKey,
    b: Ed25519SigningKey,
    any: Ed25519SigningKey,
    a_identity: String,
    by_a: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn plant_stage(
    state: &ryeos_app::state::AppState,
    name: &str,
    requester: &Ed25519SigningKey,
) -> String {
    let identity = state
        .engine
        .trust_store
        .owner_for(&fingerprint(requester))
        .expect("the staging key's identity")
        .principal;
    let area = StagingArea::open(&state.config.app_root).expect("the staging area");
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
    let digest = tree_digest(
        name,
        &[
            TreeFile {
                path: manifest_path.clone(),
                hash: lillux::sha256_hex(manifest.as_bytes()),
                size: manifest.len() as u64,
                mode: 0o644,
            },
            TreeFile {
                path: "README.txt".into(),
                hash: lillux::sha256_hex(b"x"),
                size: 1,
                mode: 0o644,
            },
        ],
    )
    .expect("a tree digest");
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
        requested_by: fingerprint(requester),
        requested_by_identity: Some(identity.to_string()),
        policy_generation: "4".repeat(64),
        declared: DeclaredFacets::default(),
        file_count: 2,
        total_bytes: 1 + manifest.len() as u64,
        evidence: Default::default(),
        staged_at: "2026-11-27T00:00:00Z".to_owned(),
    };
    let temp = area.begin().expect("a temporary stage");
    std::fs::write(temp.tree().join("README.txt"), b"x").expect("the stage's file");
    std::fs::create_dir_all(temp.tree().join(ryeos_engine::AI_DIR)).unwrap();
    std::fs::write(temp.tree().join(&manifest_path), manifest.as_bytes()).expect("the manifest");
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

fn grant(state: &ryeos_app::state::AppState, signer: &Ed25519SigningKey, scope: GrantScope) {
    let identity = state
        .engine
        .trust_store
        .owner_for(&fingerprint(signer))
        .expect("the key's identity")
        .principal;
    let capability = |service: &str| GrantCapability {
        name: format!("ryeos.execute.service.{service}"),
        scope: scope.clone(),
        resources: None,
        pass_on: false,
        conditions: Vec::new(),
    };
    let content = GrantContent {
        identity,
        label: "own-bundles-test".to_owned(),
        roles: vec![ROLE.to_owned()],
        capabilities: vec![capability(INSTALL), capability(REMOVE)],
        conditions: Vec::new(),
    };
    write_grant(state, signer, &content, UNTIL);
}

fn plant() -> Own {
    let Planted {
        _tmp,
        _owner,
        mut state,
        ..
    } = planted_node();
    // The node's own space is the engine's node-config root, and the engine
    // trusts the roles the node signs there.
    let mut engine = (*state.engine)
        .clone()
        .with_node_config_root(state.config.app_root.clone());
    engine.trust_store = engine
        .trust_store
        .with_added_signer(
            state.identity.verifying_key(),
            "test-support: node",
            ryeos_engine::trust::SignerScope {
                spaces: vec![
                    ryeos_engine::trust::SignerSpace::Node,
                    // The node signs the test bundles' manifests too.
                    ryeos_engine::trust::SignerSpace::Bundle,
                ],
                kinds: vec!["*".to_string()],
                projects: Vec::new(),
            },
        )
        .unwrap();
    // The node's bundles are registered by name, as an installed node's are.
    let registered: Vec<_> = engine
        .bundle_roots
        .iter()
        .map(|root| ryeos_engine::item_resolution::RegisteredBundleRoot {
            name: root.file_name().unwrap().to_string_lossy().into_owned(),
            canonical_root: root.clone(),
            owned_namespaces: Vec::new(),
        })
        .collect();
    let engine = engine.with_registered_bundle_roots(registered);
    // The node's own roles are read against its authority log.
    let engine = engine.with_node_role_record(std::sync::Arc::new(
        ryeos_node_runtime::authority_log::node_roles::LoggedNodeRoles::new(
            &state.config.app_root,
            state.identity.verifying_key().clone(),
        ),
    ));
    state.engine = std::sync::Arc::new(engine);
    let (a, b, any) = (key(0xf1), key(0xf2), key(0xf3));
    ryeos_api::test_support::start_authority_log(&state);
    let body = "capabilities:\n  - name: ryeos.execute.service.bundle/install-own\n    scope: own\n    pass_on: false\nlimits:\n  own_bundles_max_count: 4\n  own_bundles_max_bytes: 1048576\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n";
    ryeos_api::test_support::plant_node_role(
        &state,
        ROLE,
        &lillux::signature::sign_content(body, state.identity.signing_key(), "#", None),
    );
    // The node has finished its boot build, as a running node has.
    let kinds = &state.engine.kinds;
    let trust = &state.engine.trust_store;
    ryeos_engine::parsers::ParserRegistry::load_base(&[], trust, kinds).unwrap();
    ryeos_engine::runtime_registry::RuntimeRegistry::build_from_bundles(&[], trust, kinds).unwrap();
    ryeos_engine::handlers::HandlerRegistry::load_base_for_authoring(&[], trust, kinds).unwrap();
    ryeos_engine::protocols::ProtocolRegistry::load_base(&[], trust, kinds).unwrap();
    kinds.seal_boot_claims();

    grant(&state, &a, GrantScope::Own);
    grant(&state, &b, GrantScope::Own);
    grant(&state, &any, GrantScope::Any);
    let a_identity = state
        .engine
        .trust_store
        .owner_for(&fingerprint(&a))
        .unwrap()
        .principal
        .as_text();
    let by_a = plant_stage(&state, "mine", &a);
    Own {
        api: api_state(state),
        a,
        b,
        any,
        a_identity,
        by_a,
        _owner,
        _tmp,
    }
}

async fn cell(own: &Own, signer: &Ed25519SigningKey, service: &str, params: Value) -> String {
    let body = request_body(service, params, None);
    let (cell, detail) = call(&own.api, Some(signer), None, &body).await;
    if cell != "admit" {
        println!("{service} {}: {cell}: {detail}", fingerprint(signer));
    }
    cell
}

fn registered(own: &Own) -> bool {
    let directory = principal_directory_name(&own.a_identity).unwrap();
    own.api
        .app
        .config
        .app_root
        .join(".ryeos/node")
        .join(OWN_BUNDLE_REGISTRATIONS_DIR)
        .join(directory)
        .join("mine.yaml")
        .exists()
}

fn directory_held(own: &Own) -> bool {
    let directory = principal_directory_name(&own.a_identity).unwrap();
    own.api
        .app
        .config
        .app_root
        .join(".ryeos/node")
        .join(OWN_BUNDLES_DIR)
        .join(directory)
        .join("mine")
        .exists()
}

async fn check() {
    let own = plant();
    let install = json!({ "name": "mine", "staged_digest": own.by_a });

    assert_ne!(
        cell(&own, &own.b, INSTALL, install.clone()).await,
        "admit",
        "another identity's stage is not found"
    );
    assert!(!registered(&own));
    assert_eq!(cell(&own, &own.a, INSTALL, install.clone()).await, "admit");
    assert!(registered(&own) && directory_held(&own));

    let remove = json!({ "name": "mine" });
    let named = json!({ "name": "mine", "owner": own.a_identity });
    assert_ne!(cell(&own, &own.b, REMOVE, remove.clone()).await, "admit");
    assert_ne!(cell(&own, &own.b, REMOVE, named.clone()).await, "admit");
    assert!(registered(&own), "another person's removal leaves it");

    assert_eq!(cell(&own, &own.a, REMOVE, remove.clone()).await, "admit");
    assert!(!registered(&own) && !directory_held(&own));

    // The stage stays after an install, so A installs again, and a holder at
    // scope any removes it by naming A.
    assert_eq!(cell(&own, &own.a, INSTALL, install).await, "admit");
    assert_ne!(
        cell(&own, &own.any, REMOVE, remove).await,
        "admit",
        "scope any without an owner names the caller's own, which holds none"
    );
    assert_eq!(cell(&own, &own.any, REMOVE, named).await, "admit");
    assert!(!registered(&own) && !directory_held(&own));
}

#[test]
fn own_bundles_install_and_remove_by_capability_scope_and_identity() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}
