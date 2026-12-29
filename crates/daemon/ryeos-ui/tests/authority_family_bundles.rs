//! The bundle staging-clear service, judged by capability through the real
//! `/execute` route. Identity A staged two bundles, through two different
//! keys, and identity B one; a crash remnant sits in the staging area beside
//! them. A's keys hold the capability at scope own, B's at scope own, a
//! further key at scope any, and one holds a grant with no capability.
//!
//! - A caller with no capability is refused by the service gate.
//! - A stage another identity staged answers as one that does not exist, and
//!   stays.
//! - Either of A's keys clears a stage the other key staged.
//! - The `all` selector at scope own removes the caller's identity's stages
//!   and leaves other identities' stages and the remnant.
//! - A scope-any holder clears every stage and the remnant.
//!
//! The stage plan read is judged by the same shapes: no capability is refused
//! by the gate, a scope-own holder reads the plan of its identity's stage and
//! another's answers as one that does not exist, a scope-any holder reads
//! every stage, and no read writes a marker or removes a stage.

use lillux::crypto::Ed25519SigningKey;
use ryeos_api::api_state::ApiState;
use ryeos_node::bundle_staging::{
    DeclaredFacets, SOURCE_REMOTE, STAGING_SCHEMA, StagedSource, StagingArea, StagingCaps,
    StagingRecord, TreeFile, tree_digest,
};
use ryeos_node_runtime::identity::{GrantExpiry, GrantScope};
use serde_json::{Value, json};

#[path = "authority_tables/route.rs"]
mod route;
#[path = "authority_tables/shapes.rs"]
mod shapes;
use route::{api_state, call, request_body};
use shapes::{Planted, fingerprint, key, local_grant, planted_node, scoped_grant_until};

const SERVICE: &str = "bundle/stage-clear";
const PLAN_SERVICE: &str = "bundle/stage-plan";

/// Stack for the test's threads: a debug build's handler futures overflow
/// the default two megabytes.
const STACK_BYTES: usize = 64 << 20;

/// An expiring grant: the dispatch lane honours a grant without an end only
/// for the operator.
const UNTIL: GrantExpiry = GrantExpiry::At(4_102_444_800);

struct Family {
    api: ApiState,
    a: Ed25519SigningKey,
    a_second: Ed25519SigningKey,
    b: Ed25519SigningKey,
    any: Ed25519SigningKey,
    none: Ed25519SigningKey,
    /// Staged by A's first key, A's second key, and B's key.
    by_a: String,
    by_a_second: String,
    by_b: String,
    remnant: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn cap() -> Vec<String> {
    vec![format!("ryeos.execute.service.{SERVICE}")]
}

/// Commit one stage staged by `requester`, sealed to `identity`.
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
    let digest = tree_digest(
        name,
        &[TreeFile {
            path: "f.txt".into(),
            hash: lillux::sha256_hex(b"x"),
            size: 1,
            mode: 0o644,
        }],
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
        file_count: 1,
        total_bytes: 1,
        evidence: Default::default(),
        staged_at: "2026-11-27T00:00:00Z".to_owned(),
    };
    let temp = area.begin().expect("a temporary stage");
    std::fs::write(temp.tree().join("f.txt"), b"x").expect("the stage's file");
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

fn plant() -> Family {
    let Planted {
        _tmp,
        _owner,
        mut state,
        ..
    } = planted_node();
    let (a, a_second, b, any, none) = (key(0xe1), key(0xe2), key(0xe3), key(0xe4), key(0xe5));
    let base = state.engine.trust_store.clone().with_succession_chain(&[]);
    let mut engine = (*state.engine).clone();
    engine.trust_store = base.with_pinned_record_for_tests(
        ryeos_engine::trust::principal_pin_for_tests(&a, &[&a_second]),
    );
    state.engine = std::sync::Arc::new(engine);

    let both: Vec<String> = cap()
        .into_iter()
        .chain([format!("ryeos.execute.service.{PLAN_SERVICE}")])
        .collect();
    for signer in [&a, &a_second, &b] {
        scoped_grant_until(&state, signer, &both, GrantScope::Own, UNTIL);
    }
    scoped_grant_until(&state, &any, &both, GrantScope::Any, UNTIL);
    local_grant(&state, &none, &[], UNTIL);

    let by_a = plant_stage(&state, "by-a", &a);
    let by_a_second = plant_stage(&state, "by-a-second", &a_second);
    let by_b = plant_stage(&state, "by-b", &b);
    let remnant = "9".repeat(64);
    std::fs::create_dir_all(StagingArea::root_for(&state.config.app_root).join(&remnant))
        .expect("a crash remnant");
    Family {
        api: api_state(state),
        a,
        a_second,
        b,
        any,
        none,
        by_a,
        by_a_second,
        by_b,
        remnant,
        _owner,
        _tmp,
    }
}

async fn cell(family: &Family, signer: &Ed25519SigningKey, params: Value) -> String {
    let body = request_body(SERVICE, params, None);
    let (cell, detail) = call(&family.api, Some(signer), None, &body).await;
    if cell != "admit" {
        println!("{SERVICE} {}: {cell}: {detail}", fingerprint(signer));
    }
    cell
}

/// The digests of the stages that stay, and whether the remnant stays.
fn standing(family: &Family) -> (Vec<String>, bool) {
    let app = &family.api.app;
    let area = StagingArea::open(&app.config.app_root).expect("the staging area");
    let mut held: Vec<String> = area
        .list(&app.identity.signing_key().public_key())
        .expect("the stages")
        .into_iter()
        .map(|stage| stage.record.tree_digest)
        .collect();
    held.sort();
    let remnant = StagingArea::root_for(&app.config.app_root)
        .join(&family.remnant)
        .is_dir();
    (held, remnant)
}

fn sorted(mut digests: Vec<&String>) -> Vec<String> {
    digests.sort();
    digests.into_iter().cloned().collect()
}

async fn check_the_family() {
    let family = plant();
    let missing = "8".repeat(64);

    assert_eq!(
        cell(&family, &family.none, json!({"digests": [family.by_a]})).await,
        "refuse:missing_required_capability",
        "a caller with no capability is refused by the gate",
    );

    // Another identity's stage answers as a stage that does not exist, and stays.
    let absent = cell(&family, &family.a, json!({"digests": [missing]})).await;
    assert_eq!(
        cell(&family, &family.a, json!({"digests": [family.by_b]})).await,
        absent,
        "B's stage answers A as one that does not exist",
    );
    assert_eq!(
        cell(&family, &family.b, json!({"digests": [family.by_a]})).await,
        absent,
        "A's stage answers B as one that does not exist",
    );
    assert_eq!(
        standing(&family).0,
        sorted(vec![&family.by_a, &family.by_a_second, &family.by_b]),
        "a refused clear removes nothing",
    );

    // A's second key clears the stage A's first key staged.
    assert_eq!(
        cell(&family, &family.a_second, json!({"digests": [family.by_a]})).await,
        "admit",
        "a second key of the identity clears its stage",
    );
    assert_eq!(
        standing(&family).0,
        sorted(vec![&family.by_a_second, &family.by_b])
    );

    // The all selector at scope own reaches only A's stages, never the remnant.
    assert_eq!(
        cell(&family, &family.a, json!({"all": true})).await,
        "admit"
    );
    let (held, remnant) = standing(&family);
    assert_eq!(held, sorted(vec![&family.by_b]), "only B's stage stays");
    assert!(remnant, "a scope-own clear leaves the remnant");

    // A scope-any holder clears every stage and the remnant.
    assert_eq!(
        cell(&family, &family.any, json!({"all": true})).await,
        "admit"
    );
    let (held, remnant) = standing(&family);
    assert!(held.is_empty(), "scope any clears every stage: {held:?}");
    assert!(!remnant, "scope any clears the remnant");
}

#[test]
fn stage_clear_answers_by_capability_scope_and_identity() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_the_family())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}

async fn plan_cell(
    family: &Family,
    signer: &Ed25519SigningKey,
    name: &str,
    digest: &str,
) -> (String, String) {
    let body = request_body(
        PLAN_SERVICE,
        json!({"name": name, "staged_digest": digest}),
        None,
    );
    call(&family.api, Some(signer), None, &body).await
}

async fn check_the_plan_read() {
    let family = plant();
    let missing = "8".repeat(64);
    let before = standing(&family);

    let (refused, _) = plan_cell(&family, &family.none, "by-a", &family.by_a).await;
    assert_eq!(refused, "refuse:missing_required_capability");

    // Another identity's stage answers as one that does not exist.
    let (absent, absent_detail) = plan_cell(&family, &family.a, "by-a", &missing).await;
    let (other, other_detail) = plan_cell(&family, &family.a, "by-b", &family.by_b).await;
    assert_eq!((other, other_detail), (absent.clone(), absent_detail));

    // The owner and the scope-any holder are served.
    for (signer, name, digest) in [
        (&family.a, "by-a", &family.by_a),
        (&family.a_second, "by-a", &family.by_a),
        (&family.b, "by-b", &family.by_b),
        (&family.any, "by-b", &family.by_b),
    ] {
        let (served, _) = plan_cell(&family, signer, name, digest).await;
        assert_eq!(served, "admit", "{name} for {}", fingerprint(signer));
    }
    assert_ne!(absent, "admit");
    assert_eq!(
        standing(&family),
        before,
        "a read removes and writes nothing"
    );
}

#[test]
fn stage_plan_answers_by_capability_scope_and_identity() {
    ryeos_engine::skip_without_live_bundles!();
    let checked = std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .thread_stack_size(STACK_BYTES)
                .enable_all()
                .build()
                .unwrap()
                .block_on(check_the_plan_read())
        })
        .unwrap()
        .join();
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}
