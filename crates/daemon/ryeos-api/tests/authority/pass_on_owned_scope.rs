//! A capability given by name is written for the objects its giver owns,
//! optionally narrowed to resources and given an expiry, and the service
//! gate admits it there and refuses it elsewhere, judging the grant admission
//! builds from a signed request.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::grant_body::GrantScope;
use ryeos_node_runtime::identity::{
    AuthorizedKeyPrincipalClass, GrantContent, GrantTerms, Issuance,
};
use ryeos_state::principal_id::PrincipalId;
use serde_json::{Value, json};

const HELD: &str = "ryeos.execute.service.health/status";
const AUTHORIZE_KEY: &str = "ryeos.execute.service.identity/authorize-key";
const ROLE: &str = "fixture-owned-issuer";

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn caller(state: &AppState) -> Ed25519SigningKey {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .signing_key()
        .clone()
}

fn giver(state: &AppState) -> PrincipalId {
    state
        .engine
        .trust_store
        .owner_for(&bare(&caller(state)))
        .expect("the caller's identity")
        .principal
}

/// Another identity: it owns objects the giver does not.
fn stranger() -> PrincipalId {
    format!("pid:v1:{}", "5".repeat(64)).parse().unwrap()
}

/// A role that issues `authorize-key` at scope any and passes `HELD` on at
/// `held_scope`.
fn plant_issuer(state: &AppState, held_scope: &str) {
    test_state::start_authority_log(state);
    let body = format!(
        "capabilities:\n  - name: {AUTHORIZE_KEY}\n    scope: any\n    pass_on: false\n  - name: {HELD}\n    scope: {held_scope}\n    pass_on: true\nlimits:\n  {}: {}\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
        ryeos_node_runtime::issued_grant_lifetime::ISSUED_GRANT_LIFETIME_LIMIT,
        test_state::OPERATOR_FIXTURE_ISSUED_LIFETIME_SECS,
    );
    test_state::plant_node_role(
        state,
        ROLE,
        &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    );
}

fn caller_holds_the_role(state: &AppState) {
    let key = caller(state);
    let identity = giver(state);
    let mut content = GrantContent::direct_any(identity.clone(), "caller", &[]);
    content.capabilities.clear();
    content.roles = vec![ROLE.to_owned()];
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&key),
        &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            issued: Issuance::admission(identity, "genesis"),
            ..GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .expect("the caller's grant");
}

/// A node whose giver holds `HELD` at `held_scope`, with `added` a second key
/// of the giver's own identity (the receiver).
fn node_with(
    held_scope: &str,
) -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
    Ed25519SigningKey,
) {
    let (tmp, owner, mut state) = test_state::build_test_state_with_bundles();
    let added = Ed25519SigningKey::from_seed(&[81; 32]);
    let owner_key = caller(&state);
    let engine = Arc::make_mut(&mut state.engine);
    if engine.trust_store.succession().is_none() {
        engine.trust_store = engine.trust_store.clone().with_succession_chain(&[]);
    }
    engine.trust_store = engine.trust_store.clone().with_pinned_record_for_tests(
        ryeos_engine::trust::principal_pin_for_tests(&owner_key, &[&added]),
    );
    plant_issuer(&state, held_scope);
    caller_holds_the_role(&state);
    (tmp, owner, Arc::new(state), added)
}

fn call(state: &AppState) -> HandlerContext {
    test_state::gated(
        state,
        test_state::signed_request_context(
            format!("fp:{}", bare(&caller(state))),
            vec!["*".to_owned()],
            AuthorizedKeyPrincipalClass::LocalClient,
            b"issue",
        ),
        AUTHORIZE_KEY,
    )
}

async fn authorize(
    state: &Arc<AppState>,
    key: &Ed25519SigningKey,
    extra: Value,
) -> anyhow::Result<Value> {
    let mut body = json!({
        "public_key": format!("ed25519:{}", base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())),
        "label": "added",
        "scopes": [HELD],
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    test_state::call_endpoint("identity.authorize-key", body, call(state), state.clone()).await
}

fn written(
    state: &AppState,
    key: &Ed25519SigningKey,
) -> ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant {
    ryeos_node_runtime::identity::load_verified_authorized_key(
        &bare(key),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .expect("the grant is written")
}

#[tokio::test]
async fn a_capability_given_by_name_reaches_the_givers_objects_and_no_other_identitys() {
    ryeos_engine::skip_without_live_bundles!();
    // The giver holds the capability for everyone; what it gives by name
    // reaches only its own objects.
    let (_tmp, _owner, state, added) = node_with("any");
    authorize(&state, &added, json!({})).await.unwrap();
    let grant = written(&state, &added);
    assert_eq!(
        grant.content.capabilities[0].scope,
        GrantScope::NamedOwners(vec![giver(&state)])
    );
    assert!(test_state::gate_admits(
        &state,
        &added,
        HELD,
        &giver(&state),
        None
    ));
    assert!(!test_state::gate_admits(
        &state,
        &added,
        HELD,
        &stranger(),
        None
    ));
}

#[tokio::test]
async fn a_giver_holding_the_capability_for_its_own_objects_alone_passes_it_on_for_those() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state, added) = node_with("own");
    authorize(&state, &added, json!({})).await.unwrap();
    assert!(test_state::gate_admits(
        &state,
        &added,
        HELD,
        &giver(&state),
        None
    ));
    assert!(!test_state::gate_admits(
        &state,
        &added,
        HELD,
        &stranger(),
        None
    ));
}

#[tokio::test]
async fn a_pass_on_narrowed_to_a_project_and_given_an_expiry_works_there_and_refuses_another() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state, added) = node_with("any");
    authorize(
        &state,
        &added,
        json!({ "resources": ["project-one"], "lifetime_secs": 600 }),
    )
    .await
    .unwrap();
    let grant = written(&state, &added);
    assert_eq!(
        grant.content.capabilities[0].resources,
        Some(vec!["project-one".to_owned()])
    );
    assert!(matches!(
        grant.expires_at,
        ryeos_node_runtime::identity::GrantExpiry::At(_)
    ));
    let giver = giver(&state);
    assert!(test_state::gate_admits(
        &state,
        &added,
        HELD,
        &giver,
        Some("project-one")
    ));
    assert!(!test_state::gate_admits(
        &state,
        &added,
        HELD,
        &giver,
        Some("project-two")
    ));
}

#[tokio::test]
async fn a_pass_on_of_a_capability_the_giver_does_not_hold_is_refused_and_writes_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state, added) = node_with("any");
    let refused = test_state::call_endpoint(
        "identity.authorize-key",
        json!({
            "public_key": format!("ed25519:{}", base64::engine::general_purpose::STANDARD.encode(added.public_key().raw_bytes())),
            "label": "added",
            "scopes": ["ryeos.execute.service.vault/list"],
        }),
        call(&state),
        state.clone(),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{refused:#}").contains("issuer_not_holding"),
        "{refused:#}"
    );
    assert!(
        !state
            .config
            .authorized_keys_dir
            .join(format!("{}.toml", bare(&added)))
            .exists()
    );
}
