//! A key holding the issue capability at scope own adds keys to its own
//! identity and is refused a grant for another identity; at scope any it
//! issues for another.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{
    AuthorizedKeyPrincipalClass, GrantContent, GrantTerms, Issuance,
};
use serde_json::json;

const HELD: &str = "ryeos.execute.service.health/status";
const AUTHORIZE_KEY: &str = "ryeos.execute.service.identity/authorize-key";
const OWN_ISSUER: &str = "fixture-own-issuer";

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn caller(state: &AppState) -> Ed25519SigningKey {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .signing_key()
        .clone()
}

/// A role that issues `authorize-key` at `scope` and passes on one capability
/// at scope any, with the longest grant it may issue.
fn plant_issuer(state: &AppState, scope: &str) {
    test_state::start_authority_log(state);
    let body = format!(
        "capabilities:\n  - name: {AUTHORIZE_KEY}\n    scope: {scope}\n    pass_on: false\n  - name: {HELD}\n    scope: any\n    pass_on: true\nlimits:\n  {}: {}\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
        ryeos_node_runtime::issued_grant_lifetime::ISSUED_GRANT_LIFETIME_LIMIT,
        test_state::OPERATOR_FIXTURE_ISSUED_LIFETIME_SECS,
    );
    test_state::plant_node_role(
        state,
        OWN_ISSUER,
        &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    );
}

/// The caller's own grant names only the role.
fn caller_holds_the_role(state: &AppState) {
    let key = caller(state);
    let identity = state
        .engine
        .trust_store
        .owner_for(&bare(&key))
        .expect("the caller's identity")
        .principal;
    let mut content = GrantContent::direct_any(identity.clone(), "caller", &[]);
    content.capabilities.clear();
    content.roles = vec![OWN_ISSUER.to_owned()];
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

fn node_with(
    scope: &str,
) -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
    Ed25519SigningKey,
) {
    let (tmp, owner, mut state) = test_state::build_test_state_with_bundles();
    let added = Ed25519SigningKey::from_seed(&[61; 32]);
    let owner_key = caller(&state);
    let engine = Arc::make_mut(&mut state.engine);
    if engine.trust_store.succession().is_none() {
        engine.trust_store = engine.trust_store.clone().with_succession_chain(&[]);
    }
    engine.trust_store = engine.trust_store.clone().with_pinned_record_for_tests(
        ryeos_engine::trust::principal_pin_for_tests(&owner_key, &[&added]),
    );
    plant_issuer(&state, scope);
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

async fn authorize(state: &Arc<AppState>, key: &Ed25519SigningKey) -> anyhow::Result<()> {
    test_state::call_endpoint(
        "identity.authorize-key",
        json!({
            "public_key": format!("ed25519:{}", base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())),
            "label": "added",
            "scopes": [HELD],
        }),
        call(state),
        state.clone(),
    )
    .await
    .map(drop)
}

fn grant_exists(state: &AppState, key: &Ed25519SigningKey) -> bool {
    state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", bare(key)))
        .exists()
}

#[tokio::test]
async fn at_scope_own_a_key_is_added_to_the_callers_identity_and_not_to_another() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state, added) = node_with("own");
    let stranger = Ed25519SigningKey::from_seed(&[62; 32]);

    authorize(&state, &added).await.unwrap();
    assert!(grant_exists(&state, &added));

    let refused = authorize(&state, &stranger).await.unwrap_err();
    assert!(
        format!("{refused:#}").contains(AUTHORIZE_KEY)
            || format!("{refused:#}").contains("issued_grant_lifetime_limit_missing"),
        "{refused:#}"
    );
    assert!(!grant_exists(&state, &stranger));
}

#[tokio::test]
async fn at_scope_any_a_grant_is_issued_for_another_identity() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state, _added) = node_with("any");
    let stranger = Ed25519SigningKey::from_seed(&[62; 32]);
    authorize(&state, &stranger).await.unwrap();
    assert!(grant_exists(&state, &stranger));
}

/// No issuing service takes a record from the request: one that arrives with
/// a record naming the stranger as the caller's own key is refused as an
/// unknown field and writes nothing, and the same request without it is
/// judged on the node's stored record alone, which does not list the stranger.
#[tokio::test]
async fn a_carried_record_is_never_trusted_the_stored_one_decides() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state, _added) = node_with("own");
    let stranger = Ed25519SigningKey::from_seed(&[63; 32]);
    let owner = caller(&state);
    let carried = json!({
        "principal": format!("fp:{}", bare(&owner)),
        "events": [{"kind": "add_key", "subject": format!("fp:{}", bare(&stranger))}],
    });
    for service in ["identity.authorize-key"] {
        let refused = test_state::call_endpoint(
            service,
            json!({
                "public_key": base64::engine::general_purpose::STANDARD
                    .encode(stranger.public_key().raw_bytes()),
                "label": "carried",
                "scopes": [HELD],
                "record": carried,
            }),
            call(&state),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert!(
            format!("{refused:#}").contains("unknown field"),
            "{service}: {refused:#}"
        );
        assert!(!grant_exists(&state, &stranger));
    }
    // Without the carried record the stored one decides, and it does not list
    // the stranger.
    authorize(&state, &stranger).await.unwrap_err();
    assert!(!grant_exists(&state, &stranger));
}
