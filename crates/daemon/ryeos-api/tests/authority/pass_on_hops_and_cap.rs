//! A role entry's `max_hops` caps how far a capability is passed on, and the
//! role's `issued_grants_cap` caps how many live grants its holder has
//! issued: past either, the issuing service refuses typed and writes nothing.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::GrantExpiry;
use ryeos_node_runtime::identity::{
    AuthorizedKeyPrincipalClass, GrantContent, GrantTerms, Issuance,
};
use serde_json::{Value, json};

const HELD: &str = "ryeos.execute.service.health/status";
const AUTHORIZE_KEY: &str = "ryeos.execute.service.identity/authorize-key";
const ROLE: &str = "fixture-capped-issuer";

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn caller(state: &AppState) -> Ed25519SigningKey {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .signing_key()
        .clone()
}

/// A role that issues `authorize-key` at scope any and passes `HELD` on with
/// `max_hops`, with `grants_cap` live grants allowed when given.
fn plant_issuer(state: &AppState, max_hops: Option<u64>, grants_cap: Option<u64>) {
    test_state::start_authority_log(state);
    let hops = max_hops.map_or(String::new(), |hops| format!("    max_hops: {hops}\n"));
    let cap = grants_cap.map_or(String::new(), |cap| {
        format!(
            "  {}: {cap}\n",
            ryeos_node_runtime::issued_grant_lifetime::ISSUED_GRANTS_CAP_LIMIT
        )
    });
    let body = format!(
        "capabilities:\n  - name: {AUTHORIZE_KEY}\n    scope: any\n    pass_on: false\n  - name: {HELD}\n    scope: any\n    pass_on: true\n{hops}limits:\n  {}: {}\n{cap}expiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
        ryeos_node_runtime::issued_grant_lifetime::ISSUED_GRANT_LIFETIME_LIMIT,
        test_state::OPERATOR_FIXTURE_ISSUED_LIFETIME_SECS,
    );
    test_state::plant_node_role(
        state,
        ROLE,
        &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    );
}

fn caller_identity(state: &AppState) -> ryeos_state::principal_id::PrincipalId {
    state
        .engine
        .trust_store
        .owner_for(&bare(&caller(state)))
        .expect("the caller's identity")
        .principal
}

/// The caller's own grant names only the role.
fn caller_holds_the_role(state: &AppState) {
    let key = caller(state);
    let identity = caller_identity(state);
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

/// A grant the caller already issued, ending at `expires_at`.
fn plant_issued(state: &AppState, seed: u8, expires_at: GrantExpiry) {
    let subject = Ed25519SigningKey::from_seed(&[seed; 32]);
    let content = GrantContent::direct_any(caller_identity(state), "earlier", &[HELD.to_owned()]);
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&subject),
        &base64::engine::general_purpose::STANDARD.encode(subject.public_key().raw_bytes()),
        &content,
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at,
            issued: Issuance::passed_on(caller_identity(state), &bare(&caller(state))),
            ..GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .expect("an earlier grant");
}

fn node_with(
    max_hops: Option<u64>,
    grants_cap: Option<u64>,
) -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
) {
    let (tmp, owner, state) = test_state::build_test_state_with_bundles();
    plant_issuer(&state, max_hops, grants_cap);
    caller_holds_the_role(&state);
    (tmp, owner, Arc::new(state))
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

async fn authorize(state: &Arc<AppState>, key: &Ed25519SigningKey) -> anyhow::Result<Value> {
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
}

fn grant_exists(state: &AppState, key: &Ed25519SigningKey) -> bool {
    state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", bare(key)))
        .exists()
}

fn code_of(error: &anyhow::Error) -> String {
    format!("{error:#}")
}

#[tokio::test]
async fn an_entry_that_allows_no_hop_refuses_the_pass_on_typed_and_writes_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node_with(Some(0), None);
    let key = Ed25519SigningKey::from_seed(&[71; 32]);
    let refused = authorize(&state, &key).await.unwrap_err();
    assert!(
        code_of(&refused).contains("pass_on_hop_cap_exceeded"),
        "{refused:#}"
    );
    assert!(!grant_exists(&state, &key));
}

#[tokio::test]
async fn an_entry_that_allows_one_hop_passes_on_once() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node_with(Some(1), None);
    let key = Ed25519SigningKey::from_seed(&[71; 32]);
    authorize(&state, &key).await.unwrap();
    assert!(grant_exists(&state, &key));
}

#[tokio::test]
async fn a_role_with_no_grants_cap_bounds_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node_with(None, None);
    for seed in [71, 72, 73] {
        authorize(&state, &Ed25519SigningKey::from_seed(&[seed; 32]))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn past_the_grants_cap_a_new_grant_is_refused_and_an_ended_one_does_not_count() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node_with(None, Some(1));
    // A grant that already ended does not use the room.
    plant_issued(&state, 80, GrantExpiry::At(1_000));
    let first = Ed25519SigningKey::from_seed(&[71; 32]);
    authorize(&state, &first).await.unwrap();

    let second = Ed25519SigningKey::from_seed(&[72; 32]);
    let refused = authorize(&state, &second).await.unwrap_err();
    assert!(
        code_of(&refused).contains("issued_grants_cap_exceeded"),
        "{refused:#}"
    );
    assert!(!grant_exists(&state, &second));
}
