//! Renewing, revoking and issuing a grant are judged by what the caller holds
//! and by nothing that names the caller. The caller here is one key whose own
//! grant is rewritten per case: the same key passes with the capability and is
//! refused without it.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use lillux::crypto::Ed25519SigningKey;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{
    AuthorizedBy, AuthorizedKeyPrincipalClass, GrantContent, GrantExpiry, GrantTerms, Issuance,
};
use serde_json::{Value, json};

const HELD: &str = "ryeos.execute.service.health/status";
const RENEW: &str = "ryeos.key.renew";
const REVOKE: &str = "ryeos.key.revoke";

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn caller(state: &AppState) -> Ed25519SigningKey {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .signing_key()
        .clone()
}

/// A granter that is not the caller and names no key of this node: a grant it
/// signed for stands on its own (it was admitted), so nothing about the
/// granter is judged beyond its name.
fn someone_else(_state: &AppState) -> String {
    format!("fp:{}", "a".repeat(64))
}

fn caller_principal(state: &AppState) -> String {
    format!("fp:{}", bare(&caller(state)))
}

/// Rewrite the caller's own grant to hold exactly `capabilities` at scope any.
fn hold(state: &AppState, capabilities: &[&str]) {
    use base64::Engine as _;
    let key = caller(state);
    let identity = state
        .engine
        .trust_store
        .owner_for(&bare(&key))
        .expect("the caller's identity")
        .principal;
    let names: Vec<String> = capabilities.iter().map(|name| (*name).to_owned()).collect();
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&key),
        &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
        &{
            test_state::plant_issuer_fixture_role(state);
            let mut content = GrantContent::direct_any(identity.clone(), "caller", &names);
            content.roles = vec![test_state::ISSUER_FIXTURE_ROLE.to_owned()];
            content
        },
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

fn call(state: &AppState, service: &str, request: &[u8], scopes: &[&str]) -> HandlerContext {
    test_state::gated(
        state,
        test_state::signed_request_context(
            caller_principal(state),
            scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            AuthorizedKeyPrincipalClass::LocalClient,
            request,
        ),
        &format!("ryeos.execute.service.identity/{service}"),
    )
}

fn node() -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
) {
    let (tmp, owner, state) = test_state::build_test_state_with_bundles();
    test_state::operator_issues_under_role(&state);
    test_state::start_authority_log(&state);
    (tmp, owner, Arc::new(state))
}

/// A grant of another key, granted by `granted_by`.
fn plant(state: &AppState, seed: u8, granted_by: &str) -> String {
    use base64::Engine as _;
    let key = Ed25519SigningKey::from_seed(&[seed; 32]);
    let fingerprint = bare(&key);
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
        &GrantContent::for_tests("grantee", &[HELD.to_owned()]),
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            expires_at: GrantExpiry::At(4_000_000_000),
            authorized_by: AuthorizedBy::principal_request(granted_by, None),
            issued: if granted_by == someone_else(state) {
                Issuance::admission(ryeos_node_runtime::grant_body::test_identity(), "fixture")
            } else {
                Issuance::for_tests(granted_by)
            },
        },
        state.identity.signing_key(),
    )
    .unwrap();
    fingerprint
}

fn grant_exists(state: &AppState, fingerprint: &str) -> bool {
    state
        .config
        .authorized_keys_dir
        .join(format!("{fingerprint}.toml"))
        .exists()
}

async fn revoke(
    state: &Arc<AppState>,
    fingerprint: &str,
    context: HandlerContext,
) -> anyhow::Result<Value> {
    test_state::call_endpoint(
        "identity.revoke-key",
        json!({"fingerprint": fingerprint, "reason": "key compromised"}),
        context,
        state.clone(),
    )
    .await
}

async fn renew(
    state: &Arc<AppState>,
    fingerprint: &str,
    context: HandlerContext,
) -> anyhow::Result<Value> {
    test_state::call_endpoint(
        "identity.renew-key",
        json!({"fingerprint": fingerprint}),
        context,
        state.clone(),
    )
    .await
}

#[tokio::test]
async fn a_holder_of_the_revoke_capability_revokes_a_grant_it_did_not_issue_and_a_non_holder_cannot()
 {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let stranger = plant(&state, 90, &someone_else(&state));

    hold(&state, &[HELD]);
    let refused = revoke(&state, &stranger, call(&state, "revoke-key", b"no", &["*"]))
        .await
        .unwrap_err();
    assert!(format!("{refused:#}").contains(REVOKE), "{refused:#}");
    assert!(grant_exists(&state, &stranger));

    hold(&state, &[REVOKE]);
    revoke(
        &state,
        &stranger,
        call(&state, "revoke-key", b"yes", &["*"]),
    )
    .await
    .unwrap();
    assert!(!grant_exists(&state, &stranger));
}

#[tokio::test]
async fn a_granter_revokes_its_own_grant_without_the_capability() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let mine = plant(&state, 91, &caller_principal(&state));
    hold(&state, &[HELD]);
    revoke(&state, &mine, call(&state, "revoke-key", b"own", &["*"]))
        .await
        .unwrap();
    assert!(!grant_exists(&state, &mine));
}

#[tokio::test]
async fn renewing_needs_the_capability_or_being_the_granter_and_covering_what_the_grant_carries() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let stranger = plant(&state, 92, &someone_else(&state));

    // Not the granter, no capability: refused naming it.
    hold(&state, &[HELD]);
    let refused = renew(&state, &stranger, call(&state, "renew-key", b"a", &["*"]))
        .await
        .unwrap_err();
    assert!(format!("{refused:#}").contains(RENEW), "{refused:#}");

    // The capability, but the caller's request does not cover what the grant
    // carries: renewing extends authority, so refused.
    hold(&state, &[RENEW]);
    let uncovered = renew(&state, &stranger, call(&state, "renew-key", b"b", &[RENEW]))
        .await
        .unwrap_err();
    assert!(
        format!("{uncovered:#}").contains("no longer holds"),
        "{uncovered:#}"
    );

    // The capability and the coverage: renewed.
    // What the grant carries is passed on again only by a caller that holds it.
    hold(&state, &[RENEW, HELD]);
    renew(&state, &stranger, call(&state, "renew-key", b"c", &["*"]))
        .await
        .unwrap();

    // The granter, with the coverage and no capability: renewed.
    let mine = plant(&state, 93, &caller_principal(&state));
    hold(&state, &[HELD]);
    renew(&state, &mine, call(&state, "renew-key", b"d", &["*"]))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_caller_issues_only_what_it_holds_whoever_it_is() {
    ryeos_engine::skip_without_live_bundles!();
    use base64::Engine as _;
    let (_tmp, _owner, state) = node();
    hold(&state, &[HELD]);
    let key = Ed25519SigningKey::from_seed(&[94; 32]);
    let request = |scope: &str| {
        json!({
            "public_key": base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
            "scopes": scope,
        })
    };
    let refused = test_state::call_endpoint(
        "identity.authorize-client",
        request("ryeos.execute.tool.project/check"),
        call(&state, "authorize-client", b"x", &["*"]),
        state.clone(),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{refused:#}").contains("issuer_not_holding")
            || format!("{refused:#}").contains("does not hold"),
        "{refused:#}"
    );
    assert!(!grant_exists(&state, &bare(&key)));
    test_state::call_endpoint(
        "identity.authorize-client",
        request(HELD),
        call(&state, "authorize-client", b"y", &["*"]),
        state.clone(),
    )
    .await
    .unwrap();
    assert!(grant_exists(&state, &bare(&key)));
}
