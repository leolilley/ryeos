//! The last-holder check on live acts: revoking or ending the only grant
//! able to issue grants (here a key other than the operator, whose grant
//! is revoked only offline) is refused typed and changes nothing; with a second
//! holder the same act is admitted; a node whose `authority_change` policy
//! does not load refuses such an act with its own code; a policy body that
//! omits `node_may_be_sealed` is refused at load; and `seal` admits the act
//! only where the policy allows it and the act empties a power, recording
//! what it sealed.

use ryeos_api::test_support as test_state;

use std::collections::BTreeMap;
use std::sync::Arc;

use lillux::crypto::Ed25519SigningKey;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use serde_json::{Value, json};

const REVOKE_CAP: &str = "ryeos.execute.service.identity/revoke-key";
const END_CAP: &str = "ryeos.execute.service.identity/end-grant";
const ISSUE_CAP: &str = "ryeos.execute.service.identity/authorize-key";
/// Revoking a grant another principal issued needs this at scope any.
const KEY_REVOKE: &str = "ryeos.key.revoke";

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

/// The key whose grant is the node's only one able to issue grants.
fn issuer_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[60; 32])
}

fn issuer() -> String {
    bare(&issuer_key())
}

/// The key that revokes and ends grants and holds no power of its own.
fn caller_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[61; 32])
}

fn authority_change(sealable: bool) -> Value {
    json!({
        "schema": 1,
        "run_on_grant_narrowing": "next_step",
        "node_may_be_sealed": sealable,
        "one_key_change_delay_secs": 0,
    })
}

fn install_policy(state: &AppState, policies: &[(&str, Value)]) {
    let policies: BTreeMap<String, Value> = policies
        .iter()
        .map(|(name, body)| ((*name).to_owned(), body.clone()))
        .collect();
    ryeos_node_runtime::node_policy::generation::test_support::install_signed_generation(
        &state.config.app_root,
        &state.identity,
        &policies,
        None,
    );
}

/// A node whose only grant able to issue grants (and change roles) is the
/// issuer's, and a caller that may revoke and end grants.
fn node() -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
) {
    let (tmp, owner, mut state) = test_state::build_test_state_with_bundles();
    test_state::start_authority_log(&state);
    test_state::add_key_to_operator_record(&mut state, &issuer_key());
    test_state::grant_key(
        &state,
        &issuer_key(),
        &[ISSUE_CAP, "ryeos.offline.node.role-change"],
    );
    test_state::add_key_to_operator_record(&mut state, &caller_key());
    test_state::grant_key(&state, &caller_key(), &[REVOKE_CAP, END_CAP, KEY_REVOKE]);
    install_policy(&state, &[("authority_change", authority_change(false))]);
    (tmp, owner, Arc::new(state))
}

fn caller(state: &AppState, cap: &str, request: &[u8]) -> HandlerContext {
    test_state::gated(
        state,
        test_state::signed_request_context(
            format!("fp:{}", bare(&caller_key())),
            vec![
                REVOKE_CAP.to_owned(),
                END_CAP.to_owned(),
                KEY_REVOKE.to_owned(),
            ],
            AuthorizedKeyPrincipalClass::LocalClient,
            request,
        ),
        cap,
    )
}

async fn revoke(state: &Arc<AppState>, fingerprint: &str) -> anyhow::Result<Value> {
    revoke_with(
        state,
        json!({"fingerprint": fingerprint, "reason": "key compromised"}),
    )
    .await
}

async fn revoke_with(state: &Arc<AppState>, params: Value) -> anyhow::Result<Value> {
    test_state::call_endpoint(
        "identity.revoke-key",
        params,
        caller(state, REVOKE_CAP, b"revoke the issuer"),
        state.clone(),
    )
    .await
}

async fn end(state: &Arc<AppState>, fingerprint: &str) -> anyhow::Result<Value> {
    end_sealing(state, fingerprint, false).await
}

async fn end_sealing(
    state: &Arc<AppState>,
    fingerprint: &str,
    seal: bool,
) -> anyhow::Result<Value> {
    let ends_at = lillux::time::iso8601_from_unix_secs(lillux::time::unix_secs_now() + 86_400);
    test_state::call_endpoint(
        "identity.end-grant",
        json!({"fingerprint": fingerprint, "ends_at": ends_at, "seal": seal}),
        caller(state, END_CAP, b"end the issuer"),
        state.clone(),
    )
    .await
}

fn refusal(error: &anyhow::Error) -> (String, u16) {
    match error.downcast_ref::<ryeos_app::handler_error::HandlerError>() {
        Some(ryeos_app::handler_error::HandlerError::Structured { code, status, .. }) => {
            (code.clone(), *status)
        }
        other => panic!("expected a structured refusal, got {other:?} ({error:#})"),
    }
}

fn grant_bytes(state: &AppState, fingerprint: &str) -> Vec<u8> {
    std::fs::read(
        state
            .config
            .authorized_keys_dir
            .join(format!("{fingerprint}.toml")),
    )
    .unwrap()
}

fn log_len(state: &AppState) -> usize {
    test_state::authority_log_kinds(state).len()
}

/// The acts of the log's entries, oldest first.
fn logged_acts(state: &AppState) -> Vec<Value> {
    test_state::authority_log_acts(state)
}

#[tokio::test]
async fn last_holder_revoking_the_only_issuing_grant_is_refused_and_changes_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let issuer = issuer();
    let before = grant_bytes(&state, &issuer);
    let entries = log_len(&state);

    let error = revoke(&state, &issuer).await.unwrap_err();
    assert_eq!(
        refusal(&error),
        ("authority_last_holder".to_owned(), 409),
        "{error:#}"
    );
    // The fixture registers no bundles on disk, so its services declare no
    // capability to the check and the stopped-node scope it also holds
    // (role change) is the power the refusal names.
    assert!(format!("{error:#}").contains("change_roles"), "{error:#}");
    assert_eq!(
        grant_bytes(&state, &issuer),
        before,
        "the grant is unchanged"
    );
    assert_eq!(log_len(&state), entries, "nothing is logged");
}

#[tokio::test]
async fn last_holder_ending_the_only_issuing_grant_is_refused_when_recorded() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let issuer = issuer();
    let before = grant_bytes(&state, &issuer);

    let error = end(&state, &issuer).await.unwrap_err();
    assert_eq!(
        refusal(&error),
        ("authority_last_holder".to_owned(), 409),
        "an end is judged when it is recorded, not when it falls: {error:#}"
    );
    assert_eq!(
        grant_bytes(&state, &issuer),
        before,
        "the grant is unchanged"
    );
}

#[tokio::test]
async fn last_holder_with_a_second_issuing_grant_the_revoke_is_admitted() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let second = Ed25519SigningKey::from_seed(&[62; 32]);
    test_state::admit_key(
        &state,
        &second,
        &[ISSUE_CAP, "ryeos.offline.node.role-change"],
    );
    let issuer = issuer();

    revoke(&state, &issuer).await.unwrap();
    assert!(
        !state
            .config
            .authorized_keys_dir
            .join(format!("{issuer}.toml"))
            .exists()
    );
}

#[tokio::test]
async fn last_holder_a_node_whose_policy_does_not_load_refuses_with_its_own_code() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    install_policy(&state, &[("trace", json!({"schema": 1}))]);
    let issuer = issuer();
    let before = grant_bytes(&state, &issuer);

    let error = revoke(&state, &issuer).await.unwrap_err();
    assert_eq!(
        refusal(&error),
        ("authority_change_policy_unavailable".to_owned(), 503),
        "{error:#}"
    );
    assert_eq!(grant_bytes(&state, &issuer), before);
}

#[test]
fn last_holder_a_policy_without_node_may_be_sealed_refuses_to_load() {
    let mut body = authority_change(false);
    body.as_object_mut().unwrap().remove("node_may_be_sealed");
    let error = ryeos_node_runtime::node_policy::sections::authority_change::AuthorityChangePolicy::from_value(&body)
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("authority_change_field_missing: node_may_be_sealed"),
        "{error:#}"
    );
}

#[tokio::test]
async fn last_holder_a_sealing_revoke_where_the_policy_allows_it_is_admitted_and_recorded() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    install_policy(&state, &[("authority_change", authority_change(true))]);
    let issuer = issuer();

    // Without the flag the same act is refused, sealable or not.
    let error = revoke(&state, &issuer).await.unwrap_err();
    assert_eq!(refusal(&error).0, "authority_last_holder", "{error:#}");

    revoke_with(
        &state,
        json!({"fingerprint": issuer, "reason": "seal the node", "seal": true}),
    )
    .await
    .unwrap();
    let acts = logged_acts(&state);
    let sealing = acts
        .iter()
        .rev()
        .find(|act| act["key"] == format!("fp:{issuer}"))
        .expect("the revoke is logged");
    assert_eq!(sealing["seal"], json!(true), "{sealing}");
    assert_eq!(sealing["sealed"], json!(["change_roles"]), "{sealing}");
}

#[tokio::test]
async fn last_holder_a_sealing_end_where_the_policy_forbids_it_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    let issuer = issuer();
    let before = grant_bytes(&state, &issuer);

    let error = end_sealing(&state, &issuer, true).await.unwrap_err();
    assert_eq!(
        refusal(&error),
        ("authority_seal_not_allowed".to_owned(), 403),
        "{error:#}"
    );
    assert_eq!(grant_bytes(&state, &issuer), before);
}

#[tokio::test]
async fn last_holder_a_seal_on_a_revoke_that_empties_nothing_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node();
    install_policy(&state, &[("authority_change", authority_change(true))]);
    let second = Ed25519SigningKey::from_seed(&[62; 32]);
    test_state::admit_key(
        &state,
        &second,
        &[ISSUE_CAP, "ryeos.offline.node.role-change"],
    );
    let issuer = issuer();
    let entries = log_len(&state);

    let error = revoke_with(
        &state,
        json!({"fingerprint": issuer, "reason": "nothing to seal", "seal": true}),
    )
    .await
    .unwrap_err();
    assert_eq!(
        refusal(&error),
        ("authority_seal_not_needed".to_owned(), 409),
        "{error:#}"
    );
    assert_eq!(log_len(&state), entries, "nothing is logged");
}
