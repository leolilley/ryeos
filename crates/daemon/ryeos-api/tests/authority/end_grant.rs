//! `identity.end-grant`: an end that gives less notice than a role the grant
//! names requires is refused typed, the same end is admitted under a role
//! that allows short notice, and moving an end later or withdrawing it is
//! never refused for notice.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use serde_json::{Value, json};

const END_CAP: &str = "ryeos.execute.service.identity/end-grant";
const DAY: u64 = 86_400;

fn holder() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[91; 32])
}

fn bare(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

/// A node-space role signed by the node key: `notice` days of notice, short
/// notice allowed or not.
fn plant_role(state: &AppState, name: &str, notice: u64, allow_short: bool) {
    let directory = state.config.app_root.join(".ryeos/node/roles");
    std::fs::create_dir_all(&directory).unwrap();
    let body = format!(
        "capabilities: []\nexpiry_required: false\nnotice_before_end_days: {notice}\ndata_period_days: 0\nallow_short_notice_end: {allow_short}\nleaver_role: none\n"
    );
    std::fs::write(
        directory.join(format!("{name}.yaml")),
        lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
    )
    .unwrap();
}

fn grant_under(state: &AppState, role: &str) {
    let subject = holder();
    let mut content = ryeos_node_runtime::identity::GrantContent::for_tests("member", &[]);
    content.roles = vec![role.to_owned()];
    ryeos_node_runtime::identity::create_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &bare(&subject),
        &base64::engine::general_purpose::STANDARD.encode(subject.public_key().raw_bytes()),
        &content,
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::passed_on(
                ryeos_node_runtime::grant_body::test_identity(),
                &"9".repeat(64),
            ),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        state.identity.signing_key(),
    )
    .unwrap();
}

fn caller() -> HandlerContext {
    HandlerContext::new_with_authority(
        format!("fp:{}", "7".repeat(64)),
        vec![END_CAP.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

async fn end(state: &Arc<AppState>, ends_at: &str) -> anyhow::Result<Value> {
    test_state::call_endpoint(
        "identity.end-grant",
        json!({"fingerprint": bare(&holder()), "ends_at": ends_at}),
        caller(),
        state.clone(),
    )
    .await
}

fn code_of(error: &anyhow::Error) -> String {
    match error.downcast_ref::<ryeos_app::handler_error::HandlerError>() {
        Some(ryeos_app::handler_error::HandlerError::Structured { code, .. }) => code.clone(),
        other => panic!("expected a structured refusal, got {other:?} ({error:#})"),
    }
}

fn in_days(days: u64) -> String {
    lillux::time::iso8601_from_unix_secs(lillux::time::unix_secs_now() + days * DAY)
}

#[tokio::test]
async fn an_end_with_less_notice_than_the_role_requires_is_refused_and_writes_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    plant_role(&state, "strict", 14, false);
    grant_under(&state, "strict");
    let state = Arc::new(state);

    let error = end(&state, &in_days(3)).await.unwrap_err();
    assert_eq!(code_of(&error), "grant_end_notice_too_short");
    assert!(format!("{error:#}").contains("strict"), "{error:#}");
    let stored = ryeos_node_runtime::identity::load_verified_authorized_key(
        &bare(&holder()),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        stored.ends_at, None,
        "a refused end leaves the grant as it was"
    );

    let answer = end(&state, &in_days(20)).await.unwrap();
    assert_eq!(answer["previous_ends_at"], "none");
}

#[tokio::test]
async fn the_same_end_is_admitted_under_a_role_that_allows_short_notice() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    plant_role(&state, "lenient", 14, true);
    grant_under(&state, "lenient");
    let state = Arc::new(state);
    let ends = in_days(3);
    let answer = end(&state, &ends).await.unwrap();
    assert_eq!(answer["ends_at"], json!(ends));
}

#[tokio::test]
async fn moving_an_end_later_or_withdrawing_it_is_not_refused_for_notice() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    plant_role(&state, "strict", 14, false);
    grant_under(&state, "strict");
    let state = Arc::new(state);
    end(&state, &in_days(20)).await.unwrap();
    // Later is admitted even though it is inside no new notice window.
    end(&state, &in_days(40)).await.unwrap();
    // Earlier than the recorded end, with too little notice, is refused.
    let error = end(&state, &in_days(5)).await.unwrap_err();
    assert_eq!(code_of(&error), "grant_end_notice_too_short");
    let answer = end(&state, "none").await.unwrap();
    assert_eq!(answer["ends_at"], "none");
}

#[tokio::test]
async fn a_caller_without_the_capability_is_refused_and_a_malformed_end_is_a_bad_request() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles();
    plant_role(&state, "strict", 0, false);
    grant_under(&state, "strict");
    let state = Arc::new(state);
    let bare_caller = HandlerContext::new_with_authority(
        format!("fp:{}", "7".repeat(64)),
        vec![],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    );
    let error = test_state::call_endpoint(
        "identity.end-grant",
        json!({"fingerprint": bare(&holder()), "ends_at": in_days(30)}),
        bare_caller,
        state.clone(),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("missing_required_capability")
            || format!("{error:#}").contains(END_CAP),
        "{error:#}"
    );
    let error = end(&state, "next tuesday").await.unwrap_err();
    assert!(format!("{error:#}").contains("ends_at"), "{error:#}");
}
