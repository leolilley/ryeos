//! A credential profile is owned by the identity its creating key acts for:
//! every key of that identity reads, lists and deletes it, a key of another
//! identity sees nothing, and a key that acts for no identity creates none.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::registry::build_service_registry;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::{HandlerError, extract_handler_error};
use ryeos_app::state::AppState;
use ryeos_engine::trust::SignerStatus;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use serde_json::{Value, json};

const CAPS: &[&str] = &[
    "ryeos.execute.service.credential-profiles/create",
    "ryeos.execute.service.credential-profiles/get",
    "ryeos.execute.service.credential-profiles/list",
    "ryeos.execute.service.credential-profiles/delete",
];

fn forwarded(key: &str) -> HandlerContext {
    HandlerContext::new_with_authority(
        key.to_owned(),
        CAPS.iter().map(|cap| (*cap).to_owned()).collect(),
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(format!("site:{}", "c".repeat(64))),
    )
}

fn local(key: &str) -> HandlerContext {
    HandlerContext::new_with_authority(
        key.to_owned(),
        CAPS.iter().map(|cap| (*cap).to_owned()).collect(),
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

async fn call(
    state: &Arc<AppState>,
    endpoint: &str,
    ctx: HandlerContext,
    params: Value,
) -> anyhow::Result<Value> {
    let registry = build_service_registry();
    registry.get(endpoint).expect("service registered")(
        params,
        ctx,
        ryeos_app::test_support::public_proof(),
        state.clone(),
    )
    .await
}

fn listed(page: &Value) -> Vec<String> {
    page["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|profile| profile["profile_id"].as_str().unwrap().to_owned())
        .collect()
}

/// The operator key and a second key of the operator's identity, both
/// admitted operators, and an operator signer acting for another identity.
fn node_with_two_identities() -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    Arc<AppState>,
    String,
    String,
    String,
) {
    let (tmp, store_owner, mut state) = test_state::build_test_state();
    let first =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap()
            .principal_id();
    let second_key = lillux::crypto::SigningKey::from_bytes(&[72u8; 32]);
    let other_key = lillux::crypto::SigningKey::from_bytes(&[71u8; 32]);
    let other = test_state::add_operator_role_signer(&mut state, &other_key, SignerStatus::Active);
    let second =
        test_state::add_operator_role_signer(&mut state, &second_key, SignerStatus::Active);
    assert_eq!(
        test_state::add_key_to_operator_record(&mut state, &second_key),
        second
    );
    let trust = &state.engine.trust_store;
    let identity_of = |key: &str| trust.owner_for(key).unwrap().principal;
    assert_eq!(identity_of(&first), identity_of(&second));
    assert_ne!(identity_of(&first), identity_of(&other));
    (tmp, store_owner, Arc::new(state), first, second, other)
}

#[tokio::test]
async fn every_key_of_the_owning_identity_owns_a_profile_and_no_other_identity_does() {
    let (_tmp, _store_owner, state, first, second, other) = node_with_two_identities();
    let created = call(
        &state,
        "credential-profiles.create",
        forwarded(&first),
        json!({"profile_id":"shared","activation":{"kind":"ceremony"}}),
    )
    .await
    .unwrap();
    assert_eq!(created["profile_id"], "shared");
    let stored = state
        .state_store
        .credential_profile("shared")
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.owner_identity,
        state
            .engine
            .trust_store
            .owner_for(&first)
            .unwrap()
            .principal
    );

    // The second key of the same identity reads and lists it, and creating it
    // again is idempotent for that identity.
    let read = call(
        &state,
        "credential-profiles.get",
        forwarded(&second),
        json!({"profile_id":"shared"}),
    )
    .await
    .unwrap();
    assert_eq!(read["profile_id"], "shared");
    let page = call(
        &state,
        "credential-profiles.list",
        forwarded(&second),
        json!({}),
    )
    .await
    .unwrap();
    assert_eq!(listed(&page), vec!["shared".to_owned()]);
    let again = call(
        &state,
        "credential-profiles.create",
        forwarded(&second),
        json!({"profile_id":"shared","activation":{"kind":"ceremony"}}),
    )
    .await
    .unwrap();
    assert_eq!(again["idempotent"], true);

    // A key of another identity sees nothing and cannot take the profile.
    let refused = call(
        &state,
        "credential-profiles.get",
        forwarded(&other),
        json!({"profile_id":"shared"}),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            extract_handler_error(&refused),
            Some(HandlerError::NotFound)
        ),
        "{refused:#}"
    );
    let page = call(
        &state,
        "credential-profiles.list",
        forwarded(&other),
        json!({}),
    )
    .await
    .unwrap();
    assert!(listed(&page).is_empty(), "{page}");
    assert!(
        call(
            &state,
            "credential-profiles.create",
            forwarded(&other),
            json!({"profile_id":"shared","activation":{"kind":"ceremony"}}),
        )
        .await
        .is_err()
    );
    let refused = call(
        &state,
        "credential-profiles.delete",
        forwarded(&other),
        json!({"profile_id":"shared","credential_generation":1}),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            extract_handler_error(&refused),
            Some(HandlerError::NotFound)
        ),
        "{refused:#}"
    );

    // The second key deletes it under the profile's own execution key.
    let deleted = call(
        &state,
        "credential-profiles.delete",
        forwarded(&second),
        json!({"profile_id":"shared","credential_generation":1}),
    )
    .await
    .unwrap();
    assert_eq!(deleted["deleted"], true);
    assert!(
        state
            .state_store
            .credential_profile("shared")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn creating_a_profile_is_refused_typed_when_the_node_resolves_no_identity() {
    let (_tmp, _store_owner, mut state) = test_state::build_test_state();
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap()
            .principal_id();
    // A registry with no succession graph resolves no key to an identity; the
    // configured operator key is still an admitted operator.
    Arc::make_mut(&mut state.engine).trust_store = ryeos_engine::trust::TrustStore::empty();
    let state = Arc::new(state);
    let refused = call(
        &state,
        "credential-profiles.create",
        local(&operator),
        json!({"profile_id":"orphan","activation":{"kind":"ceremony"}}),
    )
    .await
    .unwrap_err();
    match extract_handler_error(&refused) {
        Some(HandlerError::Structured { code, status, .. }) => {
            assert_eq!(code, "owner_resolution_unavailable");
            assert_eq!(
                status, 503,
                "a node that cannot resolve owners is the node's cause"
            );
        }
        other => panic!("expected a typed refusal, got {other:?}: {refused:#}"),
    }
    assert!(
        state
            .state_store
            .credential_profile("orphan")
            .unwrap()
            .is_none()
    );
}
