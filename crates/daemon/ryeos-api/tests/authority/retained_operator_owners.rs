//! Retained items pinned by a key that is not the operator are listed before
//! they are refused. A key the operator's principal record adds carries ownership,
//! not authority, so an item it pinned fails the operator judgement when it is
//! re-validated; the enumeration names it, with both cures, ahead of that
//! refusal. An item pinned by an Active Operator-role signer is the operator's
//! and is never listed.

use ryeos_api::test_support as test_state;

use base64::Engine as _;
use ryeos_app::retained_operator_owners::{
    RetainedOperatorOwnerKind, cure_for, retained_operator_owners,
};
use ryeos_app::state::AppState;
use ryeos_app::state_store::{
    DedicatedCandidateDisposition, NewCredentialProfile, NewDedicatedSession,
};
use ryeos_engine::trust::SignerStatus;
use ryeos_node_runtime::identity::WildcardPolicy;
use ryeos_state::objects::{ExternalContentBinding, ExternalContentConsumerAuthority};
use serde_json::json;

/// A node-signed local-client grant for `key`, so only the operator judgement
/// can refuse its retained items. Returns the key's `fp:` principal.
fn grant_for(state: &AppState, key: &lillux::crypto::Ed25519SigningKey) -> String {
    grant_holding(state, key, BIND)
}

const BIND: &str = "ryeos.execute.service.external-content/bind-installed";

/// The same grant for `key` holding only `capability`.
fn grant_holding(
    state: &AppState,
    key: &lillux::crypto::Ed25519SigningKey,
    capability: &str,
) -> String {
    grant_holding_at(
        state,
        key,
        capability,
        ryeos_node_runtime::grant_body::GrantScope::Any,
    )
}

/// The same grant, reaching `scope`.
fn grant_holding_at(
    state: &AppState,
    key: &lillux::crypto::Ed25519SigningKey,
    capability: &str,
    scope: ryeos_node_runtime::grant_body::GrantScope,
) -> String {
    let mut content = ryeos_node_runtime::identity::GrantContent::for_tests(
        "retained owner test key",
        &[capability.to_owned()],
    );
    for entry in &mut content.capabilities {
        entry.scope = scope.clone();
    }
    let verifying = key.public_key();
    let fingerprint = lillux::signature::compute_fingerprint(&verifying);
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint,
        &base64::engine::general_purpose::STANDARD.encode(verifying.raw_bytes()),
        &content,
        "2026-09-07T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        state.identity.signing_key(),
        WildcardPolicy::Reject,
    )
    .unwrap();
    format!("fp:{fingerprint}")
}

/// A node with one Active Operator-role signer and one key the operator's
/// principal record merely adds, both granted. Returns `(state, signer,
/// added)`.
fn node_with_signer_and_added_key() -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    AppState,
    String,
    String,
) {
    let (tmp, store_owner, mut state) = test_state::build_test_state();
    let signer_key = lillux::crypto::Ed25519SigningKey::from_seed(&[61u8; 32]);
    let added_key = lillux::crypto::Ed25519SigningKey::from_seed(&[62u8; 32]);
    let signer =
        test_state::add_operator_role_signer(&mut state, &signer_key, SignerStatus::Active);
    let added = test_state::add_key_to_operator_record(&mut state, &added_key);
    assert_eq!(grant_for(&state, &signer_key), signer);
    assert_eq!(grant_for(&state, &added_key), added);
    (tmp, store_owner, state, signer, added)
}

fn plant_session(state: &AppState, thread: &str, owner: &str) {
    let profile = format!("profile-{thread}");
    let lock = format!("lock-{thread}");
    state
        .state_store
        .create_credential_profile(NewCredentialProfile {
            activation: ryeos_app::runtime_db::CredentialActivation::Ceremony,
            profile_id: &profile,
            owner_principal: owner,
            owner_identity: &state.engine.trust_store.owner_for(owner).unwrap().principal,
            home_id: &format!("home-{thread}"),
        })
        .unwrap();
    state
        .state_store
        .acquire_credential_profile(&profile, owner, &lock)
        .unwrap();
    state
        .state_store
        .admit_dedicated_session(NewDedicatedSession {
            placement_thread_id: thread,
            chain_root_id: thread,
            owner_principal: owner,
            admitted_capsule_hash: &"a".repeat(64),
            workspace_id: &format!("W-{thread}"),
            candidate_required: false,
            candidate_disposition: DedicatedCandidateDisposition::OwnerDecision,
            credential_profile_id: &profile,
            credential_generation: 1,
            credential_lock_owner: &lock,
        })
        .unwrap();
}

/// Publish an active binding authorized by `owner` (an `fp:` principal) under
/// `BIND` for a consumer named by `consumer_ref`. Returns the binding.
fn plant_binding(state: &AppState, owner: &str, consumer_ref: &str) -> ExternalContentBinding {
    plant_binding_over(state, owner, consumer_ref, Vec::new())
}

/// The same binding, made over records held by `bound_owners`.
fn plant_binding_over(
    state: &AppState,
    owner: &str,
    consumer_ref: &str,
    bound_owners: Vec<Option<String>>,
) -> ExternalContentBinding {
    let bare = owner.strip_prefix("fp:").unwrap();
    let authority = state.state_store.pinned_state_authority().unwrap();
    let guard = authority.acquire_exclusive_guard(true).unwrap();
    let cas = authority.cas_store().unwrap();
    let blob = cas.store_blob(b"exact input").unwrap();
    let manifest = cas
        .store_object(&json!({
            "kind": ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            "schema": ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
            "entries": [{"path":"content", "kind":"file", "mode":420, "blob_hash":blob, "size":11}],
            "entry_count": 1, "total_bytes": 11,
        }))
        .unwrap();
    let binding = ExternalContentBinding::active_for(
        manifest,
        ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
        ExternalContentConsumerAuthority::installed_bundle(consumer_ref.to_owned(), "a".repeat(64))
            .unwrap(),
        state.identity.fingerprint().to_owned(),
        bare.to_owned(),
        BIND.to_owned(),
        bound_owners,
    )
    .unwrap();
    let binding_hash = cas.store_object(&binding.to_value().unwrap()).unwrap();
    let signer = ryeos_app::state_store::NodeIdentitySigner::from_identity(&state.identity);
    state
        .state_store
        .with_state_db(|db| {
            db.ensure_current_external_content_binding_epoch(&guard)?;
            db.advance_generic_head_ref(
                ryeos_state::objects::EXTERNAL_CONTENT_BINDING_HEAD_NAMESPACE,
                &binding.binding_subject_id,
                &binding_hash,
                None,
                &signer,
                &guard,
            )
        })
        .unwrap();
    binding
}

fn assert_refused_operator_key_required(error: anyhow::Error) {
    assert!(
        format!("{error:#}").contains("operator_key_required"),
        "{error:#}"
    );
}

#[test]
fn a_session_pinned_by_a_key_the_record_adds_is_listed_with_both_cures_then_refused() {
    let (_tmp, _owner, state, signer, added) = node_with_signer_and_added_key();
    plant_session(&state, "T-added", &added);
    plant_session(&state, "T-signer", &signer);

    let owners = retained_operator_owners(&state).unwrap();
    assert_eq!(owners.len(), 1, "{owners:?}");
    let listed = &owners[0];
    assert_eq!(listed.kind, RetainedOperatorOwnerKind::DedicatedSession);
    assert_eq!(listed.item_id, "T-added");
    assert_eq!(listed.pinning_key, added);
    assert_eq!(listed.cure, cure_for(&added));
    let preferred = listed
        .cure
        .find("re-pin or re-issue this item under the operator key")
        .expect("names the preferred cure");
    let fallback = listed
        .cure
        .find(&format!("ryeos trust pin --role operator {added}"))
        .expect("names the trust pin cure");
    assert!(preferred < fallback, "the preferred cure comes first");
    assert!(listed.cure.contains("full operator authority"));

    // The start record accepts the observation.
    ryeos_app::admission_events::append_retained_operator_owners_observed(
        &state.state_store,
        &owners,
    )
    .unwrap();

    // Listing exempts nothing: the item is refused where it is re-validated,
    // and the Active Operator signer's session is not.
    let site = state.threads.site_id().to_owned();
    assert_refused_operator_key_required(
        ryeos_app::operator_authority::retained_admitted_operator_authority(&state, &added, &site)
            .expect_err("a key the record adds is not the operator"),
    );
    // The refusal at the dedicated-session re-validation names the root
    // thread, and the typed code is unchanged.
    let refused = ryeos_app::operator_authority::retained_admitted_operator_authority_digest(
        &state, &added, &site, "T-added",
    )
    .expect_err("a key the record adds is not the operator");
    let message = format!("{refused:#}");
    assert!(message.contains("T-added"), "{message}");
    assert_refused_operator_key_required(refused);
    ryeos_app::operator_authority::retained_admitted_operator_authority(&state, &signer, &site)
        .expect("an Active Operator signer is the operator");
}

/// A binding stays in force only while its authorizing key is active, still
/// acts for an identity, and that identity still holds the capability the
/// binding was written under. Withdrawing the capability refuses the next use,
/// and the refusal names the capability.
#[test]
fn a_binding_stops_working_when_its_authorizer_loses_the_capability() {
    let (_tmp, _owner, state, signer, _added) = node_with_signer_and_added_key();
    let binding = plant_binding(&state, &signer, "tool:test/signer");
    ryeos_app::operator_external_content::require_current_binding_authorizer(&state, &binding)
        .expect("the key holds the capability the binding was written under");

    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[61u8; 32]);
    grant_holding(
        &state,
        &key,
        "ryeos.execute.service.external-content/bindings",
    );
    let refused =
        ryeos_app::operator_external_content::require_current_binding_authorizer(&state, &binding)
            .expect_err("the capability was withdrawn");
    let message = format!("{refused:#}");
    assert!(message.contains(&binding.binding_id), "{message}");
    assert!(message.contains(BIND), "{message}");
}

/// A bind that reached another identity's records at scope any is judged at
/// that identity at every later use: narrowing the grant to scope own refuses
/// the next use, though the key still holds the capability for its own records.
#[test]
fn a_binding_over_another_identitys_records_stops_when_the_grant_is_narrowed() {
    let (_tmp, _owner, state, signer, _added) = node_with_signer_and_added_key();
    let other = "pid:v1:someone-else/identity".to_owned();
    let binding = plant_binding_over(&state, &signer, "tool:test/signer", vec![Some(other)]);
    ryeos_app::operator_external_content::require_current_binding_authorizer(&state, &binding)
        .expect("scope any reaches another identity's records");

    let key = lillux::crypto::Ed25519SigningKey::from_seed(&[61u8; 32]);
    grant_holding_at(
        &state,
        &key,
        BIND,
        ryeos_node_runtime::grant_body::GrantScope::Own,
    );
    let refused =
        ryeos_app::operator_external_content::require_current_binding_authorizer(&state, &binding)
            .expect_err("scope own no longer reaches the other identity's records");
    assert!(
        format!("{refused:#}").contains(&binding.binding_id),
        "{refused:#}"
    );
}

#[test]
fn an_item_pinned_by_an_active_operator_signer_is_not_listed() {
    let (_tmp, _owner, state, signer, _added) = node_with_signer_and_added_key();
    plant_session(&state, "T-signer", &signer);
    assert_eq!(retained_operator_owners(&state).unwrap(), Vec::new());
}
