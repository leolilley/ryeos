//! A grant an admission token's claim writes is passed on by the key that
//! minted the token: at use it holds only what that key still holds, and a
//! token the node minted itself stands on its own.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::handler_error::HandlerError;
use ryeos_api::handlers::{admission_claim, admission_token};
use ryeos_app::launch_authority::{GrantReader, LaunchInputs, LaunchRefusal, judge_launch};
use ryeos_node_runtime::condition::KeyCustody;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_runtime::grant_check::Owner;

/// A capability the token gives directly.
const DIRECT: &str = "ryeos.fetch.item.read";
/// A capability only the token's role (`full`, `*`) gives.
const BY_ROLE: &str = "ryeos.execute.service.vault/list";

struct Admitted {
    state: Arc<ryeos_app::state::AppState>,
    /// The admitted key, bare hex.
    fingerprint: String,
    _owner: ryeos_app::test_support::TestStateStore,
    _tmp: tempfile::TempDir,
}

fn operator_context(
    state: &ryeos_app::state::AppState,
) -> ryeos_app::handler_context::HandlerContext {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    ryeos_app::handler_context::HandlerContext::new_with_authority(
        operator.principal_id(),
        vec![],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
}

pub(super) fn operator_fingerprint(state: &ryeos_app::state::AppState) -> String {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .fingerprint()
        .to_owned()
}

/// The operator mints a local-client token for role `full` with [`DIRECT`],
/// and a fresh key claims it stating file custody.
async fn mint_and_claim() -> Admitted {
    let (tmp, owner, state) = test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    test_state::operator_passes_on(&state);
    let context = operator_context(&state);
    let state = Arc::new(state);
    let minted = admission_token::handle(
        ryeos_core_tools::actions::authorize::MintAdmissionTokenRequest {
            scopes: DIRECT.to_owned(),
            label: None,
            ttl_secs: 60,
            class: AuthorizedKeyPrincipalClass::LocalClient,
            role: "full".to_owned(),
            origin_site_id: None,
            grant_lifetime_secs: None,
        },
        context,
        state.clone(),
    )
    .await
    .expect("the operator mints the token");
    let token = admission_claim::MintedToken {
        token: minted["token"].as_str().unwrap().to_owned(),
        class: AuthorizedKeyPrincipalClass::LocalClient,
        scopes: vec![DIRECT.to_owned()],
        label: Some("member".to_owned()),
    };
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let public_key = format!(
        "ed25519:{}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            claimant.public_key().raw_bytes()
        )
    );
    let request = admission_claim::signed_local_claim(
        &state.identity.principal_id(),
        &token,
        &public_key,
        |bytes| {
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                claimant.sign(bytes).as_bytes(),
            )
        },
        lillux::time::unix_secs_now(),
        "nonce-minter",
        Some(KeyCustody::File),
    )
    .unwrap();
    let response = admission_claim::handle(request, state.clone())
        .await
        .expect("the key claims the token");
    Admitted {
        fingerprint: response["fingerprint"].as_str().unwrap().to_owned(),
        state,
        _owner: owner,
        _tmp: tmp,
    }
}

/// Judge one capability of the admitted key's live grant, as a request
/// stating its custody reaches it.
fn judge(admitted: &Admitted, capability: &str) -> Result<(), LaunchRefusal> {
    let state = &admitted.state;
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &admitted.fingerprint,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .expect("the admitted key's grant");
    let holder = grant.content.identity.clone();
    let facts = ryeos_node_runtime::condition::RequestFacts {
        custody: ryeos_node_runtime::condition::key_custody(
            &state.config.app_root,
            state.identity.fingerprint(),
            &state.engine.trust_store,
            &admitted.fingerprint,
            grant.issued.custody,
        ),
        ..Default::default()
    };
    judge_launch(
        &GrantReader::from_state(state),
        &LaunchInputs {
            acting_principal: format!("fp:{}", admitted.fingerprint),
            capabilities: vec![capability.to_owned()],
            // A capability given by name reaches the objects its giver owns;
            // one the role gives reaches the holder's.
            owner: Ok(Owner::Known(if capability == DIRECT {
                grant.issued.issuer.clone()
            } else {
                holder
            })),
            request_facts: Some(facts),
        },
    )
}

fn issuer_refusal(result: Result<(), LaunchRefusal>, what: &str) {
    match result {
        Err(LaunchRefusal::Refused { code, message }) => assert!(
            code.starts_with("issuer_"),
            "{what}: refused {code} ({message}), not by the broken link"
        ),
        other => panic!("{what}: expected a refusal naming the broken link, got {other:?}"),
    }
}

#[tokio::test]
async fn a_claimed_grant_is_passed_on_by_the_minting_key_and_usable_while_it_holds() {
    ryeos_engine::skip_without_live_bundles!();
    let admitted = mint_and_claim().await;
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &admitted.fingerprint,
        &admitted.state.config.authorized_keys_dir,
        &admitted.state.identity,
    )
    .unwrap()
    .unwrap();
    assert!(grant.issued.is_token_passed_on());
    assert_eq!(
        grant.issued.key.as_deref(),
        Some(format!("fp:{}", operator_fingerprint(&admitted.state)).as_str())
    );
    assert_eq!(grant.content.roles, vec!["full".to_owned()]);
    judge(&admitted, DIRECT).expect("the direct entry holds while the minter does");
    judge(&admitted, BY_ROLE).expect("the role entry holds while the minter does");
}

#[tokio::test]
async fn revoking_the_minting_key_refuses_the_role_and_direct_entries_naming_the_link() {
    ryeos_engine::skip_without_live_bundles!();
    let admitted = mint_and_claim().await;
    let state = &admitted.state;
    ryeos_node_runtime::identity::revoke_authorized_key(
        &state.config.authorized_keys_dir,
        &operator_fingerprint(state),
        "minter revoked in a test",
        "test",
        &state.identity,
    )
    .unwrap();
    issuer_refusal(judge(&admitted, DIRECT), "direct entry");
    issuer_refusal(judge(&admitted, BY_ROLE), "role entry");
}

#[tokio::test]
async fn a_minting_key_that_may_no_longer_pass_on_refuses_the_entries_naming_the_link() {
    ryeos_engine::skip_without_live_bundles!();
    let admitted = mint_and_claim().await;
    operator_passes_nothing_on(&admitted.state);
    issuer_refusal(judge(&admitted, DIRECT), "direct entry");
    issuer_refusal(judge(&admitted, BY_ROLE), "role entry");
}

/// The operator's grant narrowed: it still holds everything, but may pass
/// nothing on.
pub(super) fn operator_passes_nothing_on(state: &ryeos_app::state::AppState) {
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let identity = state
        .engine
        .trust_store
        .owner_for(operator.fingerprint())
        .unwrap()
        .principal;
    let mut content = ryeos_node_runtime::identity::GrantContent::direct_any(
        identity.clone(),
        "operator",
        &["*".to_owned()],
    );
    for capability in &mut content.capabilities {
        capability.pass_on = false;
    }
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            operator.verifying_key().raw_bytes(),
        ),
        &content,
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::admission(identity, "genesis"),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
}

/// A signed token record naming `minted_by` and, when given, `minted_key`.
pub(super) fn plant_token(
    state: &ryeos_app::state::AppState,
    token: &str,
    minted_by: &str,
    minted_key: Option<&str>,
) {
    plant_token_until(
        state,
        token,
        minted_by,
        minted_key,
        lillux::time::unix_secs_now() + 600,
    );
}

/// [`plant_token`], expiring at `expires_at` (Unix seconds).
pub(super) fn plant_token_until(
    state: &ryeos_app::state::AppState,
    token: &str,
    minted_by: &str,
    minted_key: Option<&str>,
    expires_at: u64,
) {
    let token_hash = lillux::cas::sha256_hex(token.as_bytes());
    let dir = ryeos_node_runtime::admission_token::admission_tokens_dir(&state.config.app_root);
    std::fs::create_dir_all(&dir).unwrap();
    let now = lillux::time::unix_secs_now();
    let mut doc = format!(
        "version = 5\nminted_by = \"{minted_by}\"\nclass = \"local_client\"\nrole = \"full\"\n\
         token_hash = \"{token_hash}\"\nscopes = [\"{DIRECT}\"]\nissued_at_unix = {now}\n\
         ttl_secs = 600\nexpires_at_unix = {}\n",
        expires_at
    );
    if let Some(key) = minted_key {
        doc.push_str(&format!("minted_key = \"{key}\"\n"));
    }
    std::fs::write(
        dir.join(format!("{token_hash}.toml")),
        ryeos_node_runtime::identity::sign_node_toml(&doc, &state.identity),
    )
    .unwrap();
}

pub(super) async fn claim_planted(
    state: Arc<ryeos_app::state::AppState>,
    token: &str,
) -> Result<serde_json::Value, HandlerError> {
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let public_key = format!(
        "ed25519:{}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            claimant.public_key().raw_bytes()
        )
    );
    let request = admission_claim::signed_local_claim(
        &state.identity.principal_id(),
        &admission_claim::MintedToken {
            token: token.to_owned(),
            class: AuthorizedKeyPrincipalClass::LocalClient,
            scopes: vec![DIRECT.to_owned()],
            label: None,
        },
        &public_key,
        |bytes| {
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                claimant.sign(bytes).as_bytes(),
            )
        },
        lillux::time::unix_secs_now(),
        "nonce-planted",
        Some(KeyCustody::File),
    )
    .unwrap();
    admission_claim::handle(request, state).await
}

pub(super) fn code_of(result: &Result<serde_json::Value, HandlerError>) -> String {
    match result {
        Err(HandlerError::Structured { code, .. }) => code.clone(),
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_token_the_node_minted_itself_stands_on_its_own() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let node = ryeos_node_runtime::identity::identity_of_key(
        &state.engine.trust_store,
        state.identity.fingerprint(),
    )
    .unwrap()
    .to_string();
    plant_token(&state, "node-minted", &node, None);
    let state = Arc::new(state);
    let response = claim_planted(state.clone(), "node-minted")
        .await
        .expect("a node-minted token is claimed");
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        response["fingerprint"].as_str().unwrap(),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        grant.issued.kind,
        ryeos_node_runtime::grant_body::IssueKind::Admission
    );
    assert!(grant.issued.key.is_none());
}

#[tokio::test]
async fn a_token_minted_by_another_identity_without_its_key_is_refused_unbound() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let other = format!("pid:v1:{}", "7".repeat(64));
    plant_token(&state, "unbound", &other, None);
    let state = Arc::new(state);
    let result = claim_planted(state.clone(), "unbound").await;
    assert_eq!(code_of(&result), "admission_token_unbound_minter");
}

#[tokio::test]
async fn a_token_whose_minting_key_does_not_act_for_its_minter_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let operator_identity = ryeos_node_runtime::identity::identity_of_key(
        &state.engine.trust_store,
        &operator_fingerprint(&state),
    )
    .unwrap()
    .to_string();
    // A key no record joins to the operator's identity.
    let stranger = lillux::crypto::Ed25519SigningKey::generate();
    let key = format!(
        "fp:{}",
        lillux::signature::compute_fingerprint(&stranger.public_key())
    );
    plant_token(&state, "moved", &operator_identity, Some(&key));
    let state = Arc::new(state);
    let result = claim_planted(state.clone(), "moved").await;
    assert_eq!(code_of(&result), "admission_token_minter_moved");
}

/// The operator's grant with `*` and two exact offline names: one it may pass
/// on and one it holds kept.
fn operator_holds_offline_names(state: &ryeos_app::state::AppState, passes: &str, kept: &str) {
    use ryeos_node_runtime::grant_body::GrantCapability;
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let identity = state
        .engine
        .trust_store
        .owner_for(operator.fingerprint())
        .expect("the operator's identity")
        .principal;
    let mut content = ryeos_node_runtime::identity::GrantContent::direct_any(
        identity.clone(),
        "operator",
        &["*".to_owned()],
    );
    content.capabilities.push(GrantCapability::any(passes));
    content.capabilities.push(GrantCapability::any(kept).kept());
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            operator.verifying_key().raw_bytes(),
        ),
        &content,
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::admission(identity, "genesis"),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .expect("the operator's grant");
}

async fn mint_naming(
    state: &Arc<ryeos_app::state::AppState>,
    scope: &str,
) -> anyhow::Result<serde_json::Value> {
    admission_token::handle(
        ryeos_core_tools::actions::authorize::MintAdmissionTokenRequest {
            scopes: scope.to_owned(),
            label: None,
            ttl_secs: 60,
            class: AuthorizedKeyPrincipalClass::LocalClient,
            role: "full".to_owned(),
            origin_site_id: None,
            grant_lifetime_secs: None,
        },
        operator_context(state),
        state.clone(),
    )
    .await
}

#[tokio::test]
async fn a_token_names_an_offline_operation_only_through_an_entry_the_minter_may_pass_on() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    const PASSES: &str = "ryeos.offline.node.allow-restart";
    const KEPT: &str = "ryeos.offline.node.reset.authorization";
    // The operator holds `*` with leave to pass it on: an offline name rides
    // on it like any other name.
    test_state::operator_passes_on(&state);
    let state = Arc::new(state);
    mint_naming(&state, PASSES)
        .await
        .expect("a name under an entry that may be passed on is minted");
    // Now the operator also holds one offline name kept (no leave to pass on):
    // a wildcard role can no longer be given, because the kept entry sits
    // inside its reach and refuses to cover it.
    operator_holds_offline_names(&state, PASSES, KEPT);
    let refused = mint_naming(&state, KEPT)
        .await
        .expect_err("a kept entry is not minted");
    match ryeos_app::handler_error::extract_handler_error(&refused) {
        Some(HandlerError::Structured { code, .. }) => assert_eq!(code, "issuer_not_holding"),
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}
