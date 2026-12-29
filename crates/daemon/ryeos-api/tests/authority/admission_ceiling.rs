//! A token's role is held to the node's `caller_roles.unknown_key.token`
//! ceiling at mint and again at claim, compared entry to entry; with the
//! ceiling `null` no token admits a key.

use ryeos_api::test_support as test_state;

use std::sync::Arc;

use ryeos_api::handler_error::HandlerError;
use ryeos_api::handlers::admission_claim;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

use super::admission::{PUSH_SCOPES, signed_claim_request, write_admission_token_file};

/// The test node that admits by token, with `ceiling` in place of its token
/// ceiling (`None`: the path is closed).
fn node_with_ceiling(
    ceiling: Option<&str>,
) -> (
    tempfile::TempDir,
    ryeos_app::test_support::TestStateStore,
    ryeos_app::state::AppState,
) {
    let (tmp, owner, mut state) = test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let record = match ceiling {
        Some(ceiling) => {
            ryeos_node_runtime::node_policy::caller_roles_record_with_token_ceiling(ceiling)
        }
        None => ryeos_node_runtime::node_policy::shipped_caller_roles_record(),
    };
    state.node_policy = Arc::new((*state.node_policy).clone().with_test_record(record));
    (tmp, owner, state)
}

fn mint_request(role: &str) -> ryeos_core_tools::actions::authorize::MintAdmissionTokenRequest {
    ryeos_core_tools::actions::authorize::MintAdmissionTokenRequest {
        scopes: "ryeos.fetch.item.read".to_owned(),
        label: None,
        ttl_secs: 60,
        class: AuthorizedKeyPrincipalClass::LocalClient,
        role: role.to_owned(),
        origin_site_id: None,
        grant_lifetime_secs: None,
    }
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

fn minted_tokens(state: &ryeos_app::state::AppState) -> usize {
    let tokens = state
        .config
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/admission/tokens");
    if !tokens.exists() {
        return 0;
    }
    std::fs::read_dir(tokens).unwrap().count()
}

fn structured(error: &HandlerError) -> (String, u16, serde_json::Value) {
    match error {
        HandlerError::Structured { code, status, body } => (code.clone(), *status, body.clone()),
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

fn structured_of(error: &anyhow::Error) -> (String, u16, serde_json::Value) {
    structured(
        &ryeos_api::handler_error::extract_handler_error(error)
            .unwrap_or_else(|| panic!("expected a typed refusal: {error:#}")),
    )
}

#[tokio::test]
async fn with_no_token_ceiling_minting_is_refused_and_writes_nothing() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node_with_ceiling(None);
    test_state::operator_passes_on(&state);
    let context = operator_context(&state);
    let state = Arc::new(state);
    let error =
        ryeos_api::handlers::admission_token::handle(mint_request("full"), context, state.clone())
            .await
            .expect_err("a node that admits no key by token mints none");
    let (code, status, _) = structured_of(&error);
    assert_eq!(
        (code.as_str(), status),
        ("admission_token_path_closed", 403)
    );
    assert_eq!(minted_tokens(&state), 0);
}

#[tokio::test]
async fn minting_a_role_beyond_the_token_ceiling_is_refused_naming_both_roles() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = node_with_ceiling(Some("no-key"));
    test_state::operator_passes_on(&state);
    let context = operator_context(&state);
    let state = Arc::new(state);
    let error =
        ryeos_api::handlers::admission_token::handle(mint_request("full"), context, state.clone())
            .await
            .expect_err("a role beyond the ceiling mints no token");
    let (code, status, body) = structured_of(&error);
    assert_eq!(
        (code.as_str(), status),
        ("admission_token_role_beyond_ceiling", 403)
    );
    assert_eq!(body["role"], "full");
    assert_eq!(body["ceiling"], "no-key");
    assert!(body["capability"].is_string(), "{body}");
    assert_eq!(minted_tokens(&state), 0);
}

#[tokio::test]
async fn the_ceiling_is_judged_again_at_claim_and_a_refused_claim_keeps_the_token() {
    ryeos_engine::skip_without_live_bundles!();
    let token = "ceiling-claim-token";
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    for (ceiling, refused) in [
        (Some("no-key"), "admission_token_role_beyond_ceiling"),
        (None, "admission_token_path_closed"),
    ] {
        let (_tmp, _owner, state) = node_with_ceiling(ceiling);
        // A token of the role `full`, minted before the ceiling narrowed.
        write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
        let request = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, None);
        let state = Arc::new(state);
        let error = admission_claim::handle(request, state.clone())
            .await
            .expect_err("a token beyond the ceiling admits nothing");
        let (code, status, _) = structured(&error);
        assert_eq!((code.as_str(), status), (refused, 403), "{ceiling:?}");
        assert_eq!(
            minted_tokens(&state),
            1,
            "the refused claim leaves the token unspent"
        );
    }
}

/// The shipped release-authority profile admits no key by token: minting a
/// pass there is refused as on every profile with admission off.
#[tokio::test]
async fn the_release_authority_profile_mints_no_one_time_pass() {
    ryeos_engine::skip_without_live_bundles!();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/.ryeos/node/init/profiles/release-authority.yaml");
    let profile: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let policies = &profile["policies"];
    assert_eq!(
        policies["hosted"]["admission_enabled"],
        serde_yaml::Value::Bool(false)
    );
    let ceiling = policies["caller_roles"]["unknown_key"]["token"].as_str();
    assert_eq!(ceiling, None);
    let (_tmp, _owner, state) = node_with_ceiling(ceiling);
    test_state::operator_passes_on(&state);
    let context = operator_context(&state);
    let state = Arc::new(state);
    let error =
        ryeos_api::handlers::admission_token::handle(mint_request("full"), context, state.clone())
            .await
            .expect_err("the release node mints no pass");
    let (code, status, _) = structured_of(&error);
    assert_eq!(
        (code.as_str(), status),
        ("admission_token_path_closed", 403)
    );
    assert_eq!(minted_tokens(&state), 0);
}
