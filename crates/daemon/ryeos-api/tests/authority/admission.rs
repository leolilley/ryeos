use ryeos_api::test_support as test_state;

use base64::Engine as _;
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ryeos_api::handler_error::HandlerError;
use ryeos_api::handlers::{admission_claim, admission_status, admission_submit};
use ryeos_node_runtime::condition::KeyCustody;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;

const TEST_POLICY: &str = "local-node-v2";
pub(super) const PUSH_SCOPES: &[&str] = &[
    "ryeos.execute.service.objects/has",
    "ryeos.execute.service.objects/put",
    "ryeos.execute.service.objects/get",
    "ryeos.execute.service.system/push-head",
];

fn store_subject(state: &ryeos_app::state::AppState) -> String {
    let cas = lillux::cas::CasStore::new(state.state_store.cas_root().unwrap());
    cas.store_object(&json!({
        "kind": "source_manifest",
        "item_source_hashes": {}
    }))
    .unwrap()
}

#[tokio::test]
async fn admission_submit_writes_attestation_and_status_reads_it() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let subject_hash = store_subject(&state);
    let state = Arc::new(state);

    let submitted = admission_submit::handle(
        admission_submit::Request {
            subject_hash: subject_hash.clone(),
            policy: TEST_POLICY.to_string(),
            claim: "accepted".to_string(),
            max_objects: Some(16),
            max_blobs: Some(16),
            max_object_bytes: Some(4096),
            max_total_object_bytes: Some(4096),
            max_blob_bytes: Some(4096),
            max_total_blob_bytes: Some(4096),
            max_links_per_object: Some(16),
        },
        state.clone(),
    )
    .await
    .unwrap();

    assert_eq!(submitted["subject_hash"], subject_hash);
    assert_eq!(submitted["policy"], TEST_POLICY);
    assert_eq!(submitted["claim"], "accepted");
    assert_eq!(submitted["reused_existing"], false);
    let attestation_hash = submitted["attestation_hash"].as_str().unwrap().to_string();
    assert!(lillux::valid_hash(&attestation_hash));

    let status = admission_status::handle(
        admission_status::Request {
            subject_hash: subject_hash.clone(),
            policy: TEST_POLICY.to_string(),
        },
        state.clone(),
    )
    .await
    .unwrap();

    assert_eq!(status["status"], "accepted");
    assert_eq!(status["attestation_hash"], attestation_hash);
    assert_eq!(status["attestation"]["subject_hash"], subject_hash);
    assert_eq!(status["attestation"]["policy"], TEST_POLICY);

    let repeated = admission_submit::handle(
        admission_submit::Request {
            subject_hash,
            policy: TEST_POLICY.to_string(),
            claim: "accepted".to_string(),
            max_objects: Some(16),
            max_blobs: Some(16),
            max_object_bytes: Some(4096),
            max_total_object_bytes: Some(4096),
            max_blob_bytes: Some(4096),
            max_total_blob_bytes: Some(4096),
            max_links_per_object: Some(16),
        },
        state,
    )
    .await
    .unwrap();
    assert_eq!(repeated["reused_existing"], true);
    assert_eq!(repeated["attestation_hash"], attestation_hash);
}

#[tokio::test]
async fn admission_submit_cannot_widen_node_object_closure_policy() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let subject_hash = store_subject(&state);
    let error = admission_submit::handle(
        admission_submit::Request {
            subject_hash,
            policy: TEST_POLICY.to_string(),
            claim: "accepted".to_string(),
            max_objects: Some(32_769),
            max_blobs: None,
            max_object_bytes: None,
            max_total_object_bytes: None,
            max_blob_bytes: None,
            max_total_blob_bytes: None,
            max_links_per_object: None,
        },
        Arc::new(state),
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("exceeds node policy"));
}

#[tokio::test]
async fn admission_status_reports_missing_head() {
    let (_tmp, _state_owner, state) = test_state::build_test_state();
    let status = admission_status::handle(
        admission_status::Request {
            subject_hash: "ab".repeat(32),
            policy: TEST_POLICY.to_string(),
        },
        Arc::new(state),
    )
    .await
    .unwrap();

    assert_eq!(status["status"], "missing");
}

#[tokio::test]
async fn admission_claim_writes_authorized_key_and_rejects_reuse() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let token = "test-admission-token";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let req = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, Some("dev-machine"));
    let state = Arc::new(state);

    let response = admission_claim::handle(req, state.clone()).await.unwrap();

    let fingerprint = response["fingerprint"].as_str().unwrap();
    assert_eq!(response["admitted"], true);
    assert_eq!(response["label"], "dev-machine");
    let grant_path = state
        .config
        .authorized_keys_dir
        .join(format!("{fingerprint}.toml"));
    let grant = std::fs::read_to_string(grant_path).unwrap();
    assert!(grant.contains("schema_version = 4"));
    assert!(grant.contains("principal_class = \"remote_node\""));
    // The admitted key asked for the grant by signing its claim; the grant
    // records that key and the digest of the signed claim, and it ends.
    assert!(grant.contains("expires_at = \""));
    assert!(grant.contains("[authorized_by]"));
    assert!(grant.contains(&format!("principal = \"fp:{fingerprint}\"")));
    assert!(grant.contains("request_digest = \""));
    assert!(grant.contains(&format!("origin_site_id = \"{}\"", state.threads.site_id())));
    // The token's minter, the node itself here, is the grant's issuer.
    assert!(grant.contains(&format!("issuer = \"{}\"", node_minter(&state))));
    assert!(grant.contains(&format!(
        "evidence = \"admission:{}\"",
        &lillux::cas::sha256_hex(token.as_bytes())[..12]
    )));

    // The grant gives the role the token names.
    assert!(grant.contains("roles = [\"full\"]"), "{grant}");

    let reused = admission_claim::handle(
        signed_claim_request(&state, token, &claimant, PUSH_SCOPES, Some("dev-machine")),
        state,
    )
    .await;
    assert!(matches!(reused, Err(HandlerError::Forbidden(_))));
}

/// A token the node did not sign, signed by another key, or edited after
/// signing is refused before anything is granted, and stays unclaimed.
#[tokio::test]
async fn a_token_record_the_node_did_not_sign_is_refused_at_claim() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let other = lillux::crypto::Ed25519SigningKey::generate();
    let cases: [(&str, Box<dyn Fn(&str) -> String>); 3] = [
        (
            "unsigned-token",
            Box::new(lillux::signature::strip_signature_lines),
        ),
        (
            "wrong-signer-token",
            Box::new(move |body| {
                lillux::signature::sign_content(
                    &lillux::signature::strip_signature_lines(body),
                    &other,
                    "#",
                    None,
                )
            }),
        ),
        (
            "edited-token",
            Box::new(|body| body.replace("role = \"full\"", "role = \"node-own\"")),
        ),
    ];
    for (token, rewrite) in cases {
        write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
        let path = token_file_paths(&state, token).0;
        let body = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, rewrite(&body)).unwrap();
        let claimant = lillux::crypto::Ed25519SigningKey::generate();
        let result = admission_claim::handle(
            signed_claim_request(&state, token, &claimant, PUSH_SCOPES, None),
            Arc::new(state.clone()),
        )
        .await;
        assert!(
            matches!(&result, Err(HandlerError::Forbidden(message))
                if message == "invalid or already-used admission token"),
            "{token}: {result:?}"
        );
        assert!(path.is_file(), "{token} must stay unclaimed");
    }
}

fn mint_request(
    class: AuthorizedKeyPrincipalClass,
    role: &str,
) -> ryeos_core_tools::actions::authorize::MintAdmissionTokenRequest {
    ryeos_core_tools::actions::authorize::MintAdmissionTokenRequest {
        scopes: "ryeos.fetch.item.read".to_owned(),
        label: None,
        ttl_secs: 60,
        class,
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

fn refusal_of(error: &anyhow::Error) -> (String, u16) {
    match ryeos_api::handler_error::extract_handler_error(error) {
        Some(HandlerError::Structured { code, status, .. }) => (code, status),
        other => panic!("expected a typed refusal, got {other:?}: {error:#}"),
    }
}

#[tokio::test]
async fn only_the_local_operator_in_person_mints_a_remote_node_token() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let state = Arc::new(state);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let local = |fingerprint: String| {
        ryeos_app::handler_context::HandlerContext::new_with_authority(
            fingerprint,
            vec![],
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        )
    };
    let stranger = local(format!("fp:{}", "ab".repeat(32)));
    let delegated = local(operator.principal_id()).with_delegated_via(Some("site:peer".to_owned()));
    let forwarded = ryeos_app::handler_context::HandlerContext::new_with_authority(
        operator.principal_id(),
        vec![],
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some("site:peer".to_owned()),
    );
    for (label, context) in [
        ("a non-operator key", stranger),
        ("a delegated request", delegated),
        ("a forwarded request", forwarded),
    ] {
        let error = ryeos_api::handlers::admission_token::handle(
            mint_request(AuthorizedKeyPrincipalClass::RemoteNode, "full"),
            context,
            state.clone(),
        )
        .await
        .expect_err(label);
        assert!(
            ryeos_api::handler_error::extract_handler_error(&error).is_some()
                || format!("{error:#}").contains("configured local operator"),
            "{label}: {error:#}"
        );
    }
}

/// A token names a role installed on this node; any other name is refused,
/// typed, and no token is written.
#[tokio::test]
async fn minting_refuses_a_role_the_node_does_not_install() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::operator_passes_on(&state);
    let context = operator_context(&state);
    let state = Arc::new(state);
    for unknown in ["nobody", "Full", ""] {
        let error = ryeos_api::handlers::admission_token::handle(
            mint_request(AuthorizedKeyPrincipalClass::LocalClient, unknown),
            context.clone(),
            state.clone(),
        )
        .await
        .expect_err("a role the node does not install must not mint");
        assert_eq!(
            refusal_of(&error),
            ("admission_role_unknown".to_owned(), 400),
            "{unknown:?}"
        );
    }
    assert_eq!(minted_tokens(&state), 0, "a refused mint leaves no token");
}

/// The grant a claim writes gives the token's role, so the minter must hold
/// every capability of the role with leave to pass it on: an operator whose
/// own grant holds less is refused, typed, and the same mint stands once it
/// holds the role's reach.
#[tokio::test]
async fn minting_a_role_beyond_the_minters_own_grant_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let identity = state
        .engine
        .trust_store
        .owner_for(operator.fingerprint())
        .expect("the operator's identity")
        .principal;
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::direct_any(
            identity.clone(),
            "operator",
            &["ryeos.fetch.item.*".to_owned()],
        ),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::admission(identity, "genesis"),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )
    .unwrap();
    let context = operator_context(&state);
    let state = Arc::new(state);
    let error = ryeos_api::handlers::admission_token::handle(
        mint_request(AuthorizedKeyPrincipalClass::LocalClient, "full"),
        context.clone(),
        state.clone(),
    )
    .await
    .expect_err("the full role reaches past the operator's own grant");
    assert_eq!(refusal_of(&error), ("issuer_not_holding".to_owned(), 403));
    assert_eq!(minted_tokens(&state), 0, "a refused mint leaves no token");

    test_state::operator_passes_on(&state);
    ryeos_api::handlers::admission_token::handle(
        mint_request(AuthorizedKeyPrincipalClass::LocalClient, "full"),
        context,
        state.clone(),
    )
    .await
    .expect("an operator holding every capability mints the full role");
    assert_eq!(minted_tokens(&state), 1);
}

#[tokio::test]
async fn admission_claim_rejects_wildcard_requested_scope() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let token = "wildcard-request-token";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let req = signed_claim_request(
        &state,
        token,
        &claimant,
        &["ryeos.execute.service.*"],
        Some("dev-machine"),
    );

    let result = admission_claim::handle(req, Arc::new(state)).await;
    assert!(matches!(result, Err(HandlerError::Forbidden(_))));
}

#[tokio::test]
async fn admission_claim_rejects_wildcard_token_file_scope() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let token = "wildcard-token-file-token";
    write_admission_token_file(&state, token, &["ryeos.execute.service.*"], None, 600);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let req = signed_claim_request(
        &state,
        token,
        &claimant,
        &["ryeos.execute.service.objects/has"],
        Some("dev-machine"),
    );

    let result = admission_claim::handle(req, Arc::new(state)).await;
    assert!(matches!(result, Err(HandlerError::Forbidden(_))));
}

#[tokio::test]
async fn admission_claim_rejects_wrong_audience_signature() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let token = "wrong-audience-token";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let mut req = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, Some("dev-machine"));
    req.signature = sign_claim(
        ClaimToSign {
            audience: "fp:wrong-audience",
            token,
            class: "remote_node",
            public_key: &req.public_key,
            origin_site_id: req.origin_site_id.as_deref(),
            scopes: &req.scopes.iter().map(String::as_str).collect::<Vec<_>>(),
            signed_at: req.signed_at,
            nonce: &req.nonce,
            custody: "file",
        },
        &claimant,
    );

    let result = admission_claim::handle(req, Arc::new(state)).await;
    assert!(matches!(result, Err(HandlerError::Forbidden(_))));
}

#[tokio::test]
async fn admission_claim_rejects_origin_site_changed_after_signing() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let token = "tampered-origin-site-token";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let mut req = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, Some("node"));
    req.origin_site_id = Some("site:attacker".to_string());

    let result = admission_claim::handle(req, Arc::new(state)).await;
    assert!(matches!(result, Err(HandlerError::Forbidden(_))));
}

#[tokio::test]
async fn admission_claim_enforces_hosted_policy_token_ttl() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(60);
    let token = "too-long-hosted-token";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let req = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, Some("dev-machine"));

    let result = admission_claim::handle(req, Arc::new(state)).await;

    assert!(matches!(result, Err(HandlerError::Forbidden(_))));
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("hosted-node policy maximum"),
    );
}

#[tokio::test]
async fn admission_claim_rejects_aged_overlong_hosted_policy_token() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(60);
    let token = "aged-too-long-hosted-token";
    let issued_at_unix = now_unix() - 540;
    write_admission_token_file_with_issued_at(
        &state,
        token,
        PUSH_SCOPES,
        None,
        issued_at_unix,
        600,
    );
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let req = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, Some("dev-machine"));

    let result = admission_claim::handle(req, Arc::new(state)).await;

    assert!(matches!(result, Err(HandlerError::Forbidden(_))));
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("hosted-node policy maximum"),
    );
}

#[tokio::test]
async fn admission_claim_refuses_explicitly_disabled_policy_before_token_use() {
    let (_tmp, _state_owner, state) = test_state::build_test_state_with_disabled_hosted_admission();
    let token = "disabled-hosted-admission-token";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let token_path = admission_token_path(
        &state.config.app_root,
        &lillux::cas::sha256_hex(token.as_bytes()),
    );
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let req = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, Some("dev-machine"));

    let result = admission_claim::handle(req, Arc::new(state)).await;

    let err = result.expect_err("disabled admission must reject every claim");
    assert!(err.to_string().contains("admission is disabled"));
    assert!(
        token_path.is_file(),
        "disabled admission must not consume tokens"
    );
}

/// An unknown, a spent and an expired token are refused with the same status
/// and the same body, so a refusal does not say whether a token ever existed.
#[tokio::test]
async fn unknown_spent_and_expired_tokens_get_the_same_refusal() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    write_admission_token_file(&state, "spent-token", PUSH_SCOPES, None, 600);
    write_admission_token_file_with_issued_at(
        &state,
        "expired-token",
        PUSH_SCOPES,
        None,
        now_unix() - 1000,
        600,
    );
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let state = Arc::new(state);
    let spent_claim = signed_claim_request(&state, "spent-token", &claimant, PUSH_SCOPES, None);
    admission_claim::handle(spent_claim, state.clone())
        .await
        .unwrap();

    let other = lillux::crypto::Ed25519SigningKey::generate();
    let mut refusals = Vec::new();
    for token in ["never-minted", "spent-token", "expired-token"] {
        let req = signed_claim_request(&state, token, &other, PUSH_SCOPES, None);
        let error = admission_claim::handle(req, state.clone())
            .await
            .expect_err("the token is not redeemable");
        assert!(matches!(error, HandlerError::Forbidden(_)), "{token}");
        refusals.push(error.to_string());
    }
    assert_eq!(refusals[0], refusals[1]);
    assert_eq!(refusals[0], refusals[2]);
}

pub(super) fn write_admission_token_file(
    state: &ryeos_app::state::AppState,
    token: &str,
    scopes: &[&str],
    label: Option<&str>,
    ttl_secs: u64,
) {
    let issued_at_unix = now_unix();
    write_admission_token_file_with_issued_at(
        state,
        token,
        scopes,
        label,
        issued_at_unix,
        ttl_secs,
    );
}

pub(super) fn write_admission_token_file_with_issued_at(
    state: &ryeos_app::state::AppState,
    token: &str,
    scopes: &[&str],
    label: Option<&str>,
    issued_at_unix: u64,
    ttl_secs: u64,
) {
    let token_hash = lillux::cas::sha256_hex(token.as_bytes());
    let token_dir = state
        .config
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("admission")
        .join("tokens");
    std::fs::create_dir_all(&token_dir).unwrap();
    let expires_at_unix = issued_at_unix + ttl_secs;
    let minted_by = node_minter(state);
    let mut doc = format!(
        "version = 5\nminted_by = \"{minted_by}\"\nclass = \"remote_node\"\nrole = \"full\"\ntoken_hash = \"{token_hash}\"\nscopes = [{}]\nissued_at_unix = {issued_at_unix}\nttl_secs = {ttl_secs}\nexpires_at_unix = {expires_at_unix}\n",
        scopes
            .iter()
            .map(|scope| format!("\"{scope}\""))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if let Some(label) = label {
        doc.push_str(&format!("label = \"{label}\"\n"));
    }
    std::fs::write(
        admission_token_path(&state.config.app_root, &token_hash),
        ryeos_node_runtime::identity::sign_node_toml(&doc, &state.identity),
    )
    .unwrap();
}

/// A local-client token file as the mint writes it, for `ryeos admission
/// claim`'s claim builder.
fn write_local_client_token_file(state: &ryeos_app::state::AppState, token: &str, scopes: &[&str]) {
    let token_hash = lillux::cas::sha256_hex(token.as_bytes());
    let token_dir = state
        .config
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("admission")
        .join("tokens");
    std::fs::create_dir_all(&token_dir).unwrap();
    let issued_at_unix = now_unix();
    let minted_by = node_minter(state);
    let doc = format!(
        "version = 5\nminted_by = \"{minted_by}\"\nclass = \"local_client\"\nrole = \"full\"\ntoken_hash = \"{token_hash}\"\nscopes = [{}]\nissued_at_unix = {issued_at_unix}\nttl_secs = 600\nexpires_at_unix = {}\n",
        scopes
            .iter()
            .map(|scope| format!("\"{scope}\""))
            .collect::<Vec<_>>()
            .join(", "),
        issued_at_unix + 600,
    );
    std::fs::write(
        admission_token_path(&state.config.app_root, &token_hash),
        ryeos_node_runtime::identity::sign_node_toml(&doc, &state.identity),
    )
    .unwrap();
}

fn public_key_of(key: &lillux::crypto::Ed25519SigningKey) -> String {
    format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
    )
}

fn sign_with(key: &lillux::crypto::Ed25519SigningKey) -> impl FnOnce(&[u8]) -> String + '_ {
    move |bytes| base64::engine::general_purpose::STANDARD.encode(key.sign(bytes).as_bytes())
}

fn minted(token: &str, class: AuthorizedKeyPrincipalClass) -> admission_claim::MintedToken {
    admission_claim::MintedToken {
        token: token.to_owned(),
        class,
        scopes: PUSH_SCOPES
            .iter()
            .rev()
            .map(|scope| scope.to_string())
            .collect(),
        label: Some("member-a".to_owned()),
    }
}

#[tokio::test]
async fn a_local_claim_built_from_a_minted_token_is_admitted_and_a_reuse_or_another_key_is_refused()
{
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let audience = state.identity.principal_id();
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    write_local_client_token_file(&state, "local-claim-token", PUSH_SCOPES);
    let token = minted(
        "local-claim-token",
        AuthorizedKeyPrincipalClass::LocalClient,
    );
    let req = admission_claim::signed_local_claim(
        &audience,
        &token,
        &public_key_of(&claimant),
        sign_with(&claimant),
        now_unix(),
        "nonce-1",
        Some(KeyCustody::File),
    )
    .unwrap();
    // The claim carries exactly the token's scopes (sorted) and label, and
    // nothing else the token does not name.
    let mut expected: Vec<String> = PUSH_SCOPES.iter().map(|scope| scope.to_string()).collect();
    expected.sort();
    assert_eq!(req.scopes, expected);
    assert_eq!(req.label.as_deref(), Some("member-a"));
    assert!(req.origin_site_id.is_none() && req.forwarding_signature.is_none());
    let state = Arc::new(state);

    let response = admission_claim::handle(req, state.clone()).await.unwrap();
    assert_eq!(response["admitted"], true);
    let fingerprint = response["fingerprint"].as_str().unwrap();
    let grant = std::fs::read_to_string(
        state
            .config
            .authorized_keys_dir
            .join(format!("{fingerprint}.toml")),
    )
    .unwrap();
    assert!(
        grant.contains("principal_class = \"local_client\""),
        "{grant}"
    );

    // The same token claimed again is refused.
    let reused = admission_claim::signed_local_claim(
        &audience,
        &token,
        &public_key_of(&claimant),
        sign_with(&claimant),
        now_unix(),
        "nonce-2",
        Some(KeyCustody::File),
    )
    .unwrap();
    assert!(matches!(
        admission_claim::handle(reused, state.clone()).await,
        Err(HandlerError::Forbidden(_))
    ));

    // A fresh token claimed for one key but signed by another is refused, and
    // the token stays unclaimed.
    write_local_client_token_file(&state, "local-claim-token-2", PUSH_SCOPES);
    let other = lillux::crypto::Ed25519SigningKey::generate();
    let forged = admission_claim::signed_local_claim(
        &audience,
        &minted(
            "local-claim-token-2",
            AuthorizedKeyPrincipalClass::LocalClient,
        ),
        &public_key_of(&claimant),
        sign_with(&other),
        now_unix(),
        "nonce-3",
        Some(KeyCustody::File),
    )
    .unwrap();
    assert!(matches!(
        admission_claim::handle(forged, state.clone()).await,
        Err(HandlerError::Forbidden(_))
    ));
    assert!(token_file_paths(&state, "local-claim-token-2").0.exists());
}

#[test]
fn a_remote_class_token_is_not_claimed_as_a_local_client() {
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    for class in [
        AuthorizedKeyPrincipalClass::RemoteNode,
        AuthorizedKeyPrincipalClass::RemotePrincipal,
    ] {
        let refused = admission_claim::signed_local_claim(
            "audience",
            &minted("remote-token", class),
            &public_key_of(&claimant),
            sign_with(&claimant),
            now_unix(),
            "nonce",
            Some(KeyCustody::File),
        )
        .err()
        .unwrap();
        assert_eq!(
            refused,
            admission_claim::LocalClaimRefusal::ClassNotLocal(class)
        );
        assert_eq!(refused.code(), "admission_claim_class_not_local");
    }
}

pub(super) fn signed_claim_request(
    state: &ryeos_app::state::AppState,
    token: &str,
    claimant: &lillux::crypto::Ed25519SigningKey,
    scopes: &[&str],
    label: Option<&str>,
) -> admission_claim::Request {
    let public_key = format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(claimant.public_key().raw_bytes())
    );
    let mut scopes = scopes.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    scopes.sort();
    scopes.dedup();
    let signed_at = now_unix();
    let nonce = "test-nonce".to_string();
    let origin_site_id = state.threads.site_id().to_string();
    let audience = state.identity.principal_id();
    let signature = sign_claim(
        ClaimToSign {
            audience: &audience,
            token,
            class: "remote_node",
            public_key: &public_key,
            origin_site_id: Some(&origin_site_id),
            scopes: &scopes.iter().map(String::as_str).collect::<Vec<_>>(),
            signed_at,
            nonce: &nonce,
            custody: "file",
        },
        claimant,
    );
    admission_claim::Request {
        protocol_version: 4,
        token: token.to_string(),
        public_key,
        principal_class: AuthorizedKeyPrincipalClass::RemoteNode,
        origin_site_id: Some(origin_site_id),
        forwarding_key_id: None,
        forwarding_signature: None,
        label: label.map(str::to_string),
        scopes,
        signed_at,
        nonce,
        custody: Some(KeyCustody::File),
        signature,
    }
}

struct ClaimToSign<'a> {
    audience: &'a str,
    token: &'a str,
    class: &'a str,
    public_key: &'a str,
    origin_site_id: Option<&'a str>,
    scopes: &'a [&'a str],
    signed_at: u64,
    nonce: &'a str,
    custody: &'a str,
}

fn sign_claim(claim: ClaimToSign<'_>, claimant: &lillux::crypto::Ed25519SigningKey) -> String {
    let token_hash = lillux::cas::sha256_hex(claim.token.as_bytes());
    let claim = format!(
        "ryeos-admission-claim-v4\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        claim.audience,
        token_hash,
        claim.class,
        claim.public_key,
        claim.origin_site_id.unwrap_or(""),
        claim.scopes.join(","),
        claim.signed_at,
        claim.nonce,
        claim.custody,
    );
    let content_hash = lillux::cas::sha256_hex(claim.as_bytes());
    let signature = claimant.sign(content_hash.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(signature.as_bytes())
}

/// The node's own identity: the minter a token minted on disk names.
fn node_minter(state: &ryeos_app::state::AppState) -> String {
    ryeos_node_runtime::identity::identity_of_key(
        &state.engine.trust_store,
        state.identity.fingerprint(),
    )
    .expect("the node's identity")
    .to_string()
}

fn admission_token_path(app_root: &Path, token_hash: &str) -> std::path::PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("admission")
        .join("tokens")
        .join(format!("{token_hash}.toml"))
}

pub(super) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn token_file_paths(
    state: &ryeos_app::state::AppState,
    token: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let hash = lillux::cas::sha256_hex(token.as_bytes());
    let toml = admission_token_path(&state.config.app_root, &hash);
    let claimed = toml.with_extension("claimed");
    (toml, claimed)
}

#[tokio::test]
async fn admission_claim_failed_grant_write_leaves_token_claimable() {
    ryeos_engine::skip_without_live_bundles!();
    let (tmp, _state_owner, mut state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let token = "test-admission-token-write-failure";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();

    // A regular file where the grant directory should be makes the grant
    // write fail after the token has been consumed.
    let blocker = tmp.path().join("auth-blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let mut broken = (*state.config).clone();
    broken.authorized_keys_dir = blocker;
    state.config = Arc::new(broken);

    let (toml, claimed) = token_file_paths(&state, token);
    assert!(toml.is_file());
    let req = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, Some("dev-machine"));
    let result = admission_claim::handle(req, Arc::new(state)).await;

    assert!(
        matches!(result, Err(HandlerError::Internal(_))),
        "{result:?}"
    );
    assert!(toml.is_file(), "token must be claimable again");
    assert!(!claimed.exists(), "consumed marker must be rolled back");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_claim_concurrent_claims_with_different_keys_admit_exactly_one() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let token = "test-admission-token-race";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let first_key = lillux::crypto::Ed25519SigningKey::generate();
    let second_key = lillux::crypto::Ed25519SigningKey::generate();
    let first = signed_claim_request(&state, token, &first_key, PUSH_SCOPES, Some("one"));
    let second = signed_claim_request(&state, token, &second_key, PUSH_SCOPES, Some("two"));
    let state = Arc::new(state);

    let a = tokio::spawn(admission_claim::handle(first, state.clone()));
    let b = tokio::spawn(admission_claim::handle(second, state.clone()));
    let results = [a.await.unwrap(), b.await.unwrap()];

    let admitted = results.iter().filter(|r| r.is_ok()).count();
    let forbidden = results
        .iter()
        .filter(|r| matches!(r, Err(HandlerError::Forbidden(_))))
        .count();
    assert_eq!((admitted, forbidden), (1, 1), "{results:?}");
    let grants = std::fs::read_dir(&state.config.authorized_keys_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "toml"))
        .count();
    assert_eq!(grants, 1);
}

/// Which shape of token and claim a class test builds.
struct ClassFixture {
    token: &'static str,
    class: &'static str,
    origin: Option<&'static str>,
    grant_lifetime_secs: Option<u64>,
}

fn write_class_token(state: &ryeos_app::state::AppState, fixture: &ClassFixture, version: u32) {
    let token_hash = lillux::cas::sha256_hex(fixture.token.as_bytes());
    let token_dir = state
        .config
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("admission")
        .join("tokens");
    std::fs::create_dir_all(&token_dir).unwrap();
    let issued_at_unix = now_unix();
    let mut doc = format!(
        "version = {version}\ntoken_hash = \"{token_hash}\"\nscopes = [\"{}\"]\nissued_at_unix = {issued_at_unix}\nttl_secs = 600\nexpires_at_unix = {}\n",
        PUSH_SCOPES[0],
        issued_at_unix + 600,
    );
    if version >= 3 {
        doc.push_str(&format!("class = \"{}\"\n", fixture.class));
    }
    if version == 3 || version == 4 {
        doc.push_str("membership_class = \"guest\"\n");
    }
    if version >= 5 {
        doc.push_str("role = \"full\"\n");
    }
    if version >= 4 {
        doc.push_str(&format!("minted_by = \"{}\"\n", node_minter(state)));
    }
    if let Some(origin) = fixture.origin {
        doc.push_str(&format!("origin_site_id = \"{origin}\"\n"));
    }
    if let Some(lifetime) = fixture.grant_lifetime_secs {
        doc.push_str(&format!("grant_lifetime_secs = {lifetime}\n"));
    }
    let doc = if version >= 3 {
        ryeos_node_runtime::identity::sign_node_toml(&doc, &state.identity)
    } else {
        doc
    };
    std::fs::write(
        admission_token_path(&state.config.app_root, &token_hash),
        doc,
    )
    .unwrap();
}

/// A claim of `class` for `origin`, signed by `claimant`, with no co-signature.
fn class_claim(
    state: &ryeos_app::state::AppState,
    token: &str,
    claimant: &lillux::crypto::Ed25519SigningKey,
    class: AuthorizedKeyPrincipalClass,
    origin: Option<&str>,
) -> admission_claim::Request {
    let mut req = signed_claim_request(state, token, claimant, &PUSH_SCOPES[..1], None);
    req.principal_class = class;
    req.origin_site_id = origin.map(str::to_string);
    req.signature = sign_claim(
        ClaimToSign {
            audience: &state.identity.principal_id(),
            token,
            class: class.as_str(),
            public_key: &req.public_key,
            origin_site_id: origin,
            scopes: &[PUSH_SCOPES[0]],
            signed_at: req.signed_at,
            nonce: &req.nonce,
            custody: "file",
        },
        claimant,
    );
    req
}

/// Admit `forwarder` on this node as a `remote_node` of `site` holding the
/// forwarded-operator attestation scope.
fn admit_forwarding_node(
    state: &ryeos_app::state::AppState,
    forwarder: &lillux::crypto::Ed25519SigningKey,
    site: &str,
    scopes: &[String],
) -> String {
    let vk = forwarder.public_key();
    let fp = lillux::signature::compute_fingerprint(&vk);
    ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
        &state.config.authorized_keys_dir,
        &fp,
        &base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes()),
        &ryeos_node_runtime::identity::GrantContent::for_tests("forwarding-node", scopes),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        site,
        state.identity.signing_key(),
    )
    .unwrap();
    fp
}

fn attestation_scopes() -> Vec<String> {
    vec![ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE.to_string()]
}

/// Co-sign `req` as `forwarder`, which speaks for `site`, the way an origin
/// node attests a principal's claim.
fn cosign(
    state: &ryeos_app::state::AppState,
    req: &mut admission_claim::Request,
    token: &str,
    claimant: &lillux::crypto::Ed25519SigningKey,
    forwarder: &lillux::crypto::Ed25519SigningKey,
    site: &str,
) {
    let audience = state.identity.principal_id();
    let claim = admission_claim::claim_string(
        &audience,
        &lillux::cas::sha256_hex(token.as_bytes()),
        req.principal_class,
        &req.public_key,
        req.origin_site_id.as_deref(),
        &req.scopes,
        req.signed_at,
        &req.nonce,
        req.custody,
    );
    let forwarder_fp = lillux::signature::compute_fingerprint(&forwarder.public_key());
    let key_id = format!("fp:{forwarder_fp}");
    let hash = admission_claim::cosignature_content_hash(
        &audience,
        &lillux::cas::sha256_hex(claim.as_bytes()),
        req.signed_at,
        &req.nonce,
        &lillux::signature::compute_fingerprint(&claimant.public_key()),
        &req.signature,
        &key_id,
        site,
    );
    let signature = forwarder.sign(hash.as_bytes());
    req.forwarding_key_id = Some(key_id);
    req.forwarding_signature =
        Some(base64::engine::general_purpose::STANDARD.encode(signature.as_bytes()));
}

fn refusal_code(result: &Result<serde_json::Value, HandlerError>) -> String {
    match result {
        Err(HandlerError::Structured { code, .. }) => code.clone(),
        other => panic!("expected a typed refusal, got {other:?}"),
    }
}

const PRINCIPAL_TOKEN: ClassFixture = ClassFixture {
    token: "principal-token",
    class: "remote_principal",
    origin: Some("site:home"),
    grant_lifetime_secs: None,
};

#[tokio::test]
async fn principal_token_requires_principal_and_node_cosignature() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    write_class_token(&state, &PRINCIPAL_TOKEN, 5);
    let token = PRINCIPAL_TOKEN.token;
    let (toml, _) = token_file_paths(&state, token);
    let principal = lillux::crypto::Ed25519SigningKey::generate();
    let home_node = lillux::crypto::Ed25519SigningKey::generate();
    let other_node = lillux::crypto::Ed25519SigningKey::generate();
    let unadmitted_node = lillux::crypto::Ed25519SigningKey::generate();
    admit_forwarding_node(&state, &home_node, "site:home", &attestation_scopes());
    admit_forwarding_node(&state, &other_node, "site:elsewhere", &attestation_scopes());
    let state = Arc::new(state);
    let claim = |state: &ryeos_app::state::AppState| {
        class_claim(
            state,
            token,
            &principal,
            AuthorizedKeyPrincipalClass::RemotePrincipal,
            Some("site:home"),
        )
    };

    // The principal's signature alone is not enough.
    let alone = admission_claim::handle(claim(&state), state.clone()).await;
    assert_eq!(refusal_code(&alone), "admission_cosignature_missing");

    // A co-signature from a node that is not admitted here is refused.
    let mut req = claim(&state);
    cosign(
        &state,
        &mut req,
        token,
        &principal,
        &unadmitted_node,
        "site:home",
    );
    let unadmitted = admission_claim::handle(req, state.clone()).await;
    assert_eq!(refusal_code(&unadmitted), "admission_cosignature_invalid");

    // A node admitted for another site cannot attest for the token's site.
    let mut req = claim(&state);
    cosign(
        &state,
        &mut req,
        token,
        &principal,
        &other_node,
        "site:home",
    );
    let wrong_site = admission_claim::handle(req, state.clone()).await;
    assert_eq!(refusal_code(&wrong_site), "admission_cosignature_invalid");

    // A co-signature over a different claim signature does not transfer.
    let mut req = claim(&state);
    cosign(&state, &mut req, token, &principal, &home_node, "site:home");
    req.nonce = "another-nonce".to_string();
    let replayed = admission_claim::handle(req, state.clone()).await;
    assert!(replayed.is_err());

    // None of the refusals burned the token.
    assert!(
        toml.is_file(),
        "refused claims must leave the token claimable"
    );

    let mut req = claim(&state);
    cosign(&state, &mut req, token, &principal, &home_node, "site:home");
    let response = admission_claim::handle(req, state.clone()).await.unwrap();
    assert_eq!(response["principal_class"], "remote_principal");
    assert_eq!(response["origin_site_id"], "site:home");
    let fingerprint = response["fingerprint"].as_str().unwrap();
    let grant = std::fs::read_to_string(
        state
            .config
            .authorized_keys_dir
            .join(format!("{fingerprint}.toml")),
    )
    .unwrap();
    assert!(grant.contains("principal_class = \"remote_principal\""));
    assert!(grant.contains("origin_site_id = \"site:home\""));
    assert!(grant.contains(&format!("principal = \"fp:{fingerprint}\"")));

    // Single use.
    let mut again = claim(&state);
    cosign(
        &state,
        &mut again,
        token,
        &principal,
        &home_node,
        "site:home",
    );
    let reused = admission_claim::handle(again, state).await;
    assert!(matches!(reused, Err(HandlerError::Forbidden(_))));
}

#[tokio::test]
async fn node_token_cannot_admit_principal_class_and_the_reverse() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let node_token = ClassFixture {
        token: "node-token",
        class: "remote_node",
        origin: None,
        grant_lifetime_secs: None,
    };
    write_class_token(&state, &node_token, 5);
    write_class_token(&state, &PRINCIPAL_TOKEN, 5);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let state = Arc::new(state);

    let principal_claim_on_node_token = admission_claim::handle(
        class_claim(
            &state,
            node_token.token,
            &claimant,
            AuthorizedKeyPrincipalClass::RemotePrincipal,
            Some("site:home"),
        ),
        state.clone(),
    )
    .await;
    assert_eq!(
        refusal_code(&principal_claim_on_node_token),
        "admission_class_mismatch"
    );

    let node_claim_on_principal_token = admission_claim::handle(
        class_claim(
            &state,
            PRINCIPAL_TOKEN.token,
            &claimant,
            AuthorizedKeyPrincipalClass::RemoteNode,
            Some("site:home"),
        ),
        state.clone(),
    )
    .await;
    assert_eq!(
        refusal_code(&node_claim_on_principal_token),
        "admission_class_mismatch"
    );

    // Neither refusal consumed a token.
    assert!(token_file_paths(&state, node_token.token).0.is_file());
    assert!(token_file_paths(&state, PRINCIPAL_TOKEN.token).0.is_file());
}

#[tokio::test]
async fn principal_token_refuses_a_claim_for_another_origin_site() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    write_class_token(&state, &PRINCIPAL_TOKEN, 5);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let forwarder = lillux::crypto::Ed25519SigningKey::generate();
    admit_forwarding_node(&state, &forwarder, "site:elsewhere", &attestation_scopes());
    let mut req = class_claim(
        &state,
        PRINCIPAL_TOKEN.token,
        &claimant,
        AuthorizedKeyPrincipalClass::RemotePrincipal,
        Some("site:elsewhere"),
    );
    cosign(
        &state,
        &mut req,
        PRINCIPAL_TOKEN.token,
        &claimant,
        &forwarder,
        "site:elsewhere",
    );
    let result = admission_claim::handle(req, Arc::new(state)).await;
    assert_eq!(refusal_code(&result), "admission_origin_site_mismatch");
}

#[tokio::test]
async fn forwarding_node_without_attestation_scope_cannot_cosign() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    write_class_token(&state, &PRINCIPAL_TOKEN, 5);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let forwarder = lillux::crypto::Ed25519SigningKey::generate();
    admit_forwarding_node(
        &state,
        &forwarder,
        "site:home",
        &[PUSH_SCOPES[0].to_string()],
    );
    let mut req = class_claim(
        &state,
        PRINCIPAL_TOKEN.token,
        &claimant,
        AuthorizedKeyPrincipalClass::RemotePrincipal,
        Some("site:home"),
    );
    cosign(
        &state,
        &mut req,
        PRINCIPAL_TOKEN.token,
        &claimant,
        &forwarder,
        "site:home",
    );
    let result = admission_claim::handle(req, Arc::new(state)).await;
    assert_eq!(refusal_code(&result), "admission_cosignature_invalid");
}

#[tokio::test]
async fn old_format_token_gets_the_one_invalid_token_refusal() {
    ryeos_engine::skip_without_live_bundles!();
    // Version 3 tokens record no minter and version 4 tokens a membership
    // class rather than a role, so an unclaimed one is refused like any older
    // format and is minted again.
    for version in [1, 3, 4] {
        let (_tmp, _state_owner, state) =
            test_state::build_test_state_with_bundles_and_hosted_policy(600);
        let old = ClassFixture {
            token: "old-token",
            class: "remote_node",
            origin: None,
            grant_lifetime_secs: None,
        };
        write_class_token(&state, &old, version);
        let claimant = lillux::crypto::Ed25519SigningKey::generate();
        let req = class_claim(
            &state,
            old.token,
            &claimant,
            AuthorizedKeyPrincipalClass::RemoteNode,
            Some("site:home"),
        );
        let result = admission_claim::handle(req, Arc::new(state)).await;
        assert!(
            matches!(&result, Err(HandlerError::Forbidden(message))
                if message == "invalid or already-used admission token"),
            "version {version}: {result:?}"
        );
    }
}

#[tokio::test]
async fn a_token_asking_for_more_than_its_roles_lifetime_is_capped_at_claim() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let long = ClassFixture {
        token: "long-lifetime-token",
        class: "local_client",
        origin: None,
        grant_lifetime_secs: Some(10_000_000_000),
    };
    write_class_token(&state, &long, 5);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let req = class_claim(
        &state,
        long.token,
        &claimant,
        AuthorizedKeyPrincipalClass::LocalClient,
        None,
    );
    let state = Arc::new(state);
    let before = now_unix();
    admission_claim::handle(req, state.clone()).await.unwrap();
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &lillux::signature::compute_fingerprint(&claimant.public_key()),
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .unwrap();
    let ryeos_node_runtime::identity::GrantExpiry::At(expires) = grant.expires_at else {
        panic!("a token's grant must end");
    };
    let role = ryeos_node_runtime::role::Role::read_live(
        &state.engine,
        "full",
        state.identity.fingerprint(),
    )
    .unwrap();
    let Some(ryeos_node_runtime::role::RoleLifetime::Secs(lifetime)) = role.lifetime else {
        panic!("the shipped full role states its lifetime");
    };
    assert!(expires >= before + lifetime && expires <= before + lifetime + 60);
}

#[tokio::test]
async fn local_client_token_admits_a_local_client_grant_without_origin_site() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let local = ClassFixture {
        token: "local-client-token",
        class: "local_client",
        origin: None,
        grant_lifetime_secs: Some(3600),
    };
    write_class_token(&state, &local, 5);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let state = Arc::new(state);

    let with_origin = admission_claim::handle(
        class_claim(
            &state,
            local.token,
            &claimant,
            AuthorizedKeyPrincipalClass::LocalClient,
            Some("site:home"),
        ),
        state.clone(),
    )
    .await;
    assert_eq!(refusal_code(&with_origin), "admission_origin_site_mismatch");

    let response = admission_claim::handle(
        class_claim(
            &state,
            local.token,
            &claimant,
            AuthorizedKeyPrincipalClass::LocalClient,
            None,
        ),
        state.clone(),
    )
    .await
    .unwrap();
    assert_eq!(response["principal_class"], "local_client");
    let fingerprint = response["fingerprint"].as_str().unwrap();
    let grant = std::fs::read_to_string(
        state
            .config
            .authorized_keys_dir
            .join(format!("{fingerprint}.toml")),
    )
    .unwrap();
    assert!(grant.contains("principal_class = \"local_client\""));
    assert!(!grant.contains("origin_site_id"));
}

/// The current grant of the bare-hex `fingerprint` on this node.
fn current_grant(
    state: &ryeos_app::state::AppState,
    fingerprint: &str,
) -> ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant {
    ryeos_node_runtime::identity::inspect_authorized_keys(
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .unwrap()
    .into_iter()
    .find(|inspection| inspection.name == fingerprint)
    .map(|inspection| match inspection.state {
        ryeos_node_runtime::identity::GrantFileState::Current(grant) => *grant,
        other => panic!("{fingerprint}: grant is not current: {other:?}"),
    })
    .unwrap_or_else(|| panic!("no grant for {fingerprint}"))
}

/// A token whose role asks where the holder's key is held is claimed only
/// with the claimant's custody stated: without it the claim is refused,
/// typed, and the token stays unclaimed.
#[tokio::test]
async fn a_claim_for_a_custody_conditioned_role_without_custody_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    let token = "no-custody-token";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let mut req = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, None);
    req.custody = None;
    req.signature = sign_claim(
        ClaimToSign {
            audience: &state.identity.principal_id(),
            token,
            class: "remote_node",
            public_key: &req.public_key,
            origin_site_id: req.origin_site_id.as_deref(),
            scopes: &req.scopes.iter().map(String::as_str).collect::<Vec<_>>(),
            signed_at: req.signed_at,
            nonce: &req.nonce,
            custody: "",
        },
        &claimant,
    );
    let result = admission_claim::handle(req, Arc::new(state.clone())).await;
    assert_eq!(refusal_code(&result), "grant_custody_missing");
    assert!(token_file_paths(&state, token).0.is_file());
}

/// A claim with the claimant's custody stated is admitted; the grant gives
/// the token's role and records the statement, and the role's custody
/// condition is met by the key's requests on that statement alone.
#[tokio::test]
async fn a_claim_with_custody_records_it_and_the_role_capability_is_usable() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    test_state::start_authority_log(&state);
    let token = "custody-token";
    write_admission_token_file(&state, token, PUSH_SCOPES, None, 600);
    let claimant = lillux::crypto::Ed25519SigningKey::generate();
    let req = signed_claim_request(&state, token, &claimant, PUSH_SCOPES, None);
    let response = admission_claim::handle(req, Arc::new(state.clone()))
        .await
        .unwrap();
    let fingerprint = response["fingerprint"].as_str().unwrap();
    let grant = current_grant(&state, fingerprint);
    assert_eq!(grant.content.roles, vec!["full".to_owned()]);
    assert_eq!(grant.issued.custody, Some(KeyCustody::File));

    let role = ryeos_node_runtime::role::Role::read_live(
        &state.engine,
        "full",
        state.identity.fingerprint(),
    )
    .unwrap();
    let facts = ryeos_node_runtime::condition::RequestFacts {
        custody: ryeos_node_runtime::condition::key_custody(
            &state.config.app_root,
            state.identity.fingerprint(),
            &state.engine.trust_store,
            fingerprint,
            grant.issued.custody,
        ),
        ..Default::default()
    };
    for capability in &role.capabilities {
        ryeos_node_runtime::condition::judge_all(&capability.conditions, &facts)
            .unwrap_or_else(|unmet| panic!("{}: {unmet}", capability.name));
    }
    let unstated = ryeos_node_runtime::condition::RequestFacts::default();
    assert!(
        role.capabilities.iter().any(|capability| {
            ryeos_node_runtime::condition::judge_all(&capability.conditions, &unstated).is_err()
        }),
        "the role's custody condition must judge the stated custody"
    );
}

/// A minter whose covering entry carries a condition the role's entry lacks
/// does not hold that entry to pass on: an operator holding the `full` role
/// (custody file, hardware store or node volume file) cannot mint the
/// `node-own` role (node volume file only).
#[tokio::test]
async fn a_minter_whose_entry_carries_a_condition_the_role_lacks_is_refused() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _state_owner, mut state) =
        test_state::build_test_state_with_bundles_and_hosted_policy(600);
    // The token ceiling is the role minted, so only the minter's own holding
    // can refuse it.
    state.node_policy = Arc::new((*state.node_policy).clone().with_test_record(
        ryeos_node_runtime::node_policy::caller_roles_record_with_token_ceiling("node-own"),
    ));
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .unwrap();
    let identity = state
        .engine
        .trust_store
        .owner_for(operator.fingerprint())
        .expect("the operator's identity")
        .principal;
    let mut content =
        ryeos_node_runtime::identity::GrantContent::direct_any(identity.clone(), "operator", &[]);
    content.roles = vec!["full".to_owned()];
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        operator.fingerprint(),
        &base64::engine::general_purpose::STANDARD.encode(operator.verifying_key().raw_bytes()),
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
    let context = operator_context(&state);
    let state = Arc::new(state);
    let error = ryeos_api::handlers::admission_token::handle(
        mint_request(AuthorizedKeyPrincipalClass::LocalClient, "node-own"),
        context,
        state.clone(),
    )
    .await
    .expect_err("the operator's entry carries a custody the node-own entry lacks");
    assert_eq!(refusal_of(&error), ("issuer_not_holding".to_owned(), 403));
    assert_eq!(minted_tokens(&state), 0);
}
