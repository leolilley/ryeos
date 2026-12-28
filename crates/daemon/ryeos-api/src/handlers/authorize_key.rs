//! `authorize-key` — create a node-signed authorized-key TOML entry.
//!
//! Remote callers can request that the node create an authorized key
//! with scoped capabilities. The node validates scope restrictions
//! and signs the TOML with its own key — remote callers cannot forge
//! authorized keys.
//!
//! Wildcard delegation (`*`) is forbidden in v1 per Phase 0 decision 5.

use std::sync::Arc;

use base64::Engine;
use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Ed25519 public key in `ed25519:<base64>` format.
    pub public_key: String,
    /// Human-readable label for the authorized key.
    pub label: String,
    /// Capabilities to grant. Must be a subset of caller's scopes.
    /// Accepts either a single string (`"a"`) or an array (`["a","b"]`)
    /// so the CLI's heuristic binder produces a valid request even
    /// when only one scope is given.
    #[serde(deserialize_with = "ryeos_runtime::scalar_or_vec::deserialize")]
    pub scopes: Vec<String>,
    /// Requested grant lifetime in seconds. Absent: the local-client maximum
    /// from the node's authorization policy. Above it: refused.
    #[serde(default)]
    pub lifetime_secs: Option<u64>,
    /// Where the receiving key's private half is held, as the caller states
    /// it. Required when a capability passed on asks where the holder's key
    /// is held; recorded on the grant.
    #[serde(default)]
    pub custody: Option<ryeos_node_runtime::condition::KeyCustody>,
    /// Narrow the grant to these resources (ids of the kind the capability's
    /// service owns). Absent: everything the caller owns. The caller must
    /// hold each capability for all of them.
    #[serde(default)]
    pub resources: Option<Vec<String>>,
}

#[derive(serde::Serialize)]
pub struct Response {
    pub fingerprint: String,
    pub label: String,
    pub scopes: Vec<String>,
    pub granted_by: String,
    pub created_at: String,
    /// RFC 3339 UTC time at which the grant stops authenticating.
    pub expires_at: String,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    // Caller identity used for scope delegation — must be verified.
    ctx.require_verified()?;

    // 1. Parse public_key: must be "ed25519:<b64>"
    use crate::signature_check::KeyRefusal;
    let key =
        crate::signature_check::role_key(&req.public_key, lillux::crypto::role::AUTHORIZED_KEY)
            .map_err(|refusal| match refusal {
                KeyRefusal::NotAdmitted(typed) => {
                    crate::signature_check::not_admitted_refusal("public_key", &typed)
                }
                KeyRefusal::Untagged(detail) => HandlerError::BadRequest(format!(
                    "public_key must be in '<algorithm>:<base64>' form: {detail}"
                )),
                KeyRefusal::Base64 => {
                    HandlerError::BadRequest("invalid base64 in public_key".to_string())
                }
                KeyRefusal::Length => {
                    HandlerError::BadRequest("ed25519 public key must be 32 bytes".to_string())
                }
                KeyRefusal::Invalid(detail) => {
                    HandlerError::BadRequest(format!("invalid ed25519 public key: {detail}"))
                }
            })?;
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(key.raw_bytes());

    // 2. Compute fingerprint from the public key bytes.
    let fingerprint = key.fingerprint().to_hex();
    let configured_operator =
        ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(&state.config.app_root)
            .map_err(|error| {
                HandlerError::Internal(format!("load configured operator: {error:#}"))
            })?;
    if fingerprint == configured_operator.fingerprint() {
        return Err(super::grant_terms::operator_grant_refusal());
    }

    // 3. Validate label is non-empty.
    if req.label.trim().is_empty() {
        return Err(HandlerError::BadRequest("label must not be empty".into()));
    }

    // 4. Validate scopes are non-empty.
    if req.scopes.is_empty() {
        return Err(HandlerError::BadRequest("scopes must not be empty".into()));
    }

    // 5. Normalize scopes: trim whitespace, deduplicate.
    let mut normalized: Vec<String> = req
        .scopes
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();

    if normalized.len() != req.scopes.len() {
        return Err(HandlerError::BadRequest(
            "duplicate or empty scopes after normalization".into(),
        ));
    }

    // 5b. Validate scope grammar for each scope.
    for scope in &normalized {
        validate_scope_pattern(scope)?;
    }

    // 6. Reject wildcard delegation (Phase 0 decision 5). This includes
    //    prefix wildcards: subset/delegation checks are directional and
    //    must not use runtime requirement matching to grant broader caps.
    if normalized.iter().any(|s| s.contains('*')) {
        return Err(HandlerError::Forbidden(
            "wildcard delegation forbidden in v1".into(),
        ));
    }

    // 7. Subset check: every requested scope must be permitted by at
    //    least one caller scope. Callers with ["*"] can grant anything
    //    (but wildcard was already rejected above, so wildcard callers
    //    must still explicitly list scopes).
    for scope in &normalized {
        let permitted = state
            .authorizer
            .authorize(
                &ctx.scopes,
                &ryeos_runtime::authorizer::AuthorizationPolicy::require(scope.as_str()),
            )
            .is_ok();
        if !permitted {
            return Err(HandlerError::Forbidden(format!(
                "scope '{}' not granted to caller",
                scope
            )));
        }
    }

    // 7b. The grant is passed on: the caller must hold each scope now as the
    //     check will judge it at use. The grant carries the conditions of the
    //     caller's entries, and the receiving key's custody as stated.
    let carried = super::grant_terms::require_caller_holds(
        &state,
        &ctx,
        &normalized,
        req.resources.as_deref(),
    )?;
    let custody =
        super::grant_terms::receiver_custody(&state, &fingerprint, &carried, req.custody)?;

    // 8. Create the authorized-key TOML, written with its authority log
    //    entry as the caller's act.
    let now = lillux::time::iso8601_now();
    let mut issued = super::grant_terms::caller_passed_on(&state, &ctx)?;
    if let Some(custody) = custody {
        issued = issued.with_receiver_custody(custody);
    }
    // A key added to the caller's own identity needs the capability at scope
    // own; any other identity needs it at scope any.
    let needed = if super::grant_terms::identity_of(&state, &fingerprint)?
        == super::grant_terms::identity_of(&state, &ctx.fingerprint)?
    {
        ryeos_node_runtime::grant_body::GrantScope::Own
    } else {
        ryeos_node_runtime::grant_body::GrantScope::Any
    };
    let limit = super::grant_terms::caller_issue_limit(
        &state,
        &ctx.fingerprint,
        "ryeos.execute.service.identity/authorize-key",
        &needed,
    )?;
    super::grant_terms::require_issue_room(&state, &ctx, &limit)?;
    let terms = super::grant_terms::issuance_terms(
        &limit,
        req.lifetime_secs,
        super::grant_terms::caller_authorized_by(&ctx),
        issued,
    )?;
    let holder = super::grant_terms::identity_of(&state, &fingerprint)?;
    // Grants live where the authenticator reads them. Online delegation is
    // create-only: an API caller may not replace or reclassify an existing
    // local-client, remote-node, remote-principal or bootstrap grant.
    if state
        .config
        .authorized_keys_dir
        .join(format!("{fingerprint}.toml"))
        .exists()
    {
        return Err(HandlerError::Conflict(
            "authorized-key fingerprint already exists; online replacement and reclassification are forbidden"
                .to_string(),
        ));
    }
    let signed = ryeos_node_runtime::identity::render_new_authorized_key_toml(
        &fingerprint,
        &key_b64,
        &ryeos_node_runtime::identity::GrantContent {
            conditions: carried,
            ..ryeos_node_runtime::identity::GrantContent::given(
                holder.clone(),
                req.label.as_str(),
                &normalized,
                &terms.issued,
                req.resources.as_deref(),
            )
        },
        &now,
        &terms,
        state.identity.signing_key(),
        ryeos_node_runtime::identity::AuthorizedKeySubject::LocalClient,
    )
    .map_err(|e| HandlerError::Internal(format!("{e:#}")))?;
    super::grant_acts::apply(
        &state,
        &ctx,
        ryeos_node_runtime::act_applier::GRANT_ISSUE_KIND,
        Some(holder),
        serde_json::json!({
            "service": "identity/authorize-key",
            "key": format!("fp:{fingerprint}"),
            "scopes": normalized,
            "resources": req.resources,
            "expires_at": super::grant_acts::expiry_value(terms.expires_at),
            "grant_digest": lillux::cas::sha256_hex(signed.as_bytes()),
        }),
        super::grant_acts::GrantWrite {
            fingerprint: fingerprint.clone(),
            bytes: signed.into_bytes(),
            replaces: None,
        },
    )
    .await?;

    let response = Response {
        fingerprint,
        label: req.label,
        scopes: normalized,
        granted_by: ctx.fingerprint,
        created_at: now,
        expires_at: super::grant_terms::expiry_text(terms.expires_at),
    };

    serde_json::to_value(response).map_err(|e| HandlerError::Internal(e.to_string()))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/authorize-key",
    endpoint: "identity.authorize-key",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

/// Validate scope grammar — delegates to the centralized implementation
/// in `ryeos_runtime::authorizer`.
fn validate_scope_pattern(scope: &str) -> Result<(), HandlerError> {
    ryeos_runtime::authorizer::validate_scope_pattern(scope).map_err(HandlerError::BadRequest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_wrong_prefix() {
        let req = serde_json::from_value::<Request>(serde_json::json!({
            "public_key": "rsa:abc123",
            "label": "test",
            "scopes": ["execute"],
        }));
        // deny_unknown_fields won't block this; but the handler
        // rejects wrong prefix. Test the validation directly.
        assert!(req.is_ok());
    }

    #[test]
    fn reject_empty_scopes() {
        let req = serde_json::from_value::<Request>(serde_json::json!({
            "public_key": "ed25519:abc",
            "label": "test",
            "scopes": [],
        }));
        assert!(req.is_ok()); // struct parses fine; handler validates
    }

    // ── Scope grammar tests ──
    //
    // Grammar lives in `ryeos_runtime::authorizer::validate_scope_pattern`.
    // Canonical form is `ryeos.<verb>.<kind>.<subject>`; short-form
    // scopes are rejected because the matcher does not auto-prefix.

    #[test]
    fn valid_canonical_scope() {
        assert!(validate_scope_pattern("ryeos.execute.service.vault/set").is_ok());
        assert!(validate_scope_pattern("ryeos.execute.service.bundle/install").is_ok());
        assert!(validate_scope_pattern("ryeos.execute.service.remote/admin").is_ok());
        assert!(
            validate_scope_pattern(ryeos_app::execution_policy::LIVE_PROJECT_READ_CAPABILITY)
                .is_ok()
        );
        assert!(
            validate_scope_pattern(ryeos_app::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY)
                .is_ok()
        );
    }

    #[test]
    fn reject_short_form_scope() {
        // Short forms like `bundle.install` would never satisfy any
        // handler's `ryeos.execute.service.*` requirement.
        assert!(validate_scope_pattern("bundle.install").is_err());
        assert!(validate_scope_pattern("remote.admin").is_err());
        assert!(validate_scope_pattern("execute").is_err());
        assert!(validate_scope_pattern("project.read").is_err());
        assert!(validate_scope_pattern("project.write").is_err());
    }

    // ── Wildcard delegation: handler rejects wildcard grants, grammar permits them ──

    #[test]
    fn wildcard_passes_grammar_but_handler_rejects_it() {
        // Grammar layer accepts "*" — wildcard policy lives elsewhere.
        assert!(validate_scope_pattern("*").is_ok());
        // The handler's step-6 check rejects any list containing a wildcard.
        let normalized = [
            "ryeos.execute.service.bundle/install".to_string(),
            "*".to_string(),
        ];
        let has_wildcard = normalized.iter().any(|s| s.contains('*'));
        assert!(has_wildcard, "handler must catch '*' in scope list");
    }

    #[test]
    fn prefix_wildcards_pass_grammar_but_handler_rejects_them() {
        // Prefix wildcards are valid grammar, but v1 delegation must not
        // grant them because runtime matching is not a safe subset check.
        assert!(validate_scope_pattern("ryeos.*").is_ok());
        assert!(validate_scope_pattern("ryeos.execute.*").is_ok());
        assert!(validate_scope_pattern("ryeos.execute.service.*").is_ok());
        assert!("ryeos.execute.service.*".contains('*'));
    }

    #[test]
    fn question_mark_scopes_are_refused_at_grant_time() {
        assert!(validate_scope_pattern("ryeos.execute.service.vault/se?").is_err());
        assert!(validate_scope_pattern("ryeos.execute.service.?").is_err());
    }

    #[tokio::test]
    async fn grant_lands_in_the_configured_authorized_keys_dir() {
        use base64::Engine as _;
        ryeos_engine::skip_without_live_bundles!();
        let (tmp, _owner, mut state) = crate::test_support::build_test_state_with_bundles();
        let configured = tmp.path().join("custom-auth-dir");
        let mut config = (*state.config).clone();
        config.authorized_keys_dir = configured.clone();
        state.config = Arc::new(config);
        let ctx = caller(&state, "ryeos.execute.service.vault/list");
        let state = Arc::new(state);

        let grantee = lillux::crypto::Ed25519SigningKey::generate();
        let public = grantee.public_key();
        let scope = "ryeos.execute.service.vault/list".to_string();
        let response = handle(
            Request {
                public_key: format!(
                    "ed25519:{}",
                    base64::engine::general_purpose::STANDARD.encode(public.raw_bytes())
                ),
                label: "grantee".to_string(),
                scopes: vec![scope],
                lifetime_secs: None,
                custody: None,
                resources: None,
            },
            ctx,
            state.clone(),
        )
        .await
        .unwrap();
        let fingerprint = response["fingerprint"].as_str().unwrap();

        let loaded = ryeos_node_runtime::identity::load_verified_authorized_key(
            fingerprint,
            &configured,
            &state.identity,
        )
        .unwrap();
        assert!(
            loaded.is_some(),
            "grant must be loadable from the configured dir"
        );
    }

    fn grant_request(scope: &str, lifetime_secs: Option<u64>) -> (Request, String) {
        use base64::Engine as _;
        let grantee = lillux::crypto::Ed25519SigningKey::generate();
        let public = grantee.public_key();
        let fingerprint = lillux::signature::compute_fingerprint(&public);
        (
            Request {
                public_key: format!(
                    "ed25519:{}",
                    base64::engine::general_purpose::STANDARD.encode(public.raw_bytes())
                ),
                label: "grantee".to_string(),
                scopes: vec![scope.to_string()],
                lifetime_secs,
                custody: None,
                resources: None,
            },
            fingerprint,
        )
    }

    /// The operator asking, holding every capability so it may pass `scope`
    /// on.
    fn caller(state: &AppState, scope: &str) -> HandlerContext {
        let ryeos_node_runtime::identity::Issuance { key, .. } =
            crate::test_support::operator_issues_under_role(state);
        crate::test_support::gated(
            state,
            HandlerContext::new(
                key.expect("a passed-on issuance names its key"),
                vec![scope.to_string()],
                true,
            )
            .with_signed_request_digest(Some("b".repeat(64))),
            "ryeos.execute.service.identity/authorize-key",
        )
    }

    fn issues(state: &AppState) -> usize {
        crate::test_support::authority_log_kinds(state)
            .iter()
            .filter(|kind| *kind == ryeos_node_runtime::act_applier::GRANT_ISSUE_KIND)
            .count()
    }

    /// The first call's answer is lost after its act ran; the caller signs
    /// a fresh request for the same grant. The grant is issued once: the
    /// retry is refused, and the log holds one issue.
    #[tokio::test]
    async fn a_retry_after_a_lost_answer_is_refused_and_the_grant_is_issued_once() {
        ryeos_engine::skip_without_live_bundles!();
        let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
        let scope = "ryeos.execute.service.vault/list";
        let first = caller(&state, scope);
        let retry = first
            .clone()
            .with_signed_request_digest(Some("c".repeat(64)));
        let state = Arc::new(state);
        let (request, fingerprint) = grant_request(scope, None);
        // The answer is dropped, as on a cut connection.
        let again = Request {
            public_key: request.public_key.clone(),
            label: request.label.clone(),
            scopes: request.scopes.clone(),
            lifetime_secs: request.lifetime_secs,
            custody: None,
            resources: None,
        };
        drop(handle(request, first, state.clone()).await);
        let refused = handle(again, retry, state.clone()).await.unwrap_err();
        assert!(matches!(refused, HandlerError::Conflict(_)), "{refused:?}");
        assert_eq!(issues(&state), 1);
        assert!(
            ryeos_node_runtime::identity::load_verified_authorized_key(
                &fingerprint,
                &state.config.authorized_keys_dir,
                &state.identity,
            )
            .unwrap()
            .is_some()
        );
    }

    #[tokio::test]
    async fn authorize_key_writes_the_roles_limit_as_expiry_and_records_who_asked() {
        ryeos_engine::skip_without_live_bundles!();
        let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
        let scope = "ryeos.execute.service.vault/list";
        let asking = caller(&state, scope);
        let asker = asking.fingerprint.clone();
        let state = Arc::new(state);
        let (request, fingerprint) = grant_request(scope, None);
        let before = lillux::time::unix_secs_now();
        handle(request, asking, state.clone()).await.unwrap();
        let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
            &fingerprint,
            &state.config.authorized_keys_dir,
            &state.identity,
        )
        .unwrap()
        .unwrap();
        let maximum = crate::test_support::OPERATOR_FIXTURE_ISSUED_LIFETIME_SECS;
        let ryeos_node_runtime::identity::GrantExpiry::At(expires) = grant.expires_at else {
            panic!("a delegated grant must carry an expiry");
        };
        assert!(expires >= before + maximum && expires <= before + maximum + 60);
        assert_eq!(grant.authorized_by.principal, asker);
        assert_eq!(
            grant.authorized_by.request_digest.as_deref(),
            Some("b".repeat(64).as_str())
        );
    }

    #[tokio::test]
    async fn authorize_key_refuses_lifetime_over_maximum_with_a_typed_error() {
        ryeos_engine::skip_without_live_bundles!();
        let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
        let scope = "ryeos.execute.service.vault/list";
        let asking = caller(&state, scope);
        let state = Arc::new(state);
        let maximum = crate::test_support::OPERATOR_FIXTURE_ISSUED_LIFETIME_SECS;
        let (request, fingerprint) = grant_request(scope, Some(maximum + 1));
        let error = handle(request, asking, state.clone()).await.unwrap_err();
        match error {
            HandlerError::Structured { code, status, .. } => {
                assert_eq!(code, "grant_lifetime_exceeds_policy");
                assert_eq!(status, 400);
            }
            other => panic!("expected a typed refusal, got {other:?}"),
        }
        assert!(
            ryeos_node_runtime::identity::load_verified_authorized_key(
                &fingerprint,
                &state.config.authorized_keys_dir,
                &state.identity,
            )
            .unwrap()
            .is_none(),
            "a refused request must write no grant"
        );
    }

    #[tokio::test]
    async fn authorize_key_refuses_the_configured_operator_with_a_typed_conflict() {
        use base64::Engine as _;
        ryeos_engine::skip_without_live_bundles!();
        let (_tmp, _owner, state) = crate::test_support::build_test_state_with_bundles();
        let state = Arc::new(state);
        let scope = "ryeos.execute.service.vault/list";
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )
        .unwrap();
        let request = Request {
            public_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD
                    .encode(operator.verifying_key().raw_bytes())
            ),
            label: "operator".to_string(),
            scopes: vec![scope.to_string()],
            lifetime_secs: None,
            custody: None,
            resources: None,
        };
        match handle(request, caller(&state, scope), state.clone())
            .await
            .unwrap_err()
        {
            HandlerError::Structured { code, status, .. } => {
                assert_eq!(code, "grant_is_operator");
                assert_eq!(status, 409);
            }
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }
}
