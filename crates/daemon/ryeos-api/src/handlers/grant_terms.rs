//! Shared issuance rules for handlers that write or renew a node-signed
//! authorized-key grant: the lifetime comes from the node's signed
//! authorization policy, the provenance from the authenticated caller, and
//! every refusal is typed and names its cure.

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{
    AuthorizedBy, AuthorizedKeyRenewError, AuthorizedKeyRevokeError, GrantExpiry,
    GrantLifetimeError, GrantTerms, Issuance, PrincipalId,
};
use ryeos_node_runtime::node_policy::sections::authorization::NodeAuthorizationPolicy;

use crate::handler_error::HandlerError;

/// The node's compiled authorization policy.
pub(crate) fn authorization_policy(
    state: &AppState,
) -> Result<NodeAuthorizationPolicy, HandlerError> {
    state
        .node_policy
        .require::<NodeAuthorizationPolicy>()
        .copied()
        .map_err(|error| HandlerError::Internal(format!("load authorization policy: {error:#}")))
}

/// Who asked for a grant: the authenticated caller and the signed request
/// that carried the ask.
pub(crate) fn caller_authorized_by(context: &HandlerContext) -> AuthorizedBy {
    AuthorizedBy::principal_request(&context.fingerprint, context.signed_request_digest.clone())
}

/// The identity the key `key` acts for on this node, from the node's
/// ownership resolver.
pub(crate) fn identity_of(state: &AppState, key: &str) -> Result<PrincipalId, HandlerError> {
    ryeos_node_runtime::identity::identity_of_key(&state.engine.trust_store, key)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))
}

/// The node's own identity.
pub(crate) fn node_identity(state: &AppState) -> Result<PrincipalId, HandlerError> {
    identity_of(state, state.identity.fingerprint())
}

/// A grant the authenticated caller passes on from what it holds.
pub(crate) fn caller_passed_on(
    state: &AppState,
    context: &HandlerContext,
) -> Result<Issuance, HandlerError> {
    Ok(Issuance::passed_on(
        identity_of(state, &context.fingerprint)?,
        &context.fingerprint,
    ))
}

/// A grant the caller passes on is judged live against what the caller holds
/// (the issuer chain the check walks at use), so one it could not hold is
/// refused here, typed, rather than written and dead on arrival. Each of
/// `names` is passed on at scope any with no condition and no narrowing.
pub(crate) fn require_caller_holds(
    state: &AppState,
    context: &HandlerContext,
    names: &[String],
) -> Result<(), HandlerError> {
    use ryeos_node_runtime::issuer_chain::{Holding, IssuerRefusal, issuer_holds, live_holdings};
    let issuer = identity_of(state, &context.fingerprint)?;
    let node_fingerprint = state.identity.fingerprint().to_owned();
    let mut source = ryeos_node_runtime::issuer_chain_source::DirectoryIssuerGrants::new(
        &state.config.authorized_keys_dir,
        &state.identity,
        lillux::time::unix_secs_now(),
        |key| {
            state
                .engine
                .trust_store
                .owner_for(key)
                .ok()
                .map(|owner| owner.principal)
        },
        |name| {
            ryeos_node_runtime::role::Role::read_live(&state.engine, name, &node_fingerprint)
                .map_err(|refusal| refusal.to_string())
        },
    )
    .map_err(authority_unavailable)?;
    let held = match live_holdings(&issuer, &mut source) {
        Ok((live, _)) => live,
        Err(IssuerRefusal::Store(cause)) => return Err(authority_unavailable(cause)),
        Err(_) => Vec::new(),
    };
    for name in names {
        let passed = Holding {
            capability: name.clone(),
            scope: ryeos_runtime::grant_check::Scope::Any,
            resources: None,
            conditions: Vec::new(),
            pass_on: true,
            max_hops: None,
        };
        if !issuer_holds(&issuer, &held, &passed) {
            return Err(HandlerError::Structured {
                code: "issuer_not_holding".to_owned(),
                status: 403,
                body: serde_json::json!({
                    "error": format!(
                        "{name} cannot be passed on: {issuer} does not hold it now at scope any \
                         with no condition, or may not pass it on"
                    ),
                    "error_code": "issuer_not_holding",
                    "capability": name,
                }),
            });
        }
    }
    Ok(())
}

/// The node could not read what it needed to judge an issue: its cause, 503.
fn authority_unavailable(cause: String) -> HandlerError {
    HandlerError::Structured {
        code: "authority_unavailable".to_owned(),
        status: 503,
        body: serde_json::json!({
            "error": format!("authority unavailable: {cause}"),
            "error_code": "authority_unavailable",
        }),
    }
}

/// A lifetime request the policy refuses, as a typed 400.
pub(crate) fn lifetime_refusal(error: GrantLifetimeError) -> HandlerError {
    HandlerError::Structured {
        code: error.code().to_owned(),
        status: 400,
        body: serde_json::json!({
            "error": error.to_string(),
            "error_code": error.code(),
        }),
    }
}

/// The refusal for any online attempt to write the configured operator's
/// grant: that grant never lapses and is managed by init and the offline
/// authorization reset, so rewriting it here would silently bound it.
pub(crate) fn operator_grant_refusal() -> HandlerError {
    let message = "the configured operator's grant is managed by `ryeos init` and \
                   `ryeos node reset authorization`; it cannot be written or reclassified \
                   through authorize-key or authorize-client";
    HandlerError::Structured {
        code: "grant_is_operator".to_owned(),
        status: 409,
        body: serde_json::json!({
            "error": message,
            "error_code": "grant_is_operator",
        }),
    }
}

/// A renewal the node refuses, as a typed refusal: 404 for a missing grant,
/// 403 for a caller who may not renew it, 400 for the operator grant.
pub(crate) fn renewal_refusal(error: &AuthorizedKeyRenewError) -> HandlerError {
    let status = match error {
        AuthorizedKeyRenewError::NotFound { .. } => 404,
        AuthorizedKeyRenewError::NotGranterOrOperator { .. }
        | AuthorizedKeyRenewError::ScopesNoLongerCovered { .. } => 403,
        AuthorizedKeyRenewError::NeverExpires => 400,
    };
    HandlerError::Structured {
        code: error.code().to_owned(),
        status,
        body: serde_json::json!({
            "error": error.to_string(),
            "error_code": error.code(),
        }),
    }
}

/// A revocation the node refuses, as a typed refusal: 404 for a missing
/// grant, 403 for a caller who may not revoke it, 409 for the operator grant
/// (offline only), 400 for a missing reason.
pub(crate) fn revocation_refusal(error: &AuthorizedKeyRevokeError) -> HandlerError {
    let status = match error {
        AuthorizedKeyRevokeError::NotFound { .. } => 404,
        AuthorizedKeyRevokeError::NotGranterOrOperator { .. } => 403,
        AuthorizedKeyRevokeError::OperatorGrantIsOfflineOnly => 409,
        AuthorizedKeyRevokeError::BadReason => 400,
    };
    HandlerError::Structured {
        code: error.code().to_owned(),
        status,
        body: serde_json::json!({
            "error": error.to_string(),
            "error_code": error.code(),
        }),
    }
}

/// Terms for a grant of `class` asked for by `authorized_by` and issued as
/// `issued`, for `lifetime_secs` or the class maximum.
pub(crate) fn issuance_terms(
    state: &AppState,
    class: ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass,
    lifetime_secs: Option<u64>,
    authorized_by: AuthorizedBy,
    issued: Issuance,
) -> Result<GrantTerms, HandlerError> {
    let policy = authorization_policy(state)?;
    let expires_at = policy
        .expiry_for(class, lifetime_secs, lillux::time::unix_secs_now())
        .map_err(lifetime_refusal)?;
    Ok(GrantTerms {
        expires_at,
        authorized_by,
        issued,
    })
}

/// A grant expiry as the text responses carry.
pub(crate) fn expiry_text(expiry: GrantExpiry) -> String {
    expiry.to_grant_text()
}
