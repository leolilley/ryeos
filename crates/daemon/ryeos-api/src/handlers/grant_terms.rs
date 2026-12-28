//! Shared issuance rules for handlers that write or renew a node-signed
//! authorized-key grant: the lifetime comes from the issuing role's own named
//! limit, the provenance from the authenticated caller, and
//! every refusal is typed and names its cure.

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;
use ryeos_node_runtime::grant_body::GrantScope;
use ryeos_node_runtime::identity::{
    AuthorizedBy, AuthorizedKeyRenewError, AuthorizedKeyRevokeError, GrantExpiry,
    GrantLifetimeError, GrantTerms, Issuance, PrincipalId,
};
use ryeos_node_runtime::issued_grant_lifetime::{
    IssuedGrantLimit, expiry_within, issued_grant_limit,
};

use crate::handler_error::HandlerError;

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
/// `names` is passed on at the objects the caller owns, narrowed to
/// `resources` when given, carrying every condition of the caller's entry
/// that gives it; a pass-on only narrows, so the caller must hold each name
/// covering that scope and those resources. The conditions are returned for
/// the grant to carry, and the receiver meets them with its own facts.
pub(crate) fn require_caller_holds(
    state: &AppState,
    context: &HandlerContext,
    names: &[String],
    resources: Option<&[String]>,
) -> Result<Vec<ryeos_node_runtime::condition::Condition>, HandlerError> {
    let (issuer, held) = caller_live_holdings(state, context)?;
    ryeos_node_runtime::issuer_chain::pass_on_bound_owned(&issuer, &held, names, resources)
        .map_err(|refused| pass_on_refused(&issuer, &refused))
}

/// Whether the caller holds `capability` now at scope any, across its live
/// grants, each passed-on holding judged live against its issuer. A store
/// that cannot be read is `authority_unavailable`, never "does not hold".
pub(crate) fn caller_holds_at_scope_any(
    state: &AppState,
    context: &HandlerContext,
    capability: &str,
) -> Result<bool, HandlerError> {
    let (issuer, held) = caller_live_holdings(state, context)?;
    let wanted = ryeos_node_runtime::issuer_chain::Holding {
        capability: capability.to_owned(),
        scope: ryeos_runtime::grant_check::Scope::Any,
        resources: None,
        conditions: Vec::new(),
        pass_on: false,
        max_hops: None,
        hops: 0,
    };
    Ok(ryeos_node_runtime::issuer_chain::issuer_holds(
        &issuer, &held, &wanted,
    ))
}

/// The capability that lets a caller renew a grant it did not issue.
pub(crate) const RENEW_KEY_CAPABILITY: &str = "ryeos.key.renew";
/// The capability that lets a caller revoke a grant it did not issue.
pub(crate) const REVOKE_KEY_CAPABILITY: &str = "ryeos.key.revoke";

/// The typed refusal of a pass-on the issuer's chain does not allow: the
/// capability not held, or the hop cap its role sets already used up.
pub(crate) fn pass_on_refused(
    issuer: &PrincipalId,
    refused: &ryeos_node_runtime::issuer_chain::PassOnRefused,
) -> HandlerError {
    let code = refused.code();
    if refused.hop_cap.is_none() {
        return HandlerError::Structured {
            code: code.to_owned(),
            status: 403,
            body: serde_json::json!({
                "error": refused.message(issuer),
                "error_code": code,
                "capability": refused.name,
                "resources": refused.resources,
            }),
        };
    }
    HandlerError::Structured {
        code: code.to_owned(),
        status: 403,
        body: serde_json::json!({
            "error": refused.message(issuer),
            "error_code": code,
            "capability": refused.name,
            "hop_cap": refused.hop_cap,
        }),
    }
}

/// The refusal of a grant passing `name` on that `issuer` does not hold now
/// at scope any, or may not pass on.
pub(crate) fn issuer_not_holding(issuer: &PrincipalId, name: &str) -> HandlerError {
    HandlerError::Structured {
        code: "issuer_not_holding".to_owned(),
        status: 403,
        body: serde_json::json!({
            "error": format!(
                "{name} cannot be passed on: {issuer} does not hold it now at scope any, \
                 or may not pass it on"
            ),
            "error_code": "issuer_not_holding",
            "capability": name,
        }),
    }
}

/// What the caller holds now, across its live grants, each passed-on
/// holding judged live against its issuer: the caller's identity and its
/// live holdings. A chain that cannot be judged holds nothing; a store that
/// cannot be read is `authority_unavailable`.
fn caller_live_holdings(
    state: &AppState,
    context: &HandlerContext,
) -> Result<(PrincipalId, Vec<ryeos_node_runtime::issuer_chain::Holding>), HandlerError> {
    key_live_holdings(state, &context.fingerprint)
}

/// [`caller_live_holdings`] of the key `key` (bare hex or `fp:<hex>`), with
/// no request: the identity it acts for and that identity's live holdings.
pub(crate) fn key_live_holdings(
    state: &AppState,
    key: &str,
) -> Result<(PrincipalId, Vec<ryeos_node_runtime::issuer_chain::Holding>), HandlerError> {
    use ryeos_node_runtime::issuer_chain::{IssuerRefusal, live_holdings};
    let issuer = identity_of(state, key)?;
    let node_fingerprint = state.identity.fingerprint().to_owned();
    let mut source = ryeos_node_runtime::issuer_chain_source::DirectoryIssuerGrants::new(
        &state.config.authorized_keys_dir,
        &state.identity,
        lillux::time::unix_secs_now(),
        |key| crate::auth::issuer_key_identity(state.engine.trust_store.owner_for(key)),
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
    Ok((issuer, held))
}

/// The conditions a grant passing each of `names` on at scope any through
/// the key `key` carries: every condition of the key's identity's covering
/// entries, as [`require_caller_holds`] collects them for a caller, read
/// with no request. Used when an admission token's claim writes the grant
/// its minting key passes on.
pub(crate) fn conditions_key_passes_on(
    state: &AppState,
    key: &str,
    names: &[String],
) -> Result<Vec<ryeos_node_runtime::condition::Condition>, HandlerError> {
    use ryeos_node_runtime::issuer_chain::conditions_passed_on;
    let (_, held) = key_live_holdings(state, key)?;
    let mut carried = Vec::new();
    for name in names {
        for condition in conditions_passed_on(&held, name) {
            if !carried.contains(&condition) {
                carried.push(condition);
            }
        }
    }
    Ok(carried)
}

/// A token or grant that gives `role` is minted only by a caller that holds
/// every capability of the role now, with leave to pass it on, at the role
/// entry's scope and with its conditions: what the caller could pass on
/// itself, entry by entry. Otherwise `issuer_not_holding`, 403, naming the
/// first capability it lacks.
pub(crate) fn require_caller_holds_role(
    state: &AppState,
    context: &HandlerContext,
    role: &ryeos_node_runtime::role::Role,
) -> Result<(), HandlerError> {
    use ryeos_node_runtime::issuer_chain::{Holding, issuer_holds};
    let (issuer, held) = caller_live_holdings(state, context)?;
    for capability in &role.capabilities {
        let passed = Holding {
            capability: capability.name.clone(),
            scope: capability.scope.for_check(),
            resources: None,
            conditions: capability.conditions.clone(),
            pass_on: true,
            max_hops: None,
            hops: 0,
        };
        if !issuer_holds(&issuer, &held, &passed) {
            return Err(HandlerError::Structured {
                code: "issuer_not_holding".to_owned(),
                status: 403,
                body: serde_json::json!({
                    "error": format!(
                        "role `{}` cannot be given: {issuer} does not hold {} now at its scope, \
                         or may not pass it on",
                        role.name, capability.name
                    ),
                    "error_code": "issuer_not_holding",
                    "capability": capability.name,
                    "role": role.name,
                }),
            });
        }
    }
    Ok(())
}

/// The receiving key's custody, as the caller states it, checked before a
/// grant carrying `carried` is passed on to the key `receiver` (bare hex).
/// When a carried condition asks where the key is held, a statement is
/// required (`grant_custody_missing`). A statement the node's own finding,
/// the node's genesis or the key's pinned record contradicts is refused
/// (`grant_custody_conflict`). The statement is recorded on the grant, and a
/// custody condition judges it as stated: a key file on this node's volume
/// is never met by one.
pub(crate) fn receiver_custody(
    state: &AppState,
    receiver: &str,
    carried: &[ryeos_node_runtime::condition::Condition],
    stated: Option<ryeos_node_runtime::condition::KeyCustody>,
) -> Result<Option<ryeos_node_runtime::condition::KeyCustody>, HandlerError> {
    use ryeos_node_runtime::condition::names_custody;
    let Some(stated) = stated else {
        if names_custody(carried) {
            return Err(HandlerError::Structured {
                code: "grant_custody_missing".to_owned(),
                status: 400,
                body: serde_json::json!({
                    "error": "the grant passes on a capability whose entry asks where the \
                              holder's key is held; state the receiving key's custody",
                    "error_code": "grant_custody_missing",
                }),
            });
        }
        return Ok(None);
    };
    let node_fingerprint = state.identity.fingerprint();
    match ryeos_node_runtime::condition::judge_stated_custody(
        &state.config.app_root,
        node_fingerprint,
        &state.engine.trust_store,
        receiver,
        Some(stated),
    ) {
        Ok(_) => {}
        Err(ryeos_node_runtime::condition::CustodyRefusal::Unknown) => {
            return Err(HandlerError::BadRequest(
                "custody names a value this node does not know".to_owned(),
            ));
        }
        Err(ryeos_node_runtime::condition::CustodyRefusal::RecordsDisagree) => {
            return Err(HandlerError::Structured {
                code: "grant_custody_conflict".to_owned(),
                status: 409,
                body: serde_json::json!({
                    "error": format!(
                        "the node's own records for the receiving key fp:{receiver} disagree \
                         about where it is held"
                    ),
                    "error_code": "grant_custody_conflict",
                }),
            });
        }
        Err(ryeos_node_runtime::condition::CustodyRefusal::Conflict { known, proof }) => {
            return Err(HandlerError::Structured {
                code: "grant_custody_conflict".to_owned(),
                status: 409,
                body: serde_json::json!({
                    "error": format!(
                        "the receiving key fp:{receiver} is stated as {} but is already {} ({})",
                        custody_text(stated),
                        custody_text(known),
                        proof.label()
                    ),
                    "error_code": "grant_custody_conflict",
                }),
            });
        }
    }
    Ok(Some(stated))
}

fn custody_text(custody: ryeos_node_runtime::condition::KeyCustody) -> String {
    serde_json::to_value(custody)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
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
        AuthorizedKeyRenewError::NotGranterOrHolder { .. }
        | AuthorizedKeyRenewError::ScopesNoLongerCovered { .. } => 403,
        AuthorizedKeyRenewError::NeverExpires => 400,
        AuthorizedKeyRenewError::PastEnd { .. } => 409,
        AuthorizedKeyRenewError::ExpiryRequired => 400,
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
        AuthorizedKeyRevokeError::NotGranterOrHolder { .. } => 403,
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

/// The longest grant `key` may issue with `capability` at the scope the act
/// needs: the limit of the roles its own grant names that give it. A key whose
/// grant names no such role, or whose roles set no limit, may issue nothing:
/// there is no default.
pub(crate) fn caller_issue_limit(
    state: &AppState,
    key: &str,
    capability: &str,
    needed: &GrantScope,
) -> Result<IssuedGrantLimit, HandlerError> {
    let bare = key.strip_prefix("fp:").unwrap_or(key);
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        bare,
        &state.config.authorized_keys_dir,
        &state.identity,
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
    .ok_or_else(|| HandlerError::Forbidden("the caller's grant is not on this node".into()))?;
    let roles = grant
        .content
        .roles
        .iter()
        .map(|name| {
            ryeos_node_runtime::role::Role::read_live(
                &state.engine,
                name,
                state.identity.fingerprint(),
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|refusal| HandlerError::Structured {
            code: refusal.code().to_owned(),
            status: 403,
            body: serde_json::json!({
                "error": refusal.to_string(),
                "error_code": refusal.code(),
                "role": refusal.role(),
            }),
        })?;
    issued_grant_limit(&roles, capability, needed).map_err(|missing| HandlerError::Structured {
        code: "issued_grant_lifetime_limit_missing".to_owned(),
        status: 403,
        body: serde_json::json!({
            "error": missing.to_string(),
            "error_code": "issued_grant_lifetime_limit_missing",
            "capability": missing.capability,
        }),
    })
}

/// Refuse a new grant from the caller when it already has as many live
/// grants issued as `limit`'s cap allows. A role that declares no cap bounds
/// nothing. Only live grants count: one that ended, was revoked or whose key
/// no longer acts is not counted.
pub(crate) fn require_issue_room(
    state: &AppState,
    context: &HandlerContext,
    limit: &IssuedGrantLimit,
) -> Result<(), HandlerError> {
    let Some((cap, role)) = &limit.grants_cap else {
        return Ok(());
    };
    let issuer = identity_of(state, &context.fingerprint)?;
    let live = ryeos_node_runtime::issuer_chain_source::count_live_issued(
        &state.config.authorized_keys_dir,
        &state.identity,
        lillux::time::unix_secs_now(),
        &issuer,
    )
    .map_err(authority_unavailable)?;
    if live < *cap {
        return Ok(());
    }
    Err(HandlerError::Structured {
        code: "issued_grants_cap_exceeded".to_owned(),
        status: 403,
        body: serde_json::json!({
            "error": format!(
                "{issuer} already has {live} live grants issued, the most role `{role}` allows \
                 ({cap}); let one end or revoke one first"
            ),
            "error_code": "issued_grants_cap_exceeded",
            "cap": cap,
            "live": live,
            "role": role,
        }),
    })
}

/// The longest grant that can be made under `role`: the role's own lifetime.
/// A role with no lapse gives no bound, and a grant made through a token or
/// a self-enrolment needs an end, so it is refused, typed.
pub(crate) fn role_lifetime_limit(
    role: &ryeos_node_runtime::role::Role,
) -> Result<IssuedGrantLimit, HandlerError> {
    match role.lifetime {
        Some(ryeos_node_runtime::role::RoleLifetime::Secs(secs)) => Ok(IssuedGrantLimit {
            secs,
            role: role.name.clone(),
            grants_cap: None,
        }),
        Some(ryeos_node_runtime::role::RoleLifetime::None) | None => {
            Err(HandlerError::Structured {
                code: "role_lifetime_unbounded".to_owned(),
                status: 400,
                body: serde_json::json!({
                    "error": format!(
                        "role `{}` has no lifetime in seconds, and a grant made under it \
                         through a token or a self-enrolment needs an end; set `lifetime_secs` \
                         in the role",
                        role.name
                    ),
                    "error_code": "role_lifetime_unbounded",
                    "role": role.name,
                }),
            })
        }
    }
}

/// Terms for a grant asked for by `authorized_by` and issued as `issued`, for
/// `lifetime_secs` or the issuer's limit.
pub(crate) fn issuance_terms(
    limit: &IssuedGrantLimit,
    lifetime_secs: Option<u64>,
    authorized_by: AuthorizedBy,
    issued: Issuance,
) -> Result<GrantTerms, HandlerError> {
    let expires_at = expiry_within(limit, lifetime_secs, lillux::time::unix_secs_now())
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

#[cfg(test)]
#[path = "grant_terms_tests.rs"]
mod tests;

/// A token's role, judged against the node's live `caller_roles` ceiling at
/// mint and again at claim: with `unknown_key.token` `null` no token admits a
/// key (`admission_token_path_closed`), and a role holding any entry the
/// ceiling role does not, compared whole, is refused
/// `admission_token_role_beyond_ceiling`, naming both roles and the entry.
pub(crate) fn require_token_role_within_ceiling(
    state: &AppState,
    role: &ryeos_node_runtime::role::Role,
) -> Result<(), HandlerError> {
    use ryeos_node_runtime::role_gate::{
        ADMISSION_TOKEN_PATH_CLOSED, ADMISSION_TOKEN_ROLE_BEYOND_CEILING, entry_beyond_ceiling,
    };
    let refused = |code: &str, error: String, extra: serde_json::Value| {
        let mut body = serde_json::json!({ "error": error, "error_code": code });
        if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
            body.extend(extra.clone());
        }
        HandlerError::Structured {
            code: code.to_owned(),
            status: 403,
            body,
        }
    };
    let policy = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::caller_roles::CallerRolesPolicy>()
        .map_err(|error| HandlerError::Internal(format!("the caller_roles policy: {error:#}")))?;
    let Some(ceiling) = policy.unknown_key.token.as_deref() else {
        return Err(refused(
            ADMISSION_TOKEN_PATH_CLOSED,
            "this node admits no key by token: its caller_roles policy names no role under \
             unknown_key.token"
                .to_owned(),
            serde_json::json!({}),
        ));
    };
    if ceiling == role.name {
        return Ok(());
    }
    let ceiling_role = ryeos_node_runtime::role::Role::read_live(
        &state.engine,
        ceiling,
        state.identity.fingerprint(),
    )
    .map_err(|refusal| {
        HandlerError::Internal(format!(
            "{}: node caller_roles policy `unknown_key.token` names role `{ceiling}`, which this \
             node cannot read: {refusal}",
            ryeos_node_runtime::role_gate::CALLER_ROLE_UNKNOWN
        ))
    })?;
    match entry_beyond_ceiling(&ceiling_role, role) {
        None => Ok(()),
        Some(entry) => Err(refused(
            ADMISSION_TOKEN_ROLE_BEYOND_CEILING,
            format!(
                "role `{}` holds `{}` beyond the token ceiling role `{ceiling}` (its scope, \
                 resources, conditions or leave to pass it on): a token gives no more than \
                 caller_roles.unknown_key.token",
                role.name, entry.name
            ),
            serde_json::json!({
                "role": role.name,
                "ceiling": ceiling,
                "capability": entry.name,
            }),
        )),
    }
}
