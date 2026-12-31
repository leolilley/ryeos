//! Remote delegation services.
//!
//! On the source node a local principal signs a bounded delegation for one
//! remote (`remote/delegate`), lists the delegations stored for it
//! (`remote/delegation-list`) and revokes one (`remote/delegation-revoke`). On
//! the receiving node `identity/revoke-delegation` records a tombstone for one
//! delegation digest, which the node's request verification then refuses.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use crate::remote::client::{RemoteClient, delegator_fingerprint};
use crate::remote::config;
use ryeos_app::handler_context::acting_identity_of_key;
use ryeos_app::handler_error::delegation_handler_error;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::remote_delegation::{
    self as delegation_lib, DelegationError, DelegationParties, SignedDelegation,
};

fn default_remote() -> String {
    "default".to_string()
}

fn delegations_dir(state: &AppState) -> std::path::PathBuf {
    ryeos_engine::roots::RuntimeRoot::new(state.config.app_root.clone()).delegations_dir()
}

fn caller_fingerprint(ctx: &HandlerContext) -> HandlerResult<String> {
    ctx.require_verified()?;
    delegator_fingerprint(ctx).map_err(|error| delegation_handler_error(&error))
}

fn load_remote(state: &AppState, name: &str) -> HandlerResult<config::RemoteConfig> {
    let remotes = config::load_remotes(&state.config.app_root).map_err(|error| {
        config::typed_load_error_or(error, |error| {
            HandlerError::Internal(format!("load remotes: {error:#}"))
        })
    })?;
    config::get_remote(&remotes, name)
        .map_err(|error| HandlerError::BadRequest(format!("remote '{name}': {error:#}")))
}

// ---------------------------------------------------------------------------
// remote/delegate
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateRequest {
    #[serde(default = "default_remote")]
    pub remote: String,
    /// The delegation, signed by the caller with the caller's own key. Absent:
    /// the response carries the facts the caller needs to build one.
    #[serde(default)]
    pub delegation: Option<SignedDelegation>,
}

pub async fn delegate(
    req: DelegateRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    let fingerprint = caller_fingerprint(&ctx)?;
    let remote = load_remote(&state, &req.remote)?;
    // A delegation's audience is a remote this node dials; an inbound-only pin
    // has no outbound path to delegate for.
    remote.outbound_url()?;
    let own_site = state.threads.site_id().to_owned();
    let own_node = state.identity.principal_id();
    // The caller's grant, as this node admitted it, and the longest delegation
    // its roles let it sign.
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
        &fingerprint,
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
            body: json!({
                "error": refusal.to_string(),
                "error_code": refusal.code(),
                "role": refusal.role(),
            }),
        })?;
    let limit = delegation_lib::delegation_limit(&roles)
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    let Some(signed) = req.delegation else {
        return Ok(json!({
            "remote": remote.name,
            "template": {
                "delegator": format!("fp:{fingerprint}"),
                "delegate_site": own_site,
                "delegate_node": own_node,
                "audience_site": remote.site_id,
                "audience_node": remote.principal_id,
            },
            "max_lifetime_secs": limit.secs,
            "limit_role": limit.role,
        }));
    };

    if signed.body.delegator != format!("fp:{fingerprint}") {
        return Err(HandlerError::Forbidden(
            "a delegation is accepted only from the principal that signed it".into(),
        ));
    }
    // The signature must verify under the caller's own key as this node
    // admitted it.
    signed
        .verify(&grant.public_key)
        .map_err(|error| delegation_handler_error(&error))?;
    let now = lillux::time::unix_secs_now();
    signed
        .validate_at(
            now,
            DelegationParties {
                delegate_site: &own_site,
                delegate_node: &own_node,
                audience_site: &remote.site_id,
                audience_node: &remote.principal_id,
            },
        )
        .map_err(|error| delegation_handler_error(&error))?;
    if signed.body.not_after > now.saturating_add(limit.secs) {
        return Err(ryeos_app::handler_error::typed_refusal(
            "delegation_lifetime_exceeds_limit",
            400,
            format!(
                "delegation_lifetime_exceeds_limit: a delegation may last at most {} seconds \
                 under role `{}`; sign one with an earlier not_after",
                limit.secs, limit.role
            ),
        ));
    }
    ryeos_node_runtime::identity::reject_offline_scopes(&signed.body.scopes)
        .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;

    let digest = delegation_lib::store_delegation(
        &delegations_dir(&state),
        &remote.name,
        &signed,
        &state.identity,
        now,
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    Ok(json!({
        "remote": remote.name,
        "delegation_digest": digest,
        "delegator": signed.body.delegator,
        "scopes": signed.body.scopes,
        "not_after": signed.body.not_after,
    }))
}

pub const DELEGATE: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:remote/delegate",
    endpoint: "remote.delegate",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: DelegateRequest = crate::handler_error::parse_request(params)?;
            delegate(req, ctx, state).await.map_err(Into::into)
        })
    },
};

// ---------------------------------------------------------------------------
// remote/delegation-list
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRequest {}

pub async fn list(
    _req: ListRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    let fingerprint = caller_fingerprint(&ctx)?;
    let delegations =
        delegation_lib::list_delegations(&delegations_dir(&state), &fingerprint, &state.identity)
            .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    Ok(json!({
        "delegator": format!("fp:{fingerprint}"),
        "now": lillux::time::unix_secs_now(),
        "delegations": delegations,
    }))
}

pub const LIST: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:remote/delegation-list",
    endpoint: "remote.delegation-list",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: ListRequest = crate::handler_error::parse_request(params)?;
            list(req, ctx, state).await.map_err(Into::into)
        })
    },
};

// ---------------------------------------------------------------------------
// remote/delegation-revoke
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    #[serde(default = "default_remote")]
    pub remote: String,
    /// Delete only the local record and leave the remote's ledger alone.
    #[serde(default)]
    pub local_only: bool,
}

pub async fn revoke(
    req: RevokeRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    let fingerprint = caller_fingerprint(&ctx)?;
    let remote = load_remote(&state, &req.remote)?;
    let delegation = delegation_lib::load_delegation(
        &delegations_dir(&state),
        &fingerprint,
        &remote.name,
        &state.identity,
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
    .ok_or_else(|| {
        delegation_handler_error(&DelegationError::Missing {
            delegator: format!("fp:{fingerprint}"),
            remote: remote.name.clone(),
        })
    })?;
    let digest = delegation
        .digest()
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;

    // A delegation that has already lapsed cannot be used, so the remote needs
    // no tombstone for it, and presenting it would be refused anyway.
    let lapsed = lillux::time::unix_secs_now() > delegation.body.not_after;
    let mut remote_tombstoned = false;
    if !req.local_only && !lapsed {
        let client = RemoteClient::from_remote_cfg_as_delegated(&state, &remote, &ctx)
            .map_err(crate::handlers::remote_push::outbound_refusal)?;
        client
            .revoke_delegation(&delegation.body.delegator, &digest)
            .await
            .map_err(|error| {
                crate::remote::client::map_remote_call_error(
                    error,
                    format!(
                        "the remote did not record the revocation; the local delegation was \
                         kept. If the delegation does not lend `ryeos.execute.service.identity/revoke-delegation`, \
                         ask the remote operator to run `ryeos delegation tombstone --delegator {} --delegation-digest {digest}`, \
                         or revoke locally only with `--local-only`",
                        delegation.body.delegator
                    ),
                )
            })?;
        remote_tombstoned = true;
    }
    let removed =
        delegation_lib::remove_delegation(&delegations_dir(&state), &fingerprint, &remote.name)
            .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    Ok(json!({
        "remote": remote.name,
        "delegation_digest": digest,
        "remote_tombstoned": remote_tombstoned,
        "already_expired": lapsed,
        "removed_local": removed,
    }))
}

pub const REVOKE: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:remote/delegation-revoke",
    endpoint: "remote.delegation-revoke",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: RevokeRequest = crate::handler_error::parse_request(params)?;
            revoke(req, ctx, state).await.map_err(Into::into)
        })
    },
};

// ---------------------------------------------------------------------------
// identity/revoke-delegation (the receiving node's ledger)
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TombstoneRequest {
    /// `fp:<fingerprint>` of the principal that signed the delegation.
    pub delegator: String,
    /// Digest of the delegation to revoke.
    pub delegation_digest: String,
}

pub async fn tombstone(
    req: TombstoneRequest,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    if !lillux::valid_hash(&req.delegation_digest) {
        return Err(HandlerError::BadRequest(
            "delegation_digest must be a lowercase SHA-256 digest".into(),
        ));
    }
    // The item declares no owner, so every call the gate admits holds the
    // service's capability at scope any. A remote caller's names cannot yet
    // say whether they were meant for every owner: a remote principal's
    // token scopes are direct scope-any entries, and a forwarded call lends
    // the delegator's. So only a direct call from this node's own keys (no
    // forwarding node, no origin site) revokes another identity's
    // delegation; every other caller must act for the delegator's
    // identity, through the one key-to-identity resolver. Interim until a
    // remote caller's scope-own entries reach the gate, when the item
    // names the delegator as its owner and this comparison goes.
    let direct = ctx.delegated_via.is_none() && ctx.authenticated_origin_site_id.is_none();
    if !(direct && ctx.reaches_every_owner()) {
        let delegator = acting_identity_of_key(&state.engine.trust_store, &req.delegator)
            .map_err(|_| delegator_refusal())?;
        let caller = acting_identity_of_key(&state.engine.trust_store, &ctx.fingerprint)?;
        if delegator != caller {
            return Err(delegator_refusal());
        }
    }
    let revocations = ryeos_engine::roots::RuntimeRoot::new(state.config.app_root.clone())
        .delegation_revocations_dir();
    let tombstone = delegation_lib::write_tombstone(
        &revocations,
        &req.delegation_digest,
        &req.delegator,
        &ctx.fingerprint,
        ctx.delegated_via.clone(),
        ctx.signed_request_digest.clone(),
        &state.identity,
        lillux::time::unix_secs_now(),
    )
    .map_err(|error| HandlerError::BadRequest(format!("{error:#}")))?;
    Ok(json!({
        "delegation_digest": tombstone.delegation_digest,
        "delegator": tombstone.delegator,
        "revoked_at": tombstone.revoked_at,
        "revoked_by": tombstone.revoked_by,
        "delegated_via": tombstone.delegated_via,
    }))
}

/// The refusal of a revoke by a caller that is neither the delegator's
/// identity nor a holder of the service's capability at scope any.
/// The caller is neither the delegation's signer nor a direct holder of
/// the service at scope any: a typed refusal, so an owner can act on it.
fn delegator_refusal() -> HandlerError {
    ryeos_app::handler_error::typed_refusal(
        "not_the_delegator",
        403,
        "only the identity that signed a delegation, or a direct holder of this service's \
         capability at scope any, may revoke it",
    )
}

pub const TOMBSTONE: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/revoke-delegation",
    endpoint: "identity.revoke-delegation",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: TombstoneRequest = crate::handler_error::parse_request(params)?;
            tombstone(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn pinned_remote(inbound_only: bool) -> config::RemoteConfig {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[91u8; 32]);
        config::RemoteConfig {
            name: "nat".to_owned(),
            url: (!inbound_only).then(|| "https://nat.example".to_owned()),
            reachability: if inbound_only {
                config::Reachability::InboundOnly
            } else {
                config::Reachability::Outbound
            },
            principal_id: format!(
                "fp:{}",
                lillux::signature::compute_fingerprint(&key.public_key())
            ),
            signing_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
            ),
            site_id: "site:nat".to_owned(),
            vault_fingerprint: "sha256:vault".to_owned(),
            ingest_ignore: None,
            project_bindings: Default::default(),
        }
    }

    fn caller() -> HandlerContext {
        HandlerContext::new_with_authority(
            format!("fp:{}", "ab".repeat(32)),
            vec!["*".to_owned()],
            true,
            Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
            None,
        )
    }

    #[tokio::test]
    async fn delegating_for_an_inbound_only_pin_is_refused() {
        let (_tmp, _store, state) = crate::test_support::build_test_state();
        let node = state.identity.signing_key().clone();
        config::write_remote_pin(
            &state.config.app_root,
            &node,
            &pinned_remote(true),
            config::PinSource::DescriptorWithoutContact,
            None,
        )
        .unwrap();
        let state = Arc::new(state);
        let error = delegate(
            DelegateRequest {
                remote: "nat".to_owned(),
                delegation: None,
            },
            caller(),
            state,
        )
        .await
        .expect_err("an inbound-only pin has no outbound path to delegate for");
        match error {
            HandlerError::Structured { code, .. } => {
                assert_eq!(code, config::REMOTE_INBOUND_ONLY)
            }
            other => panic!("unexpected refusal {other:?}"),
        }
    }

    #[tokio::test]
    async fn delegating_for_an_outbound_pin_returns_the_signing_facts() {
        ryeos_engine::skip_without_live_bundles!();
        let (_tmp, _store, state) = crate::test_support::build_test_state_with_bundles();
        // The caller's grant is on this node and names the full role, whose
        // item states the longest delegation.
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[92u8; 32]);
        let vk = key.public_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let mut content = ryeos_node_runtime::identity::GrantContent::for_tests("delegator", &[]);
        content.roles = vec!["full".to_owned()];
        ryeos_node_runtime::identity::create_authorized_key_toml(
            &state.config.authorized_keys_dir,
            &fp,
            &base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes()),
            &content,
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            state.identity.signing_key(),
        )
        .unwrap();
        let caller = HandlerContext::new_with_authority(
            format!("fp:{}", fp.trim_start_matches("fp:")),
            vec!["*".to_owned()],
            true,
            Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
            None,
        );
        let node = state.identity.signing_key().clone();
        config::write_remote_pin(
            &state.config.app_root,
            &node,
            &pinned_remote(false),
            config::PinSource::DescriptorWithoutContact,
            None,
        )
        .unwrap();
        let answer = delegate(
            DelegateRequest {
                remote: "nat".to_owned(),
                delegation: None,
            },
            caller,
            Arc::new(state),
        )
        .await
        .unwrap();
        assert_eq!(answer["template"]["audience_site"], "site:nat");
        // The longest delegation the service reports is the role's named limit.
        assert_eq!(answer["max_lifetime_secs"], 30 * 24 * 60 * 60);
        assert_eq!(answer["limit_role"], "full");
    }

    /// A grant on this node for a fresh key, naming `roles`, and the caller
    /// context that key's request carries.
    fn delegator(
        state: &AppState,
        seed: u8,
        roles: &[&str],
    ) -> (lillux::crypto::Ed25519SigningKey, String, HandlerContext) {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
        let vk = key.public_key();
        let fp = lillux::signature::compute_fingerprint(&vk);
        let mut content = ryeos_node_runtime::identity::GrantContent::for_tests("delegator", &[]);
        content.roles = roles.iter().map(|role| (*role).to_owned()).collect();
        ryeos_node_runtime::identity::create_authorized_key_toml(
            &state.config.authorized_keys_dir,
            &fp,
            &base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes()),
            &content,
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            state.identity.signing_key(),
        )
        .unwrap();
        let caller = HandlerContext::new_with_authority(
            format!("fp:{fp}"),
            vec!["*".to_owned()],
            true,
            Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient),
            None,
        );
        (key, fp, caller)
    }

    /// The request that signs a delegation to the pinned remote for
    /// `scope`, lasting `lifetime_secs` from now.
    fn signed_request(
        state: &AppState,
        key: &lillux::crypto::Ed25519SigningKey,
        fp: &str,
        lifetime_secs: u64,
    ) -> DelegateRequest {
        let remote = pinned_remote(false);
        let own_site = state.threads.site_id().to_owned();
        let own_node = state.identity.principal_id();
        let body = ryeos_node_runtime::remote_delegation::DelegationBody::new(
            &format!("fp:{fp}"),
            DelegationParties {
                delegate_site: &own_site,
                delegate_node: &own_node,
                audience_site: &remote.site_id,
                audience_node: &remote.principal_id,
            },
            &["ryeos.execute.service.objects/has".to_owned()],
            lillux::time::unix_secs_now() + lifetime_secs,
        );
        DelegateRequest {
            remote: remote.name,
            delegation: Some(SignedDelegation::sign(body, key).unwrap()),
        }
    }

    fn pin(state: &AppState) {
        config::write_remote_pin(
            &state.config.app_root,
            &state.identity.signing_key().clone(),
            &pinned_remote(false),
            config::PinSource::DescriptorWithoutContact,
            None,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn a_delegation_longer_than_the_roles_named_limit_is_refused_naming_it() {
        ryeos_engine::skip_without_live_bundles!();
        let (_tmp, _store, state) = crate::test_support::build_test_state_with_bundles();
        let (key, fp, caller) = delegator(&state, 93, &["full"]);
        pin(&state);
        let longest = 30 * 24 * 60 * 60;
        let state = Arc::new(state);
        let error = delegate(
            signed_request(&state, &key, &fp, longest + 3_600),
            caller.clone(),
            state.clone(),
        )
        .await
        .expect_err("a delegation past the role's limit is refused");
        match error {
            HandlerError::Structured {
                code,
                status: 400,
                body,
            } => {
                let message = body["error"].as_str().unwrap_or_default();
                assert_eq!(code, "delegation_lifetime_exceeds_limit");
                assert!(
                    message.starts_with("delegation_lifetime_exceeds_limit"),
                    "{message}"
                );
                assert!(message.contains(&longest.to_string()), "{message}");
                assert!(message.contains("`full`"), "{message}");
            }
            other => panic!("unexpected refusal {other:?}"),
        }
        let stored = delegate(
            signed_request(&state, &key, &fp, longest - 60),
            caller,
            state,
        )
        .await
        .expect("one inside the limit is stored");
        assert!(stored.get("delegation_digest").is_some(), "{stored}");
    }

    #[tokio::test]
    async fn a_role_that_gives_the_capability_without_the_limit_refuses_a_delegation() {
        ryeos_engine::skip_without_live_bundles!();
        let (_tmp, _store, state) = crate::test_support::build_test_state_with_bundles();
        crate::test_support::start_authority_log(&state);
        let body = format!(
            "capabilities:\n  - name: {}\n    scope: any\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
            ryeos_node_runtime::remote_delegation::DELEGATE_CAP
        );
        crate::test_support::plant_node_role(
            &state,
            "delegate-without-limit",
            &lillux::signature::sign_content(&body, state.identity.signing_key(), "#", None),
        );
        let (key, fp, caller) = delegator(&state, 94, &["delegate-without-limit"]);
        pin(&state);
        let state = Arc::new(state);
        for request in [
            DelegateRequest {
                remote: "nat".to_owned(),
                delegation: None,
            },
            signed_request(&state, &key, &fp, 60),
        ] {
            let error = delegate(request, caller.clone(), state.clone())
                .await
                .expect_err("no limit, no delegation");
            match error {
                HandlerError::Forbidden(message) => assert!(
                    message.starts_with("delegation_lifetime_limit_missing"),
                    "{message}"
                ),
                other => panic!("unexpected refusal {other:?}"),
            }
        }
    }
}
