//! `renew-key` — re-sign an authorized-key grant with a new expiry.
//!
//! Only the principal that granted a key, or the node's configured operator,
//! may renew it: a grantee cannot extend its own grant. Renewal keeps the key,
//! class, origin, scopes, label, granting authority and creation time, and
//! replaces the expiry and the recorded provenance with the renewing request.
//! A lapsed grant can be renewed; the configured operator's grant never lapses
//! and is refused.
//!
//! Renewal supersedes the grant generation that schedules pin, so the same
//! operation re-seals every schedule pinned to the superseded generation whose
//! capabilities the renewed grant still covers, and pauses the ones it no
//! longer covers with `authority_narrowed`. The receipt lists both.

use std::sync::Arc;

use serde_json::Value;

use crate::handler_context::HandlerContext;
use crate::handler_error::{HandlerError, HandlerResult};
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::identity::{AuthorizedKeyRenewError, GrantTerms};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Fingerprint (64 lowercase hex) of the grant to renew.
    pub fingerprint: String,
    /// Requested new lifetime in seconds, counted from now. Absent: the
    /// class maximum from the node's authorization policy. Above it: refused.
    #[serde(default)]
    pub lifetime_secs: Option<u64>,
}

#[derive(serde::Serialize)]
pub struct Response {
    pub fingerprint: String,
    pub label: String,
    pub principal_class: String,
    pub scopes: Vec<String>,
    pub previous_expires_at: String,
    pub expires_at: String,
    pub authorized_by: ryeos_node_runtime::identity::AuthorizedBy,
    /// Schedules re-sealed to the renewed generation, and schedules paused
    /// because the renewed grant no longer covers them.
    pub schedules: super::grant_schedules::ScheduleAuthorityChanges,
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> HandlerResult<Value> {
    ctx.require_verified()?;
    let fingerprint = req.fingerprint.trim().to_owned();
    if let Some(reason) = crate::read_envelope::typed_fingerprint_refusal(&fingerprint, "") {
        return Err(HandlerError::BadRequest(format!(
            "fingerprint must be a lowercase SHA-256 digest: {reason}"
        )));
    }
    let auth_dir = state.config.authorized_keys_dir.clone();
    // The grant is read without judging its expiry: renewing a lapsed grant is
    // the point.
    let existing = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        &fingerprint,
        &auth_dir,
        &state.identity,
    )
    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
    .ok_or_else(|| {
        super::grant_terms::renewal_refusal(&AuthorizedKeyRenewError::NotFound {
            fingerprint: fingerprint.clone(),
        })
    })?;

    // The grant's granter, or a holder of the renew capability at scope any,
    // may renew it; either must still cover what the grant carries, because
    // renewing extends authority.
    let renewer_holds_capability = existing.was_granted_by(&ctx.fingerprint)
        || super::grant_terms::caller_holds_at_scope_any(
            &state,
            &ctx,
            super::grant_terms::RENEW_KEY_CAPABILITY,
        )?;
    if !renewer_holds_capability {
        return Err(super::grant_terms::renewal_refusal(
            &AuthorizedKeyRenewError::NotGranterOrHolder {
                fingerprint: fingerprint.clone(),
            },
        ));
    }
    for scope in &existing.content.capability_names() {
        let covered = state
            .authorizer
            .authorize(
                &ctx.scopes,
                &ryeos_runtime::authorizer::AuthorizationPolicy::require(scope.as_str()),
            )
            .is_ok();
        if !covered {
            return Err(super::grant_terms::renewal_refusal(
                &AuthorizedKeyRenewError::ScopesNoLongerCovered {
                    fingerprint: fingerprint.clone(),
                    scope: scope.clone(),
                },
            ));
        }
    }

    let limit = super::grant_terms::caller_issue_limit(
        &state,
        &ctx.fingerprint,
        "ryeos.execute.service.identity/renew-key",
        &ryeos_node_runtime::grant_body::GrantScope::Any,
    )?;
    let terms: GrantTerms = super::grant_terms::issuance_terms(
        &limit,
        req.lifetime_secs,
        super::grant_terms::caller_authorized_by(&ctx),
        existing.issued.clone(),
    )?;
    let planned = ryeos_node_runtime::identity::plan_renew_authorized_key_toml(
        &auth_dir,
        &fingerprint,
        &ctx.fingerprint,
        renewer_holds_capability,
        &terms,
        &state.identity,
    )
    .map_err(
        |error| match error.downcast_ref::<AuthorizedKeyRenewError>() {
            Some(refusal) => super::grant_terms::renewal_refusal(refusal),
            None => HandlerError::Internal(format!("{error:#}")),
        },
    )?;
    // The renewed file is written with its authority log entry as the
    // renewer's act.
    let renewed = planned.outcome.clone();
    super::grant_acts::apply(
        &state,
        &ctx,
        ryeos_node_runtime::act_applier::GRANT_RENEW_KIND,
        Some(super::grant_terms::identity_of(&state, &fingerprint)?),
        serde_json::json!({
            "service": "identity/renew-key",
            "key": format!("fp:{fingerprint}"),
            "scopes": renewed.scopes,
            "expires_at": super::grant_acts::expiry_value(renewed.expires_at),
            "previous_grant_digest": renewed.previous_grant_digest,
            "grant_digest": renewed.grant_digest,
        }),
        super::grant_acts::GrantWrite {
            fingerprint: fingerprint.clone(),
            bytes: planned.bytes,
            replaces: Some(planned.replaces),
        },
    )
    .await?;

    let schedules = super::grant_schedules::reseal_for_renewal(
        &state,
        &super::grant_schedules::Renewal {
            fingerprint: &fingerprint,
            previous_digest: &renewed.previous_grant_digest,
            renewed_digest: &renewed.grant_digest,
            scopes: &renewed.scopes,
        },
    )
    .await
    .map_err(|error| HandlerError::Structured {
        code: "grant_renewed_schedules_not_resealed".to_owned(),
        status: 500,
        body: serde_json::json!({
            "error": format!(
                "grant {fingerprint} was renewed (expires {}), but schedules pinned to the \
                 superseded generation could not be re-sealed: {error:#}. They pause at their \
                 next fire; re-seal each with `ryeos scheduler reauthorize --schedule-id <id>`",
                super::grant_terms::expiry_text(renewed.expires_at),
            ),
            "error_code": "grant_renewed_schedules_not_resealed",
        }),
    })?;

    let response = Response {
        fingerprint,
        label: renewed.label,
        principal_class: renewed.principal_class.as_str().to_owned(),
        scopes: renewed.scopes,
        previous_expires_at: super::grant_terms::expiry_text(renewed.previous_expires_at),
        expires_at: super::grant_terms::expiry_text(renewed.expires_at),
        authorized_by: terms.authorized_by,
        schedules,
    };
    serde_json::to_value(response).map_err(|error| HandlerError::Internal(error.to_string()))
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:identity/renew-key",
    endpoint: "identity.renew-key",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use ryeos_node_runtime::identity::{AuthorizedBy, AuthorizedKeyPrincipalClass, GrantExpiry};

    const SCOPE: &str = "ryeos.execute.service.vault/list";

    const SERVICE: &str = "ryeos.execute.service.identity/renew-key";

    /// The key that issued the lapsed grant.
    fn granter_key() -> lillux::crypto::Ed25519SigningKey {
        lillux::crypto::signing_key_from_seed(&[7; 32])
    }

    fn granter() -> String {
        format!(
            "fp:{}",
            lillux::signature::compute_fingerprint(&granter_key().public_key())
        )
    }

    /// A node state holding one lapsed local-client grant that `granter()`
    /// issued. Returns the state and the grantee's fingerprint.
    fn lapsed_grant() -> (Box<dyn std::any::Any>, Arc<AppState>, String) {
        let (tmp, owner, mut state) = crate::test_support::build_test_state_with_bundles();
        // The granter holds the scope it passed on, as a key of the
        // operator's record.
        crate::test_support::add_key_to_operator_record(&mut state, &granter_key());
        crate::test_support::grant_key_under_issuing_role(&state, &granter_key(), &[SCOPE]);
        // The fixture directories and store owner live as long as the guard.
        let guard: Box<dyn std::any::Any> = Box::new((owner, tmp));
        let grantee = lillux::crypto::Ed25519SigningKey::generate();
        let public = grantee.public_key();
        let fingerprint = lillux::signature::compute_fingerprint(&public);
        ryeos_node_runtime::identity::create_authorized_key_toml(
            &state.config.authorized_keys_dir,
            &fingerprint,
            &base64::engine::general_purpose::STANDARD.encode(public.raw_bytes()),
            &ryeos_node_runtime::identity::GrantContent::for_tests("grantee", &[SCOPE.to_owned()]),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms {
                expires_at: GrantExpiry::At(1_000),
                authorized_by: AuthorizedBy::principal_request(&granter(), None),
                issued: ryeos_node_runtime::identity::Issuance::passed_on(
                    ryeos_node_runtime::grant_body::test_identity(),
                    &granter(),
                ),
            },
            state.identity.signing_key(),
        )
        .unwrap();
        (guard, Arc::new(state), fingerprint)
    }

    fn request(fingerprint: &str) -> Request {
        Request {
            fingerprint: fingerprint.to_owned(),
            lifetime_secs: None,
        }
    }

    fn context(principal: String, scopes: &[&str]) -> HandlerContext {
        HandlerContext::new_with_authority(
            principal,
            scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            true,
            Some(AuthorizedKeyPrincipalClass::LocalClient),
            None,
        )
        .with_signed_request_digest(Some("d".repeat(64)))
    }

    fn refusal_code(error: HandlerError) -> String {
        match error {
            HandlerError::Structured { code, .. } => code,
            other => panic!("expected a typed refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_uppercase_fingerprint_is_refused_with_the_lowercased_fix() {
        ryeos_engine::skip_without_live_bundles!();
        let (_guard, state, fingerprint) = lapsed_grant();
        let error = handle(
            request(&fingerprint.to_ascii_uppercase()),
            context(granter(), &[SCOPE]),
            state,
        )
        .await
        .unwrap_err();
        match error {
            HandlerError::BadRequest(message) => {
                assert!(message.contains("lowercase SHA-256 digest"), "{message}");
                assert!(message.contains("64 lowercase hex"), "{message}");
                assert!(
                    message.contains(&format!("did you mean `{fingerprint}`?")),
                    "{message}"
                );
            }
            other => panic!("expected a bad request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn renew_by_granter_extends_a_lapsed_grant_and_records_the_renewer() {
        ryeos_engine::skip_without_live_bundles!();
        let (_guard, state, fingerprint) = lapsed_grant();
        let response = handle(
            request(&fingerprint),
            crate::test_support::gated(&state, context(granter(), &[SCOPE]), SERVICE),
            state.clone(),
        )
        .await
        .unwrap();
        assert_eq!(response["previous_expires_at"], "1970-01-01T00:16:40Z");
        let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
            &fingerprint,
            &state.config.authorized_keys_dir,
            &state.identity,
        )
        .unwrap()
        .expect("a renewed grant authenticates again");
        assert!(grant.was_granted_by(&granter()));
        assert_eq!(grant.authorized_by.principal, granter());
        assert_eq!(
            grant.authorized_by.request_digest.as_deref(),
            Some("d".repeat(64).as_str())
        );
    }

    #[tokio::test]
    async fn renew_is_refused_for_the_grantee_and_for_other_principals() {
        ryeos_engine::skip_without_live_bundles!();
        let (_guard, state, fingerprint) = lapsed_grant();
        let stranger = format!("fp:{}", "e".repeat(64));
        for principal in [format!("fp:{fingerprint}"), stranger] {
            let error = handle(
                request(&fingerprint),
                context(principal, &[SCOPE]),
                state.clone(),
            )
            .await
            .unwrap_err();
            assert_eq!(refusal_code(error), "grant_renewal_not_permitted");
        }
        assert!(
            ryeos_node_runtime::identity::load_verified_authorized_key(
                &fingerprint,
                &state.config.authorized_keys_dir,
                &state.identity,
            )
            .is_err(),
            "a refused renewal leaves the grant lapsed"
        );
    }

    #[tokio::test]
    async fn renew_by_the_granter_refuses_scopes_it_no_longer_holds() {
        ryeos_engine::skip_without_live_bundles!();
        let (_guard, state, fingerprint) = lapsed_grant();
        let error = handle(
            request(&fingerprint),
            context(granter(), &["ryeos.execute.service.vault/set"]),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refusal_code(error), "grant_renewal_scopes_not_covered");
    }

    #[tokio::test]
    async fn the_configured_operator_renews_any_grant() {
        ryeos_engine::skip_without_live_bundles!();
        let (_guard, state, fingerprint) = lapsed_grant();
        let operator = ryeos_node_runtime::operator_identity::test_support::load_operator(
            &state.config.app_root,
        )
        .unwrap();
        crate::test_support::operator_issues_under_role(&state);
        handle(
            request(&fingerprint),
            crate::test_support::gated(&state, context(operator.principal_id(), &["*"]), SERVICE),
            state.clone(),
        )
        .await
        .unwrap();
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
    async fn renew_names_a_missing_grant_and_over_maximum_lifetimes() {
        ryeos_engine::skip_without_live_bundles!();
        let (_guard, state, fingerprint) = lapsed_grant();
        let error = handle(
            request(&"f".repeat(64)),
            context(granter(), &[SCOPE]),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refusal_code(error), "grant_not_found");
        let maximum = crate::test_support::OPERATOR_FIXTURE_ISSUED_LIFETIME_SECS;
        let error = handle(
            Request {
                fingerprint,
                lifetime_secs: Some(maximum + 1),
            },
            context(granter(), &[SCOPE]),
            state.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(refusal_code(error), "grant_lifetime_exceeds_policy");
    }
}
