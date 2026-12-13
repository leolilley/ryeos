//! Auth invoker for the `ryeos_signed` verifier.
//!
//! Delegates to `crate::auth::verify_request` for cryptographic verification
//! of Ed25519-signed requests.

use std::collections::BTreeMap;

use crate::route_error::RouteDispatchError;
use crate::routes::invocation::{
    CompiledRouteInvocation, PrincipalPolicy, RouteInvocationContext, RouteInvocationContract,
    RouteInvocationOutput, RouteInvocationResult, RoutePrincipal,
};

pub struct CompiledRyeosSignedVerifier;

static RYEOS_SIGNED_CONTRACT: RouteInvocationContract = RouteInvocationContract {
    output: RouteInvocationOutput::Principal,
    principal: PrincipalPolicy::Forbidden,
};

#[axum::async_trait]
impl CompiledRouteInvocation for CompiledRyeosSignedVerifier {
    fn contract(&self) -> &'static RouteInvocationContract {
        &RYEOS_SIGNED_CONTRACT
    }

    async fn invoke(
        &self,
        ctx: RouteInvocationContext,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        let method_str = ctx.method.as_str();

        let principal = crate::auth::verify_request_arriving(
            &ctx.state,
            ctx.arrival.get(),
            method_str,
            &ctx.uri,
            &ctx.headers,
            &ctx.body_raw,
        )
        .map_err(|error| {
            tracing::warn!(
                route_id = %ctx.route_id,
                error = %error,
                "ryeos_signed verification failed"
            );
            match error {
                // The caller proved it holds the key: tell it why the grant is
                // refused and how to cure that.
                crate::auth::RequestAuthError::Grant(refusal) => RouteDispatchError::Structured {
                    code: refusal.code().to_owned(),
                    status: 401,
                    body: serde_json::json!({
                        "error": refusal.to_string(),
                        "error_code": refusal.code(),
                    }),
                    thread_id: None,
                },
                crate::auth::RequestAuthError::Delegation(refusal) => {
                    RouteDispatchError::Structured {
                        code: refusal.code().to_owned(),
                        status: 401,
                        body: serde_json::json!({
                            "error": refusal.to_string(),
                            "error_code": refusal.code(),
                        }),
                        thread_id: None,
                    }
                }
                crate::auth::RequestAuthError::Membership(refusal) => {
                    RouteDispatchError::Structured {
                        code: refusal.code().to_owned(),
                        status: 403,
                        body: serde_json::json!({
                            "error": refusal.to_string(),
                            "error_code": refusal.code(),
                        }),
                        thread_id: None,
                    }
                }
                crate::auth::RequestAuthError::Role(refusal) => RouteDispatchError::Structured {
                    code: refusal.code().to_owned(),
                    status: 403,
                    body: serde_json::json!({
                        "error": refusal.to_string(),
                        "error_code": refusal.code(),
                        "role": refusal.role(),
                    }),
                    thread_id: None,
                },
                crate::auth::RequestAuthError::Owner(refusal) => RouteDispatchError::Structured {
                    code: refusal.code().to_owned(),
                    status: 403,
                    body: serde_json::json!({
                        "error": refusal.to_string(),
                        "error_code": refusal.code(),
                    }),
                    thread_id: None,
                },
                crate::auth::RequestAuthError::Condition(unmet) => RouteDispatchError::Structured {
                    code: unmet.code().to_owned(),
                    status: 403,
                    body: serde_json::json!({
                        "error": unmet.to_string(),
                        "error_code": unmet.code(),
                        "fact": unmet.fact,
                        "wanted": unmet.wanted,
                        "found": unmet.found,
                    }),
                    thread_id: None,
                },
                crate::auth::RequestAuthError::Machine(cause) => RouteDispatchError::Structured {
                    code: "authority_unavailable".to_owned(),
                    status: 503,
                    body: serde_json::json!({
                        "error": format!("authority unavailable: {cause}"),
                        "error_code": "authority_unavailable",
                    }),
                    thread_id: None,
                },
                crate::auth::RequestAuthError::Refused(_) => RouteDispatchError::Unauthorized,
            }
        })?;

        let mut metadata = BTreeMap::from([(
            crate::routes::invocation::SIGNED_REQUEST_DIGEST_METADATA_KEY.to_owned(),
            principal.request_digest,
        )]);
        if let Some(site) = principal.delegated_via {
            metadata.insert(
                crate::routes::invocation::DELEGATED_VIA_METADATA_KEY.to_owned(),
                site,
            );
        }
        if let Some(class) = principal.member_class {
            metadata.insert(
                crate::routes::invocation::MEMBER_CLASS_METADATA_KEY.to_owned(),
                class,
            );
        }
        if let Some(identity) = &principal.identity {
            metadata.insert(
                crate::routes::invocation::IDENTITY_METADATA_KEY.to_owned(),
                identity.to_string(),
            );
        }
        metadata.insert(
            crate::routes::invocation::REQUEST_FACTS_METADATA_KEY.to_owned(),
            serde_json::to_string(&principal.facts)
                .map_err(|_| RouteDispatchError::Unauthorized)?,
        );
        if let Some(grant) = &principal.caller_grant {
            metadata.insert(
                crate::routes::invocation::CALLER_GRANT_METADATA_KEY.to_owned(),
                serde_json::to_string(grant).map_err(|_| RouteDispatchError::Unauthorized)?,
            );
        }
        if let Some(scopes) = &principal.forwarding_scopes {
            metadata.insert(
                crate::routes::invocation::FORWARDING_SCOPES_METADATA_KEY.to_owned(),
                serde_json::to_string(scopes).map_err(|_| RouteDispatchError::Unauthorized)?,
            );
        }
        Ok(RouteInvocationResult::Principal(RoutePrincipal {
            id: format!("fp:{}", principal.fingerprint),
            scopes: principal.scopes,
            verifier_key: "ryeos_signed",
            verified: true,
            authorized_key_class: Some(principal.principal_class),
            authenticated_origin_site_id: principal.authenticated_site_id,
            authenticated_grant_authority: Some(principal.grant_authority),
            minted_session_grant: None,
            source_address: None,
            metadata,
        }))
    }
}
