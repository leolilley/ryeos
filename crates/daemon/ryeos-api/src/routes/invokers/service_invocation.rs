//! Generic compiled invoker for the daemon's Services in-process registry.
//!
//! A single `CompiledServiceInvocation` executes any verified service item
//! through the shared service executor. No per-service hand-written invoker
//! structs — the handlers all go through the same admission, recording, and
//! terminal-settlement boundary as `/execute`.

use crate::route_error::RouteDispatchError;
use crate::routes::invocation::{
    CompiledRouteInvocation, PrincipalPolicy, RouteInvocationContext, RouteInvocationContract,
    RouteInvocationOutput, RouteInvocationResult,
};

/// Generic invoker for a canonical ref whose signed kind schema selects the
/// Services in-process registry.
///
/// At compile time the endpoint is validated against the service descriptor
/// list. At runtime the endpoint is looked up in the `ServiceRegistry` and
/// called with the interpolated input.
pub struct CompiledServiceInvocation {
    /// Canonical verified service subject.
    pub service_ref: String,
    /// Kind selected by the canonical ref and admitted to the Services
    /// in-process registry by its signed schema.
    pub subject_kind: String,
    /// Service endpoint string (e.g., `"threads.get"`).
    /// Retained for compile/runtime catalog drift diagnostics.
    pub endpoint: String,
}

static SERVICE_CONTRACT: RouteInvocationContract = RouteInvocationContract {
    output: RouteInvocationOutput::Json,
    principal: PrincipalPolicy::Optional,
};

fn route_handler_context(
    principal: Option<&crate::routes::invocation::RoutePrincipal>,
) -> crate::handler_context::HandlerContext {
    principal
        .map(crate::routes::invocation::RoutePrincipal::handler_context)
        .unwrap_or_else(crate::handler_context::HandlerContext::anonymous)
}

fn recorded_route_usage<'a>(
    record_thread: bool,
    principal: Option<&'a crate::routes::invocation::RoutePrincipal>,
    route_id: &str,
) -> Result<(Option<ryeos_state::UsageSubject>, Option<&'a str>), RouteDispatchError> {
    if !record_thread {
        return Ok((None, None));
    }
    let principal = principal
        .filter(|principal| !principal.id.is_empty())
        .ok_or(RouteDispatchError::Unauthorized)?;
    Ok((
        Some(ryeos_state::UsageSubject {
            namespace: "route".to_string(),
            subject: route_id.to_string(),
        }),
        Some(principal.id.as_str()),
    ))
}

#[axum::async_trait]
impl CompiledRouteInvocation for CompiledServiceInvocation {
    fn contract(&self) -> &'static RouteInvocationContract {
        &SERVICE_CONTRACT
    }

    async fn invoke(
        &self,
        inv_ctx: RouteInvocationContext,
    ) -> Result<RouteInvocationResult, RouteDispatchError> {
        use ryeos_engine::contracts::{EffectivePrincipal, PlanContext, Principal, ProjectContext};

        let (principal_id, principal_scopes) = inv_ctx
            .principal
            .as_ref()
            .map(|principal| (principal.id.clone(), principal.scopes.clone()))
            .unwrap_or_default();
        let site_id = inv_ctx.state.threads.site_id().to_string();
        let origin_site_id = crate::routes::invocation::authenticated_execution_origin(
            inv_ctx.principal.as_ref(),
            &site_id,
        );
        let plan_ctx = PlanContext {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: principal_id.clone(),
                scopes: principal_scopes.clone(),
            }),
            project_context: ProjectContext::None,
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            current_site_id: site_id,
            origin_site_id,
            execution_hints: Default::default(),
            scheduled_fire: None,
            validate_only: false,
        };
        let exec_ctx = ryeos_executor::executor::ExecutionContext {
            principal_fingerprint: principal_id,
            caller_scopes: principal_scopes,
            // The verifier's grant rides beside the same principal's scopes.
            caller_grant: route_handler_context(inv_ctx.principal.as_ref()).caller_grant,
            engine: inv_ctx.state.engine.clone(),
            plan_ctx,
            requested_call: None,
            disclosure_class: ryeos_app::operator_authority::disclosure_class_for(
                &inv_ctx.state,
                &route_handler_context(inv_ctx.principal.as_ref()),
            ),
            handler_dispatch_refs: Vec::new(),
        };
        let handler_context = route_handler_context(inv_ctx.principal.as_ref());
        let verified = ryeos_executor::executor::resolve_and_verify(
            &exec_ctx.engine,
            &exec_ctx.plan_ctx,
            &self.service_ref,
            Some(&self.subject_kind),
        )
        .map_err(|error| {
            RouteDispatchError::Internal(format!(
                "compiled service '{}' failed resolution/verification: {error:#}",
                self.service_ref
            ))
        })?;
        let verified_endpoint =
            ryeos_app::service_registry::extract_endpoint(&verified.resolved.metadata.extra)
                .map_err(|error| {
                    RouteDispatchError::Internal(format!(
                        "compiled service '{}' has invalid verified endpoint metadata: {error:#}",
                        self.service_ref
                    ))
                })?;
        if verified_endpoint != self.endpoint {
            return Err(RouteDispatchError::Internal(format!(
                "compiled service endpoint '{}' differs from verified endpoint '{}'",
                self.endpoint, verified_endpoint
            )));
        }
        if ryeos_app::service_registry::extract_ui_dispatch(&verified.resolved.metadata.extra)
            .map_err(|error| {
                RouteDispatchError::Internal(format!(
                    "compiled service '{}' has invalid verified dispatch metadata: {error:#}",
                    self.service_ref
                ))
            })?
            == ryeos_app::service_registry::UiDispatchMode::SessionLocal
        {
            return Err(RouteDispatchError::Internal(format!(
                "compiled node route cannot invoke session-local service '{}'",
                self.service_ref
            )));
        }
        let required_caps =
            ryeos_app::service_registry::extract_required_caps(&verified.resolved.metadata.extra);
        // A caller that carries no key reaches a service only through what
        // its no-key role holds; one whose role does not cover the service is
        // asked to authenticate before anything runs. The gate judges every
        // caller, keyed or not, after this.
        if !required_caps.is_empty()
            && !inv_ctx.principal.as_ref().is_some_and(|principal| {
                principal.verified || keyless_holds(&inv_ctx.state, principal, &required_caps)
            })
        {
            return Err(RouteDispatchError::Unauthorized);
        }
        let record_thread =
            ryeos_app::service_registry::extract_record_thread(&verified.resolved.metadata.extra)
                .map_err(|error| {
                RouteDispatchError::Internal(format!(
                    "compiled service '{}' has invalid recording metadata: {error:#}",
                    self.service_ref
                ))
            })?;
        let (usage_subject, usage_subject_asserted_by) =
            recorded_route_usage(record_thread, inv_ctx.principal.as_ref(), &inv_ctx.route_id)?;

        let recorded_invocation_id =
            record_thread.then(ryeos_executor::executor::mint_service_invocation_id);
        let execution = ryeos_executor::executor::execute_service_verified(
            verified,
            &self.service_ref,
            inv_ctx.input,
            ryeos_executor::executor::ExecutionMode::Live,
            &exec_ctx,
            &inv_ctx.state,
            ryeos_executor::executor::ServiceRecordingContext {
                authority_source:
                    ryeos_executor::executor::ServiceRecordingAuthoritySource::ExplicitProjectless,
                usage_subject: usage_subject.as_ref(),
                usage_subject_asserted_by,
            },
            None,
            recorded_invocation_id.as_deref(),
            Some(handler_context),
        )
        .await;
        let result = match execution {
            Ok(result) => result,
            Err(error) => {
                let durable_thread_id = if let Some(thread_id) = recorded_invocation_id.as_ref() {
                    match inv_ctx
                        .state
                        .state_store
                        .get_authoritative_root_thread_snapshot(thread_id)
                    {
                        Ok(Some(_)) => Some(thread_id.clone()),
                        Ok(None) => None,
                        Err(read_error) => {
                            return Err(RouteDispatchError::Internal(format!(
                                "compiled service '{}' failed and its recorded thread identity could not be verified: {read_error}",
                                self.service_ref
                            )));
                        }
                    }
                } else {
                    None
                };
                // A typed refusal raised while the run was admitted (a caller
                // that acts for no identity) keeps its own status and code;
                // nothing was stored for it.
                if let Some(ryeos_app::handler_error::HandlerError::Structured {
                    status,
                    code,
                    body,
                }) = ryeos_app::handler_error::extract_handler_error(&error).as_ref()
                    && durable_thread_id.is_none()
                    && code == "route_principal_has_no_identity"
                {
                    return Err(RouteDispatchError::Structured {
                        code: code.clone(),
                        status: *status,
                        body: body.clone(),
                        thread_id: None,
                    });
                }
                let dispatch_error = error
                    .downcast::<ryeos_executor::dispatch_error::DispatchError>()
                    .unwrap_or_else(ryeos_executor::dispatch_error::DispatchError::Internal);
                return Err(RouteDispatchError::Structured {
                    code: dispatch_error.code().to_owned(),
                    status: dispatch_error.http_status().as_u16(),
                    body: ryeos_executor::structured_error::dispatch_error_value(&dispatch_error),
                    thread_id: durable_thread_id,
                });
            }
        };

        debug_assert_eq!(result.endpoint, self.endpoint);
        Ok(RouteInvocationResult::Json {
            value: result.value,
            thread_id: result.recorded.then_some(result.invocation_id),
        })
    }
}

/// Whether `principal` came from the `none` verifier: a request that
/// carries no key and no session. Every other unverified principal (a browser
/// session, a hand-built anonymous one) is not keyless here.
fn is_keyless(principal: &crate::routes::invocation::RoutePrincipal) -> bool {
    principal.verifier_key == "none" && principal.minted_session_grant.is_none()
}

/// Whether a keyless principal reaches every one of `required_caps` at some
/// owner through the node's no-key role, read live now rather than taken from
/// the principal, judged by the one check.
fn keyless_holds(
    state: &ryeos_app::state::AppState,
    principal: &crate::routes::invocation::RoutePrincipal,
    required_caps: &[String],
) -> bool {
    if !is_keyless(principal) {
        return false;
    }
    let Ok(grant) = super::none_invocation::no_key_grant_now(state) else {
        return false;
    };
    let names: Vec<&str> = required_caps.iter().map(String::as_str).collect();
    crate::routes::caller_check::check_caller(
        &state.authorizer,
        Some(&grant),
        &grant.unnarrowed_names(),
        &ryeos_runtime::authorizer::AuthorizationPolicy::require_all(&names),
        &ryeos_runtime::grant_check::Target::reachable(),
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn route_handler_context_preserves_unverified_principal() {
        let principal = crate::routes::invocation::RoutePrincipal {
            id: "route:anonymous".to_string(),
            scopes: vec!["public.read".to_string()],
            verifier_key: "none",
            verified: false,
            authorized_key_class: None,
            authenticated_origin_site_id: None,
            authenticated_grant_authority: None,
            minted_session_grant: None,
            source_address: None,
            metadata: BTreeMap::new(),
        };

        let context = route_handler_context(Some(&principal));
        assert_eq!(context.fingerprint, principal.id);
        assert_eq!(context.scopes, principal.scopes);
        assert!(!context.verified);
        assert_eq!(context.authenticated_origin_site_id, None);
    }

    #[test]
    fn route_handler_context_preserves_verified_remote_origin() {
        let principal = crate::routes::invocation::RoutePrincipal {
            id: "fp:remote".to_string(),
            scopes: vec!["threads.read".to_string()],
            verifier_key: "ryeos_signed",
            verified: true,
            authorized_key_class: Some(
                ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemoteNode,
            ),
            authenticated_origin_site_id: Some("site:remote".to_string()),
            authenticated_grant_authority: None,
            minted_session_grant: None,
            source_address: None,
            metadata: BTreeMap::new(),
        };

        let context = route_handler_context(Some(&principal));
        assert!(context.verified);
        assert_eq!(
            context.authenticated_origin_site_id,
            principal.authenticated_origin_site_id
        );
    }

    #[test]
    fn only_a_principal_from_the_none_verifier_is_keyless() {
        let keyless =
            crate::routes::invocation::RoutePrincipal::anonymous("route:probe".into(), "none");
        assert!(is_keyless(&keyless));
        let mut session = keyless.clone();
        session.verifier_key = "browser_session";
        session.minted_session_grant = Some(ryeos_app::handler_context::MintedSessionGrant {
            session_id: "s-1".to_owned(),
            granted_caps: vec!["ryeos.execute.service.admission/claim".to_owned()],
        });
        assert!(!is_keyless(&session));
        let mut minted = keyless.clone();
        minted.minted_session_grant = session.minted_session_grant.clone();
        assert!(!is_keyless(&minted));
        let other =
            crate::routes::invocation::RoutePrincipal::anonymous("route:probe".into(), "webhook");
        assert!(!is_keyless(&other));
    }

    #[test]
    fn recorded_route_requires_a_nonempty_principal_and_attributes_the_route() {
        assert!(matches!(
            recorded_route_usage(true, None, "route:test"),
            Err(RouteDispatchError::Unauthorized)
        ));
        let empty = crate::routes::invocation::RoutePrincipal::anonymous(String::new(), "none");
        assert!(matches!(
            recorded_route_usage(true, Some(&empty), "route:test"),
            Err(RouteDispatchError::Unauthorized)
        ));

        let principal = crate::routes::invocation::RoutePrincipal::anonymous(
            "route:public".to_string(),
            "none",
        );
        let (subject, asserted_by) =
            recorded_route_usage(true, Some(&principal), "route:test").unwrap();
        assert_eq!(
            subject,
            Some(ryeos_state::UsageSubject {
                namespace: "route".to_string(),
                subject: "route:test".to_string(),
            })
        );
        assert_eq!(asserted_by, Some("route:public"));
        assert_eq!(
            recorded_route_usage(false, None, "route:test").unwrap(),
            (None, None)
        );
    }
}
