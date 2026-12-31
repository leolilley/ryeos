//! Pure policy and materialization helpers for subprocess dispatch.

use super::*;

/// Strip the `bin/<triple>/` prefix from a runtime YAML's `binary_ref`.
pub(crate) fn strip_binary_ref_prefix(binary_ref: &str) -> Result<String, DispatchError> {
    let parts: Vec<&str> = binary_ref.split('/').collect();
    if parts.len() < 3 || parts[0] != "bin" || parts[1].is_empty() || parts[2].is_empty() {
        return Err(DispatchError::SchemaMisconfigured {
            kind: ROOT_KIND_RUNTIME.into(),
            detail: format!(
                "runtime binary_ref '{binary_ref}' has unexpected shape; expected 'bin/<triple>/<binary>'"
            ),
        });
    }
    Ok(parts[2..].join("/"))
}

/// Reject a bare terminal executor launched as a root tool.
pub(super) fn require_terminal_executor_id(
    verified: Option<&VerifiedItem>,
    item_ref: &str,
) -> Result<(), DispatchError> {
    if verified.is_some_and(|item| item.resolved.metadata.executor_id.is_none()) {
        return Err(DispatchError::RootExecutorMissing {
            item_ref: item_ref.to_string(),
            detail: "items with no executor_id, including terminal executors such as `tool:ryeos/core/subprocess/execute`, cannot be launched as root tools. Create a wrapper tool with `executor_id: \"@subprocess\"` and a `config:` block, then execute the wrapper."
                .into(),
        });
    }
    Ok(())
}

/// Admit the capabilities an item declares it needs (a runtime's
/// `required_caps`, a method target's execute capability) by the one check of
/// the acting key's live grant, at the owner a launch by that key runs as; a
/// route invoker's against `caller_scopes`, the list its signed route sealed.
pub(super) fn enforce_runtime_caps(
    state: &ryeos_app::state::AppState,
    acting_principal: &str,
    handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
    caller_scopes: &[String],
    item_ref: &str,
    needed: &[String],
) -> Result<(), DispatchError> {
    if needed.is_empty() {
        return Ok(());
    }
    ryeos_app::launch_authority::admit_launch_capabilities(
        state,
        acting_principal,
        handler_context,
        &[],
        needed,
        caller_scopes,
    )
    .map_err(|refusal| match refusal {
        ryeos_app::launch_authority::LaunchRefusal::Refused { code, message } => {
            DispatchError::InsufficientCaps {
                runtime: item_ref.to_string(),
                required: needed.to_vec(),
                refusal: format!("{code}: {message}"),
            }
        }
        ryeos_app::launch_authority::LaunchRefusal::Unavailable(reason) => DispatchError::Internal(
            anyhow::anyhow!("judge the capabilities `{item_ref}` needs: {reason}"),
        ),
    })
}

/// Pure resolution output for a managed subprocess launch.
pub struct PreparedManagedLaunch {
    pub resolved: ResolvedExecutionRequest,
    pub executor_ref: String,
    pub provenance: ryeos_app::execution_provenance::ExecutionProvenance,
    pub acting_principal: String,
    pub project_path: PathBuf,
}

// Runtime/root evidence, hop identity, request context, and node policy remain
// explicit because each contributes independently to managed launch admission.
pub(super) fn prepare_managed_launch(
    verified_runtime: &VerifiedRuntime,
    root_subject: Option<RootSubject>,
    hop_thread_profile: &str,
    hop_verified: Option<&VerifiedItem>,
    runtime_ref: &str,
    ctx: &ExecutionContext,
    request: &DispatchRequest<'_>,
    node_history_policy: &ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy,
) -> Result<PreparedManagedLaunch, DispatchError> {
    let bare = strip_binary_ref_prefix(&verified_runtime.yaml.binary_ref)?;
    let executor_ref = format!("native:{bare}");
    let subject = root_subject.unwrap_or_else(|| RootSubject {
        item_ref: runtime_ref.to_string(),
        thread_profile: hop_thread_profile.to_string(),
        verified: hop_verified.cloned(),
    });
    let verified_subject = match subject.verified {
        Some(verified) => verified,
        None => {
            let canonical = CanonicalRef::parse(&subject.item_ref)
                .map_err(|e| DispatchError::InvalidRef(subject.item_ref.clone(), e.to_string()))?;
            let resolved = ctx.engine.resolve(&ctx.plan_ctx, &canonical).map_err(|e| {
                crate::dispatch_error::schema_misconfigured(
                    &canonical.kind,
                    "subject resolution",
                    &e,
                )
            })?;
            ctx.engine.verify(&ctx.plan_ctx, resolved).map_err(|e| {
                DispatchError::InvalidRef(
                    subject.item_ref.clone(),
                    format!("subject verification failed: {e}"),
                )
            })?
        }
    };
    let root_admission = request
        .previous_thread_id
        .is_none()
        .then(|| {
            if let Some(admission) = request.root_admission.as_ref() {
                admission
                    .ensure_matches_subject(&ctx.engine, &verified_subject, &subject.thread_profile)
                    .map_err(DispatchError::Internal)?;
                Ok(admission.clone())
            } else {
                let project_binding =
                    ryeos_app::thread_lifecycle::AdmittedProjectBinding::from_provenance(
                        &ctx.engine,
                        &ctx.plan_ctx,
                        &request.provenance,
                    )
                    .map_err(DispatchError::Internal)?;
                let admitted_request_snapshot = project_binding
                    .admit_request_authority_snapshot(&ctx.engine, &ctx.plan_ctx)
                    .map_err(DispatchError::Internal)?;
                let verified_attestation = match admitted_request_snapshot.as_ref() {
                    Some(authority) => ctx.engine.resolve_attested_under_admitted_authority(
                        &ctx.plan_ctx,
                        &verified_subject.resolved.canonical_ref,
                        project_binding.execution_workspace().ok_or_else(|| {
                            DispatchError::Internal(anyhow::anyhow!(
                                "content-addressed managed root has no execution workspace"
                            ))
                        })?,
                        authority,
                    ),
                    None => ctx
                        .engine
                        .verify_attested(&ctx.plan_ctx, verified_subject.resolved.clone()),
                }
                .map_err(|error| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "attest managed launch subject: {error}"
                    ))
                })?;
                ryeos_app::thread_lifecycle::admit_verified_root_execution(
                    &ctx.engine,
                    &ctx.plan_ctx,
                    &ctx.plan_ctx,
                    project_binding,
                    verified_attestation,
                    node_history_policy,
                    subject.thread_profile.clone(),
                    request.ref_bindings.clone(),
                    request.product_selections.clone(),
                    request.usage_subject.clone(),
                    request.usage_subject_asserted_by.clone(),
                )
                .map(|admission| admission.with_run_owner(request.run_owner.clone()))
                .map_err(DispatchError::Internal)
            }
        })
        .transpose()?;
    let resolved_item = verified_subject.resolved.clone();
    let resolved = match root_admission {
        Some(admission) => admission
            .execution_request(
                ryeos_app::thread_lifecycle::RootExecutionRoute::ManagedRuntimeForKind(
                    &verified_runtime.canonical_ref,
                ),
                "wait".to_string(),
                request.params.clone(),
            )
            .map_err(DispatchError::Internal)?,
        None => ResolvedExecutionRequest {
            kind: subject.thread_profile.clone(),
            item_ref: subject.item_ref.clone(),
            executor_ref: executor_ref.clone(),
            launch_mode: "wait".to_string(),
            current_site_id: ctx.plan_ctx.current_site_id.clone(),
            origin_site_id: ctx.plan_ctx.origin_site_id.clone(),
            target_site_id: None,
            requested_by: Some(request.acting_principal.to_string()),
            usage_subject: request.usage_subject.clone(),
            usage_subject_asserted_by: request.usage_subject_asserted_by.clone(),
            run_owner: request.run_owner.clone(),
            parameters: request.params.clone(),
            root_raw_content_digest: resolved_item.raw_content_digest.clone(),
            ref_bindings: request.ref_bindings.clone(),
            product_selections: request.product_selections.clone(),
            resolved_item,
            plan_context: ctx.plan_ctx.clone(),
            root_admission: None,
        },
    };
    Ok(PreparedManagedLaunch {
        resolved,
        executor_ref,
        provenance: request.provenance.clone(),
        acting_principal: request.acting_principal.to_string(),
        project_path: request.project_path.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_ref_materialization_preserves_nested_binary_path() {
        assert_eq!(
            strip_binary_ref_prefix("bin/x86_64-unknown-linux-gnu/tools/runtime").unwrap(),
            "tools/runtime"
        );
        assert!(strip_binary_ref_prefix("runtime").is_err());
    }

    /// A route invoker's declared-capability check reads the list its route
    /// sealed: covered is admitted, uncovered is insufficient_caps.
    #[test]
    fn a_route_invokers_runtime_caps_are_judged_against_its_sealed_list() {
        let root = tempfile::tempdir().unwrap();
        let (_owner, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let needed = vec!["ryeos.execute.tool.test/runtime".to_owned()];
        let sealed = vec!["ryeos.execute.tool.test/*".to_owned()];
        enforce_runtime_caps(
            &state,
            "route:test/route",
            None,
            &sealed,
            "runtime:test",
            &needed,
        )
        .unwrap();
        let refused = enforce_runtime_caps(
            &state,
            "route:test/route",
            None,
            &["ryeos.execute.tool.other/*".to_owned()],
            "runtime:test",
            &needed,
        )
        .unwrap_err();
        assert!(
            matches!(refused, DispatchError::InsufficientCaps { .. }),
            "{refused:?}"
        );
        // A key with no grant on the node is refused the same way.
        let keyless = enforce_runtime_caps(
            &state,
            &format!("fp:{}", "5".repeat(64)),
            None,
            &sealed,
            "runtime:test",
            &needed,
        )
        .unwrap_err();
        assert!(
            matches!(keyless, DispatchError::InsufficientCaps { .. }),
            "{keyless:?}"
        );
    }
}
