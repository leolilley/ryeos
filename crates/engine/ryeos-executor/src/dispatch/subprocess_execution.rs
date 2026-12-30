//! Subprocess terminator execution for managed runtimes, callback-free streams,
//! and ordinary tool subprocesses.

use super::*;

// ── Unified subprocess terminator ─────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ManagedProtocolRoute {
    CallbackRuntime,
    FramedStreaming,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectProtocolRoute {
    Ordinary,
    QualificationOpaqueCallback,
}

pub(crate) fn direct_protocol_route(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
) -> Option<DirectProtocolRoute> {
    use ryeos_engine::protocol_vocabulary::{
        CallbackChannel, LifecycleMode, StdinShape, StdoutMode, StdoutShape,
    };
    if protocol.descriptor.lifecycle.mode == LifecycleMode::Managed
        && protocol.descriptor.stdin.shape == StdinShape::Opaque
        && protocol.descriptor.stdout.shape == StdoutShape::OpaqueBytes
        && protocol.descriptor.stdout.mode == StdoutMode::Terminal
        && protocol.descriptor.callback_channel == CallbackChannel::RuntimeSocket
        && !protocol.descriptor.capabilities.allows_detached
        && protocol.descriptor.qualification_callback
            == Some(ryeos_engine::protocols::QualificationCallbackAuthority::RemoteConsumer)
    {
        return Some(DirectProtocolRoute::QualificationOpaqueCallback);
    }
    (protocol.descriptor.lifecycle.mode == LifecycleMode::DetachedOk
        || protocol.descriptor.callback_channel == CallbackChannel::None)
        .then_some(DirectProtocolRoute::Ordinary)
}

/// Select the existing executor-plan surface from wire mechanics, never a
/// kind or protocol name. Managed callback runtimes own launch envelopes;
/// callback-free streams consume the ordinary signed subprocess plan.
pub(super) fn uses_direct_subprocess_plan(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
) -> bool {
    direct_protocol_route(protocol).is_some()
}

fn qualification_route_refusal(kind: &str) -> DispatchError {
    DispatchError::SchemaMisconfigured {
        kind: kind.to_owned(),
        detail: "qualification opaque callback requires a remote-consumer launch proof naming this item and the composition-retained native custody; selected route remains refused".into(),
    }
}

/// Admission for a direct subprocess hop. The qualification callback route is
/// admitted only when the launch proof names this exact hop; the exact wire
/// match that selected the route is its shape check, since its managed
/// lifecycle is outside the ordinary shapes. Every other route takes the
/// ordinary contract unchanged, with or without a proof. A proof is necessary,
/// not sufficient: the runner still requires the born-root custody before it
/// mints any callback authority.
pub(crate) fn validate_direct_protocol_contract(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    kind: &str,
    proof: Option<&ryeos_app::remote_consumer_launch::RemoteConsumerLaunchProof>,
    hop_ref: &str,
) -> Result<(), DispatchError> {
    if direct_protocol_route(protocol) == Some(DirectProtocolRoute::QualificationOpaqueCallback) {
        return if proof.is_some_and(|proof| proof.authorizes(hop_ref)) {
            Ok(())
        } else {
            Err(qualification_route_refusal(kind))
        };
    }
    validate_ordinary_protocol_contract(protocol, kind)
}

/// Enforce the one ordinary-subprocess wire contract everywhere admission can
/// happen. Keeping this check shared prevents accepted preflight from minting
/// a thread that the runner later rejects for protocol shape.
pub(crate) fn validate_ordinary_protocol_contract(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    kind: &str,
) -> Result<(), DispatchError> {
    use ryeos_engine::protocol_vocabulary::{LifecycleMode, StdinShape, StdoutMode, StdoutShape};

    if direct_protocol_route(protocol) == Some(DirectProtocolRoute::QualificationOpaqueCallback) {
        return Err(qualification_route_refusal(kind));
    }

    let terminal = protocol.descriptor.lifecycle.mode == LifecycleMode::DetachedOk
        && protocol.descriptor.stdout.shape == StdoutShape::OpaqueBytes
        && protocol.descriptor.stdout.mode == StdoutMode::Terminal;
    let streaming = protocol.descriptor.lifecycle.mode == LifecycleMode::Managed
        && protocol.descriptor.stdout.shape == StdoutShape::StreamingChunks
        && protocol.descriptor.stdout.mode == StdoutMode::Streaming
        && protocol.descriptor.callback_channel
            == ryeos_engine::protocol_vocabulary::CallbackChannel::None
        && !protocol.descriptor.capabilities.allows_detached;
    if protocol.descriptor.stdin.shape != StdinShape::Opaque || !(terminal || streaming) {
        return Err(DispatchError::SchemaMisconfigured {
            kind: kind.to_string(),
            detail: format!(
                "ordinary subprocess protocol '{}' has unsupported wire contract: expected plan-owned opaque stdin and either terminal opaque_bytes/detached_ok or callback-free non-detachable streaming_chunks/managed; got {:?} stdin, {:?}/{:?} stdout, and {:?} lifecycle",
                protocol.canonical_ref,
                protocol.descriptor.stdin.shape,
                protocol.descriptor.stdout.shape,
                protocol.descriptor.stdout.mode,
                protocol.descriptor.lifecycle.mode,
            ),
        });
    }
    if streaming {
        validate_callback_free_env(protocol, kind)?;
    }
    Ok(())
}

fn validate_callback_free_env(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    kind: &str,
) -> Result<(), DispatchError> {
    use ryeos_engine::protocol_vocabulary::EnvInjectionSource;
    if let Some(injection) = protocol.descriptor.env_injections.iter().find(|injection| {
        matches!(
            injection.source,
            EnvInjectionSource::CallbackSocketPath
                | EnvInjectionSource::CallbackToken
                | EnvInjectionSource::ThreadAuthToken
        )
    }) {
        return Err(DispatchError::SchemaMisconfigured {
            kind: kind.to_owned(),
            detail: format!(
                "callback-free protocol '{}' requests unavailable env source {:?}",
                protocol.canonical_ref, injection.source
            ),
        });
    }
    Ok(())
}

/// Framed output promises durable replay through the existing event braid.
/// There is no ephemeral streaming-result surface; do not let output events
/// bypass a signed digest-only result contract.
pub(crate) fn validate_direct_result_retention(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    retention: ryeos_engine::history_policy::ThreadResultRetention,
    kind: &str,
) -> Result<(), DispatchError> {
    if protocol.descriptor.stdout.shape
        == ryeos_engine::protocol_vocabulary::StdoutShape::StreamingChunks
        && retention != ryeos_engine::history_policy::ThreadResultRetention::Full
    {
        return Err(DispatchError::SchemaMisconfigured {
            kind: kind.to_owned(),
            detail: "framed stdout requires full result retention; digest-only streaming delivery is not supported".into(),
        });
    }
    Ok(())
}

/// Classify a verified managed protocol once for both preflight and live
/// dispatch. A callback-free managed subprocess is daemon-owned only when its
/// descriptor carries the framed streaming contract; other terminal shapes
/// (for example a local TTY client launcher) belong to a different surface.
pub(super) fn classify_managed_protocol(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    kind: &str,
) -> Result<ManagedProtocolRoute, DispatchError> {
    use ryeos_engine::protocol_vocabulary::{
        CallbackChannel, LifecycleMode, StdinShape, StdoutMode, StdoutShape,
    };

    if protocol.descriptor.callback_channel != CallbackChannel::None {
        if protocol.descriptor.stdin.shape != StdinShape::LaunchEnvelope
            || protocol.descriptor.stdout.shape != StdoutShape::RuntimeResult
            || protocol.descriptor.stdout.mode != StdoutMode::Terminal
            || protocol.descriptor.lifecycle.mode != LifecycleMode::Managed
        {
            return Err(DispatchError::SchemaMisconfigured {
                kind: kind.to_string(),
                detail: format!(
                    "managed callback protocol '{}' has unsupported wire contract: expected launch_envelope stdin, terminal runtime_result stdout, and managed lifecycle; got {:?} stdin, {:?}/{:?} stdout, and {:?} lifecycle",
                    protocol.canonical_ref,
                    protocol.descriptor.stdin.shape,
                    protocol.descriptor.stdout.shape,
                    protocol.descriptor.stdout.mode,
                    protocol.descriptor.lifecycle.mode,
                ),
            });
        }
        return Ok(ManagedProtocolRoute::CallbackRuntime);
    }
    if protocol.descriptor.lifecycle.mode != LifecycleMode::Managed {
        return Err(DispatchError::SchemaMisconfigured {
            kind: kind.to_owned(),
            detail: "managed protocol classification requires managed lifecycle".into(),
        });
    }
    validate_ordinary_protocol_contract(protocol, kind)?;
    Ok(ManagedProtocolRoute::FramedStreaming)
}

/// Validate the separate wire used when a kind's method dispatcher spawns its
/// selected runtime. A method call is managed and callback-capable, but it does
/// not consume or emit the normal runtime launch/result envelopes.
pub(super) fn validate_method_protocol_contract(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    kind: &str,
) -> Result<(), DispatchError> {
    ryeos_engine::protocols::validate_method_runtime_protocol(&protocol.descriptor).map_err(
        |reason| DispatchError::SchemaMisconfigured {
            kind: kind.to_string(),
            detail: format!("method protocol '{}' {reason}", protocol.canonical_ref),
        },
    )
}

pub(crate) async fn dispatch_subprocess(
    sctx: SubprocessDispatchContext<'_>,
) -> Result<Value, DispatchError> {
    let SubprocessDispatchContext {
        current_ref,
        thread_profile,
        verified: hop_verified,
        request,
        ctx,
        state,
        handler_context,
        role,
        root_subject,
        hop_runtime,
        launch_handoff,
        invocation_root,
    } = sctx;
    if invocation_root.requires_selected() {
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "selected dedicated owner issuer is not yet joined; contact and ordinary fallback refused"
        )));
    }
    let schema = ctx.engine.kinds.get(&current_ref.kind).ok_or_else(|| {
        let mut available: Vec<String> = ctx.engine.kinds.kinds().map(|k| k.to_string()).collect();
        available.sort();
        DispatchError::SchemaMisconfigured {
            kind: current_ref.kind.clone(),
            detail: format!(
                "no kind schema registered for ref '{current_ref}'; registered kinds: [{}]",
                available.join(", ")
            ),
        }
    })?;
    let exec = schema
        .execution()
        .ok_or_else(|| DispatchError::NotRootExecutable {
            kind: current_ref.kind.clone(),
            detail: "schema has no `execution:` block".into(),
        })?;
    let terminator =
        exec.terminator
            .as_ref()
            .ok_or_else(|| DispatchError::SchemaMisconfigured {
                kind: current_ref.kind.clone(),
                detail: "dispatch_subprocess called on a schema with no terminator".into(),
            })?;
    let (protocol_ref, composed_value) = match terminator {
        TerminatorDecl::Subprocess { protocol } => {
            let verified = hop_verified.ok_or_else(|| DispatchError::SchemaMisconfigured {
                kind: current_ref.kind.clone(),
                detail: "subprocess protocol selection requires a verified item".into(),
            })?;
            let effective = ctx
                .engine
                .effective_item(ryeos_engine::engine::EffectiveItemRequest {
                    logical_project: verified.resolved.logical_project.clone(),
                    item_ref: verified.resolved.canonical_ref.clone(),
                    expected_kind: Some(current_ref.kind.clone()),
                    project_root: verified.resolved.materialized_project_root.clone(),
                    subject_resolution_authority: verified
                        .resolved
                        .subject_resolution_authority
                        .clone(),
                })
                .map_err(|error| {
                    crate::dispatch_error::schema_misconfigured(
                        &current_ref.kind,
                        "resolve subprocess protocol selection",
                        &error,
                    )
                })?;
            if effective.source.content_hash != verified.resolved.content_hash {
                return Err(DispatchError::SchemaMisconfigured {
                    kind: current_ref.kind.clone(),
                    detail:
                        "effective subprocess protocol selection changed the verified root bytes"
                            .into(),
                });
            }
            let protocol_ref = crate::dispatch::node_selected_protocol_ref(
                exec,
                protocol,
                &effective.composed_value,
                &ctx.engine,
                state.isolation.as_ref(),
            )
            .map_err(|detail| DispatchError::SchemaMisconfigured {
                kind: current_ref.kind.clone(),
                detail,
            })?;
            (protocol_ref, effective.composed_value)
        }
        TerminatorDecl::InProcess { .. } => {
            return Err(DispatchError::SchemaMisconfigured {
                kind: current_ref.kind.clone(),
                detail: "dispatch_subprocess called on schema declaring InProcess terminator, not Subprocess".into(),
            });
        }
    };

    enforce_runtime_target_caps(role, &ctx.caller_scopes)?;

    let protocol = ctx
        .engine
        .protocols
        .require(&protocol_ref)
        .map_err(|_| DispatchError::ProtocolNotRegistered(protocol_ref.clone()))?;

    // The declaration is read only where it matters: a gated protocol and a
    // pushed-head project source. Every other launch never evaluates it.
    let declares_pushed_head = crate::dispatch::pushed_head_declaration_if_gated(
        &protocol.descriptor.capabilities,
        matches!(
            request.provenance.project_source(),
            ProjectSourceKind::PushedHead
        ),
        exec,
        &composed_value,
    )
    .map_err(|error| {
        crate::dispatch_error::schema_misconfigured(
            &current_ref.kind,
            "subprocess protocol validation",
            &error,
        )
    })?;
    check_dispatch_capabilities(&protocol.descriptor, request, declares_pushed_head)?;

    use ryeos_engine::protocol_vocabulary::StdoutMode;
    if protocol.descriptor.stdout.mode == StdoutMode::Streaming && request.launch_mode == "detached"
    {
        return Err(DispatchError::StreamingNotDetachable);
    }

    match uses_direct_subprocess_plan(protocol) {
        false => {
            // Keep the managed and ordinary subprocess futures behind an
            // allocation boundary. Both leaves carry substantial launch
            // state; embedding both branch futures in this routing future can
            // exhaust an unoptimized Tokio worker stack before the selected
            // leaf reaches its first suspension point.
            Box::pin(dispatch_managed_subprocess(
                SubprocessDispatchContext {
                    current_ref,
                    thread_profile,
                    verified: hop_verified,
                    request,
                    ctx,
                    state,
                    handler_context,
                    role,
                    root_subject,
                    hop_runtime,
                    launch_handoff,
                    invocation_root,
                },
                protocol,
            ))
            .await
        }
        true => {
            let remote_consumer = request
                .root_admission
                .as_ref()
                .map(ryeos_app::remote_consumer_launch::RemoteConsumerLaunchProof::from_admission)
                .transpose()
                .map_err(DispatchError::Internal)?
                .flatten();
            validate_direct_protocol_contract(
                protocol,
                &current_ref.kind,
                remote_consumer.as_ref(),
                &current_ref.to_string(),
            )?;
            Box::pin(dispatch_tool_subprocess(
                current_ref,
                thread_profile,
                hop_verified,
                request,
                ctx,
                state,
                handler_context,
                launch_handoff,
                protocol,
            ))
            .await
        }
    }
}

async fn dispatch_managed_subprocess(
    sctx: SubprocessDispatchContext<'_>,
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
) -> Result<Value, DispatchError> {
    let SubprocessDispatchContext {
        current_ref: canonical_ref,
        verified: hop_verified,
        thread_profile: hop_thread_profile,
        hop_runtime: _hop_runtime,
        root_subject,
        request,
        ctx,
        state,
        handler_context,
        role,
        launch_handoff,
        invocation_root,
    } = sctx;

    if invocation_root.requires_selected() {
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "selected managed owner driver is not admitted"
        )));
    }
    if classify_managed_protocol(protocol, &canonical_ref.kind)?
        == ManagedProtocolRoute::FramedStreaming
    {
        return Err(DispatchError::SchemaMisconfigured {
            kind: canonical_ref.kind.clone(),
            detail: "callback-free streams require the ordinary executor-plan route".into(),
        });
    }

    let runtime_ref = canonical_ref.to_string();

    let verified_runtime = match role {
        SubprocessRole::RuntimeTarget { verified_runtime } => {
            Some(verified_runtime.as_ref().clone())
        }
        SubprocessRole::Regular => ctx.engine.runtimes.lookup_by_ref(canonical_ref).cloned(),
    };

    let verified_runtime = verified_runtime.ok_or_else(|| {
        let mut available: Vec<String> = ctx
            .engine
            .runtimes
            .all()
            .map(|r| r.canonical_ref.to_string())
            .collect();
        available.sort();
        DispatchError::SchemaMisconfigured {
            kind: canonical_ref.kind.clone(),
            detail: format!(
                "runtime '{runtime_ref}' has no registry entry; registered runtimes: [{}]",
                available.join(", ")
            ),
        }
    })?;

    let params = request.params.clone();
    let acting_principal = request.acting_principal;
    let project_path: &Path = request.project_path;

    if request.original_root_kind == ROOT_KIND_RUNTIME {
        enforce_runtime_caps(
            state,
            acting_principal,
            handler_context.as_ref(),
            &ctx.caller_scopes,
            &runtime_ref,
            &verified_runtime.yaml.required_caps,
        )?;
    }

    let prepared = prepare_managed_launch(
        &verified_runtime,
        root_subject,
        hop_thread_profile,
        hop_verified,
        &runtime_ref,
        ctx,
        request,
        state.node_history_policy()?,
    )?;

    if request.validate_only {
        let external_content = validate_managed_effective_program(&prepared, request, ctx, state)?;
        let root_ready = external_content
            .as_ref()
            .is_none_or(|preview| preview.ready_for_admission);
        let root_admission = prepared.resolved.root_admission.as_ref().ok_or_else(|| {
            DispatchError::Internal(anyhow::anyhow!(
                "managed static validation has no exact root admission"
            ))
        })?;
        let applicability = crate::dispatch::LaunchContractApplicability::ManagedEnvelope {
            runtime: Box::new(verified_runtime.clone()),
        };
        let launch_contract = crate::dispatch::prepare_admitted_launch_contract(
            &applicability,
            root_admission,
            &request.ref_bindings,
            &request.lifecycle_authority,
            &request.provenance,
            ctx,
            state,
        )
        .await?
        .ok_or_else(|| {
            DispatchError::Internal(anyhow::anyhow!(
                "managed static validation produced no prepared launch contract"
            ))
        })?;
        let dependencies = crate::execution::persistent_session::preview_prepared_dependencies(
            state,
            &ctx.engine,
            &launch_contract,
            root_admission.resolution_subject_authority(),
            handler_context.as_ref(),
            &ctx.engine.resolution_roots(
                root_admission
                    .resolution_workspace()
                    .map(std::path::Path::to_path_buf),
                root_admission
                    .verified_subject()
                    .resolved
                    .logical_project
                    .clone(),
            ),
        )
        .map_err(DispatchError::Internal)?;
        let dependencies_ready = dependencies.admission_ready;
        let mut credential_names = root_admission
            .verified_subject()
            .resolved
            .metadata
            .required_secrets
            .clone();
        credential_names.extend(
            launch_contract
                .required_secrets
                .iter()
                .map(|requirement| requirement.name.clone()),
        );
        credential_names.sort();
        credential_names.dedup();
        let credential_presence = report_preview_secret_presence(
            &credential_names,
            acting_principal,
            request.provenance.project_authority(),
            state,
        )?;
        let (credentials_ready, credential_readiness) =
            preview_credential_readiness(&credential_names, &credential_presence);
        let project_result_ready =
            crate::execution::launch_preparation::project_result_requirement_satisfied(
                &launch_contract,
                &request.provenance,
            );
        let output_partition_required =
            crate::execution::workspace_outputs::admission::requires_output_partition(
                &launch_contract,
            )
            .map_err(DispatchError::Internal)?;
        let output_partition = if output_partition_required && project_result_ready {
            crate::execution::workspace_outputs::admission::derive_initial_partition(
                state,
                &ctx.engine,
                root_admission.resolution_output(),
                &launch_contract,
                request
                    .provenance
                    .project_authority()
                    .operational_snapshot_projection(),
            )
            .map_err(DispatchError::Internal)?
        } else {
            None
        };
        let output_partition_ready = !output_partition_required
            || (output_partition.is_some() && !state.isolation.is_enforced());
        let runtime_preparation_ready = dependencies_ready
            && credentials_ready
            && project_result_ready
            && output_partition_ready;
        let admission_ready = root_ready && runtime_preparation_ready;
        return Ok(json!({
            "validated": true,
            "admission_ready": admission_ready,
            "item_ref": &prepared.resolved.item_ref,
            "kind": &prepared.resolved.resolved_item.kind,
            "executor_ref": &prepared.executor_ref,
            "external_content": external_content,
            "runtime_preparation": {
                "project_result": {
                    "requirement": launch_contract.project_result_requirement,
                    "satisfied": project_result_ready,
                },
                "workspace_outputs": {
                    "required": output_partition_required,
                    "admission_ready": output_partition_ready,
                    "partition": output_partition,
                },
                "runtime_ref": verified_runtime.canonical_ref.to_string(),
                "binding_records": dependencies.binding_records,
                "execution_dependencies": dependencies.execution_dependencies,
                "content_dependencies": dependencies.content_dependencies,
                "environment_contributions": dependencies.environment_contributions,
                "credential_readiness": credential_readiness,
                "runtime_facts": preview_runtime_facts(&launch_contract.runtime_facts),
                "admission_ready": runtime_preparation_ready,
            },
        }));
    }

    // Runtime callback caps (bundle-events / runtime-vault) are minted inside
    // `build_and_launch` from the *composed* `requires` block — after the
    // extends-chain composer has narrowed a child directive against its parent.
    // Minting here (pre-composition) would miss that narrowing.
    let result = launch::build_and_launch(launch::BuildAndLaunchParams {
        state,
        lifecycle_authority: request.lifecycle_authority,
        launch_timings: request.launch_timings.clone(),
        // The serving runtime's canonical ref, captured so a continuation
        // successor reattaches the same runtime identity (not just the kind's
        // current default).
        runtime_ref: Some(&runtime_ref),
        acting_principal,
        handler_context: handler_context.as_ref(),
        resolved: &prepared.resolved,
        project_path,
        provenance: &request.provenance,
        parameters: &params,
        metadata_required_secrets: &prepared.resolved.resolved_item.metadata.required_secrets,
        pre_minted_thread_id: request.pre_minted_thread_id.as_deref(),
        initial_facets: request.initial_facets.clone(),
        effect_authority: request.effect_authority.as_ref(),
        previous_thread_id: request.previous_thread_id.as_deref(),
        parent_execution_context: request.parent_execution_context.as_ref(),
        // Fresh launches and operator follow-ups inject their inputs as the
        // opening stimulus; only an autonomous machine continuation suppresses it.
        suppress_stimulus: false,
        // Fresh root: the caller must cover every declared cap; the thread runs
        // with exactly declared ∪ manifest runtime authority.
        capability_policy: crate::execution::launch::CapabilityPolicy::RootAdmission {
            caller_scopes: crate::execution::launch::principal_caller_scopes(
                &prepared.resolved.plan_context.requested_by,
            ),
        },
        // Fresh launch: cold start, no checkpoint resume.
        checkpoint_resume_mode: crate::execution::launch::CheckpointResumeMode::None,
        pre_pinned_checkpoint_authority: None,
        rearm_native_resume_budget_after_attach: false,
        launch_handoff,
    })
    .await
    .map_err(|error| error.into_dispatch_error(&prepared.executor_ref))?;

    let mut response = json!({
        "thread": result.thread,
        "result": result.result,
        "result_project_snapshot_hash": result.result_project_snapshot_hash,
    });
    if let Some(dispatch) = result.dispatch {
        response["dispatch"] = serde_json::to_value(dispatch)
            .map_err(|error| DispatchError::Internal(error.into()))?;
    }
    Ok(response)
}

/// Names-only vault check for the validate-only preview, over the same secret
/// sources, recipient and project authority the delivering launch uses.
/// Values are read inside the vault helper, zeroized and discarded; only
/// per-name presence leaves it.
fn report_preview_secret_presence(
    names: &[String],
    recipient_principal: &str,
    project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    state: &AppState,
) -> Result<Vec<(String, bool)>, DispatchError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    ryeos_app::vault::report_secret_presence(
        &state.secret_sources(),
        ryeos_app::vault::SecretRecipient {
            principal: recipient_principal,
            lineage: ryeos_app::vault::RecipientLineage::ServiceCall,
        },
        names,
        project_authority,
    )
    .map_err(|error| match error {
        // The preview names the refusal by its own code, as the launch does.
        error @ ryeos_app::vault::VaultReadError::PrincipalVaultUnavailable { .. } => {
            DispatchError::LaunchPolicyForbidden {
                code: ryeos_app::vault::PRINCIPAL_VAULT_UNAVAILABLE.to_owned(),
                message: {
                    tracing::warn!(error = %error, "principal vault unavailable");
                    "the principal vault is unavailable".to_owned()
                },
                binding: None,
            }
        }
        error => DispatchError::LaunchPreparationFailed {
            code: "launch_secret_check_failed".to_owned(),
            message: {
                tracing::warn!(error = %error, "launch secret check failed");
                "the launch secret check failed".to_owned()
            },
            classification: "internal".to_owned(),
            binding: None,
            details: Box::new(std::collections::BTreeMap::new()),
        },
    })
}

/// The preview's `runtime_facts` view: the launch preparer's declared safe
/// facts (contract-bounded in kind and size, never opaque runtime data or
/// secret values). The workload-client request is an internal handoff, not an
/// operator-facing fact, and is left out.
fn preview_runtime_facts(
    facts: &std::collections::BTreeMap<String, Value>,
) -> std::collections::BTreeMap<&str, &Value> {
    facts
        .iter()
        .filter(|(name, _)| {
            name.as_str() != ryeos_runtime::workload_client::WORKLOAD_CLIENT_REQUEST_FACT
        })
        .map(|(name, value)| (name.as_str(), value))
        .collect()
}

/// The preview's `credential_readiness` view: `required_none` when nothing is
/// declared, `present` when the vault would deliver every name, `missing`
/// with the undelivered names otherwise. A name absent from the presence
/// report counts as missing.
fn preview_credential_readiness(names: &[String], presence: &[(String, bool)]) -> (bool, Value) {
    if names.is_empty() {
        return (
            true,
            json!({ "status": "required_none", "required_count": 0 }),
        );
    }
    let missing: Vec<&str> = names
        .iter()
        .filter(|name| {
            !presence
                .iter()
                .any(|(candidate, present)| *present && candidate == *name)
        })
        .map(String::as_str)
        .collect();
    if missing.is_empty() {
        (
            true,
            json!({ "status": "present", "required_count": names.len() }),
        )
    } else {
        (
            false,
            json!({
                "status": "missing",
                "required_count": names.len(),
                "missing": missing,
            }),
        )
    }
}

fn validate_managed_effective_program(
    prepared: &crate::dispatch::PreparedManagedLaunch,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<
    Option<ryeos_app::external_content_admission::ExternalContentValidationPreview>,
    DispatchError,
> {
    let admission = prepared.resolved.root_admission.as_ref().ok_or_else(|| {
        DispatchError::Internal(anyhow::anyhow!(
            "managed static validation has no exact root admission"
        ))
    })?;
    admission
        .ensure_matches_provenance(&request.provenance)
        .map_err(DispatchError::Internal)?;
    let engine = admission.request_engine();
    if !std::sync::Arc::ptr_eq(engine, &ctx.engine) {
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "managed static validation engine differs from root admission"
        )));
    }
    let subject_authority = admission.resolution_subject_authority().clone();
    let resolution_project_root = (!matches!(
        subject_authority,
        ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
    ))
    .then(|| {
        admission.resolution_workspace().ok_or_else(|| {
            DispatchError::Internal(anyhow::anyhow!(
                "managed static validation has no admitted project workspace"
            ))
        })
    })
    .transpose()?;
    let roots = engine.resolution_roots(
        resolution_project_root.map(Path::to_path_buf),
        admission
            .verified_subject()
            .resolved
            .logical_project
            .clone(),
    );
    let request_snapshot = match admission.admitted_request_snapshot() {
        Some(admitted) => engine.effective_request_snapshot_under_admitted_authority(
            resolution_project_root.ok_or_else(|| {
                DispatchError::Internal(anyhow::anyhow!(
                    "admitted static validation snapshot has no project workspace"
                ))
            })?,
            admitted,
        ),
        None if subject_authority.operational_generation().is_some() => {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "content-addressed static validation has no admitted request snapshot"
            )));
        }
        None => engine
            .effective_request_snapshot(resolution_project_root, &subject_authority)
            .map(std::sync::Arc::new),
    }
    .map_err(|error| {
        DispatchError::Internal(anyhow::anyhow!(
            "managed static validation request authority: {error}"
        ))
    })?;
    let resolution = admission.resolution_output().clone();
    let declared_caps = launch::derive_effective_caps(&resolution.composed);
    ryeos_bundle::runtime_authority::reject_disallowed_composed_grants(&declared_caps).map_err(
        |error| crate::dispatch_error::capability_rejected("composed grant check", &error),
    )?;
    let runtime_caps = crate::dispatch::mint_runtime_capability_caps(
        resolution.composed.composed.get("requires"),
        &prepared.resolved.resolved_item,
        resolution.effective_trust_class,
        engine,
        ryeos_app::runtime_capability_admission::ProjectMint::for_requesting_key(
            &state.config.app_root,
            &engine.trust_store,
            &ctx.principal_fingerprint,
        ),
    )
    .map_err(|reason| DispatchError::CapabilityRejected { reason })?;
    let effective_caps = declared_caps
        .into_iter()
        .chain(runtime_caps)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let materialization = admission
        .resolution_materialization_binding()
        .map_err(DispatchError::Internal)?;
    crate::execution::effective_program_projection::validate_admitted_effective_program(
        state,
        engine,
        &prepared.resolved.resolved_item.kind,
        resolution,
        &effective_caps,
        &roots,
        &request_snapshot.parser_dispatcher,
        &request_snapshot.trust_store,
        Some(&materialization),
    )
}

async fn dispatch_tool_subprocess(
    current_ref: &CanonicalRef,
    thread_profile: &str,
    verified: Option<&VerifiedItem>,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
    handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    launch_handoff: Option<&crate::execution::launch::LaunchHandoff>,
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
) -> Result<Value, DispatchError> {
    let item_ref = current_ref.to_string();

    // Direct tools have no continuation admission. Refuse before resolution,
    // finalization, CAS context or any vault access.
    if let Some(previous) = request.previous_thread_id.as_deref() {
        return Err(DispatchError::DirectContinuationUnsupported {
            item_ref,
            previous_thread_id: previous.to_owned(),
        });
    }

    require_terminal_executor_id(verified, &item_ref)?;

    let admitted_resolution = request
        .root_admission
        .as_ref()
        .map(|admission| {
            admission
                .ensure_matches_provenance(&request.provenance)
                .map_err(DispatchError::Internal)?;
            admission
                .execution_request(
                    ryeos_app::thread_lifecycle::RootExecutionRoute::RootExecutorChain,
                    request.launch_mode.to_owned(),
                    request.params.clone(),
                )
                .map_err(DispatchError::Internal)
        })
        .transpose()?;
    // A root the execute route did not admit (a graph child, a schedule
    // fire) is judged for host access here, before its root admission is
    // sealed, so a granted one is sealed as what runs: unconfined on the host.
    let provenance = if admitted_resolution.is_some() {
        request.provenance.clone()
    } else {
        crate::execution::host_access_gate::host_direct_provenance_before_admission(
            state,
            current_ref,
            &request.provenance,
            &crate::execution::host_access_gate::dispatch_caller(
                state,
                request,
                &ctx.plan_ctx,
                handler_context.as_ref(),
            ),
        )?
        .unwrap_or_else(|| request.provenance.clone())
    };
    let resolution_engine = std::sync::Arc::clone(&ctx.engine);
    let resolution_item_ref = item_ref.clone();
    let resolution_plan_context = ctx.plan_ctx.clone();
    let resolution_project_binding =
        ryeos_app::thread_lifecycle::AdmittedProjectBinding::from_provenance(
            &ctx.engine,
            &ctx.plan_ctx,
            &provenance,
        )?;
    let node_history_policy = std::sync::Arc::new(state.node_history_policy()?.clone());
    let resolution_ref_bindings = request.ref_bindings.clone();
    let resolution_product_selections = request.product_selections.clone();
    let resolution_launch_mode = request.launch_mode.to_owned();
    let resolution_parameters = request.params.clone();
    let resolution_usage_subject = request.usage_subject.clone();
    let resolution_usage_subject_asserted_by = request.usage_subject_asserted_by.clone();
    let creates_chain_root = request.root_admission.is_none();
    let mut resolved = match admitted_resolution {
        Some(resolved) => resolved,
        None => tokio::task::spawn_blocking(move || {
            ryeos_app::thread_lifecycle::resolve_root_execution(
                ryeos_app::thread_lifecycle::ResolveRootExecutionParams {
                    engine: &resolution_engine,
                    plan_context: resolution_plan_context,
                    project_binding: resolution_project_binding,
                    node_history_policy: &node_history_policy,
                    item_ref: &resolution_item_ref,
                    ref_bindings: resolution_ref_bindings,
                    product_selections: resolution_product_selections,
                    launch_mode: &resolution_launch_mode,
                    parameters: resolution_parameters,
                    usage_subject: resolution_usage_subject,
                    usage_subject_asserted_by: resolution_usage_subject_asserted_by,
                    creates_chain_root,
                },
            )
        })
        .await
        .map_err(|error| {
            DispatchError::Internal(anyhow::anyhow!(
                "root execution resolution blocking worker failed: {error}"
            ))
        })?
        .map_err(DispatchError::Internal)?,
    };

    if protocol.descriptor.stdout.shape
        == ryeos_engine::protocol_vocabulary::StdoutShape::StreamingChunks
    {
        validate_direct_result_retention(
            protocol,
            resolved
                .root_admission
                .as_ref()
                .ok_or_else(|| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "direct execution lacks root admission"
                    ))
                })?
                .resolved_result_policy()
                .retention,
            &current_ref.kind,
        )?;
    }
    resolved.kind = thread_profile.to_string();
    // Data-driven execution routine: walk the wrapper's executor chain to its
    // terminal and branch on the terminal's typed `terminal_executor.kind` —
    // never on the alias name or the terminal ref. Every terminal must declare
    // `terminal_executor`; a missing/invalid descriptor is a hard error (no
    // silent subprocess fallback).
    let terminal = super::resolve_terminal_executor_for_subject(
        &ctx.engine,
        &resolved.resolved_item,
        &resolved.executor_ref,
        resolved
            .root_admission
            .as_ref()
            .map_or(Some(request.project_path), |admission| {
                admission.resolution_workspace()
            }),
        resolved
            .root_admission
            .as_ref()
            .and_then(|admission| admission.admitted_request_snapshot())
            .map(AsRef::as_ref),
    )
    .map_err(|e| {
        super::reserved_namespace_shadow_error(&e).unwrap_or_else(|| {
            crate::dispatch_error::schema_misconfigured(
                &current_ref.kind,
                "resolve the executor-chain terminal",
                &e,
            )
        })
    })?;
    // The launch root and every executor hop must be admitted for their kind
    // before anything is finalized, any secret is read or any process starts.
    // This holds for a method-dispatch wrapper too: its own chain is judged
    // here and its target on the target's launch.
    let (root_space, root_class) = match verified {
        Some(verified) => (
            verified.resolved.source_space,
            verified.launch_trust_class(),
        ),
        None => {
            let root = &resolved
                .root_admission
                .as_ref()
                .ok_or_else(|| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "direct launch of '{item_ref}' has neither a verified root nor a root admission"
                    ))
                })?
                .resolution_output()
                .root;
            (root.source_space, root.trust_class)
        }
    };
    crate::execution::launch_trust_gate::enforce_direct_root(
        &ctx.engine.kinds,
        &state.node_policy,
        &item_ref,
        &current_ref.kind,
        root_space,
        root_class,
    )?;
    crate::execution::launch_trust_gate::enforce_executor_chain(
        &ctx.engine.kinds,
        &state.node_policy,
        &terminal.chain_authorities,
    )?;
    if terminal.kind == ryeos_engine::plan_builder::TerminalExecutorKind::MethodDispatch {
        // A method-dispatch wrapper spawns nothing itself, so it cannot be
        // the subject of a host-access grant.
        if resolved.root_admission.is_some()
            && crate::execution::host_access_gate::admitted_posture(&ctx.engine, &resolved)?
                .is_host_direct()
        {
            return Err(DispatchError::SchemaMisconfigured {
                kind: current_ref.kind.clone(),
                detail: format!(
                    "`{item_ref}` declares host authority, but a method-dispatch wrapper spawns no process of its own"
                ),
            });
        }
        if protocol.descriptor.stdout.mode
            == ryeos_engine::protocol_vocabulary::StdoutMode::Streaming
        {
            return Err(DispatchError::SchemaMisconfigured {
                kind: current_ref.kind.clone(),
                detail: "framed subprocess stdout cannot be supplied by a method-dispatch terminal"
                    .into(),
            });
        }
        // The wrapper spawns nothing itself, but a guarantee it declares is
        // still judged here; the method target is admitted on its own launch.
        admit_tool_node_requirements(state, &resolved.resolved_item, &resolved.item_ref)?;
        return Box::pin(dispatch_via_method_executor(
            &resolved,
            request,
            ctx,
            state,
            handler_context,
            launch_handoff,
        ))
        .await;
    }

    // A method-dispatch wrapper carries the target's admission through the
    // recursive request above. Only a concrete subprocess root may attach that
    // admission to the locally resolved subject.
    if let Some(admission) = request.root_admission.as_ref() {
        let local_subject = verified.ok_or_else(|| {
            DispatchError::InvalidRef(
                item_ref.clone(),
                "terminal subprocess root did not resolve and verify".to_string(),
            )
        })?;
        admission
            .ensure_matches_subject(&ctx.engine, local_subject, thread_profile)
            .map_err(DispatchError::Internal)?;
        resolved.plan_context = admission.plan_context().clone();
        resolved.root_admission = Some(admission.clone());
        admission
            .ensure_matches_request(&resolved)
            .map_err(DispatchError::Internal)?;
    }

    if let Some(target) = request.target_site_id {
        resolved.target_site_id = Some(target.to_string());
    }

    // Host access is judged right after launch trust, before finalization,
    // secret reads or any process start: the node lane, the operator's exact
    // grant (now with the resolved runtime) and the configured operator.
    let host_access = crate::execution::host_access_gate::enforce_host_access(
        state,
        &ctx.engine,
        &resolved,
        &terminal,
        request,
        handler_context.as_ref(),
    )?;
    if host_access.is_some() {
        crate::execution::host_access_gate::require_host_direct_project(&provenance)?;
    }

    if request.validate_only {
        let engine = ctx.engine.clone();
        let validation_engine = engine.clone();
        let resolved_clone = resolved.clone();
        let workspace_lifeline = provenance.workspace_lifeline();
        let validation_isolation = state.isolation.clone();
        let validation_lifecycle = request.lifecycle_authority;
        let validated = tokio::task::spawn_blocking(move || {
            let _workspace_lifeline = workspace_lifeline;
            ryeos_app::thread_lifecycle::validate_item(
                &validation_engine,
                &resolved_clone,
                validation_isolation.as_ref(),
                &validation_lifecycle,
            )
        })
        .await
        .map_err(|e| {
            tracing::warn!(item_ref = %resolved.item_ref, error = %e, "validate_only join failure");
            DispatchError::SubprocessRunFailed {
                item_ref: resolved.item_ref.clone(),
                step: "join".to_owned(),
                detail: "the validate-only run failed at step `join`".to_owned(),
                thread_id: None,
                cause: None,
            }
        })?
        .map_err(|error| {
            typed_interpreter_refusal(&error).unwrap_or(DispatchError::Internal(error))
        })?;

        let source_project_root = resolved
            .root_admission
            .as_ref()
            .map_or(Some(request.project_path), |admission| {
                admission.resolution_workspace()
            });
        let source =
            validate_direct_source_closure(state, &engine, &resolved, source_project_root)?;
        // Validation applies the same launch admission a real run applies
        // before it spawns: the manifest-backed runtime caps and the node
        // guarantees the tool declares. A tool this node cannot host is
        // refused here rather than reported ready for admission.
        admit_tool_launch(
            state,
            &resolved.resolved_item,
            root_class,
            &resolved.item_ref,
            ctx,
            &request.params,
            ryeos_app::runtime_capability_admission::ProjectMint::for_requesting_key(
                &state.config.app_root,
                &ctx.engine.trust_store,
                &ctx.principal_fingerprint,
            ),
        )?;
        let admission_ready = source
            .as_ref()
            .is_none_or(|preview| preview.ready_for_admission);

        return Ok(json!({
            "validated": true,
            "admission_ready": admission_ready,
            "item_ref": resolved.item_ref,
            "kind": resolved.kind,
            "executor_ref": resolved.executor_ref,
            "trust_class": validated.trust_class,
            "plan_id": validated.plan_id,
            "source": source,
        }));
    }

    // Admitted before the direct program is finalized or any process is
    // spawned: a tool declaring a node guarantee this node does not prove
    // leaves nothing behind.
    let effective_caps = admit_tool_launch(
        state,
        &resolved.resolved_item,
        root_class,
        &resolved.item_ref,
        ctx,
        &request.params,
        ryeos_app::runtime_capability_admission::ProjectMint::for_requesting_key(
            &state.config.app_root,
            &ctx.engine.trust_store,
            &ctx.principal_fingerprint,
        ),
    )?;

    let parent_thread_id = request
        .parent_execution_context
        .as_ref()
        .map(|parent| parent.parent_thread_id.clone());
    let parent_hook_owned = request
        .parent_execution_context
        .as_ref()
        .is_some_and(|parent| parent.hook_owned);
    let finalized_direct = crate::execution::runner::finalize_direct_effective_program(
        state,
        &resolved,
        &provenance,
        parent_thread_id.as_deref(),
        handler_context.as_ref(),
    )
    .map_err(|error| {
        crate::execution::external_content::classify_quarantined_large_object(&error)
            .unwrap_or(DispatchError::Internal(error))
    })?;

    let item_ref_for_error = resolved.item_ref.clone();

    let required_caps =
        ryeos_app::service_registry::extract_required_caps(&resolved.resolved_item.metadata.extra);
    if !required_caps.is_empty() {
        enforce_runtime_caps(
            state,
            request.acting_principal,
            handler_context.as_ref(),
            &ctx.caller_scopes,
            &item_ref_for_error,
            &required_caps,
        )?;
    }

    let evaluator_origin_chain = crate::dispatch::ParentExecutionContext::launch_origin(
        request.parent_execution_context.as_ref(),
        handler_context.as_ref(),
    );
    // The id is fixed before anything in the run can fail, so a failure that
    // happens before the thread row exists still stores its reason under it.
    let thread_id_for_error = request
        .pre_minted_thread_id
        .clone()
        .unwrap_or_else(ryeos_app::thread_lifecycle::new_thread_id);
    let params = crate::execution::runner::ExecutionParams {
        resolved,
        acting_principal: request.acting_principal.to_string(),
        handler_context,
        parameters: request.params.clone(),
        pre_minted_thread_id: Some(thread_id_for_error.clone()),
        initial_facets: request.initial_facets.clone(),
        effective_caps,
        provenance,
        lifecycle_authority: request.lifecycle_authority,
        // Fresh dispatch: no captured runtime ref. The thread's runtime identity
        // is captured in launch metadata; resume reads it back from there.
        runtime_ref: None,
        parent_thread_id,
        parent_hook_owned,
        effect_authority: request.effect_authority.clone(),
        finalized_direct: Some(finalized_direct),
        host_access,
        deadline_end_at_ms: caller_hard_stop_at_ms(
            state,
            request.parent_execution_context.as_ref(),
        )
        .map_err(DispatchError::Internal)?,
        thread_ceiling: crate::dispatch::ParentExecutionContext::launch_ceiling(
            request.parent_execution_context.as_ref(),
        ),
        evaluator_origin_chain,
    };

    if request.launch_mode == "detached" {
        // `run_detached` and `run_and_wait` are independent, large lifecycle
        // futures. Boxing the selected leaf prevents this tool router from
        // carrying both state machines inline on every poll.
        let result = Box::pin(crate::execution::runner::run_detached(
            state.clone(),
            params,
            launch_handoff,
        ))
        .await
        .map_err(|error| {
            settle_runner_error(
                state,
                Some(thread_id_for_error.as_str()),
                item_ref_for_error.clone(),
                error,
            )
        })?;
        Ok(json!({
            "thread": result.running_thread,
            "detached": true,
        }))
    } else {
        let outcome = Box::pin(crate::execution::runner::run_and_wait(
            state.clone(),
            params,
            launch_handoff,
        ))
        .await
        .map_err(|error| {
            settle_runner_error(
                state,
                Some(thread_id_for_error.as_str()),
                item_ref_for_error,
                error,
            )
        })?;
        match outcome {
            crate::execution::runner::WaitOutcome::Executed(result) => {
                let mut envelope = json!({
                    "thread": result.finalized_thread,
                    "result": result.result,
                    "result_project_snapshot_hash": result.result_project_snapshot_hash,
                });
                if let Some(debug) = result.debug {
                    envelope["debug"] = debug;
                }
                if let Some(dispatch) = result.dispatch_effect {
                    envelope["dispatch"] = serde_json::to_value(dispatch)
                        .map_err(|error| DispatchError::Internal(error.into()))?;
                }
                Ok(envelope)
            }
            crate::execution::runner::WaitOutcome::Replayed { result, dispatch } => Ok(json!({
                "thread": null,
                "result": result,
                "dispatch": dispatch,
            })),
        }
    }
}

/// The end of a tool called by a runtime that runs under a run deadline: the
/// caller's hard stop, from the daemon's sealed records only. The tree deadline
/// comes from the accounting ledger and the caller's hold-back and reserve from
/// its sealed hard limits; nothing the caller reports enters the computation.
/// `None` when the call has no parent, the parent has no deadline share, or the
/// tree has no deadline.
fn caller_hard_stop_at_ms(
    state: &AppState,
    parent: Option<&crate::dispatch::ParentExecutionContext>,
) -> anyhow::Result<Option<i64>> {
    let Some(parent) = parent else {
        return Ok(None);
    };
    let (Some(scope), Some(accounting)) =
        (parent.accounting_scope.as_ref(), state.accounting.as_ref())
    else {
        return Ok(None);
    };
    if parent
        .hard_limits
        .as_object()
        .is_none_or(|limits| limits.is_empty())
    {
        return Ok(None);
    }
    let limits: ryeos_engine::launch_envelope_types::HardLimits =
        serde_json::from_value(parent.hard_limits.clone())
            .map_err(|error| anyhow::anyhow!("failed to parse parent hard limits: {error}"))?;
    let tree_deadline_at_ms = accounting
        .execution_resource_budget_snapshot(&scope.execution_budget_id)
        .map_err(|error| anyhow::anyhow!("execution budget deadline lookup failed: {error:#}"))?
        .and_then(|budget| budget.deadline_at_ms);
    Ok(ryeos_app::run_deadline::tool_end_at_ms(
        tree_deadline_at_ms,
        &limits.deadline,
        lillux::time::timestamp_millis(),
    ))
}

fn validate_direct_source_closure(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    resolved: &ryeos_app::thread_lifecycle::ResolvedExecutionRequest,
    project_root: Option<&Path>,
) -> Result<
    Option<ryeos_app::source_closure_admission::SourceClosureValidationPreview>,
    DispatchError,
> {
    let admission = resolved.root_admission.as_ref().ok_or_else(|| {
        DispatchError::Internal(anyhow::anyhow!(
            "direct static validation has no exact root admission"
        ))
    })?;
    let resolution = admission.resolution_output();
    // The item's own kind, never the request's thread profile (`tool_run`),
    // which names no registered kind schema.
    let item_kind = resolved.resolved_item.kind.as_str();
    let roots = engine.resolution_roots(
        project_root.map(Path::to_path_buf),
        admission
            .verified_subject()
            .resolved
            .logical_project
            .clone(),
    );
    let materialization = admission
        .resolution_materialization_binding()
        .map_err(DispatchError::Internal)?;
    let project_content = materialization
        .authoritative_project_content()
        .map_err(DispatchError::Internal)?;
    let project = project_content.as_ref().map(|(root, content)| {
        (
            *root,
            *content as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
        )
    });
    let source_contract = engine
        .kinds
        .get(item_kind)
        .and_then(|schema| schema.execution.as_ref())
        .and_then(|execution| execution.source_closure.as_ref());
    let source_policy = if source_contract.is_some() {
        let executor_id = resolved
            .resolved_item
            .metadata
            .executor_id
            .as_deref()
            .ok_or_else(|| {
                DispatchError::Internal(anyhow::anyhow!(
                    "source-owning direct item has no executor chain"
                ))
            })?;
        ryeos_engine::launch::plan_builder::resolve_executor_source_policy(
            executor_id,
            &resolution.root.source_path,
            item_kind,
            &engine.kinds,
            &engine.parser_dispatcher,
            &roots,
            &engine.trust_store,
            &engine.node_trust_store,
            project,
        )
        .map_err(|error| {
            super::reserved_namespace_shadow_error(&error)
                .unwrap_or_else(|| DispatchError::Internal(anyhow::anyhow!(error)))
        })?
    } else {
        None
    };
    let project = project
        .map(|(root, content)| {
            let identity = materialization
                .subject_authority()
                .operational_generation()
                .ok_or_else(|| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "pinned source validation has no content generation"
                    ))
                })?
                .to_owned();
            Ok::<_, DispatchError>((root, content, identity))
        })
        .transpose()?;
    ryeos_app::source_closure_admission::preview_source_closure(
        state,
        engine,
        item_kind,
        resolution,
        &roots,
        project,
        source_policy.as_ref(),
    )
    .map_err(DispatchError::Internal)
}

/// The node's interpreter refusals keep their own codes: an interpreter the
/// node will not run is a policy refusal, and a missing one is not found,
/// whether it is a host binary or a member of admitted content. None is a
/// subprocess failure.
fn typed_interpreter_refusal(error: &anyhow::Error) -> Option<DispatchError> {
    use ryeos_app::thread_lifecycle::RealizationMemberRefused;
    use ryeos_engine::error::{
        CommandCaptureStep, EngineError, INTERPRETER_NOT_ADMITTED_CODE,
        RUNTIME_BINARY_NOT_FOUND_CODE,
    };
    if let Some(refusal) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<RealizationMemberRefused>())
    {
        let code = refusal.code().to_owned();
        let message = refusal.to_string();
        return Some(match refusal {
            RealizationMemberRefused::Absent { .. } => DispatchError::LaunchResourceNotFound {
                code,
                message,
                binding: None,
            },
            RealizationMemberRefused::NotExecutable { .. } => {
                DispatchError::LaunchPolicyForbidden {
                    code,
                    message,
                    binding: None,
                }
            }
        });
    }
    error
        .chain()
        .find_map(|cause| match cause.downcast_ref::<EngineError>()? {
            refusal @ EngineError::InterpreterNotAdmitted { .. } => {
                Some(DispatchError::LaunchPolicyForbidden {
                    code: INTERPRETER_NOT_ADMITTED_CODE.to_owned(),
                    message: refusal.to_string(),
                    binding: None,
                })
            }
            missing @ EngineError::RuntimeBinaryNotFound { .. } => {
                Some(DispatchError::LaunchResourceNotFound {
                    code: RUNTIME_BINARY_NOT_FOUND_CODE.to_owned(),
                    message: missing.to_string(),
                    binding: None,
                })
            }
            // An executable the node did not verify, refused before any
            // process was created, keeps its own code.
            refusal @ EngineError::ExecutableNotPinned { reason, .. } => {
                Some(DispatchError::LaunchPolicyForbidden {
                    code: reason.code().to_owned(),
                    message: refusal.to_string(),
                    binding: None,
                })
            }
            // A command with no admitted identity that did not resolve, or
            // whose file was refused while it was captured. A sealing failure
            // is the node's own and stays a run failure with its cause code.
            refusal @ EngineError::CommandNotCaptured { step, .. } => match step {
                CommandCaptureStep::Resolve => Some(DispatchError::LaunchResourceNotFound {
                    code: step.code().to_owned(),
                    message: refusal.to_string(),
                    binding: None,
                }),
                CommandCaptureStep::NotAbsolute
                | CommandCaptureStep::Read
                | CommandCaptureStep::NotExecutable
                | CommandCaptureStep::Changed => Some(DispatchError::LaunchPolicyForbidden {
                    code: step.code().to_owned(),
                    message: refusal.to_string(),
                    binding: None,
                }),
                CommandCaptureStep::Seal => None,
            },
            // A program the node launched before has other bytes and the host
            // class refuses a changed program.
            refusal @ EngineError::ProgramChanged { .. } => {
                Some(DispatchError::LaunchPolicyForbidden {
                    code: "isolation_program_changed".to_owned(),
                    message: refusal.to_string(),
                    binding: None,
                })
            }
            _ => None,
        })
}

fn map_runner_error(item_ref: String, error: &anyhow::Error) -> DispatchError {
    // The runner reads declared secrets only after admission verification;
    // their refusal keeps its public class rather than a subprocess failure.
    if let Some(vault_error) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ryeos_app::vault::VaultReadError>())
    {
        return match vault_error {
            ryeos_app::vault::VaultReadError::MissingSecrets { names, .. } => {
                let env_var = names
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string());
                DispatchError::RequiredSecretMissing {
                    item_ref,
                    env_var: env_var.clone(),
                    source_kind: "declared".to_string(),
                    source_name: "item metadata".to_string(),
                    remediation: crate::dispatch_error::required_secret_remediation(&env_var),
                }
            }
            // An authorization refusal carrying the ceiling's own code.
            ryeos_app::vault::VaultReadError::NameRefused(refusal) => {
                DispatchError::LaunchPolicyForbidden {
                    code: refusal.code().to_owned(),
                    message: refusal.to_string(),
                    binding: None,
                }
            }
            error @ ryeos_app::vault::VaultReadError::PrincipalVaultUnavailable { .. } => {
                DispatchError::LaunchPolicyForbidden {
                    code: ryeos_app::vault::PRINCIPAL_VAULT_UNAVAILABLE.to_owned(),
                    message: {
                        tracing::warn!(error = %error, "principal vault unavailable");
                        "the principal vault is unavailable".to_owned()
                    },
                    binding: None,
                }
            }
            error @ ryeos_app::vault::VaultReadError::AuthorityViolation(_) => {
                DispatchError::Internal(anyhow::anyhow!("vault read refused: {error:#}"))
            }
            // Keep the chain: a refusal declared below (a sealed store that
            // holds a blocked name) is recovered from it by its code.
            ryeos_app::vault::VaultReadError::Internal(error) => {
                let failed = anyhow::anyhow!("vault read failed: {error:#}");
                match ryeos_engine::caller_refusal::CallerRefusal::in_chain(error) {
                    Some(refusal) => DispatchError::Internal(refusal.into_error().context(failed)),
                    None => DispatchError::Internal(failed),
                }
            }
        };
    }
    if let Some(refusal) = typed_interpreter_refusal(error) {
        return refusal;
    }
    // A live project authority the tool could never see keeps its stable
    // typed refusal instead of the generic subprocess failure.
    if let Some((code, message)) =
        error
            .chain()
            .find_map(|cause| match cause.downcast_ref::<DispatchError>() {
                Some(DispatchError::LaunchPolicyForbidden { code, message, .. })
                    if code == crate::execution::runner::LIVE_PROJECT_UNAVAILABLE_CODE
                        || code
                            == crate::execution::runner::discarded_writes::SOURCED_RUN_DISCARDED_WRITES
                        || code
                            == crate::execution::runner::discarded_writes::SOURCED_RUN_WRITE_CHECK_UNOBSERVED =>
                {
                    Some((code.clone(), message.clone()))
                }
                _ => None,
            })
    {
        return DispatchError::LaunchPolicyForbidden {
            code,
            message,
            binding: None,
        };
    }
    if let Some(eligibility) = error.chain().find_map(|cause| {
        cause.downcast_ref::<crate::execution::runner::ExecutionNotRestartEligible>()
    }) {
        return DispatchError::ExecutionNotRestartEligible {
            item_ref: eligibility.item_ref.clone(),
            reason: eligibility.reason.clone(),
            remediation: eligibility.remediation.clone(),
        };
    }
    // The generic answer names the item and the step only. The cause chain
    // (paths, OS messages, Lillux text) goes to the thread's diagnostics
    // record through `settle_runner_error`, which a caller holding the
    // diagnostics capability reads.
    let step = runner_step(error);
    let code = runner_cause(error);
    DispatchError::SubprocessRunFailed {
        item_ref,
        step: step.to_owned(),
        detail: format!("the run failed at step `{step}` (cause `{code}`)"),
        thread_id: None,
        cause: Some(code),
    }
}

/// A code from a closed set for what failed, read by type from the error
/// chain, never from its text.
fn runner_cause(error: &anyhow::Error) -> &'static str {
    use ryeos_engine::error::EngineError;
    error
        .chain()
        .find_map(|link| {
            if link
                .downcast_ref::<ryeos_app::execution_resources::JobMemoryLimitUnavailable>()
                .is_some()
                || link
                    .downcast_ref::<ryeos_app::thread_lifecycle::ProcessContainmentUnavailable>()
                    .is_some()
            {
                return Some("process_scope_unavailable");
            }
            match link.downcast_ref::<EngineError>()? {
                EngineError::SubprocessSpawnFailed { .. } => Some("spawn_failed"),
                EngineError::IsolationPolicyRefused { .. }
                | EngineError::IsolationPolicyValueAboveMaximum { .. } => Some("isolation_refused"),
                EngineError::CommandNotCaptured { step, .. } => Some(step.code()),
                EngineError::ProgramChanged { .. } => Some("isolation_program_changed"),
                EngineError::ProgramRecordUnavailable { .. } => {
                    Some("isolation_program_record_unavailable")
                }
                _ => None,
            }
        })
        .unwrap_or("unclassified")
}

/// What a caller is told when the failure's reason was stored under a thread:
/// the sentence that points at diagnostics, and the thread to read. A run
/// whose reason was not stored points at nothing.
fn point_at_stored_reason(
    mapped: DispatchError,
    thread_id: &str,
    record: ryeos_app::runtime_db::FailureRecord,
) -> DispatchError {
    use ryeos_app::runtime_db::FailureRecord;
    match (mapped, record) {
        (
            DispatchError::SubprocessRunFailed {
                item_ref,
                step,
                cause: code,
                ..
            },
            FailureRecord::Written | FailureRecord::AlreadyHeld,
        ) => DispatchError::SubprocessRunFailed {
            item_ref,
            detail: format!(
                "the run failed at step `{step}`{}; the reason is in the diagnostics of thread {thread_id}",
                code.map_or_else(String::new, |code| format!(" (cause `{code}`)")),
            ),
            step,
            thread_id: Some(thread_id.to_owned()),
            cause: code,
        },
        (mapped, _) => mapped,
    }
}

/// The step a runner error names, or `run`.
fn runner_step(error: &anyhow::Error) -> &'static str {
    error
        .downcast_ref::<crate::execution::runner::RunStep>()
        .map_or("run", |step| step.0)
}

/// [`map_runner_error`], and for the generic fallback the redacted cause
/// chain goes to the thread's diagnostics record (or the node log when the
/// run failed before a thread id was fixed).
fn settle_runner_error(
    state: &ryeos_app::state::AppState,
    thread_id: Option<&str>,
    item_ref: String,
    error: anyhow::Error,
) -> DispatchError {
    let mapped = map_runner_error(item_ref, &error);
    if !matches!(mapped, DispatchError::SubprocessRunFailed { .. }) {
        return mapped;
    }
    let cause: &(dyn std::error::Error + 'static) = error.as_ref();
    let Some(thread_id) = thread_id else {
        tracing::warn!(
            error = %format!("{error:#}"),
            "subprocess run failed before a thread id was fixed"
        );
        return mapped;
    };
    let record = crate::execution::runner::record_engine_error_diagnostics(
        state,
        thread_id,
        runner_step(&error),
        cause,
    );
    point_at_stored_reason(mapped, thread_id, record)
}

/// Static control: no production `DispatchRequest`/`DispatchLaunchOptions`
/// literal produces a predecessor thread. A direct continuation needs its own
/// admission first; until then a new producer must fail this control.
#[cfg(test)]
mod direct_continuation_producer_controls {
    fn visit(directory: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if path.is_dir() {
                if name != "tests" && name != "target" && !name.starts_with('.') {
                    visit(&path, files);
                }
            } else if name.ends_with(".rs") {
                files.push(path);
            }
        }
    }

    fn literal_body(source: &str, open: usize) -> &str {
        let mut depth = 0usize;
        for (offset, character) in source[open..].char_indices() {
            match character {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &source[open..open + offset];
                    }
                }
                _ => {}
            }
        }
        &source[open..]
    }

    #[test]
    fn no_production_literal_produces_a_previous_thread_id() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files = Vec::new();
        visit(&crates, &mut files);
        let mut literals = 0usize;
        for path in files {
            let source = std::fs::read_to_string(&path).unwrap();
            let production =
                crate::rust_source_text::production_text(&path.to_string_lossy(), &source);
            let source = production.as_str();
            for name in ["DispatchRequest {", "DispatchLaunchOptions {"] {
                for (index, _) in source.match_indices(name) {
                    let prefix = &source[..index];
                    if prefix.ends_with("struct ")
                        || prefix.ends_with("impl ")
                        || prefix.ends_with("for ")
                    {
                        continue;
                    }
                    let body = literal_body(source, index + name.len() - 1);
                    for line in body.lines().map(str::trim) {
                        let Some(value) = line.strip_prefix("previous_thread_id") else {
                            continue;
                        };
                        literals += 1;
                        let value = value.trim_start_matches(':').trim();
                        assert!(
                            value.starts_with("None")
                                || value.starts_with("request.previous_thread_id")
                                || value == ",",
                            "{}: a dispatch literal produces previous_thread_id `{line}`",
                            path.display()
                        );
                    }
                }
            }
            // In a file that builds a dispatch literal, a shorthand forward
            // must forward an existing request or option.
            let builds_literal = ["DispatchRequest {", "DispatchLaunchOptions {"]
                .iter()
                .any(|name| source.contains(name));
            for line in source.lines().map(str::trim).filter(|_| builds_literal) {
                if let Some(value) = line.strip_prefix("let previous_thread_id =") {
                    let value = value.trim();
                    assert!(
                        value.starts_with("request.previous_thread_id")
                            || value.starts_with("options.previous_thread_id"),
                        "{}: previous_thread_id local is produced, not forwarded: `{line}`",
                        path.display()
                    );
                }
            }
        }
        assert!(literals > 0, "the scan found no dispatch literal");
    }
}

#[cfg(test)]
mod runner_error_tests {
    use super::*;

    #[test]
    fn interpreter_not_admitted_keeps_its_code() {
        let error = anyhow::Error::new(ryeos_engine::error::EngineError::InterpreterNotAdmitted {
            command: "/opt/venv/bin/python".into(),
            canonical: "/opt/venv/bin/python3.12".into(),
            rule: ryeos_engine::error::InterpreterRule::OutsideRuntimeSurfaces,
        })
        .context("capture direct executable identity")
        .context("spawn item");
        let mapped = map_runner_error("tool:test/run".to_owned(), &error);
        let DispatchError::LaunchPolicyForbidden { code, message, .. } = mapped else {
            panic!("an inadmissible interpreter must keep its policy code: {mapped:?}");
        };
        assert_eq!(code, "interpreter_not_admitted");
        assert!(message.contains("/opt/venv/bin/python"), "{message}");
        assert!(message.contains("/usr, /bin, /lib, /lib64"), "{message}");
    }

    #[test]
    fn runtime_binary_not_found_keeps_its_code() {
        let error = anyhow::Error::new(ryeos_engine::error::EngineError::RuntimeBinaryNotFound {
            binary: "python3".to_owned(),
        })
        .context("plan build failed");
        let mapped = map_runner_error("tool:test/run".to_owned(), &error);
        let DispatchError::LaunchResourceNotFound { code, .. } = mapped else {
            panic!("a missing interpreter must keep its own code: {mapped:?}");
        };
        assert_eq!(code, "runtime_binary_not_found");
    }

    #[test]
    fn ordinary_spawn_failure_answers_with_a_fixed_text_and_no_cause_chain() {
        let error = anyhow::anyhow!("lillux refused exact mount authority").context("spawn item");
        let mapped = map_runner_error("tool:test/run".to_owned(), &error);
        let DispatchError::SubprocessRunFailed {
            item_ref, detail, ..
        } = mapped
        else {
            panic!("ordinary spawn failure must retain the subprocess error class");
        };
        assert_eq!(item_ref, "tool:test/run");
        assert_eq!(
            detail,
            "the run failed at step `run` (cause `unclassified`)"
        );
        assert!(!detail.contains("lillux"), "{detail}");
    }

    fn mapped_failure() -> DispatchError {
        map_runner_error("tool:test/run".to_owned(), &anyhow::anyhow!("hidden cause"))
    }

    #[test]
    fn a_stored_reason_points_at_its_thread_and_a_missing_one_points_at_nothing() {
        use ryeos_app::runtime_db::FailureRecord;
        for record in [FailureRecord::Written, FailureRecord::AlreadyHeld] {
            let DispatchError::SubprocessRunFailed {
                detail, thread_id, ..
            } = point_at_stored_reason(mapped_failure(), "T-1", record)
            else {
                panic!("class kept");
            };
            assert_eq!(thread_id.as_deref(), Some("T-1"));
            assert!(detail.contains("the reason is in the diagnostics of thread T-1"));
        }
        let DispatchError::SubprocessRunFailed {
            detail, thread_id, ..
        } = point_at_stored_reason(mapped_failure(), "T-1", FailureRecord::NothingWritten)
        else {
            panic!("class kept");
        };
        assert_eq!(thread_id, None);
        assert!(!detail.contains("diagnostics"), "{detail}");
    }

    #[test]
    fn the_cause_code_comes_from_the_error_type_and_never_its_text() {
        let spawn = anyhow::Error::new(ryeos_engine::error::EngineError::IsolationPolicyRefused {
            reason: "/srv/secret".to_owned(),
        })
        .context("spawn item");
        assert_eq!(runner_cause(&spawn), "isolation_refused");
        let scope = anyhow::Error::new(ryeos_app::execution_resources::JobMemoryLimitUnavailable {
            limit_bytes: 1,
            reason: "/srv/secret".to_owned(),
        })
        .context("spawn item");
        assert_eq!(runner_cause(&scope), "process_scope_unavailable");
        assert_eq!(runner_cause(&anyhow::anyhow!("anything")), "unclassified");
        let seal = anyhow::Error::new(ryeos_engine::error::EngineError::CommandNotCaptured {
            step: ryeos_engine::error::CommandCaptureStep::Seal,
            detail: "/srv/secret".to_owned(),
        })
        .context("spawn item");
        assert_eq!(runner_cause(&seal), "command_capture_seal_failed");
    }

    #[test]
    fn a_command_that_was_not_captured_keeps_its_step_code() {
        use ryeos_engine::error::{CommandCaptureStep, EngineError};
        let not_captured = |step| {
            anyhow::Error::new(EngineError::CommandNotCaptured {
                step,
                detail: "command /opt/tool".to_owned(),
            })
            .context("spawn item")
        };
        match typed_interpreter_refusal(&not_captured(CommandCaptureStep::Resolve)) {
            Some(DispatchError::LaunchResourceNotFound { code, .. }) => {
                assert_eq!(code, "command_capture_resolve_failed");
            }
            other => panic!("expected a typed not-found refusal, got {other:?}"),
        }
        for (step, expected) in [
            (CommandCaptureStep::NotAbsolute, "command_path_not_absolute"),
            (CommandCaptureStep::Read, "command_capture_read_failed"),
            (
                CommandCaptureStep::NotExecutable,
                "command_capture_not_executable",
            ),
            (CommandCaptureStep::Changed, "command_capture_changed"),
        ] {
            match typed_interpreter_refusal(&not_captured(step)) {
                Some(DispatchError::LaunchPolicyForbidden { code, .. }) => {
                    assert_eq!(code, expected);
                }
                other => panic!("expected a typed forbidden refusal, got {other:?}"),
            }
        }
        assert!(typed_interpreter_refusal(&not_captured(CommandCaptureStep::Seal)).is_none());
        let not_pinned = anyhow::Error::new(EngineError::ExecutableNotPinned {
            reason: ryeos_engine::error::ExecutableNotPinnedReason::NoVerifiedIdentity,
            detail: "node or bundle executable /opt/tool".to_owned(),
        })
        .context("spawn item");
        match typed_interpreter_refusal(&not_pinned) {
            Some(DispatchError::LaunchPolicyForbidden { code, .. }) => {
                assert_eq!(code, "executable_not_pinned_no_verified_identity");
            }
            other => panic!("expected a typed forbidden refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_failure_after_the_thread_exists_answers_with_its_step_and_no_cause() {
        for step in ["settle", "observe"] {
            let error = anyhow::anyhow!("/var/node/planted/path: Permission denied (os error 13)")
                .context(crate::execution::runner::RunStep(match step {
                    "settle" => "settle",
                    _ => "observe",
                }));
            let mapped = map_runner_error("tool:test/run".to_owned(), &error);
            let payload = crate::structured_error::dispatch_error_value(&mapped);
            assert_eq!(payload["code"], "subprocess_run_failed", "{payload}");
            assert_eq!(payload["details"]["step"], step, "{payload}");
            let rendered = payload.to_string();
            for planted in ["planted", "Permission denied", "os error"] {
                assert!(!rendered.contains(planted), "{planted}: {rendered}");
            }
        }
    }

    #[test]
    fn preview_reports_present_credentials_ready() {
        let names = vec!["API_TOKEN".to_owned(), "OTHER_KEY".to_owned()];
        let presence = vec![
            ("API_TOKEN".to_owned(), true),
            ("OTHER_KEY".to_owned(), true),
        ];
        let (ready, view) = preview_credential_readiness(&names, &presence);
        assert!(ready);
        assert_eq!(
            view,
            serde_json::json!({ "status": "present", "required_count": 2 })
        );
    }

    #[test]
    fn preview_reports_missing_credential_names() {
        let names = vec![
            "API_TOKEN".to_owned(),
            "OTHER_KEY".to_owned(),
            "UNREPORTED".to_owned(),
        ];
        let presence = vec![
            ("API_TOKEN".to_owned(), true),
            ("OTHER_KEY".to_owned(), false),
        ];
        let (ready, view) = preview_credential_readiness(&names, &presence);
        assert!(!ready);
        assert_eq!(
            view,
            serde_json::json!({
                "status": "missing",
                "required_count": 3,
                "missing": ["OTHER_KEY", "UNREPORTED"],
            })
        );
    }

    #[test]
    fn preview_without_declared_secrets_keeps_required_none_shape() {
        let (ready, view) = preview_credential_readiness(&[], &[]);
        assert!(ready);
        assert_eq!(
            view,
            serde_json::json!({ "status": "required_none", "required_count": 0 })
        );
    }

    #[test]
    fn post_admission_missing_secret_keeps_its_public_class() {
        let error = anyhow::Error::new(ryeos_app::vault::VaultReadError::MissingSecrets {
            principal: "fp:test".to_owned(),
            names: vec!["API_TOKEN".to_owned()],
        })
        .context("authorize declared secrets for the admitted waiting root");
        let mapped = map_runner_error("tool:test/run".to_owned(), &error);
        let DispatchError::RequiredSecretMissing {
            item_ref, env_var, ..
        } = mapped
        else {
            panic!("missing declared secret must keep its public error class");
        };
        assert_eq!(item_ref, "tool:test/run");
        assert_eq!(env_var, "API_TOKEN");
    }
}

#[cfg(test)]
mod direct_protocol_tests {
    use super::*;
    use ryeos_app::remote_consumer_launch::RemoteConsumerLaunchProof;
    use ryeos_engine::{
        protocol_vocabulary::{EnvInjection, EnvInjectionSource, StdinShape},
        protocols::VerifiedProtocol,
    };

    fn streaming() -> VerifiedProtocol {
        VerifiedProtocol {
            canonical_ref: "protocol:fixture/framed".into(),
            raw_content_digest: "1".repeat(64),
            signer_fingerprint: "2".repeat(64),
            descriptor: serde_yaml::from_str(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../bundles/core/.ryeos/protocols/ryeos/core/tool_streaming.yaml"
            )))
            .unwrap(),
            trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
            bundle_root: std::path::PathBuf::new(),
            descriptor_path: std::path::PathBuf::new(),
        }
    }

    #[test]
    fn framed_output_uses_direct_plan_without_parameters_injection() {
        let mut protocol = streaming();
        assert!(uses_direct_subprocess_plan(&protocol));
        validate_ordinary_protocol_contract(&protocol, "fixture").unwrap();
        protocol.descriptor.stdin.shape = StdinShape::ParametersJson;
        assert!(validate_ordinary_protocol_contract(&protocol, "fixture").is_err());
    }

    fn qualification() -> VerifiedProtocol {
        let mut protocol = streaming();
        protocol.descriptor = serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/protocols/ryeos/core/qualification_consumer_callback.yaml"
        )))
        .unwrap();
        // Canonical label cannot determine the mechanics or grant readiness.
        protocol.canonical_ref = "protocol:fixture/unrelated-label".into();
        protocol
    }

    #[test]
    fn exact_qualification_wire_is_direct_and_refused_without_matching_proof() {
        let mut protocol = qualification();
        assert_eq!(
            direct_protocol_route(&protocol),
            Some(DirectProtocolRoute::QualificationOpaqueCallback)
        );
        assert!(uses_direct_subprocess_plan(&protocol));
        // The ordinary validator refuses for every caller that holds no proof.
        let error = validate_ordinary_protocol_contract(&protocol, "tool").unwrap_err();
        assert!(error.to_string().contains("selected route remains refused"));
        // The direct validator refuses without a proof or with a foreign one.
        let hop = "tool:fixture/verifier";
        assert!(validate_direct_protocol_contract(&protocol, "tool", None, hop).is_err());
        let foreign = RemoteConsumerLaunchProof::for_tests("scenario", "tool:fixture/other");
        let error =
            validate_direct_protocol_contract(&protocol, "tool", Some(&foreign), hop).unwrap_err();
        assert!(error.to_string().contains("selected route remains refused"));
        // A matching proof admits exactly the hop it names.
        let proof = RemoteConsumerLaunchProof::for_tests("scenario", hop);
        validate_direct_protocol_contract(&protocol, "tool", Some(&proof), hop).unwrap();
        // Managed classification and the retained-root gate keep refusing.
        assert!(classify_managed_protocol(&protocol, "tool").is_err());
        assert!(crate::dispatch::validate_admitted_direct_protocol(&protocol, "tool").is_err());
        protocol.descriptor.qualification_callback = None;
        assert_eq!(direct_protocol_route(&protocol), None);
        protocol.descriptor.qualification_callback =
            Some(ryeos_engine::protocols::QualificationCallbackAuthority::ScopedProducer);
        assert_eq!(direct_protocol_route(&protocol), None);
    }

    #[test]
    fn proof_does_not_widen_other_routes() {
        let proof = RemoteConsumerLaunchProof::for_tests("scenario", "tool:fixture/verifier");
        let mut protocol = streaming();
        validate_direct_protocol_contract(
            &protocol,
            "fixture",
            Some(&proof),
            "tool:fixture/verifier",
        )
        .unwrap();
        protocol.descriptor.stdin.shape = StdinShape::ParametersJson;
        assert!(
            validate_direct_protocol_contract(
                &protocol,
                "fixture",
                Some(&proof),
                "tool:fixture/verifier",
            )
            .is_err()
        );
    }

    #[test]
    fn qualification_near_miss_wire_cannot_select_the_typed_route() {
        let mut original = streaming();
        original.descriptor = serde_yaml::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/protocols/ryeos/core/qualification_consumer_callback.yaml"
        )))
        .unwrap();
        let mut changed = original.clone();
        changed.descriptor.capabilities.allows_detached = true;
        assert_eq!(direct_protocol_route(&changed), None);
        let mut changed = original.clone();
        changed.descriptor.stdin.shape = StdinShape::LaunchEnvelope;
        assert_eq!(direct_protocol_route(&changed), None);
        let mut changed = original.clone();
        changed.descriptor.stdout.shape =
            ryeos_engine::protocol_vocabulary::StdoutShape::RuntimeResult;
        assert_eq!(direct_protocol_route(&changed), None);
        let mut changed = original;
        changed.descriptor.callback_channel =
            ryeos_engine::protocol_vocabulary::CallbackChannel::None;
        assert_eq!(
            direct_protocol_route(&changed),
            Some(DirectProtocolRoute::Ordinary)
        );
        assert!(validate_ordinary_protocol_contract(&changed, "tool").is_err());
        // A proof naming the hop cannot launder a near-miss wire.
        let proof = RemoteConsumerLaunchProof::for_tests("scenario", "tool:fixture/verifier");
        assert!(
            validate_direct_protocol_contract(
                &changed,
                "tool",
                Some(&proof),
                "tool:fixture/verifier"
            )
            .is_err()
        );
    }

    #[test]
    fn ordinary_opaque_and_framed_protocols_share_the_route_selector() {
        for body in [
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../bundles/core/.ryeos/protocols/ryeos/core/opaque.yaml"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../bundles/core/.ryeos/protocols/ryeos/core/tool_streaming.yaml"
            )),
        ] {
            let mut protocol = streaming();
            protocol.descriptor = serde_yaml::from_str(body).unwrap();
            assert!(uses_direct_subprocess_plan(&protocol));
            validate_ordinary_protocol_contract(&protocol, "fixture").unwrap();
        }
    }

    #[test]
    fn framed_output_refuses_callback_credentials_and_detachment() {
        for source in [
            EnvInjectionSource::CallbackSocketPath,
            EnvInjectionSource::CallbackToken,
            EnvInjectionSource::ThreadAuthToken,
        ] {
            let mut protocol = streaming();
            protocol.descriptor.env_injections.push(EnvInjection {
                name: "FORBIDDEN".into(),
                source,
            });
            assert!(validate_ordinary_protocol_contract(&protocol, "fixture").is_err());
        }
        let mut protocol = streaming();
        protocol.descriptor.capabilities.allows_detached = true;
        assert!(validate_ordinary_protocol_contract(&protocol, "fixture").is_err());
    }

    #[test]
    fn digest_only_admission_cannot_publish_stream_bodies() {
        use ryeos_engine::history_policy::ThreadResultRetention;
        let protocol = streaming();
        validate_direct_result_retention(&protocol, ThreadResultRetention::Full, "fixture")
            .unwrap();
        assert!(
            validate_direct_result_retention(
                &protocol,
                ThreadResultRetention::DigestOnly,
                "fixture"
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod realization_member_refusal_codes {
    use super::*;
    use ryeos_app::thread_lifecycle::RealizationMemberRefused;

    #[test]
    fn member_refusals_keep_their_codes_through_context() {
        for (refusal, code) in [
            (
                RealizationMemberRefused::Absent {
                    member: "bin/absent".to_owned(),
                    realization: "interpreter".to_owned(),
                },
                "realization_member_absent",
            ),
            (
                RealizationMemberRefused::NotExecutable {
                    member: "bin/data".to_owned(),
                },
                "realization_member_not_executable",
            ),
        ] {
            let error = anyhow::Error::new(refusal).context("spawn item");
            let mapped = map_runner_error("tool:fixture/member".to_owned(), &error);
            assert_eq!(mapped.code(), code);
        }
    }
}
