use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result};
use serde_json::{Value, json};

use ryeos_engine::canonical_ref::CanonicalRef;

use crate::dispatch_error::DispatchError;

use super::super::process_attachment::{
    AttachOptions, AttachedLaunch, AttachedProcessGuard, AuthorizedLaunch, HeldLaunch, HeldProcess,
    LaunchFailure, LaunchOwnerCoordinate, ReleaseTestimony, ReleasedLaunch,
};
use super::{EnvelopeCallback, LaunchEnvelope, RuntimeResult};
use ryeos_runtime::envelope::RuntimeResultStatus;
use ryeos_runtime::process_outcome::RuntimeProcessOutcome;

pub(super) struct SpawnRuntimeParams<'a> {
    pub state: &'a ryeos_app::state::AppState,
    pub descriptor: &'a ryeos_engine::protocols::ProtocolDescriptor,
    /// Exact verified runtime item selected by the runtime registry.
    pub item_ref: &'a CanonicalRef,
    pub observation_declarations:
        &'a BTreeMap<String, ryeos_engine::runtime_registry::ChildObservationDecl>,
    pub acting_principal: &'a str,
    pub binary: &'a str,
    pub project_path: &'a Path,
    pub project_authority: ryeos_engine::isolation::IsolationProjectAuthority,
    pub immutable_project: Option<ryeos_state::PinnedProjectMaterialization>,
    pub filesystem_authority_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    pub network_authority_ceiling: ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
    pub project_state_scope: Option<&'a str>,
    pub live_access: Option<ryeos_engine::isolation::IsolationLiveAccessAuthority>,
    pub state_root: Option<&'a Path>,
    /// The one node-owned bundle state namespace this launch opened, derived
    /// from its sealed access capability.
    pub bundle_state_home: Option<&'a ryeos_engine::isolation::IsolationBundleStateHome>,
    pub workspace_lifeline: Option<std::sync::Arc<ryeos_app::temp_dir_guard::TempDirGuard>>,
    /// Whether this launch owns the journal lifecycle for the supplied
    /// workspace. Callback children may borrow the path but never its owner
    /// transitions.
    pub owns_workspace: bool,
    pub envelope: &'a LaunchEnvelope,
    pub timeout_secs: u64,
    /// This execution's absolute end: the durable execution-tree deadline
    /// minted under the shared accounting scope, less the hold-back sealed for
    /// this execution. Kept absolute until the final pre-spawn boundary so
    /// queueing and launch preparation cannot restart or extend the remaining
    /// window.
    pub aggregate_deadline_at_ms: Option<i64>,
    /// The same absolute end when this launch is a continuation, resume,
    /// follow or same-thread recovery successor; `None` for a fresh launch. A
    /// successor that finds the end passed at the spawn boundary settles as a
    /// deadline stop instead of a failed launch.
    pub successor_end_at_ms: Option<i64>,
    pub callback: &'a EnvelopeCallback,
    pub thread_id: &'a str,
    pub launch_owner: &'a str,
    pub chain_root_id: &'a str,
    pub accounting_scope: Option<&'a ryeos_state::objects::AdmittedAccountingScope>,
    /// Authorized values; the protocol spec receives their names only.
    pub secret_env: &'a ryeos_engine::contracts::DeliveredSecretEnv,
    pub thread_auth_token: &'a str,
    pub roots: ryeos_app::env_contract::DaemonRootEnv,
    pub isolation: &'a ryeos_engine::isolation::IsolationRuntime,
    pub verified_command: &'a ryeos_engine::isolation::IsolationDescriptorBoundCommand,
    pub external_realizations: Option<super::super::external_content::BoundExternalRealizations>,
    pub source_closure: Option<super::super::source_closure::BoundSourceClosure>,
    pub cas_root: &'a Path,
    /// Daemon-allocated checkpoint dir for a replay-aware runtime.
    pub checkpoint_dir: Option<&'a Path>,
    /// Exact descriptor authority paired with `checkpoint_dir`.
    pub checkpoint_authority: Option<&'a lillux::PinnedDirectory>,
    /// Whether the replay-aware runtime should load that checkpoint.
    pub is_resume: bool,
    /// Clear the predecessor-to-successor auto-launch counter only after the
    /// successor process has crossed the durable attachment boundary. Its
    /// later same-thread restart budget is a distinct recovery coordinate.
    pub rearm_native_resume_budget_after_attach: bool,
    pub selected_resources: ryeos_app::execution_resources::SelectedExecutionResources,
    /// Stop policy recorded in launch metadata at attachment: the policy the
    /// row already carries, else the one resolved from the signed execution
    /// config for this launch.
    pub stop_policy: ryeos_engine::contracts::CancellationMode,
}

pub(super) struct SpawnedRuntime {
    thread_id: String,
    runtime_ref: String,
    observation_declarations:
        BTreeMap<String, ryeos_engine::runtime_registry::ChildObservationDecl>,
    process: Option<lillux::RunningProcess>,
    resource_occupancy_limit: Option<lillux::time::OccupancyLimit>,
    resource_cleanup_allowance_ms: Option<u64>,
    attached_process: Option<AttachedProcessGuard>,
    workspace_lifeline: Option<std::sync::Arc<ryeos_app::temp_dir_guard::TempDirGuard>>,
    external_realizations: Option<super::super::external_content::BoundExternalRealizations>,
    source_closure: Option<super::super::source_closure::BoundSourceClosure>,
    immediate_result: Option<RuntimeResult>,
    /// The stdout capture limit the runtime was spawned with. Stdout longer
    /// than this was never captured whole, so it is never decoded.
    max_stdout_bytes: usize,
}

pub(super) struct SpawnedRuntimeWaitResult {
    pub result: Result<RuntimeProcessOutcome>,
    /// True only after `AttachedProcessGuard::settle_after_reap` proved the
    /// exact process group absent and compare-cleared its workspace binding.
    /// An immediate spawn failure has no such attached-wait proof.
    pub settled_attached_wait: bool,
    /// How the reaped runtime process ended; `None` when no process was waited
    /// (immediate spawn failure, settlement error).
    pub exit: Option<super::terminal::RuntimeExit>,
}

fn abort_unattached_runtime_resource_scope(
    state: &ryeos_app::state::AppState,
    reservation: Option<&ryeos_app::runtime_db::ProcessResourceReservationRecord>,
    spawned: lillux::ProcessAwaitingAttachment,
) -> Result<lillux::AbortedProcess> {
    let proof = spawned.abort_and_reap().map_err(anyhow::Error::from)?;
    if let Some(reservation) = reservation {
        ryeos_app::execution_resources::cleanup_process_resource_reservation(state, reservation)?;
    }
    Ok(proof)
}

impl SpawnedRuntime {
    pub(super) fn wait(mut self) -> SpawnedRuntimeWaitResult {
        if let Some(result) = self.immediate_result.take() {
            return SpawnedRuntimeWaitResult {
                result: Ok(RuntimeProcessOutcome::Terminal(result)),
                settled_attached_wait: false,
                exit: None,
            };
        }
        let Some(process) = self.process.take() else {
            return SpawnedRuntimeWaitResult {
                result: Err(anyhow::anyhow!(
                    "spawned runtime has no process or immediate result"
                )),
                settled_attached_wait: false,
                exit: None,
            };
        };
        let limit = self.resource_occupancy_limit.take();
        let cleanup = self.resource_cleanup_allowance_ms.take();
        let result = process.wait_interruptible(move || {
            ryeos_app::process::resource_service_window_exhausted(limit.as_ref(), cleanup)
        });
        emit_captured_child_observation_records(
            &self.thread_id,
            &self.runtime_ref,
            &self.observation_declarations,
            &result.stderr,
            result.stderr_truncated,
        );
        // Decode/retry handling runs only after the exact reaped attachment and
        // its workspace membership settle together. Drop must not erase that
        // evidence when wait/cleanup or descendant settlement is unproved.
        let settlement = match self.attached_process.as_mut() {
            Some(attached_process) => attached_process.settle_after_reap(),
            None => Err(anyhow::anyhow!(
                "waited runtime lost its attached process owner"
            )),
        };
        if let Err(error) = settlement {
            return SpawnedRuntimeWaitResult {
                result: Err(error),
                settled_attached_wait: false,
                exit: None,
            };
        }
        drop(self.attached_process.take());
        drop(self.workspace_lifeline.take());
        drop(self.external_realizations.take());
        drop(self.source_closure.take());
        let exit = super::terminal::RuntimeExit {
            exit_code: result.exit_code,
            signal: result.signal,
        };
        let outcome = if !result.success {
            Ok(RuntimeProcessOutcome::Terminal(runtime_failure_result(
                &result.stderr,
                result.timed_out,
                result.output_limit_exceeded.map(|limit| limit.as_str()),
            )))
        } else {
            decode_runtime_stdout(&result.stdout, self.max_stdout_bytes)
        };
        SpawnedRuntimeWaitResult {
            result: outcome,
            settled_attached_wait: true,
            exit: Some(exit),
        }
    }
}

/// Build the protocol subprocess request and start the child, returning as
/// soon as stdin has been handed to the successfully spawned process. Waiting
/// and result decoding are deliberately separate so accepted launch surfaces
/// can acknowledge the durable spawn-task handoff without waiting for runtime
/// completion.
pub(super) fn spawn_runtime(params: SpawnRuntimeParams<'_>) -> Result<SpawnedRuntime> {
    let SpawnRuntimeParams {
        state,
        descriptor,
        item_ref,
        observation_declarations,
        acting_principal,
        binary,
        project_path,
        project_authority,
        immutable_project,
        filesystem_authority_ceiling,
        network_authority_ceiling,
        project_state_scope,
        live_access,
        state_root,
        bundle_state_home,
        workspace_lifeline,
        owns_workspace,
        envelope,
        timeout_secs,
        aggregate_deadline_at_ms,
        callback,
        thread_id,
        launch_owner,
        chain_root_id,
        accounting_scope,
        secret_env,
        thread_auth_token,
        roots,
        isolation,
        verified_command,
        external_realizations,
        source_closure,
        cas_root,
        checkpoint_dir,
        checkpoint_authority,
        is_resume,
        rearm_native_resume_budget_after_attach,
        selected_resources,
        stop_policy,
        successor_end_at_ms,
    } = params;
    // Only this bounded protocol/environment construction precedes all
    // isolation setup and process contact. An arbitrary error returned later
    // must not be retroactively classified as a preparation refusal.
    let (spec, request, isolation_daemon_socket_path) = (|| -> Result<_> {
        let callback_socket_requested = descriptor.env_injections.iter().any(|injection| {
            injection.source
                == ryeos_engine::protocol_vocabulary::EnvInjectionSource::CallbackSocketPath
        });
        let callback_ipc_requested = descriptor.callback_channel
            != ryeos_engine::protocol_vocabulary::CallbackChannel::None
            || callback_socket_requested;
        let isolation_daemon_socket_path =
            callback_ipc_requested.then_some(callback.socket_path.as_path());

        let callback_socket_path = callback
            .socket_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("runtime callback socket path is not valid UTF-8"))?
            .to_owned();
        let project_path_string = project_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("runtime project path is not valid UTF-8"))?
            .to_owned();
        let callback_bindings = ryeos_engine::protocols::CallbackBindings {
            socket_path: callback_socket_path,
            token: callback.token.clone(),
        };
        let timeout = effective_runtime_timeout(timeout_secs, aggregate_deadline_at_ms)?;
        let build_request = ryeos_engine::protocols::BuildRequest {
            item_ref,
            binary_path: Path::new(binary),
            args: &["--project-path".to_string(), project_path_string],
            cwd: project_path,
            project_path,
            // Under enforced isolation the workload sees the fixed mount
            // destination; otherwise there is no mount and it uses the real
            // directory.
            bundle_state_home: bundle_state_home.map(|home| {
                if isolation.is_enforced() {
                    Path::new(ryeos_engine::isolation::BUNDLE_STATE_ISOLATION_DESTINATION)
                } else {
                    home.namespace_dir.as_path()
                }
            }),
            runtime_state_root: state_root.unwrap_or(project_path),
            project_state_scope,
            thread_id,
            callback: Some(&callback_bindings),
            launch_envelope: Some(envelope),
            timeout,
            acting_principal,
            cas_root,
            thread_auth_token: Some(thread_auth_token),
        };
        let mut spec = ryeos_engine::protocols::build_subprocess_spec(descriptor, &build_request)
            .map_err(|error| anyhow::anyhow!("builder failed: {error}"))?;

        let protocol_bindings = spec.env.iter().map(|(key, value)| {
            let source = descriptor
                .env_injections
                .iter()
                .find(|injection| injection.name == *key)
                .map(|injection| injection.source)
                .ok_or_else(|| {
                    anyhow::anyhow!("protocol builder emitted undeclared env `{key}`")
                })?;
            Ok(ryeos_app::env_contract::EnvBinding::new(
                key.clone(),
                value.clone(),
                ryeos_app::env_contract::EnvSourceDetail::ProtocolInjection { source },
            ))
        });
        let mut protocol_bindings: Vec<_> = protocol_bindings.collect::<Result<Vec<_>>>()?;
        if let Some(checkpoint_dir) = checkpoint_dir {
            let checkpoint_dir = checkpoint_dir
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("runtime checkpoint path is not valid UTF-8"))?;
            protocol_bindings.push(ryeos_app::env_contract::EnvBinding::new(
                "RYEOS_CHECKPOINT_DIR",
                checkpoint_dir,
                ryeos_app::env_contract::EnvSourceDetail::DaemonResume,
            ));
            if is_resume {
                protocol_bindings.push(ryeos_app::env_contract::EnvBinding::new(
                    "RYEOS_RESUME",
                    "1",
                    ryeos_app::env_contract::EnvSourceDetail::DaemonResume,
                ));
            }
        }
        // The sealed realization identity travels with the spawn: a runtime (or
        // any tool it hosts) references the admitted set from here rather than
        // re-observing content the contract forbids it to re-verify live.
        if let Some(bound) = &external_realizations {
            protocol_bindings.push(ryeos_app::env_contract::EnvBinding::new(
                "RYEOS_EXTERNAL_REALIZATIONS",
                bound.sealed_set_env(),
                ryeos_app::env_contract::EnvSourceDetail::PerSpawnDaemon,
            ));
            protocol_bindings.extend(bound.delivery_env_bindings()?);
        }
        if let Some(bound) = &source_closure {
            protocol_bindings.push(ryeos_app::env_contract::EnvBinding::new(
                "RYEOS_ADMITTED_SOURCE",
                bound.sealed_identity_env(),
                ryeos_app::env_contract::EnvSourceDetail::PerSpawnDaemon,
            ));
        }

        spec.env = ryeos_app::env_contract::EnvContractBuilder::new()
            .with_base_allowlist(std::env::vars_os().map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.to_string_lossy().into_owned(),
                )
            }))?
            .with_daemon_roots(roots)?
            .with_declared_secret_names(secret_env.names())?
            .with_typed_bindings(protocol_bindings)?
            .build();

        let mut request = super::super::lillux_bridge::to_lillux_request(&spec)?;
        // Values join only this final request; the spec carries names only.
        secret_env.append_to(&mut request.envs).map_err(|name| {
            anyhow::anyhow!(
                "delivered secret `{name}` collides with an environment name already bound by the runtime protocol"
            )
        })?;
        Ok((spec, request, isolation_daemon_socket_path))
    })()
    .map_err(|error| {
        let elapsed_end = error
            .downcast_ref::<RunEndElapsedAtSpawn>()
            .map(|elapsed| elapsed.end_at_ms);
        let settlement = settlement_for(elapsed_end, successor_end_at_ms);
        let error = match (&settlement, elapsed_end) {
            (UnattachedSettlement::DeadlineElapsed { .. }, _) => deadline_elapsed_refusal(),
            // A fresh launch keeps the plain budget refusal.
            (UnattachedSettlement::Failed, Some(_)) => {
                anyhow::Error::new(DispatchError::LaunchPreparationFailed {
                    code: "budget_exhausted".to_owned(),
                    message: "aggregate execution duration elapsed before runtime spawn"
                        .to_owned(),
                    classification: "policy".to_owned(),
                    binding: None,
                    details: Box::new(BTreeMap::new()),
                })
            }
            (UnattachedSettlement::Failed, None) => error,
        };
        settle_unattached_runtime(state, thread_id, launch_owner, error, settlement)
    })?;
    let isolation_item_ref = item_ref.to_string();
    let mut admitted_mounts = external_realizations
        .as_ref()
        .map(|bound| bound.mounts().to_vec())
        .unwrap_or_default();
    if let Some(source) = &source_closure {
        admitted_mounts.extend_from_slice(source.mounts());
    }
    let workspace_view = if project_authority
        == ryeos_engine::isolation::IsolationProjectAuthority::RuntimeWorkspace
    {
        match super::super::runner::borrow_bound_workspace_view(
            state,
            workspace_lifeline.as_ref(),
            thread_id,
            &super::super::declared_overlay_placeholders(&admitted_mounts),
        ) {
            Ok(view) => view,
            Err(error) => {
                drop(request);
                return Err(settle_unattached_runtime_failure(
                    state,
                    thread_id,
                    launch_owner,
                    error,
                ));
            }
        }
    } else {
        // Private immutable/sparse process inputs are not the subject's shared
        // workspace. Disabled RuntimeWorkspace still checks borrower admission
        // above; its original owner explicitly returns no template descriptor.
        None
    };
    let verbatim_env_names: Vec<String> = secret_env.names().map(str::to_owned).collect();
    let isolation_context = ryeos_engine::isolation::IsolationLaunchContext {
        project_path: &spec.project_path,
        project_authority,
        immutable_project: immutable_project.as_ref(),
        workspace_view: workspace_view.as_ref(),
        filesystem_authority_ceiling,
        network_authority_ceiling,
        live_access: live_access.as_ref(),
        state_root,
        bundle_state_home,
        checkpoint_dir,
        checkpoint_authority,
        daemon_socket_path: isolation_daemon_socket_path,
        captured_callback_socket: false,
        bundle_roots: &envelope.roots.bundle_roots,
        verified_code: &[],
        verified_command: Some(verified_command),
        external_read_only_mounts: &admitted_mounts,
        writable_runtime_view_mounts: &[],
        producer_prepared_mounts: &[],
        target_channels: &[],
        target_sealed_payloads: &[],
        item_ref: &isolation_item_ref,
        thread_id,
        verbatim_env_names: &verbatim_env_names,
    };
    let mut resource_scope = ryeos_app::execution_resources::prepare_process_resource_scope(
        state,
        &selected_resources,
        "thread",
        thread_id,
    )
    .map_err(|error| settle_unattached_runtime_failure(state, thread_id, launch_owner, error))?;
    let resource_reservation = resource_scope
        .as_ref()
        .map(|prepared| prepared.reservation().clone());
    let process_scope = resource_scope
        .as_mut()
        .map(ryeos_app::execution_resources::PreparedProcessResourceScope::take_scope)
        .transpose()
        .map_err(|error| {
            settle_unattached_runtime_failure(state, thread_id, launch_owner, error)
        })?;
    let applied_result = match selected_resources.devices() {
        Some(devices) => isolation.apply_awaiting_attachment_in_scope_with_devices(
            request,
            isolation_context,
            process_scope,
            devices.as_ref(),
        ),
        None => isolation.apply_awaiting_attachment_in_scope_with_provenance(
            request,
            isolation_context,
            process_scope,
        ),
    };
    let applied = match applied_result {
        Ok(applied) => applied,
        Err(error) => {
            // This exact seam only compiles a held-launch request, including
            // its generation checks; it never consumes the request via spawn.
            // The failed apply has already dropped that request. Release the
            // borrowed descriptor before settling membership. This is not a
            // classification of arbitrary EngineError values as no-contact.
            drop(workspace_view);
            if let Some(reservation) = resource_reservation.as_ref() {
                ryeos_app::execution_resources::cleanup_process_resource_reservation(
                    state,
                    reservation,
                )
                .context("retire resource scope after isolation apply failure")?;
            }
            return Err(settle_unattached_runtime_failure(
                state,
                thread_id,
                launch_owner,
                anyhow::Error::new(error).context("isolation apply failed"),
            ));
        }
    };
    drop(workspace_view);
    let request = applied.request;
    // The capture limit the child is spawned with: the explicit stdout limit
    // isolation applied, else Lillux's default retained-output bound.
    let max_stdout_bytes = usize::try_from(
        request
            .subprocess_limits()
            .and_then(|limits| limits.max_stdout_bytes)
            .unwrap_or(lillux::DEFAULT_MAX_CAPTURE_BYTES),
    )
    .unwrap_or(usize::MAX);
    if let Err(error) = state
        .state_store
        .seed_isolation_provenance(
            thread_id,
            applied.provenance,
            &format!("sha256:{}", state.node_policy.generation_digest()),
        )
        .context("persist managed-runtime isolation provenance")
    {
        // No .spawn() has consumed this successfully prepared request. Release
        // its descriptor lifelines before settling the borrow, not via Drop
        // after the launch claim has disappeared.
        drop(request);
        if let Some(reservation) = resource_reservation.as_ref() {
            ryeos_app::execution_resources::cleanup_process_resource_reservation(
                state,
                reservation,
            )
            .context("retire resource scope after provenance persistence failure")?;
        }
        return Err(settle_unattached_runtime_failure(
            state,
            thread_id,
            launch_owner,
            error,
        ));
    }
    let spawned = match request.spawn() {
        Ok(spawned) => spawned,
        Err(result) => {
            emit_captured_child_observation_records(
                thread_id,
                &item_ref.to_string(),
                observation_declarations,
                &result.stderr,
                result.stderr_truncated,
            );
            if result.aborted_before_attachment.is_some() {
                if let Some(reservation) = resource_reservation.as_ref() {
                    ryeos_app::execution_resources::cleanup_process_resource_reservation(
                        state,
                        reservation,
                    )
                    .context("retire resource scope after aborted runtime spawn")?;
                }
                let failure = runtime_failure_result(
                    &result.stderr,
                    result.timed_out,
                    result.output_limit_exceeded.map(|limit| limit.as_str()),
                );
                let error = anyhow::anyhow!(
                    "managed runtime launch was aborted before attachment: {}",
                    failure.result.unwrap_or(Value::Null)
                );
                return Err(settle_unattached_runtime_failure(
                    state,
                    thread_id,
                    launch_owner,
                    error,
                ));
            }
            if resource_reservation.is_some() {
                return Err(anyhow::anyhow!(
                    "managed resource-bearing runtime spawn has uncertain process contact; retained scope requires recovery"
                ));
            }
            // No checked abort proof: preserve the failed outcome but never
            // turn it into permission to erase borrowed workspace membership.
            return Ok(SpawnedRuntime {
                thread_id: thread_id.to_string(),
                runtime_ref: item_ref.to_string(),
                observation_declarations: observation_declarations.clone(),
                process: None,
                resource_occupancy_limit: None,
                resource_cleanup_allowance_ms: None,
                attached_process: None,
                workspace_lifeline,
                external_realizations,
                source_closure,
                immediate_result: Some(runtime_failure_result(
                    &result.stderr,
                    result.timed_out,
                    result.output_limit_exceeded.map(|limit| limit.as_str()),
                )),
                max_stdout_bytes,
            });
        }
    };
    let process_identity_result = spawned
        .exact_process_identity()
        .map_err(anyhow::Error::msg)
        .and_then(|identity| {
            ryeos_app::process::execution_process_identity_from_lillux(
                identity,
                spawned.scope_recovery().cloned(),
            )
        })
        .context("capture held managed-runtime identity through Lillux");
    let process_identity = match process_identity_result {
        Ok(mut identity) => {
            let financial =
                match ryeos_app::execution_resources::reserve_process_resource_operations(
                    state,
                    &selected_resources,
                    accounting_scope,
                    chain_root_id,
                    thread_id,
                    launch_owner,
                    &identity,
                ) {
                    Ok(financial) => financial,
                    Err(error) => {
                        return Err(match abort_unattached_runtime_resource_scope(
                            state,
                            resource_reservation.as_ref(),
                            spawned,
                        ) {
                        Err(cleanup) => error.context(format!(
                            "resource reservation failed and held-process cleanup failed: {cleanup}"
                        )),
                        Ok(_) => settle_unattached_runtime_failure(
                            state,
                            thread_id,
                            launch_owner,
                            error,
                        ),
                    });
                    }
                };
            if let Err(error) = identity.bind_execution_resources(
                selected_resources.selections().to_vec(),
                financial.bindings().to_vec(),
                selected_resources.max_concurrent_exclusive_allocations(),
                financial.occupancy_start(),
                financial.occupancy_limit(),
                financial.cleanup_allowance_ms(),
            ) {
                let financial_cleanup =
                    ryeos_app::execution_resources::abandon_prepared_process_resource_operations(
                        state,
                        financial.bindings(),
                    );
                return Err(
                    match abort_unattached_runtime_resource_scope(
                        state,
                        resource_reservation.as_ref(),
                        spawned,
                    ) {
                        Err(cleanup) => {
                            error.context(format!("pending-process cleanup failed: {cleanup}"))
                        }
                        Ok(_) => match financial_cleanup {
                            Ok(()) => settle_unattached_runtime_failure(
                                state,
                                thread_id,
                                launch_owner,
                                error,
                            ),
                            Err(financial_cleanup) => error.context(format!(
                                "resource reservation cleanup failed: {financial_cleanup:#}"
                            )),
                        },
                    },
                );
            }
            identity
        }
        Err(error) => {
            return Err(
                match abort_unattached_runtime_resource_scope(
                    state,
                    resource_reservation.as_ref(),
                    spawned,
                ) {
                    Err(cleanup) => {
                        error.context(format!("pending-process cleanup failed: {cleanup}"))
                    }
                    Ok(_) => {
                        settle_unattached_runtime_failure(state, thread_id, launch_owner, error)
                    }
                },
            );
        }
    };
    // The runtime cannot self-attach before release. An existing identity at
    // this boundary is therefore an invariant violation, not an adoption race.
    // Spawn metadata was seeded before launch; the attach metadata carries
    // only the stop policy, which merges into it while establishing the
    // immutable process identity.
    let resource_occupancy_limit = process_identity.resource_occupancy_limit.clone();
    let resource_cleanup_allowance_ms = process_identity.resource_cleanup_allowance_ms;
    let held = HeldLaunch::new(
        state,
        LaunchOwnerCoordinate::thread(thread_id, launch_owner),
        process_identity,
        ManagedHeld {
            spawned,
            reservation: resource_reservation,
        },
    );
    let launch = held
        .attach(AttachOptions {
            workspace_lifeline: workspace_lifeline.as_ref(),
            owns_workspace,
            // An attach attempt: the row's admitted metadata stays
            // authoritative, and the placeholder names the node's current
            // generation only because every metadata value names one.
            launch_metadata: Some(ryeos_app::launch_metadata::RuntimeLaunchMetadata {
                cancellation_mode: Some(stop_policy),
                ..ryeos_app::launch_metadata::RuntimeLaunchMetadata::admitted(format!(
                    "sha256:{}",
                    state.node_policy.generation_digest()
                ))
            }),
            rearm_resume_budget: rearm_native_resume_budget_after_attach,
        })
        .and_then(AttachedLaunch::authorize_release)
        .and_then(AuthorizedLaunch::release);
    let ReleasedLaunch {
        running,
        settlement,
    } = match launch {
        Ok(released) => released,
        // Unproved cleanup retains the exact attachment and membership for
        // existing recovery; it is never settled or terminalized here.
        Err(failure) if failure.is_unsettled() => return Err(anyhow::Error::new(failure)),
        Err(failure) => {
            let LaunchFailure { error, .. } = failure;
            return Err(settle_unattached_runtime_failure(
                state,
                thread_id,
                launch_owner,
                error.context("managed runtime launch"),
            ));
        }
    };
    Ok(SpawnedRuntime {
        thread_id: thread_id.to_string(),
        runtime_ref: item_ref.to_string(),
        observation_declarations: observation_declarations.clone(),
        process: Some(running),
        resource_occupancy_limit,
        resource_cleanup_allowance_ms,
        attached_process: Some(settlement),
        workspace_lifeline,
        external_realizations,
        source_closure,
        immediate_result: None,
        max_stdout_bytes,
    })
}

/// Class A held process: the managed runtime plus its selected resource scope
/// reservation, which an unattached abort retires.
struct ManagedHeld {
    spawned: lillux::ProcessAwaitingAttachment,
    reservation: Option<ryeos_app::runtime_db::ProcessResourceReservationRecord>,
}

#[derive(Debug, thiserror::Error)]
enum ManagedReleaseError {
    /// Refused before Lillux release; the held process was dropped without
    /// abort proof, so its cleanup is unproved.
    #[error("resource occupancy release contract is incomplete")]
    IncompleteOccupancyContract,
    #[error("release managed runtime after durable process attachment")]
    Release(#[source] lillux::exec::AttachmentReleaseError),
}

impl ReleaseTestimony for ManagedReleaseError {
    fn cleanup_is_settled(&self) -> bool {
        matches!(self, Self::Release(error) if error.cleanup_is_settled())
    }
    fn target_not_executed(&self) -> Option<&lillux::TargetNotExecuted> {
        match self {
            Self::Release(error) => error.target_not_executed(),
            Self::IncompleteOccupancyContract => None,
        }
    }
}

impl HeldProcess for ManagedHeld {
    type Running = lillux::RunningProcess;
    type ReleaseError = ManagedReleaseError;
    fn pid(&self) -> u32 {
        self.spawned.pid()
    }
    fn pgid(&self) -> i64 {
        self.spawned.pgid()
    }
    fn abort_unattached(
        self,
        state: &ryeos_app::state::AppState,
        identity: &ryeos_app::process::ExecutionProcessIdentity,
    ) -> Result<()> {
        abort_unattached_runtime_resource_scope(state, self.reservation.as_ref(), self.spawned)?;
        let evidence = ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture(identity)?;
        ryeos_app::execution_resources::settle_process_resource_operations_after_cleanup(
            state, identity, &evidence,
        )
        .context("resource cleanup settlement failed")
    }
    fn abort_attached(self) -> Result<()> {
        self.spawned
            .abort_and_reap()
            .map(drop)
            .map_err(anyhow::Error::from)
            .context("abort and reap attached managed runtime")
    }
    fn release(
        self,
        identity: &ryeos_app::process::ExecutionProcessIdentity,
    ) -> std::result::Result<lillux::RunningProcess, ManagedReleaseError> {
        match (
            identity.resource_occupancy_limit.clone(),
            identity.resource_cleanup_allowance_ms,
        ) {
            (Some(limit), Some(cleanup_ms)) => {
                self.spawned.release_after_attachment_with_occupancy(
                    limit,
                    lillux::time::Duration::from_millis(cleanup_ms),
                )
            }
            (None, None) => self.spawned.release_after_attachment(),
            _ => return Err(ManagedReleaseError::IncompleteOccupancyContract),
        }
        .map_err(ManagedReleaseError::Release)
    }
}

/// Called only from a bounded pre-contact region or after checked abort/reap.
/// An arbitrary engine error, JoinError, cancellation or Drop is not proof;
/// isolation refusal qualifies only at the compile-only request seam above.
/// The caller retains its workspace/source lifelines throughout settlement;
/// any launch request/held process must already have been consumed or dropped.
fn settle_unattached_runtime_failure(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    launch_owner: &str,
    error: anyhow::Error,
) -> anyhow::Error {
    settle_unattached_runtime(
        state,
        thread_id,
        launch_owner,
        error,
        UnattachedSettlement::Failed,
    )
}

/// How an unattached launch's thread is finalized.
enum UnattachedSettlement {
    /// `failed`, with the error's code as the outcome.
    Failed,
    /// The run end passed before anything spawned: `timed_out` / `deadline`
    /// in the elapsed-before-launch phase.
    DeadlineElapsed { end_at_ms: i64 },
}

/// A successor whose run end passed before spawn settles as a deadline stop;
/// anything else, including a successor without an end, settles `failed`.
fn settlement_for(
    elapsed_end_at_ms: Option<i64>,
    successor_end_at_ms: Option<i64>,
) -> UnattachedSettlement {
    match (elapsed_end_at_ms, successor_end_at_ms) {
        (Some(end_at_ms), Some(_)) => UnattachedSettlement::DeadlineElapsed { end_at_ms },
        _ => UnattachedSettlement::Failed,
    }
}

/// The typed refusal a successor returns when its end passed before launch.
fn deadline_elapsed_refusal() -> anyhow::Error {
    anyhow::Error::new(DispatchError::LaunchPreparationFailed {
        code: "deadline_elapsed".to_owned(),
        message: "the run deadline passed before this thread could launch; it settled as a \
                  deadline stop"
            .to_owned(),
        classification: "policy".to_owned(),
        binding: None,
        details: Box::new(BTreeMap::new()),
    })
}

fn settle_unattached_runtime(
    state: &ryeos_app::state::AppState,
    thread_id: &str,
    launch_owner: &str,
    error: anyhow::Error,
    how: UnattachedSettlement,
) -> anyhow::Error {
    let settlement = (|| -> Result<()> {
        // Shutdown owns recovery once attachment admission closes. An active
        // request must not erase the coordinator's retained obligations.
        if !state.state_store.process_attachment_admission_is_open() {
            return Ok(());
        }
        state
            .state_store
            .assert_launch_owner(thread_id, launch_owner)?;
        if !super::super::process_attachment::finalize_requested_stop_if_present(state, thread_id)?
        {
            let finalize_params = match how {
                UnattachedSettlement::Failed => {
                    let code = error
                        .downcast_ref::<DispatchError>()
                        .map(DispatchError::code)
                        .unwrap_or("pre_runtime_failure");
                    ryeos_app::thread_lifecycle::ThreadFinalizeParams {
                        thread_id: thread_id.to_owned(),
                        status: "failed".to_owned(),
                        outcome_code: Some(code.to_owned()),
                        result: None,
                        error: Some(json!({"code": code, "message": format!("{error:#}")})),
                        metadata: None,
                        artifacts: Vec::new(),
                        final_cost: None,
                        summary_json: None,
                    }
                }
                UnattachedSettlement::DeadlineElapsed { end_at_ms } => {
                    ryeos_app::run_deadline::elapsed_finalize_params(
                        thread_id,
                        ryeos_app::run_deadline::REASON_ELAPSED_BEFORE_LAUNCH,
                        end_at_ms,
                        lillux::time::timestamp_millis(),
                    )
                }
            };
            if let Err(finalize_error) = state
                .threads
                .finalize_thread_owned(&finalize_params, launch_owner)
                && !state.threads.get_thread(thread_id)?.is_some_and(|thread| {
                    ryeos_app::state_store::is_terminal_status(&thread.status)
                })
            {
                return Err(finalize_error);
            }
        }
        if let Some(binding) = state.state_store.thread_workspace_binding(thread_id)? {
            let owner: ryeos_app::runtime_db::LaunchOwner = serde_json::from_str(launch_owner)?;
            if binding.borrower_launch_owner != owner {
                anyhow::bail!(
                    "settled runtime cannot retire another workspace borrower's membership"
                );
            }
            if !state
                .state_store
                .settle_thread_workspace_owned(thread_id, &binding)?
            {
                anyhow::bail!(
                    "settled runtime retains process authority or unsettled workspace descendants"
                );
            }
        }
        Ok(())
    })();
    match settlement {
        Ok(()) => error,
        Err(cleanup) => error.context(format!(
            "managed runtime failure settlement retained authority: {cleanup:#}"
        )),
    }
}

/// The run end passed before the runtime could spawn.
#[derive(Debug)]
struct RunEndElapsedAtSpawn {
    end_at_ms: i64,
}

impl std::fmt::Display for RunEndElapsedAtSpawn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "aggregate execution duration elapsed before runtime spawn"
        )
    }
}

impl std::error::Error for RunEndElapsedAtSpawn {}

/// `aggregate_end_at_ms` is the run's effective end (tree deadline less this
/// execution's hold-back), the value launch admission compares against, so
/// both clocks agree. An end at or before now is a `RunEndElapsedAtSpawn`.
fn effective_runtime_timeout(
    execution_timeout_secs: u64,
    aggregate_end_at_ms: Option<i64>,
) -> Result<std::time::Duration> {
    effective_runtime_timeout_at(
        execution_timeout_secs,
        aggregate_end_at_ms,
        lillux::time::timestamp_millis(),
    )
}

fn effective_runtime_timeout_at(
    execution_timeout_secs: u64,
    aggregate_end_at_ms: Option<i64>,
    now_ms: i64,
) -> Result<std::time::Duration> {
    let execution = (execution_timeout_secs != 0)
        .then(|| std::time::Duration::from_secs(execution_timeout_secs));
    let aggregate = aggregate_end_at_ms
        .map(|end_at_ms| {
            let remaining_ms = end_at_ms
                .checked_sub(now_ms)
                .filter(|remaining| *remaining > 0)
                .ok_or(RunEndElapsedAtSpawn { end_at_ms })?;
            Ok::<_, anyhow::Error>(std::time::Duration::from_millis(u64::try_from(
                remaining_ms,
            )?))
        })
        .transpose()?;
    Ok(match (execution, aggregate) {
        (Some(execution), Some(aggregate)) => execution.min(aggregate),
        (Some(timeout), None) | (None, Some(timeout)) => timeout,
        (None, None) => std::time::Duration::ZERO,
    })
}

const MAX_CAPTURED_CHILD_OBSERVATION_LINES: usize = 1024;

fn emit_captured_child_observation_records(
    expected_thread_id: &str,
    runtime_ref: &str,
    declarations: &BTreeMap<String, ryeos_engine::runtime_registry::ChildObservationDecl>,
    stderr: &str,
    stderr_truncated: bool,
) {
    let mut observed_lines = 0usize;
    let mut emitted = 0usize;
    let mut counts = BTreeMap::<String, u32>::new();
    let mut line_limit_exceeded = false;
    for line in stderr.lines() {
        let Some(encoded) =
            line.strip_prefix(ryeos_runtime::events::CAPTURED_CHILD_OBSERVATION_PREFIX)
        else {
            continue;
        };
        if observed_lines == MAX_CAPTURED_CHILD_OBSERVATION_LINES {
            line_limit_exceeded = true;
            break;
        }
        observed_lines = observed_lines.saturating_add(1);
        let Some(record) = ryeos_runtime::events::RuntimeChildObservationRecord::decode_declared(
            expected_thread_id,
            encoded,
            declarations,
        ) else {
            tracing::warn!(
                thread_id = expected_thread_id,
                runtime_ref,
                "discarding undeclared or invalid captured child observation"
            );
            continue;
        };
        let declaration = declarations
            .get(&record.event)
            .expect("decoded observations are declaration-bound");
        let count = counts.entry(record.event.clone()).or_default();
        if *count >= declaration.max_records {
            tracing::warn!(
                thread_id = expected_thread_id,
                runtime_ref,
                child_event = record.event,
                accepted_record_limit = declaration.max_records,
                "runtime exceeded its signed child-observation record limit"
            );
            continue;
        }
        *count = count.saturating_add(1);
        let normalized = match serde_json::to_string(&record) {
            Ok(normalized) => normalized,
            Err(error) => {
                tracing::warn!(
                    thread_id = expected_thread_id,
                    runtime_ref,
                    %error,
                    "failed to normalize a declared child observation"
                );
                continue;
            }
        };
        emitted = emitted.saturating_add(1);
        tracing::info!(
            event = "runtime_child_observation_record",
            child_event = record.event,
            child_schema_version = record.schema_version,
            child_clock_domain = record.clock_domain,
            invocation_id = record.invocation_id.as_deref(),
            thread_id = expected_thread_id,
            runtime_ref,
            child_observation_json = normalized,
            "captured signed-runtime-declared child observation"
        );
    }
    if line_limit_exceeded {
        tracing::warn!(
            thread_id = expected_thread_id,
            runtime_ref,
            accepted_observation_line_limit = MAX_CAPTURED_CHILD_OBSERVATION_LINES,
            "runtime emitted more child observation lines than the daemon accepts"
        );
    }
    if stderr_truncated {
        tracing::warn!(
            thread_id = expected_thread_id,
            runtime_ref,
            emitted_observation_records = emitted,
            "runtime stderr was truncated; child observations may be incomplete"
        );
    }
}
fn runtime_failure_result(
    stderr: &str,
    timed_out: bool,
    output_limit: Option<&str>,
) -> RuntimeResult {
    RuntimeResult {
        success: false,
        status: if timed_out {
            RuntimeResultStatus::TimedOut
        } else {
            RuntimeResultStatus::Failed
        },
        thread_id: String::new(),
        result: Some(match output_limit {
            Some(stream) => json!({
                "code": format!("output_limit:{stream}"),
                "message": stderr,
                "stream": stream,
            }),
            None => json!(stderr),
        }),
        outputs: Value::Null,
        cost: None,
        warnings: Vec::new(),
    }
}

fn decode_runtime_stdout(stdout: &str, max_bytes: usize) -> Result<RuntimeProcessOutcome> {
    ryeos_runtime::process_outcome::decode_runtime_process_stdout(stdout, max_bytes).map_err(
        |error| {
            // An oversize refusal is returned as it is, so its typed code and
            // fields reach the caller instead of a flattened parse message.
            if ryeos_runtime::process_outcome::runtime_stdout_refusal(&error).is_some() {
                return error;
            }
            anyhow::anyhow!(
                "failed to parse runtime stdout: {}\nstdout: {}",
                error,
                stdout_prefix(stdout, 500)
            )
        },
    )
}

fn stdout_prefix(stdout: &str, max_bytes: usize) -> &str {
    let mut end = stdout.len().min(max_bytes);
    while !stdout.is_char_boundary(end) {
        end -= 1;
    }
    &stdout[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::augmentations::compose_context_positions::tests::bound_runtime_children_fixture;

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_precontact_failure_settles_only_exact_bound_child() {
        let (_temp, _store_owner, state) = bound_runtime_children_fixture();
        let store = &state.state_store;
        let child = "T-runtime-child";
        let owner = store.get_launch_claim(child).unwrap().unwrap();
        let sibling = store.thread_workspace_binding("T-runtime-sibling").unwrap();
        let parent = store.thread_workspace_binding("T-runtime-parent").unwrap();
        // Exercise the real managed terminalization/settlement helper with the
        // actual env-validator error. This is not a complete spawn qualification.
        let error = match ryeos_app::env_contract::EnvContractBuilder::new().with_typed_bindings([
            ryeos_app::env_contract::EnvBinding::new(
                "PATH",
                "/ambient",
                ryeos_app::env_contract::EnvSourceDetail::RuntimeDescriptor,
            ),
        ]) {
            Ok(_) => panic!("descriptor PATH must remain forbidden"),
            Err(error) => anyhow::Error::new(error),
        };
        let result = settle_unattached_runtime_failure(&state, child, &owner.claimed_by, error);
        assert!(!format!("{result:#}").contains("settlement retained authority"));
        assert_eq!(store.get_thread(child).unwrap().unwrap().status, "failed");
        assert!(store.thread_workspace_binding(child).unwrap().is_none());
        assert_eq!(
            store.thread_workspace_binding("T-runtime-sibling").unwrap(),
            sibling
        );
        assert_eq!(
            store.thread_workspace_binding("T-runtime-parent").unwrap(),
            parent
        );
        assert_eq!(
            store.get_launch_claim(child).unwrap().unwrap().claimed_by,
            owner.claimed_by
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_wrong_owner_and_unknown_contact_preserve_membership() {
        let (_temp, _store_owner, state) = bound_runtime_children_fixture();
        let store = &state.state_store;
        let child = "T-runtime-child";
        let binding = store.thread_workspace_binding(child).unwrap();
        let wrong = store
            .get_launch_claim("T-runtime-sibling")
            .unwrap()
            .unwrap();
        let error = settle_unattached_runtime_failure(
            &state,
            child,
            &wrong.claimed_by,
            anyhow::anyhow!("preparation failed"),
        );
        assert!(format!("{error:#}").contains("settlement retained authority"));
        assert_eq!(store.thread_workspace_binding(child).unwrap(), binding);
        assert!(!ryeos_app::state_store::is_terminal_status(
            &store.get_thread(child).unwrap().unwrap().status
        ));

        // The actual unproved-spawn-result wait path does not invoke the
        // settled helper or grant permission to erase an unattached borrower.
        let runtime = SpawnedRuntime {
            thread_id: child.to_owned(),
            runtime_ref: "runtime:test/unproved".to_owned(),
            observation_declarations: BTreeMap::new(),
            process: None,
            resource_occupancy_limit: None,
            resource_cleanup_allowance_ms: None,
            attached_process: None,
            workspace_lifeline: None,
            external_realizations: None,
            source_closure: None,
            immediate_result: Some(runtime_failure_result("no PID (not proof)", false, None)),
            max_stdout_bytes: TEST_STDOUT_LIMIT,
        };
        assert!(!runtime.wait().settled_attached_wait);
        assert_eq!(store.thread_workspace_binding(child).unwrap(), binding);
        let claim = store.get_launch_claim(child).unwrap().unwrap();
        store
            .release_active_thread_launch_claim(child, &claim.claim_id, &claim.claimed_by)
            .unwrap();
        assert!(
            store
                .settle_thread_workspace_owned(child, binding.as_ref().unwrap())
                .is_err()
        );
        // The quarantine query addresses the original workspace owner.
        let parent = store.get_launch_claim("T-runtime-parent").unwrap().unwrap();
        store
            .release_active_thread_launch_claim(
                "T-runtime-parent",
                &parent.claim_id,
                &parent.claimed_by,
            )
            .unwrap();
        assert!(
            store
                .has_retained_workspace_quarantine("T-runtime-parent")
                .unwrap()
        );
        assert_eq!(store.thread_workspace_binding(child).unwrap(), binding);
    }

    #[test]
    fn immediate_spawn_result_is_not_an_attached_wait_proof() {
        let runtime = SpawnedRuntime {
            thread_id: "T-immediate".to_string(),
            runtime_ref: "runtime:test/immediate".to_string(),
            observation_declarations: BTreeMap::new(),
            process: None,
            resource_occupancy_limit: None,
            resource_cleanup_allowance_ms: None,
            attached_process: None,
            workspace_lifeline: None,
            external_realizations: None,
            source_closure: None,
            immediate_result: Some(runtime_failure_result("spawn failed", false, None)),
            max_stdout_bytes: TEST_STDOUT_LIMIT,
        };

        let waited = runtime.wait();
        assert!(!waited.settled_attached_wait);
        assert!(matches!(
            waited.result,
            Ok(RuntimeProcessOutcome::Terminal(_))
        ));
    }

    #[test]
    fn spawn_timeout_is_the_nearer_of_the_segment_cap_and_the_run_end() {
        let in_ms = |offset: i64| Some(lillux::time::timestamp_millis() + offset);
        // A run end well inside the segment cap bounds the spawn.
        let bounded = effective_runtime_timeout(3_600, in_ms(60_000)).unwrap();
        assert!(bounded <= std::time::Duration::from_secs(60), "{bounded:?}");
        assert!(bounded > std::time::Duration::from_secs(50), "{bounded:?}");
        // A segment cap inside the run end bounds the spawn.
        let capped = effective_runtime_timeout(30, in_ms(3_600_000)).unwrap();
        assert_eq!(capped, std::time::Duration::from_secs(30));
        // Neither bound means no timeout; a run end alone still bounds it.
        assert_eq!(
            effective_runtime_timeout(0, None).unwrap(),
            std::time::Duration::ZERO
        );
        assert!(effective_runtime_timeout(0, in_ms(10_000)).unwrap() > std::time::Duration::ZERO);
    }

    #[test]
    fn a_run_end_that_has_passed_refuses_the_spawn() {
        let past = Some(lillux::time::timestamp_millis() - 1);
        assert!(effective_runtime_timeout(60, past).is_err());
    }

    fn elapsed_end(result: Result<std::time::Duration>) -> Option<i64> {
        result
            .unwrap_err()
            .downcast_ref::<RunEndElapsedAtSpawn>()
            .map(|elapsed| elapsed.end_at_ms)
    }

    #[test]
    fn an_elapsed_run_end_is_a_typed_error_carrying_the_end() {
        // Exactly at the end counts as elapsed, as launch admission does.
        assert_eq!(
            elapsed_end(effective_runtime_timeout_at(60, Some(1_000), 1_000)),
            Some(1_000)
        );
        assert_eq!(
            elapsed_end(effective_runtime_timeout_at(0, Some(1_000), 5_000)),
            Some(1_000)
        );
        // Zero and negative ends are elapsed too.
        assert_eq!(
            elapsed_end(effective_runtime_timeout_at(60, Some(0), 1)),
            Some(0)
        );
        assert_eq!(
            elapsed_end(effective_runtime_timeout_at(60, Some(-5), 1)),
            Some(-5)
        );
        // One millisecond left still spawns.
        assert_eq!(
            effective_runtime_timeout_at(0, Some(1_001), 1_000).unwrap(),
            std::time::Duration::from_millis(1)
        );
    }

    #[test]
    fn only_a_successor_with_an_end_settles_as_a_deadline_stop() {
        assert!(matches!(
            settlement_for(Some(7), Some(7)),
            UnattachedSettlement::DeadlineElapsed { end_at_ms: 7 }
        ));
        assert!(matches!(
            settlement_for(Some(7), None),
            UnattachedSettlement::Failed
        ));
        assert!(matches!(
            settlement_for(None, Some(7)),
            UnattachedSettlement::Failed
        ));
    }

    #[test]
    fn a_subtraction_overflow_is_the_elapsed_error() {
        assert_eq!(
            elapsed_end(effective_runtime_timeout_at(60, Some(i64::MIN), 1)),
            Some(i64::MIN)
        );
    }

    #[test]
    fn a_respawn_restarts_the_per_spawn_clock_and_only_the_run_end_clamps_it() {
        // Pins current behaviour. A resume or continuation spawn passes the
        // same `duration_seconds` again and the timeout is measured from its
        // own spawn instant, so without a run end each spawn gets the full
        // duration and the total wall clock across spawns is unbounded.
        let first_spawn = effective_runtime_timeout_at(60, None, 0).unwrap();
        let resumed_spawn = effective_runtime_timeout_at(60, None, 50_000).unwrap();
        assert_eq!(first_spawn, std::time::Duration::from_secs(60));
        assert_eq!(resumed_spawn, std::time::Duration::from_secs(60));
        // With an absolute run end the later spawn is clamped to what is
        // left of it, which is the only cross-spawn bound.
        let run_end = Some(70_000);
        assert_eq!(
            effective_runtime_timeout_at(60, run_end, 0).unwrap(),
            std::time::Duration::from_secs(60)
        );
        assert_eq!(
            effective_runtime_timeout_at(60, run_end, 50_000).unwrap(),
            std::time::Duration::from_secs(20)
        );
    }

    #[test]
    fn a_far_end_is_bounded_by_the_segment_cap() {
        assert_eq!(
            effective_runtime_timeout_at(30, Some(i64::MAX), 0).unwrap(),
            std::time::Duration::from_secs(30)
        );
    }

    #[test]
    fn subprocess_failure_preserves_stderr_and_failed_status() {
        let result = runtime_failure_result("permission denied", false, None);

        assert!(!result.success);
        assert_eq!(result.status, RuntimeResultStatus::Failed);
        assert_eq!(result.result, Some(json!("permission denied")));
        assert_eq!(result.outputs, Value::Null);
    }

    #[test]
    fn subprocess_timeout_uses_timed_out_status() {
        assert_eq!(
            runtime_failure_result("deadline", true, None).status,
            RuntimeResultStatus::TimedOut
        );
    }

    #[test]
    fn subprocess_output_limit_preserves_the_explicit_reason() {
        let result = runtime_failure_result("retention exceeded", false, Some("stdout"));

        assert_eq!(result.status, RuntimeResultStatus::Failed);
        assert_eq!(
            result.result.as_ref().unwrap()["code"],
            "output_limit:stdout"
        );
        assert_eq!(result.result.as_ref().unwrap()["stream"], "stdout");
    }

    /// A capture limit far above any stdout these tests decode.
    const TEST_STDOUT_LIMIT: usize = 1024 * 1024;

    #[test]
    fn stdout_over_the_capture_limit_keeps_its_typed_refusal() {
        let stdout = "x".repeat(17);
        let error = decode_runtime_stdout(&stdout, 16).unwrap_err();
        let refusal = ryeos_runtime::process_outcome::runtime_stdout_refusal(&error)
            .expect("the typed refusal survives the decode wrapper");
        assert_eq!(refusal.code, "runtime_stdout_too_large");
        assert_eq!(refusal.observed_bytes, 17);
        assert_eq!(refusal.limit_bytes, 16);
        // Not flattened into the parse message.
        assert!(!error.to_string().contains("failed to parse"), "{error}");
        // At the limit it is parsed (and fails as the non-JSON it is).
        let parsed = decode_runtime_stdout(&stdout, 17).unwrap_err();
        assert!(ryeos_runtime::process_outcome::runtime_stdout_refusal(&parsed).is_none());
    }

    #[test]
    fn stdout_decode_error_keeps_runtime_context() {
        let error = decode_runtime_stdout("not-json", TEST_STDOUT_LIMIT)
            .unwrap_err()
            .to_string();

        assert!(error.contains("failed to parse runtime stdout"));
        assert!(error.contains("stdout: not-json"));
    }

    #[test]
    fn stdout_decode_rejects_success_status_contradiction() {
        let stdout = serde_json::json!({
            "success": false,
            "status": "completed",
            "thread_id": "T-test",
            "outputs": null,
            "warnings": [],
        })
        .to_string();

        let error = decode_runtime_stdout(&stdout, TEST_STDOUT_LIMIT)
            .unwrap_err()
            .to_string();
        assert!(error.contains("failed to parse runtime stdout"));
        assert!(error.contains("contradicts `status` `completed`"));
    }

    #[test]
    fn stdout_decode_error_truncates_on_utf8_boundary() {
        let stdout = format!("{}é", "x".repeat(499));

        let error = decode_runtime_stdout(&stdout, TEST_STDOUT_LIMIT)
            .unwrap_err()
            .to_string();
        assert!(error.contains("failed to parse runtime stdout"));
        assert!(error.contains(&"x".repeat(499)));
    }

    #[test]
    fn captured_child_observation_is_declaration_and_thread_bound() {
        let declarations = BTreeMap::from([(
            "runtime_stage".to_string(),
            ryeos_engine::runtime_registry::ChildObservationDecl {
                schema_version: 3,
                clock_domain: "runtime_process_monotonic".to_string(),
                max_records: 1,
                max_record_bytes: 4096,
            },
        )]);
        let encoded = json!({
            "event": "runtime_stage",
            "schema_version": 3,
            "clock_domain": "runtime_process_monotonic",
            "invocation_id": "invocation-1",
            "thread_id": "T-expected",
            "runtime_owned_metric": 42
        })
        .to_string();

        let decoded = ryeos_runtime::events::RuntimeChildObservationRecord::decode_declared(
            "T-expected",
            &encoded,
            &declarations,
        )
        .expect("declared observation");
        assert_eq!(decoded.payload["runtime_owned_metric"], json!(42));
        assert!(
            ryeos_runtime::events::RuntimeChildObservationRecord::decode_declared(
                "T-other",
                &encoded,
                &declarations,
            )
            .is_none()
        );

        let mut wrong_version: Value = serde_json::from_str(&encoded).unwrap();
        wrong_version["schema_version"] = json!(2);
        assert!(
            ryeos_runtime::events::RuntimeChildObservationRecord::decode_declared(
                "T-expected",
                &wrong_version.to_string(),
                &declarations,
            )
            .is_none()
        );
    }
}
