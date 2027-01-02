//! `detached` dispatch — launch a lineage-linked, cohort-tagged child that the
//! calling parent does NOT wait on.
//!
//! This is the native fanout primitive: a graph node with `detach: true` (a
//! `foreach → launch` body) asks the daemon to spawn a real managed child that
//! runs concurrently while the parent walks on. Unlike CLI `--async` (a fresh
//! UNLINKED root) the child is LINEAGE-LINKED to its parent — the launcher's
//! `parent_execution_context` records the `dispatch` child-link edge and emits
//! `child_thread_spawned` — so `foreach → launch` produces a queryable tagged
//! tree instead of orphaned roots. Optional `facets` stamp cohort identity
//! (`fleet=<run id>`, `game=<id>`) on the child so `threads.list --facet` can
//! query the cohort.
//!
//! It is [`spawn_follow_child`](super::spawn_follow_child) minus the suspend
//! machinery: no waiter reservation, no parent successor, no `mark_waiting`, and
//! no native-resume gate — the parent never suspends, so it needs neither a
//! durable catch nor to be checkpoint-resumable. What it KEEPS is identical: the
//! server-side trust derivation, managed-runtime resolution and preparation,
//! the fresh-root child row with its authoritative launch audit, and an
//! acknowledged managed spawn-task handoff (which is waiter-agnostic —
//! `kick_follow_resume_if_ready` is a no-op without a waiter).
//!
//! **Trust.** Every trust-bearing fact is server-side: the acting principal from
//! the validated `thread_auth`, the parent chain root / launch identity from the
//! parent thread row, the caps that bound the child from the parent's validated
//! callback capability. The action only says WHICH child to run and WHAT cohort
//! facets to stamp.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use ryeos_app::callback_token::{CallbackCapability, ThreadAuthState};
use ryeos_app::execution_provenance::ExecutionProvenance;
use ryeos_app::launch_metadata::{FollowLaunchWindow, ResumeContext, RuntimeLaunchMetadata};
use ryeos_app::state::AppState;
use ryeos_app::thread_lifecycle::new_thread_id;
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::contracts::{EffectivePrincipal, ExecutionHints, Principal, ProjectContext};
use ryeos_runtime::events::RuntimeEventType;

use super::detached_workspace_input::{
    DetachedWorkloadAdmission, DetachedWorkspaceHandoff, capture_detached_workspace_input,
};

/// Admit and launch a detached, lineage-linked child under the calling parent.
///
/// `child_provenance` is the parent's already-borrowed child provenance (the
/// same value the inline path hands to `dispatch`), moved into the detached
/// launch so the child inherits the parent's pushed-head / effective workspace /
/// request engine — not the root-live-fs fallback. Returns the minted child
/// thread id; the child runs concurrently, its terminal outcome captured by the
/// normal thread-terminal path (the parent does not consume it).
// Execution plumbing: each argument is a distinct leg of the thread's
// auth/provenance context, threaded verbatim — a struct would rename,
// not simplify. Restructure with a compiler in the loop, not here.
pub(crate) async fn spawn_detached_child(
    state: &AppState,
    thread_auth: &ThreadAuthState,
    cap: &CallbackCapability,
    mut child_provenance: ExecutionProvenance,
    child_item_ref: &str,
    child_ref_bindings: &BTreeMap<String, String>,
    child_parameters: &Value,
    facets: Option<&Value>,
    launch_window: Option<&ryeos_runtime::callback::LaunchWindow>,
    operation_id: &str,
    request_hash: &str,
    workload: Option<&DetachedWorkloadAdmission<'_>>,
    owned_run: Option<(ryeos_state::principal_id::PrincipalId, &[String])>,
) -> Result<Value> {
    // A run a handler route declared is judged as its installer holds it: the
    // child is requested with, and bounded by, exactly the capabilities that
    // identity's run was admitted with, not the calling tool's own.
    let (run_owner, child_caps): (_, &[String]) = match owned_run {
        Some((owner, caps)) => (Some(owner), caps),
        None => (None, cap.effective_caps.as_slice()),
    };
    let parent_thread_id = cap.thread_id.clone();
    // A parent that keeps running (it holds a workload-client grant) hands the
    // child its workspace as captured data input with the program resolved
    // from the base generation; any other parent keeps the freeze handoff. The
    // two must agree with the admission the caller built, so a grant-bearing
    // parent can never fall into the freeze path by omission.
    let handoff = DetachedWorkspaceHandoff::for_parent(cap);
    match (handoff, workload.is_some()) {
        (DetachedWorkspaceHandoff::BaseGeneration, true)
        | (DetachedWorkspaceHandoff::CandidateFreeze, false) => {}
        (DetachedWorkspaceHandoff::BaseGeneration, false) => {
            anyhow::bail!("detach: a grant-bearing parent's launch lost its workspace admission")
        }
        (DetachedWorkspaceHandoff::CandidateFreeze, true) => {
            anyhow::bail!("detach: a workspace admission was supplied for a parent with no grant")
        }
    }
    let parent_project_path = child_provenance.effective_path().to_path_buf();

    let child_ref = CanonicalRef::parse(child_item_ref)
        .with_context(|| format!("detach: invalid child item ref '{child_item_ref}'"))?;
    // Parent thread row → chain root + site identity. Never trust the caller
    // for these. This launch's mode is the daemon-selected detached mode below,
    // not the mode under which the parent itself was launched.
    let parent = state
        .threads
        .get_thread(&parent_thread_id)?
        .ok_or_else(|| anyhow::anyhow!("detach: parent thread not found: {parent_thread_id}"))?;
    let parent_resume = state
        .state_store
        .get_launch_metadata(&parent_thread_id)?
        .and_then(|metadata| metadata.resume_context)
        .ok_or_else(|| {
            anyhow::anyhow!("detach: parent {parent_thread_id} has no sealed lifecycle authority")
        })?;
    let parent_lifecycle_authority = parent_resume.lifecycle_authority;
    let scheduled_fire = parent_resume.scheduled_fire.clone();
    if !parent_resume.product_selections.is_empty() {
        anyhow::bail!(
            "detach: product-selected executions cannot spawn callback children in the first composition lane"
        );
    }
    if !parent_lifecycle_authority.permits_durable_handoff() {
        anyhow::bail!("detach: request-scoped execution cannot spawn a durable child");
    }

    // The callback capability carries the chain root it was minted under; confirm
    // it against authoritative state before minting a linked child.
    cap.assert_chain_root(&parent.chain_root_id)?;
    // Every detached child is windowed. Authored cohorts retain their shared
    // width; a generic caller that omits one receives a stable one-child
    // window, so it still participates in the node-wide live ceiling.
    let persisted_launch_window = Some(match launch_window {
        Some(window) => FollowLaunchWindow {
            key: format!("{parent_thread_id}:{}", window.key),
            width: window.width,
        },
        None => FollowLaunchWindow {
            key: format!("{parent_thread_id}:detached:{operation_id}"),
            width: 1,
        },
    });
    let child_thread_id = match workload {
        Some(admission) => state
            .state_store
            .reserve_runtime_action_intent_with_workspace(
                operation_id,
                &parent_thread_id,
                ryeos_app::runtime_db::RuntimeActionMode::Detached,
                request_hash,
                &new_thread_id(),
                None,
                &admission.workspace_seed,
            )?,
        None => state.state_store.reserve_runtime_action_intent(
            operation_id,
            &parent_thread_id,
            ryeos_app::runtime_db::RuntimeActionMode::Detached,
            request_hash,
            &new_thread_id(),
            None,
        )?,
    };
    let reserved_intent = state
        .state_store
        .get_runtime_action_intent(operation_id)?
        .ok_or_else(|| anyhow::anyhow!("detach: reserved operation disappeared: {operation_id}"))?;

    // The record read back below must be this parent's own reservation for this
    // exact request; reserve already refuses any other, and this says so here.
    if reserved_intent.first_caller_thread_id != parent_thread_id
        || reserved_intent.request_hash != request_hash
    {
        anyhow::bail!("detach: operation {operation_id} is reserved by another caller or request");
    }

    // A retry after the child birth transaction must repair lineage and launch
    // progress, never mint another child. The immutable launch metadata saved
    // with the row is sufficient for the normal recovery launcher.
    if let Some(child) = state.threads.get_thread(&child_thread_id)? {
        if reserved_intent.child_project_authority.is_none() {
            anyhow::bail!(
                "detach: child {child_thread_id} exists without sealed project authority"
            );
        }
        if workload.is_some()
            && reserved_intent
                .workspace_operation
                .as_ref()
                .map(|operation| operation.phase)
                != Some(ryeos_app::runtime_db::RuntimeWorkspaceOperationPhase::Released)
        {
            anyhow::bail!(
                "detach: child {child_thread_id} exists but its workspace operation is not released"
            );
        }
        // The child was born with its link and the parent's lineage event,
        // and a stop its parent had requested was inherited then; a retry
        // writes nothing.
        let queued = if child.status == "created" {
            if let Some(window) = persisted_launch_window.as_ref() {
                let admitted = state.state_store.launch_window_enqueue(
                    &child_thread_id,
                    &window.key,
                    window.width,
                    crate::execution::launch::global_live_fanout_limit(),
                    lillux::time::timestamp_millis(),
                )?;
                for admitted_child in &admitted {
                    crate::execution::launch::launch_admitted_window_member(state, admitted_child);
                }
                !admitted.iter().any(|id| id == &child_thread_id)
            } else {
                crate::execution::launch::launch_admitted_window_member(state, &child_thread_id);
                false
            }
        } else {
            false
        };
        return Ok(detached_callback_response(
            &child_thread_id,
            if queued { "created" } else { &child.status },
            queued,
        ));
    }

    // Startup reconcile found this operation's child unbirthable and stored
    // why. The reservation stays the operation's one-child authority, so the
    // same operation answers with that refusal and never mints another child.
    if let Some(code) = reserved_intent.birth_refusal.as_deref() {
        return Err(detached_birth_refused(code, &child_thread_id));
    }

    // Capture the parent's current workspace as pinned data input before the
    // child's authority is derived. The child itself is resolved from the base
    // generation below; this generation is never an item-resolution source.
    // The capture releases the parent's workspace at once; the released intent
    // keeps the generation reachable for GC until the child's row exists, and
    // the child's sealed resume authority holds it from then on.
    let workspace_input = if let Some(admission) = workload {
        let retained_phase = reserved_intent
            .workspace_operation
            .as_ref()
            .map(|operation| operation.phase)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "detach: reserved operation {operation_id} has no workspace operation"
                )
            })?;
        Some(
            capture_detached_workspace_input(
                state,
                &parent_thread_id,
                operation_id,
                &parent_project_path,
                admission,
                retained_phase,
            )
            .await?,
        )
    } else {
        None
    };

    // Detached and followed children derive from the same sealed provenance.
    // The callback's effective capabilities authorize the requested child;
    // they are not a replacement project-authority ceiling.
    let parent_project_authority = cap.provenance.project_authority().clone();
    let authority_already_bound = reserved_intent.child_project_authority.is_some();
    let mut explicit_child_generation = None;
    let mut child_project_authority =
        if let Some(authority) = reserved_intent.child_project_authority.clone() {
            authority
        } else {
            match parent_project_authority.child_policy() {
                ryeos_state::objects::ChildProjectAuthorityPolicy::Inherit => {
                    parent_project_authority.clone().for_child()?
                }
                ryeos_state::objects::ChildProjectAuthorityPolicy::PinAtSpawn { realization } => {
                    let snapshot_hash = if let Some(snapshot_hash) =
                        parent_project_authority.operational_snapshot_projection()
                    {
                        snapshot_hash.to_string()
                    } else {
                        let capture_state = state.clone();
                        let capture_path = cap.provenance.original_project_path().to_path_buf();
                        let capture_origin_site_id = parent.origin_site_id.clone();
                        let generation = crate::execution::run_bounded_project_capture(move || {
                            crate::execution::capture_live_project_snapshot(
                                &capture_state,
                                &capture_path,
                                &capture_origin_site_id,
                                "detached-pin-at-spawn",
                            )
                        })
                        .await?;
                        let snapshot_hash = generation.snapshot_hash().to_string();
                        explicit_child_generation = Some(generation);
                        snapshot_hash
                    };
                    crate::execution::derive_pinned_child_authority(
                        &parent_project_authority,
                        snapshot_hash,
                        realization,
                    )?
                }
            }
        };

    // A borrowed daemon workspace cannot be reconstructed safely from its old
    // path: manufacturing a second TempDirGuard would race the parent's real
    // guard. Inherit only the parent's immutable snapshot and reconstruct the
    // child into a fresh non-lineage checkout after a crash/queued launch.
    let launch_snapshot_hash = parent_project_authority
        .operational_snapshot_projection()
        .map(str::to_owned);
    // The freeze below is the follow-style handoff for a parent whose
    // workspace passes to the child. A parent that keeps running (the
    // base-generation handoff) never reaches it: freezing is one-way, so it
    // would refuse that parent's next inline workspace call, and its drain
    // would wait on the child-operation lease this very call holds.
    let mut inherited_generation = if !authority_already_bound
        && handoff == DetachedWorkspaceHandoff::CandidateFreeze
        && matches!(
            &parent_project_authority,
            ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                realization: ryeos_state::objects::PinnedProjectRealization::Cow { .. },
                ..
            }
        ) {
        if let Some(base) = launch_snapshot_hash.as_deref() {
            let capture_state = state.clone();
            let capture_parent_thread_id = parent_thread_id.clone();
            let capture_path = cap.provenance.effective_path().to_path_buf();
            let capture_base = base.to_owned();
            // Root contacts may themselves need a capture permit to finish.
            // Drain them before taking that permit, retaining the fence in
            // the blocking closure even if this async caller is cancelled.
            let root_contact_fence =
                ryeos_app::hosted_operation::begin_hosted_root_terminalization_async(
                    &state.state_store,
                    &parent_thread_id,
                )
                .await?;
            let frozen = crate::execution::run_bounded_project_capture(move || {
                crate::execution::seal_callback_workspace_generation(
                    &capture_state,
                    &capture_parent_thread_id,
                    &capture_path,
                    &capture_base,
                    &root_contact_fence,
                )
            })
            .await?;
            crate::execution::ensure_control_tree_unchanged(state, base, frozen.snapshot_hash())?;
            Some(frozen)
        } else {
            None
        }
    } else {
        None
    };
    // Hashes this call got straight back from the node's own capture or seal.
    let mut node_captured: Vec<String> = inherited_generation
        .iter()
        .map(|generation| generation.snapshot_hash().to_string())
        .chain(
            explicit_child_generation
                .iter()
                .map(|generation| generation.snapshot_hash().to_string()),
        )
        .collect();
    // An authority bound by an earlier call of this very operation was bound
    // from the node's own capture then, and is read back here by the
    // operation id: the node's own capture, not a new source.
    node_captured.extend(
        reserved_intent
            .child_project_authority
            .as_ref()
            .and_then(|authority| authority.operational_snapshot_projection())
            .map(str::to_owned),
    );
    let inherited_snapshot_hash = inherited_generation
        .as_ref()
        .map(|generation| generation.snapshot_hash().to_string())
        .or_else(|| {
            explicit_child_generation
                .as_ref()
                .map(|generation| generation.snapshot_hash().to_string())
        })
        .or_else(|| {
            child_project_authority
                .operational_snapshot_projection()
                .map(str::to_owned)
        });
    if let Some(generation) = inherited_generation.as_ref() {
        child_project_authority = child_project_authority
            .transition_operational_generation(
                ryeos_state::objects::OperationalProjectAuthorityTransition::SelectPinnedChildGeneration {
                    snapshot_hash: generation.snapshot_hash(),
                },
            )?;
    }
    state
        .state_store
        .bind_root_action_project_authority(operation_id, &child_project_authority)?;
    // The intent now roots the exact generation. Drop staging leases before
    // resolving the child so retries consume the bound authority and never
    // capture/freeze a second generation.
    if let Some(generation) = explicit_child_generation.take() {
        generation.publish()?;
    }
    if let Some(generation) = inherited_generation.take() {
        generation.publish()?;
    }

    // Execute authority over the child was already enforced at the callback trust
    // boundary (`enforce_callback_caps` in the dispatch handler) against this same
    // item_id; no second check is needed here — the parent's `effective_caps`
    // bound the child under `FollowChildHybrid` at launch exactly as for follow.
    if let Some(snapshot_hash) = inherited_snapshot_hash.as_deref() {
        let realization =
            crate::execution::project_source::pinned_context_realization(&child_project_authority)?;
        let capture_state = state.clone();
        let capture_snapshot_hash = snapshot_hash.to_owned();
        let capture_original_path = cap.provenance.original_project_path().to_path_buf();
        let capture_child_thread_id = child_thread_id.clone();
        let capture_node_captured = node_captured.clone();
        let capture_parent_thread_id = parent_thread_id.clone();
        let child_context = crate::execution::run_bounded_project_capture(move || {
            crate::execution::project_source::resolve_pinned_snapshot_context(
                &capture_state,
                &capture_snapshot_hash,
                capture_original_path,
                &capture_child_thread_id,
                realization,
                crate::execution::snapshot_reach::spawn_naming(
                    &capture_snapshot_hash,
                    &capture_node_captured,
                    &capture_parent_thread_id,
                ),
            )
        })
        .await?;
        let child_lifeline = child_context
            .temp_dir
            .ok_or_else(|| anyhow::anyhow!("detach: child workspace has no lifecycle guard"))?;
        child_provenance = cap.provenance.root_for_pinned_child_workspace(
            child_context.request_engine,
            child_context.pinned_materialization.ok_or_else(|| {
                anyhow::anyhow!("detach: child context has no verified materialization authority")
            })?,
            child_lifeline,
            child_project_authority.clone(),
        )?;
    }
    // The captured generation rides the child's root provenance as data: its
    // process receives a private copy by hash, while the program and every
    // item it resolves still come from the child's own pinned generation.
    if let Some(input) = workspace_input.as_ref() {
        if input.output_capture_hash.is_some()
            && child_project_authority.workspace_outputs().is_none()
        {
            anyhow::bail!(
                "detach: the captured workspace input carries an output capture but the child's project authority admits no workspace outputs"
            );
        }
        child_provenance = child_provenance
            .with_detached_workspace_input(input.clone())
            .context("detach: attach the captured workspace input to the child")?;
    }

    // Managed-runtime children only: a child kind served by a registered runtime
    // resolves here; a leaf tool/service kind does not. The same lookup yields the
    // child row's `native:<binary>` executor identity.
    let child_engine = child_provenance.request_engine();
    let child_runtime = child_engine
        .runtimes
        .resolve_for_launch(None, &child_ref.kind)
        .map_err(|e| {
            anyhow::anyhow!(
                "detach: child kind '{}' has no managed runtime — a detached child must be a \
                 managed runtime execution: {e}",
                child_ref.kind
            )
        })?;
    let child_executor_ref = format!(
        "native:{}",
        crate::dispatch::strip_binary_ref_prefix(&child_runtime.yaml.binary_ref)
            .map_err(|e| anyhow::anyhow!("detach: {e}"))?
    );
    let child_runtime_ref = child_runtime.canonical_ref.to_string();

    // The thread ROW kind is the child kind's THREAD PROFILE (e.g. `graph` →
    // `graph_run`), not the item kind: profile-driven continuation / resume /
    // operator behavior keys off the profile name, so a fresh child row and its
    // captured identity must carry the profile, exactly like a normal launch.
    let child_thread_profile = child_engine
        .kinds
        .get(&child_ref.kind)
        .and_then(|schema| schema.execution())
        .and_then(|exec| exec.thread_profile.as_ref())
        .map(|tp| tp.name.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "detach: child kind '{}' has no execution.thread_profile",
                child_ref.kind
            )
        })?;

    // ── Child root row (created, NOT launched) + seeded launch identity ─────
    // A detached child is a FRESH ROOT: its own chain root, no upstream braid.
    // Its lineage to the parent is the `dispatch` child-link edge the launcher
    // records via `parent_execution_context`, not a shared chain root.
    let requested_by = EffectivePrincipal::Local(Principal {
        fingerprint: thread_auth.acting_principal.clone(),
        scopes: child_caps.to_vec(),
    });
    let child_handler_context = thread_auth.narrowed_handler_context(
        child_caps.to_vec(),
        &parent.current_site_id,
        &parent.origin_site_id,
    )?;
    let child_project_context = match child_provenance.project_authority() {
        ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. } => ProjectContext::None,
        ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. }
        | ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration { .. } => {
            ProjectContext::LocalPath {
                path: child_provenance.effective_path().to_path_buf(),
            }
        }
    };
    let child_plan_context = ryeos_engine::contracts::PlanContext {
        logical_project: child_provenance.signer_project(),
        requested_by: requested_by.clone(),
        project_context: child_project_context.clone(),
        subject_resolution_authority: child_provenance.subject_resolution_authority(),
        current_site_id: parent.current_site_id.clone(),
        origin_site_id: parent.origin_site_id.clone(),
        execution_hints: ryeos_engine::contracts::ExecutionHints::default(),
        scheduled_fire: scheduled_fire.clone(),
        validate_only: false,
    };
    let child_preflight = ryeos_app::thread_lifecycle::preflight_root_execution_for_provenance(
        ryeos_app::thread_lifecycle::ResolveRootExecutionParams {
            engine: child_engine,
            plan_context: child_plan_context.clone(),
            project_binding: ryeos_app::thread_lifecycle::AdmittedProjectBinding::from_provenance(
                child_engine,
                &child_plan_context,
                &child_provenance,
            )?,
            node_history_policy: state.node_history_policy()?,
            item_ref: child_item_ref,
            launch_mode: "detached",
            parameters: child_parameters.clone(),
            ref_bindings: child_ref_bindings.clone(),
            product_selections: Vec::new(),
            usage_subject: None,
            usage_subject_asserted_by: None,
            creates_chain_root: true,
        },
        &child_provenance,
    )
    .context("detach: verified child history-policy preflight")?;
    // A run a handler route declared is its own root owned by the identity
    // that installed the route's bundle; any other detached child keeps the
    // owner its requesting key acts for.
    let child_root_admission = child_preflight.root_admission.with_run_owner(run_owner);
    let child_execution = child_root_admission.execution_request(
        ryeos_app::thread_lifecycle::RootExecutionRoute::ManagedRuntimeForKind(
            &child_runtime.canonical_ref,
        ),
        "detached".to_string(),
        child_parameters.clone(),
    )?;
    // Build the complete immutable launch identity and authoritative generic
    // launch authority before minting any observable row. Parent delegation
    // authority is kept separate from the child's own composed capabilities.
    let project_authority = child_project_authority.clone();
    let stable_project_identity = match &project_authority {
        ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. } => None,
        ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. }
        | ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration { .. } => Some(
            ryeos_app::launch_metadata::StableProjectIdentity::from_path(
                cap.provenance.original_project_path(),
                &parent.origin_site_id,
            )?,
        ),
    };
    let local_overlay_root = matches!(
        project_authority.environment(),
        ryeos_state::objects::EnvironmentAuthority::ProjectOverlay { .. }
    )
    .then(|| cap.provenance.original_project_path().to_path_buf());
    let live_root_identity =
        ResumeContext::live_root_identity_for_child(&project_authority, &cap.provenance)?;
    let launch_parent_context =
        detached_child_parent_context(cap, workload.map(|admission| admission.sealed_ceiling));
    let mut meta = RuntimeLaunchMetadata::admitted(format!(
        "sha256:{}",
        state.node_policy.generation_digest()
    ))
    .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
    .with_resume_context(ResumeContext {
        kind: child_thread_profile.clone(),
        item_ref: child_item_ref.to_string(),
        ref_bindings: child_ref_bindings.clone(),
        product_selections: Vec::new(),
        launch_mode: "detached".to_string(),
        parameters: child_parameters.clone(),
        // Resume identity derives from validated server-side provenance, never
        // the request body — same rule as follow.
        project_context: child_project_context,
        project_authority,
        lifecycle_authority: parent_lifecycle_authority,
        stable_project_identity,
        local_overlay_root,
        original_snapshot_hash: inherited_snapshot_hash,
        // A detached child borrows the parent's workspace; it never owns snapshot
        // lineage, so no pushed-head identity is seeded.
        original_pushed_head_ref: None,
        // The parent's state-root override carries to the child so its
        // state/callback anchor stays isolated with the parent's.
        state_root: cap
            .provenance
            .state_root_override()
            .map(|p| p.to_path_buf()),
        current_site_id: parent.current_site_id.clone(),
        origin_site_id: parent.origin_site_id.clone(),
        requested_by: requested_by.clone(),
        execution_hints: ExecutionHints::default(),
        scheduled_fire,
        effective_caps: Vec::new(),
        parent_delegation_caps: Some(
            child_caps
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect(),
        ),
        thread_ceiling: launch_parent_context.thread_ceiling,
        workspace_input: workspace_input.clone(),
        // Recorded for every detached child, from the one shared builder: the
        // spawning thread's own origin, else its chain.
        evaluator_origin_chain: launch_parent_context.evaluator_origin_chain.clone(),
        executor_ref: Some(child_executor_ref.clone()),
        runtime_ref: Some(child_runtime_ref.clone()),
        live_root_identity,
        confined_workspace: cap
            .provenance
            .confined_workspace()
            .map(std::path::Path::to_path_buf),
    });
    meta.follow_parent_context = Some(launch_parent_context.persisted());
    meta.follow_launch_window = persisted_launch_window.clone();
    let prepared = crate::execution::launch::prepare_follow_child_launch(
        state,
        &child_thread_id,
        &meta,
        child_execution,
        child_provenance,
        launch_parent_context,
        child_handler_context,
    )
    .await?;
    let mut initial_events = prepared.initial_audit_events()?;
    if let Some(Value::Object(map)) = facets {
        for (key, value) in map {
            if key.trim().is_empty() {
                continue;
            }
            let value = value
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| value.to_string());
            initial_events.push(ryeos_app::state_store::NewEventRecord {
                event_type: RuntimeEventType::ThreadFacetSet.as_str().to_string(),
                storage_class: RuntimeEventType::ThreadFacetSet
                    .storage_class()
                    .as_str()
                    .to_string(),
                payload: json!({ "key": key, "value": value }),
            });
        }
    }
    state.state_store.seal_root_action_intent(
        operation_id,
        &child_project_authority,
        prepared.launch_metadata(),
        &initial_events,
    )?;
    // The reservation is sealed and no child row exists: a restart here leaves
    // exactly the unborn child that startup reconcile must birth or refuse.
    #[cfg(feature = "crash-qualification-test-support")]
    reach_detached_birth_crash_cut().await;
    // The child's birth, its link (with the cancel-on-parent-end flag a
    // grant-bearing parent sets) and the parent's lineage event are admitted
    // in one store critical section, under the operation's first caller,
    // after one check that it can still admit a child. One that cannot gets
    // nothing written, and the same hold stores the refusal on the
    // reservation, so neither a replay nor startup reconcile births it.
    let admitted = match state.threads.admit_dispatch_child(
        &child_thread_id,
        ryeos_app::thread_lifecycle::ManagedChildBirth {
            request: prepared.resolved_request(),
            project_authority: child_project_authority.clone(),
            initial_events,
            launch_metadata: Some(prepared.launch_metadata()),
        },
        workload.is_some(),
    ) {
        Ok(admitted) => admitted,
        Err(error) => {
            // A failure after the birth committed leaves a created,
            // unattached child; settle it only while it is still exactly that.
            if state.threads.get_thread(&child_thread_id)?.is_some() {
                let cleanup = crate::dispatch::finalize_child_link_failure_if_current(
                    state,
                    &child_thread_id,
                    "child_link_failed",
                    &format!("{error:#}"),
                );
                match cleanup {
                    Ok(outcome) if outcome.is_settled() => {
                        crate::execution::launch::kick_launch_window_for_terminal(
                            state,
                            &child_thread_id,
                        );
                        crate::execution::launch::kick_follow_resume_if_ready(
                            state,
                            &child_thread_id,
                        );
                    }
                    Ok(outcome) => tracing::warn!(
                        child_thread_id,
                        ?outcome,
                        "preserved concurrently advanced detached child after lineage failure"
                    ),
                    Err(cleanup_error) => {
                        return Err(anyhow::anyhow!(
                            "detach: admit child under parent {parent_thread_id}: \
                             {error:#}; conditional child cleanup also failed: {cleanup_error}"
                        ));
                    }
                }
            }
            return Err(error).context(format!(
                "detach: admit child with lineage under parent {parent_thread_id}"
            ));
        }
    };
    let Some(admitted) = admitted else {
        // The admission recorded the refusal on the reservation.
        return Err(detached_birth_refused(
            PARENT_CANNOT_ADMIT_CHILD,
            &child_thread_id,
        ));
    };
    let prepared = prepared.with_persisted_birth_audit();
    let inherited_stop = admitted.inherited_stop;
    if inherited_stop.is_some() {
        crate::execution::process_attachment::finalize_requested_stop_if_present(
            state,
            &child_thread_id,
        )?;
        anyhow::bail!(
            "detach: parent {parent_thread_id} was stop-requested during child admission"
        );
    }
    // ── Launch admission (bounded fanout) ───────────────────────────────────
    // A windowed spawn minted its row / identity / facets above
    // unconditionally — the launch table and cohort are complete the moment
    // the parent's dispatch returns — but the LAUNCH itself is admitted
    // through the window: at most `width` member chains launched-and-live at
    // once (plus the daemon-global live-fanout ceiling). A member that is
    // not admitted stays `created`; a live member's hard terminal admits it
    // (`kick_launch_window_for_terminal`), with the startup sweep as the
    // crash backstop. The window key is namespaced under the parent thread
    // id so a caller can only pace its own children.
    let mut queued = false;
    let mut co_admitted: Vec<String> = Vec::new();
    if let Some(w) = persisted_launch_window.as_ref() {
        let admitted = match state.state_store.launch_window_enqueue(
            &child_thread_id,
            &w.key,
            w.width,
            crate::execution::launch::global_live_fanout_limit(),
            lillux::time::timestamp_millis(),
        ) {
            Ok(admitted) => admitted,
            Err(error) => {
                settle_detached_pre_handoff_failure(
                    state,
                    &child_thread_id,
                    "launch_window_enqueue_failed",
                    &format!("{error:#}"),
                )?;
                return Err(error).context("detach: enqueue child in launch window");
            }
        };
        queued = !admitted.iter().any(|c| c == &child_thread_id);
        co_admitted = admitted
            .into_iter()
            .filter(|c| c != &child_thread_id)
            .collect();
    }

    // ── Launch detached ─────────────────────────────────────────────────────
    // A non-queued launch is acknowledged only once the runtime spawn task owns
    // the prepared authority and secrets. The outer task remains detached for
    // the runtime's lifetime, but preparation and pre-handoff failures are
    if !queued {
        let launch_state = state.clone();
        let launch_child_id = child_thread_id.clone();
        let (launch_handoff, launch_ready) = crate::execution::launch::LaunchHandoff::channel();
        // Spawned through the state-task tracker so shutdown joins it. A spawn
        // refused after close drops the future and with it the handoff, so
        // `launch_ready` below errors and settles the child as a handoff
        // failure, exactly as a launch task that ended early does.
        let _ = state.state_tasks.spawn(async move {
            if let Err(e) = crate::execution::launch::launch_prepared_follow_child(
                launch_state,
                &launch_child_id,
                prepared,
                &launch_handoff,
            )
            .await
            {
                tracing::error!(
                    child_thread_id = %launch_child_id,
                    error = %e,
                    "detached child launch failed",
                );
            }
        });
        let handed_off = match launch_ready.await {
            Ok(Ok(thread_id)) => thread_id,
            Ok(Err(failure)) => {
                settle_detached_pre_handoff_failure(
                    state,
                    &child_thread_id,
                    &failure.code,
                    &failure.message,
                )?;
                anyhow::bail!(
                    "detach: child launch rejected before handoff ({}): {}",
                    failure.code,
                    failure.message
                );
            }
            Err(error) => {
                settle_detached_pre_handoff_failure(
                    state,
                    &child_thread_id,
                    "launch_handoff_closed",
                    &error.to_string(),
                )?;
                return Err(error).context("detach: child launch task closed before spawn handoff");
            }
        };
        if handed_off != child_thread_id {
            settle_detached_pre_handoff_failure(
                state,
                &child_thread_id,
                "launch_handoff_identity_mismatch",
                &format!("handed off {handed_off}"),
            )?;
            anyhow::bail!(
                "detach: child launch handed off unexpected thread {handed_off} (expected {child_thread_id})"
            );
        }
    }
    // Other globally eligible members admitted alongside this enqueue (slots
    // opened without a kick landing) launch on the reconcile-parity path.
    for other in &co_admitted {
        crate::execution::launch::launch_admitted_window_member(state, other);
    }
    tracing::info!(
        parent_thread_id = %parent_thread_id,
        child_thread_id = %child_thread_id,
        child_item_ref = %child_item_ref,
        server_principal = %thread_auth.acting_principal,
        queued,
        "detached child spawned; parent continues",
    );

    // Return the detached child/result body to the generic runtime-dispatch
    // owner. That boundary adds and validates daemon-owned dispatch evidence
    // before the strict `CallbackDispatchResponse` crosses UDS.
    // `thread` is the running-child snapshot the walker reads `thread_id` from to
    // emit `child_thread_spawned` + record the dispatch edge; `result` is the bare
    // value a `foreach → launch` body sees (`${result.child_thread_id}`) — there
    // is no leaf terminal result, the parent does not consume the child.
    Ok(detached_callback_response(
        &child_thread_id,
        if queued { "created" } else { "running" },
        queued,
    ))
}

/// The parent context a detached child is launched with: it seals and
/// persists the calling thread's workload ceiling through the one shared
/// builder, so a detached child can never run under a wider ceiling than the
/// thread that spawned it.
///
/// A grant-bearing parent's child is also bound by the ceiling the grant seals
/// for the item; the grant can only narrow what the parent already carries.
pub(crate) fn detached_child_parent_context(
    cap: &ryeos_app::callback_token::CallbackCapability,
    grant_ceiling: Option<ryeos_state::objects::ThreadWorkloadCeiling>,
) -> crate::dispatch::ParentExecutionContext {
    match grant_ceiling {
        Some(ceiling) => {
            crate::dispatch::ParentExecutionContext::for_detached_child_of(cap, ceiling)
        }
        None => crate::dispatch::ParentExecutionContext::for_child_of(cap),
    }
}

fn detached_callback_response(child_thread_id: &str, status: &str, queued: bool) -> Value {
    json!({
        "thread": {
            "thread_id": child_thread_id,
            "status": status,
            "detached": true,
        },
        "result": {
            "detached": true,
            "child_thread_id": child_thread_id,
            "queued": queued,
        },
    })
}

fn settle_detached_pre_handoff_failure(
    state: &AppState,
    child_thread_id: &str,
    code: &str,
    reason: &str,
) -> Result<()> {
    let outcome = crate::dispatch::finalize_child_link_failure_if_current(
        state,
        child_thread_id,
        code,
        reason,
    )?;
    if outcome.is_settled() {
        crate::execution::launch::kick_launch_window_for_terminal(state, child_thread_id);
        crate::execution::launch::kick_follow_resume_if_ready(state, child_thread_id);
    }
    Ok(())
}

/// Park the spawning task forever at the sealed-but-unborn boundary when the
/// qualification environment selects it, after announcing it on stderr. The
/// harness SIGKILLs the daemon there, so no unwinding or settlement can run
/// after the reservation's durable effects.
#[cfg(feature = "crash-qualification-test-support")]
async fn reach_detached_birth_crash_cut() {
    const BOUNDARY: &str = "sealed_unborn";
    let selected = std::env::var_os(ryeos_app::env_contract::DETACHED_BIRTH_TEST_CUT_ENV);
    if selected.as_deref() != Some(std::ffi::OsStr::new(BOUNDARY)) {
        return;
    }
    eprintln!(
        "{}detached_birth:{BOUNDARY}",
        ryeos_app::env_contract::TEST_CRASH_CUT_REACHED_PREFIX
    );
    std::future::pending::<()>().await;
}

use ryeos_app::thread_lifecycle::PARENT_CANNOT_ADMIT_CHILD;

/// The answer a detached operation gives when its reservation stored why its
/// child cannot be born: the declared refusal for the stored code, so the
/// caller gets that code, its class and its fixed text. The child's id goes to
/// the node log.
fn detached_birth_refused(code: &str, child_thread_id: &str) -> anyhow::Error {
    use ryeos_engine::caller_refusal::{
        PARENT_CANNOT_ADMIT_CHILD as PARENT_REFUSAL, RESUME_PROJECT_NOT_ADMITTED as ROOT_REFUSAL,
    };
    tracing::warn!(
        child_thread_id,
        code,
        "detached child was not born; its reservation holds the refusal"
    );
    if code == PARENT_REFUSAL.code {
        PARENT_REFUSAL.into_error()
    } else if code == ROOT_REFUSAL.code {
        ROOT_REFUSAL.into_error()
    } else {
        // A code this node does not declare (a newer node's, or a damaged
        // row) is not answered as either refusal: the caller gets an
        // undeclared failure and the node log has the stored code.
        anyhow::anyhow!("detached birth refusal with an undeclared stored code")
    }
}

#[cfg(test)]
mod birth_refusal_tests {
    use super::detached_birth_refused;

    #[test]
    fn a_stored_birth_refusal_is_what_the_parents_operation_answers_with() {
        use ryeos_engine::caller_refusal::CallerRefusal;
        for (stored, declared) in [
            (
                "resume_project_not_admitted",
                ryeos_engine::caller_refusal::RESUME_PROJECT_NOT_ADMITTED,
            ),
            (
                "parent_cannot_admit_child",
                ryeos_engine::caller_refusal::PARENT_CANNOT_ADMIT_CHILD,
            ),
        ] {
            let error = detached_birth_refused(stored, "T-unborn");
            let refusal = CallerRefusal::in_chain(&error).expect("a declared refusal");
            assert_eq!(refusal, &declared);
            assert_eq!(refusal.code, stored);
            assert!(!error.to_string().contains("T-unborn"));
        }
        let other = detached_birth_refused("a_code_from_a_newer_node", "T-unborn");
        assert!(CallerRefusal::in_chain(&other).is_none());
        assert!(!other.to_string().contains("T-unborn"));
    }
}
