//! Node-owned execution resource observation and deterministic selection.
//!
//! This is deliberately meaning-blind. Node policy supplies resource classes,
//! scalar facts, an observation-contract identity and exact character-device
//! declarations. Selection performs only equality and integer-minimum matching.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context as _, bail};

use ryeos_engine::contracts::{
    ExecutionResourceAccess, ExecutionResourceEnforcement, ExecutionResourceFactValue,
    ExecutionResourceRequirement, ExecutionResourceSelection, ExecutionTargetRequirement,
};
use ryeos_node_runtime::node_policy::sections::execution::{
    NodeExecutionResourceDescriptor, NodeExecutionResourcePolicy,
};

#[derive(Debug, Clone)]
pub struct PreparedResourceFinancialOperations {
    bindings: Vec<ryeos_accounting::ResourceOperationBinding>,
    occupancy_start: Option<lillux::time::OccupancyCoordinate>,
    occupancy_limit: Option<lillux::time::OccupancyLimit>,
    cleanup_allowance_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct ObservedResource {
    descriptor: NodeExecutionResourceDescriptor,
    devices: Option<Arc<lillux::CharacterDeviceSet>>,
    device_binding_digest: String,
}

/// Immutable resource generation captured from one validated node-policy
/// generation. Live allocation is an index over durable process owners and is
/// intentionally not represented here.
#[derive(Debug, Clone, Default)]
pub struct ExecutionResourcePool {
    resources: Vec<ObservedResource>,
    max_concurrent_exclusive_allocations: Option<u32>,
    cleanup_allowance_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SelectedExecutionResources {
    selections: Vec<ExecutionResourceSelection>,
    devices: Option<Arc<lillux::CharacterDeviceSet>>,
    accounting: Vec<Option<ryeos_accounting::ResourceAccountingAuthority>>,
    max_concurrent_exclusive_allocations: Option<u32>,
    cleanup_allowance_ms: Option<u64>,
}

/// Exact pre-contact owner of one resource-bearing launch.  The process scope
/// is moved into Lillux's held spawn, while the immutable recovery record stays
/// available for failure cleanup until attachment atomically consumes the
/// durable reservation.
pub struct PreparedProcessResourceScope {
    reservation: crate::runtime_db::ProcessResourceReservationRecord,
    scope: Option<lillux::ProcessScope>,
}

pub struct PreparedThreadProcessScope {
    reservation: crate::runtime_db::ThreadProcessScopeReservationRecord,
    scope: Option<lillux::ProcessScope>,
}

impl PreparedThreadProcessScope {
    pub fn take_scope(&mut self) -> anyhow::Result<lillux::ProcessScope> {
        self.scope
            .take()
            .context("prepared thread scope was already consumed")
    }

    pub fn reservation(&self) -> &crate::runtime_db::ThreadProcessScopeReservationRecord {
        &self.reservation
    }
}

/// Pre-contact root scope for an admitted execution with no device resource.
/// Its exact launch owner must already be claimed; this is not retry input.
pub fn prepare_thread_scope_only(
    state: &crate::state::AppState,
    thread_id: &str,
    launch_owner: &str,
) -> anyhow::Result<PreparedThreadProcessScope> {
    let allocation_name = format!(
        "thread-{}",
        &lillux::sha256_hex(
            lillux::canonical_json(&serde_json::json!({
                "thread_id": thread_id,
                "launch_owner": launch_owner,
                "daemon_generation_id": crate::runtime_db::daemon_generation_id(),
            }))?
            .as_bytes(),
        )[..32]
    );
    let timeout = state.isolation.process_scope_control_timeout()?;
    let allocation = state.isolation.plan_process_scope(&allocation_name)?;
    let mut reservation = crate::runtime_db::ThreadProcessScopeReservationRecord {
        thread_id: thread_id.to_owned(),
        launch_owner: launch_owner.to_owned(),
        daemon_generation_id: crate::runtime_db::daemon_generation_id().to_owned(),
        scope_allocation: allocation.clone(),
        scope_recovery: None,
    };
    state
        .state_store
        .reserve_thread_process_scope(&reservation)?;
    let scope = match allocate_scope(state, &allocation, CapacityWaitSite::Blocking) {
        Ok(scope) => scope,
        Err(error) => {
            return Err(match allocation.discard_unlaunched() {
                Ok(()) => match state
                    .state_store
                    .clear_thread_process_scope_reservation(&reservation)
                {
                    Ok(()) => error,
                    Err(clear) => error.context(format!(
                        "discarded unlaunched scope but journal cleanup failed: {clear:#}"
                    )),
                },
                Err(cleanup) => error.context(format!(
                    "unlaunched thread scope cleanup remains unproved: {cleanup}"
                )),
            });
        }
    };
    let recovery = scope.recovery().clone();
    if let Err(error) =
        state
            .state_store
            .bind_thread_process_scope(thread_id, launch_owner, &recovery)
    {
        return Err(match scope.retire_unlaunched(timeout) {
            Ok(()) => match state
                .state_store
                .clear_thread_process_scope_reservation(&reservation)
            {
                Ok(()) => error,
                Err(clear) => error.context(format!(
                    "retired unlaunched scope but journal cleanup failed: {clear:#}"
                )),
            },
            Err(cleanup) => error.context(format!(
                "bound thread scope cleanup remains unproved: {cleanup}"
            )),
        });
    }
    reservation.scope_recovery = Some(recovery);
    let scope = match state.isolation.job_scope_limits() {
        Some(limits) => match limit_job_scope(state, scope, limits) {
            Ok(scope) => scope,
            Err(refusal) => {
                // The bound scope never ran anything: terminate and clear it
                // through its journal before refusing the launch.
                return Err(match cleanup_thread_scope_only(state, &reservation) {
                    Ok(()) => anyhow::Error::new(refusal),
                    Err(cleanup) => anyhow::Error::new(refusal).context(format!(
                        "unlaunched limited scope cleanup remains unproved: {cleanup:#}"
                    )),
                });
            }
        },
        None => scope,
    };
    Ok(PreparedThreadProcessScope {
        reservation,
        scope: Some(scope),
    })
}

/// The structured code a launch is refused with when its job scope's own
/// memory ceiling could not be installed and read back.
pub const JOB_MEMORY_LIMIT_UNAVAILABLE: &str = "job_memory_limit_unavailable";

/// A job scope whose ceiling could not be installed: the job never runs
/// without the ceiling the node reports for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobMemoryLimitUnavailable {
    pub limit_bytes: u64,
    pub reason: String,
}

impl std::fmt::Display for JobMemoryLimitUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{JOB_MEMORY_LIMIT_UNAVAILABLE}: the job's memory ceiling ({} bytes) could not be \
             installed on its scope: {}",
            self.limit_bytes, self.reason
        )
    }
}

impl std::error::Error for JobMemoryLimitUnavailable {}

/// The structured code a launch is refused with when its declared memory
/// bound exceeds the node's per-job ceiling.
pub const JOB_MEMORY_BOUND_ABOVE_CEILING: &str = "job_memory_bound_above_ceiling";

/// A declared memory bound the node's per-job ceiling cannot honour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobMemoryBoundAboveCeiling {
    pub declared_bytes: u64,
    pub ceiling_bytes: u64,
}

impl std::fmt::Display for JobMemoryBoundAboveCeiling {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{JOB_MEMORY_BOUND_ABOVE_CEILING}: the declared memory bound ({} bytes) exceeds this \
             node's per-job ceiling ({} bytes)",
            self.declared_bytes, self.ceiling_bytes
        )
    }
}

impl std::error::Error for JobMemoryBoundAboveCeiling {}

/// Admit a declared memory bound only within the node's per-job ceiling.
pub fn admit_declared_memory_bound(
    declared_bytes: u64,
    ceiling_bytes: u64,
) -> Result<(), JobMemoryBoundAboveCeiling> {
    if declared_bytes > ceiling_bytes {
        return Err(JobMemoryBoundAboveCeiling {
            declared_bytes,
            ceiling_bytes,
        });
    }
    Ok(())
}

/// The structured code a thread fails with when the kernel killed its job
/// scope for exceeding the scope's own memory ceiling.
pub const JOB_MEMORY_LIMIT_EXCEEDED: &str = "job_memory_limit_exceeded";

/// The metadata field recording that an ended job's memory events could not
/// be read; the exit-derived outcome then stands unchanged.
pub const MEMORY_EVENTS_UNAVAILABLE: &str = "memory_events_unavailable";

/// The reason recorded under [`MEMORY_EVENTS_UNAVAILABLE`] when the kernel
/// killed in a job's scope for memory but the scope recorded no limit of its
/// own. The runner at job end and the reconciler of a dead thread both record
/// this one text.
pub const UNBOUNDED_KILL_REASON: &str =
    "the scope was killed for memory but recorded no limit of its own";

/// Completion metadata key: the kernel killed in the job's scope for a limit
/// that was not the job's own (an enclosing cgroup's, or a global OOM).
pub const MEMORY_KILLED_BY_ENCLOSING_OOM: &str = "memory_killed_by_enclosing_oom";

fn insert_metadata(
    completion: &mut ryeos_engine::contracts::ExecutionCompletion,
    key: &str,
    value: serde_json::Value,
) {
    let metadata = completion
        .metadata
        .get_or_insert_with(|| serde_json::json!({}));
    if let Some(object) = metadata.as_object_mut() {
        object.insert(key.to_owned(), value);
    }
}

/// Judge an ended job from its scope's kernel memory record, never from its
/// exit status. A kill at the scope's own limit replaces the outcome with
/// `job_memory_limit_exceeded` naming that limit. A failed read keeps the
/// exit outcome and records why in the completion's metadata.
pub fn apply_job_memory_outcome(
    completion: &mut ryeos_engine::contracts::ExecutionCompletion,
    outcome: Result<lillux::ScopeMemoryOutcome, String>,
) {
    match outcome {
        Ok(outcome) => {
            let limit_bytes = match outcome.verdict() {
                lillux::ScopeMemoryVerdict::NotKilled => return,
                lillux::ScopeMemoryVerdict::KilledAtOwnLimit { limit_bytes } => limit_bytes,
                lillux::ScopeMemoryVerdict::KilledByEnclosingOom => {
                    insert_metadata(
                        completion,
                        MEMORY_KILLED_BY_ENCLOSING_OOM,
                        serde_json::json!({
                            "oom_kill": outcome.events.oom_kill,
                            "oom_group_kill": outcome.events.oom_group_kill,
                        }),
                    );
                    return;
                }
                lillux::ScopeMemoryVerdict::KilledWithoutOwnLimit => {
                    insert_metadata(
                        completion,
                        MEMORY_EVENTS_UNAVAILABLE,
                        serde_json::Value::String(UNBOUNDED_KILL_REASON.to_owned()),
                    );
                    return;
                }
            };
            completion.status = ryeos_engine::contracts::ThreadTerminalStatus::Failed;
            completion.outcome_code = Some(JOB_MEMORY_LIMIT_EXCEEDED.to_owned());
            completion.result = None;
            completion.error = Some(serde_json::json!({
                "code": JOB_MEMORY_LIMIT_EXCEEDED,
                "limit_bytes": limit_bytes,
                "message": format!(
                    "the job exceeded its memory ceiling of {limit_bytes} bytes and the kernel \
                     killed its whole scope"
                ),
                "oom_kill": outcome.events.oom_kill,
                "oom_group_kill": outcome.events.oom_group_kill,
            }));
        }
        Err(reason) => insert_metadata(
            completion,
            MEMORY_EVENTS_UNAVAILABLE,
            serde_json::Value::String(reason),
        ),
    }
}

/// Where the node applies a per-job ceiling, a job whose scope could not be
/// planned, allocated, limited or bound is refused as
/// `job_memory_limit_unavailable`; it never runs in the controller's leaf.
/// Reaching the delegation's descendant or task budget at allocation is
/// this refusal too.
pub fn require_job_scope(state: &crate::state::AppState, error: anyhow::Error) -> anyhow::Error {
    let Some(limits) = state.isolation.job_scope_limits() else {
        return error;
    };
    if error.downcast_ref::<JobMemoryLimitUnavailable>().is_some() {
        return error;
    }
    anyhow::Error::new(JobMemoryLimitUnavailable {
        limit_bytes: limits.maximum_memory_bytes,
        reason: format!("{error:#}"),
    })
}

/// The node's one queue of launches waiting for capacity. It hears every leaf
/// Lillux removes, wherever in the node that happens.
pub fn capacity_gate() -> &'static std::sync::Arc<lillux::CapacityGate> {
    static GATE: std::sync::OnceLock<std::sync::Arc<lillux::CapacityGate>> =
        std::sync::OnceLock::new();
    GATE.get_or_init(lillux::CapacityGate::new)
}

/// The node is stopping: every launch waiting for capacity is refused at once.
pub fn stop_capacity_waits() {
    capacity_gate().stop();
}

/// Where a launch obtains its scope, as far as waiting for capacity goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityWaitSite {
    /// The caller runs on a blocking thread, never on an async worker, so it
    /// may hold that thread while the policy has it wait for a free leaf.
    Blocking,
    /// A caller not shown to run off the async runtime: the policy is read as
    /// no wait, and a full delegation refuses the launch at once.
    Immediate,
}

/// The refusal a launch ends with when it waited for capacity and was not
/// admitted; its code is `launch_capacity_wait_ended`,
/// `launch_capacity_wait_interrupted` or `launch_capacity_queue_full`.
#[derive(Debug)]
pub struct LaunchCapacityRefused(pub lillux::CapacityRefusal);

impl std::fmt::Display for LaunchCapacityRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0.message())
    }
}

impl std::error::Error for LaunchCapacityRefused {}

/// Allocate a planned scope, waiting for a free leaf as the node's
/// `process_scopes` policy says when the caller is on a blocking thread.
pub fn allocate_scope(
    state: &crate::state::AppState,
    allocation: &lillux::ProcessScopeAllocation,
    site: CapacityWaitSite,
) -> anyhow::Result<lillux::ProcessScope> {
    use lillux::{CapacityAttempt as Attempt, CapacityGateError as GateError};
    use ryeos_engine::isolation::ScopeAllocationRefusal;
    let policy = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::process_scopes::ProcessScopesPolicy>(
    )?;
    let wait = match site {
        CapacityWaitSite::Blocking => {
            lillux::CapacityWait::from_policy_seconds(policy.capacity_wait_seconds)
        }
        CapacityWaitSite::Immediate => lillux::CapacityWait::NotHere,
    };
    let timeout = state.isolation.process_scope_control_timeout()?;
    capacity_gate()
        .acquire(
            wait,
            policy.capacity_waiters_max,
            || match state.isolation.allocate_process_scope_classified(allocation) {
                Ok(scope) => Attempt::Got(scope),
                Err(ScopeAllocationRefusal::NoCapacity(_)) => Attempt::Full,
                Err(ScopeAllocationRefusal::Other(error)) => Attempt::Failed(error),
            },
            |scope| {
                // A retry allocated a scope for a launch whose wait had ended:
                // retire it so it does not hold the capacity being waited on.
                if let Err(error) = scope.retire_unlaunched(timeout) {
                    tracing::warn!(%error, "unclaimed scope was not retired; reconciliation retires it");
                }
            },
        )
        .map_err(|error| match error {
            GateError::Refused(refusal) => anyhow::Error::new(LaunchCapacityRefused(refusal)),
            GateError::Failed(error) => anyhow::Error::from(error),
        })
}

/// What the node's `process_scopes` policy has a job's scope written with:
/// whether the kernel kills the whole scope or only the allocating task at the
/// ceiling, and the swap it may use.
pub fn job_memory_policy(
    state: &crate::state::AppState,
) -> anyhow::Result<lillux::ProcessScopeMemoryPolicy> {
    let policy = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::process_scopes::ProcessScopesPolicy>(
    )?;
    Ok(lillux::ProcessScopeMemoryPolicy {
        oom_group_kill: policy.oom_group_kill,
        swap_bytes: policy.swap_bytes,
    })
}

/// Install the node's per-job limits on an unused scope (memory.max, the
/// policy's swap, pids.max and the policy's out-of-memory kill scope, each
/// read back) before anything runs in it.
pub fn limit_job_scope(
    state: &crate::state::AppState,
    scope: lillux::ProcessScope,
    limits: lillux::ProcessScopeResourceLimits,
) -> Result<lillux::ProcessScope, JobMemoryLimitUnavailable> {
    let memory_policy = job_memory_policy(state).map_err(|error| JobMemoryLimitUnavailable {
        limit_bytes: limits.maximum_memory_bytes,
        reason: format!("{error:#}"),
    })?;
    scope
        .into_resource_limited(limits, memory_policy)
        .map(lillux::ResourceLimitedProcessScope::into_process_scope)
        .map_err(|(_, reason)| JobMemoryLimitUnavailable {
            limit_bytes: limits.maximum_memory_bytes,
            reason,
        })
}

/// Remove a scope's cgroup leaf once its processes were terminated and
/// waited gone. A failure leaves it stranded and reported; restart
/// reconciliation retires it later.
fn retire_terminated_scope(recovery: &lillux::ProcessScopeRecovery) {
    if let Err(error) = recovery.retire_after_settlement() {
        tracing::warn!(
            %error,
            "terminated scope was not removed; it stays stranded until reconciliation"
        );
    }
}

pub fn cleanup_thread_scope_only(
    state: &crate::state::AppState,
    reservation: &crate::runtime_db::ThreadProcessScopeReservationRecord,
) -> anyhow::Result<()> {
    if let Some(recovery) = reservation.scope_recovery.as_ref() {
        recovery
            .terminate_and_wait(state.isolation.process_scope_control_timeout()?)
            .map_err(anyhow::Error::msg)?;
        retire_terminated_scope(recovery);
    } else {
        reservation
            .scope_allocation
            .discard_unlaunched()
            .map_err(anyhow::Error::msg)?;
    }
    state
        .state_store
        .clear_thread_process_scope_reservation(reservation)
}

impl PreparedProcessResourceScope {
    pub fn take_scope(&mut self) -> anyhow::Result<lillux::ProcessScope> {
        self.scope
            .take()
            .context("prepared process resource scope was already consumed")
    }

    pub fn reservation(&self) -> &crate::runtime_db::ProcessResourceReservationRecord {
        &self.reservation
    }
}

impl ExecutionResourcePool {
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub fn observe(policy: Option<&NodeExecutionResourcePolicy>) -> anyhow::Result<Self> {
        let Some(policy) = policy else {
            return Ok(Self::deny_all());
        };
        policy.validate()?;
        let mut resources = Vec::with_capacity(policy.resources.len());
        let occupancy_clock = if policy
            .resources
            .iter()
            .any(|resource| resource.accounting.is_some())
        {
            let contract = lillux::time::OccupancyClockContract::current()
                .map_err(anyhow::Error::msg)
                .context("resolve Lillux occupancy-clock contract")?;
            contract
                .validate()
                .map_err(anyhow::Error::msg)
                .context("validate Lillux occupancy-clock contract")?;
            Some(contract)
        } else {
            None
        };
        for descriptor in &policy.resources {
            let accounting = descriptor.accounting.as_ref().with_context(|| {
                format!(
                    "node resource `{}` lacks explicit resource-accounting authority",
                    descriptor.stable_id
                )
            })?;
            if accounting.meter.clock_contract_digest.as_str()
                != occupancy_clock
                    .as_ref()
                    .expect("accounted resources resolved a Lillux clock contract")
                    .contract_digest
            {
                bail!(
                    "node resource `{}` accounting meter is not supported by the active Lillux clock contract",
                    descriptor.stable_id
                );
            }
            let devices = if descriptor.character_devices.is_empty() {
                None
            } else {
                Some(Arc::new(
                    lillux::CharacterDeviceSet::observe(&descriptor.character_devices)
                        .map_err(anyhow::Error::msg)
                        .with_context(|| {
                            format!(
                                "observe character devices for node resource `{}`",
                                descriptor.stable_id
                            )
                        })?,
                ))
            };
            if !descriptor.facts.is_empty() {
                bail!(
                    "node resource `{}` declares semantic facts without a qualified admitted host observer",
                    descriptor.stable_id
                );
            }
            if devices.is_none() {
                bail!(
                    "node resource `{}` has no Lillux-observed concrete assignment",
                    descriptor.stable_id
                );
            }
            let device_binding_digest = match &devices {
                Some(devices) => devices.binding_digest().to_owned(),
                None => unreachable!("resource observation requires a concrete assignment"),
            };
            let observed_contract_digest = lillux::resource_observation_contract_digest(
                &descriptor.stable_id,
                &descriptor.class,
                &descriptor.facts,
                devices
                    .as_ref()
                    .map_or(&[][..], |devices| devices.identities()),
            )
            .map_err(anyhow::Error::msg)?;
            if observed_contract_digest != descriptor.observation_contract_digest {
                bail!(
                    "node resource `{}` observation contract does not match its retained host binding",
                    descriptor.stable_id
                );
            }
            resources.push(ObservedResource {
                descriptor: descriptor.clone(),
                devices,
                device_binding_digest,
            });
        }
        Ok(Self {
            resources,
            max_concurrent_exclusive_allocations: Some(
                policy.admission.max_concurrent_exclusive_allocations,
            ),
            cleanup_allowance_ms: Some(policy.cleanup_allowance_ms),
        })
    }

    pub fn select(
        &self,
        target: Option<&ExecutionTargetRequirement>,
    ) -> anyhow::Result<SelectedExecutionResources> {
        let Some(target) = target else {
            return Ok(SelectedExecutionResources::empty());
        };
        target.validate_current_platform()?;
        // A platform-only target selects no resource authority. Retaining the
        // pool's allocation/cleanup ceilings here would falsely make its held
        // process resource-bearing. Validate OS/architecture before returning.
        if target.resources.is_empty() {
            return Ok(SelectedExecutionResources::empty());
        }
        let mut selected_ids = BTreeSet::new();
        let mut selections = Vec::new();
        let mut device_sets = Vec::new();
        let mut accounting = Vec::new();
        for requirement in &target.resources {
            let mut matches = self
                .resources
                .iter()
                .filter(|resource| {
                    !selected_ids.contains(resource.descriptor.stable_id.as_str())
                        && resource_matches(&resource.descriptor, requirement)
                })
                .take(usize::from(requirement.count).saturating_add(1))
                .collect::<Vec<_>>();
            if matches.len() != usize::from(requirement.count) {
                bail!(
                    "execution resource `{}` requires exactly {} matching resources; observed {}",
                    requirement.class,
                    requirement.count,
                    matches.len()
                );
            }
            matches
                .sort_by(|left, right| left.descriptor.stable_id.cmp(&right.descriptor.stable_id));
            for resource in matches {
                selected_ids.insert(resource.descriptor.stable_id.as_str());
                let (enforcement, identities) = match requirement.access {
                    ExecutionResourceAccess::DeploymentVisible => {
                        (ExecutionResourceEnforcement::DeploymentVisible, Vec::new())
                    }
                    ExecutionResourceAccess::ExecutionRestricted => {
                        let device_set = resource.devices.as_ref().with_context(|| {
                            format!(
                                "resource `{}` has no descriptor grant for execution-restricted access",
                                resource.descriptor.stable_id
                            )
                        })?;
                        device_sets.push(Arc::clone(device_set));
                        (
                            ExecutionResourceEnforcement::CharacterDeviceGrant,
                            device_set.identities().to_vec(),
                        )
                    }
                };
                let selection = ExecutionResourceSelection {
                    stable_id: resource.descriptor.stable_id.clone(),
                    class: resource.descriptor.class.clone(),
                    matched_facts: matched_facts(&resource.descriptor, requirement),
                    observation_contract_digest: resource
                        .descriptor
                        .observation_contract_digest
                        .clone(),
                    device_binding_digest: resource.device_binding_digest.clone(),
                    access: requirement.access,
                    enforcement,
                    character_devices: identities,
                };
                selection.validate()?;
                selections.push(selection);
                accounting.push(resource.descriptor.accounting.clone());
            }
        }
        let devices = if device_sets.is_empty() {
            None
        } else {
            let borrowed = device_sets.iter().map(Arc::as_ref).collect::<Vec<_>>();
            Some(Arc::new(
                lillux::CharacterDeviceSet::combine(&borrowed)
                    .map_err(anyhow::Error::msg)
                    .context("combine selected character-device authorities")?,
            ))
        };
        Ok(SelectedExecutionResources {
            selections,
            devices,
            accounting,
            max_concurrent_exclusive_allocations: self.max_concurrent_exclusive_allocations,
            cleanup_allowance_ms: self.cleanup_allowance_ms,
        })
    }
}

impl SelectedExecutionResources {
    pub fn empty() -> Self {
        Self {
            selections: Vec::new(),
            devices: None,
            accounting: Vec::new(),
            max_concurrent_exclusive_allocations: None,
            cleanup_allowance_ms: None,
        }
    }

    pub fn selections(&self) -> &[ExecutionResourceSelection] {
        &self.selections
    }

    pub fn devices(&self) -> Option<&Arc<lillux::CharacterDeviceSet>> {
        self.devices.as_ref()
    }

    pub fn accounting_authorities(
        &self,
    ) -> &[Option<ryeos_accounting::ResourceAccountingAuthority>] {
        &self.accounting
    }

    pub fn max_concurrent_exclusive_allocations(&self) -> Option<u32> {
        self.max_concurrent_exclusive_allocations
    }

    pub fn cleanup_allowance_ms(&self) -> Option<u64> {
        self.cleanup_allowance_ms
    }
}

/// The leaf name of the process scope reserved for one resource-bearing
/// launch: `resource-` and the first 32 hex characters of the digest of its
/// owner and the daemon generation. Allocation and any later search for the
/// leaf derive it here, so the two cannot drift.
pub fn process_resource_allocation_name(
    owner_kind: &str,
    owner_coordinate: &str,
    daemon_generation_id: &str,
) -> anyhow::Result<String> {
    Ok(format!(
        "resource-{}",
        &lillux::sha256_hex(
            lillux::canonical_json(&serde_json::json!({
                "owner_kind": owner_kind,
                "owner_coordinate": owner_coordinate,
                "daemon_generation_id": daemon_generation_id,
            }))?
            .as_bytes(),
        )[..32]
    ))
}

/// Reserve exclusive device ownership and a durable Lillux process scope
/// before any kernel process can be created.  An empty selection needs neither
/// contract.  A retained reservation is recovery work, never relaunch input.
pub fn prepare_process_resource_scope(
    state: &crate::state::AppState,
    selected: &SelectedExecutionResources,
    owner_kind: &str,
    owner_coordinate: &str,
    site: CapacityWaitSite,
) -> anyhow::Result<Option<PreparedProcessResourceScope>> {
    if selected.selections.is_empty() {
        return Ok(None);
    }
    let allocation_limit = selected
        .max_concurrent_exclusive_allocations
        .context("resource-bearing launch lacks an allocation ceiling")?;
    let allocation_name = process_resource_allocation_name(
        owner_kind,
        owner_coordinate,
        crate::runtime_db::daemon_generation_id(),
    )?;
    let control_timeout = state.isolation.process_scope_control_timeout()?;
    let allocation = state.isolation.plan_process_scope(&allocation_name)?;
    let mut reservation = crate::runtime_db::ProcessResourceReservationRecord {
        owner_kind: owner_kind.to_owned(),
        owner_coordinate: owner_coordinate.to_owned(),
        daemon_generation_id: crate::runtime_db::daemon_generation_id().to_owned(),
        selections: selected.selections.clone(),
        allocation_limit,
        runtime_custody: None,
        launch_authority: crate::runtime_db::ProcessResourceLaunchAuthority::LocalProcessScope {
            allocation: allocation.clone(),
            recovery: None,
        },
    };
    state
        .state_store
        .reserve_process_resource_launch(&reservation)?;
    let scope = match allocate_scope(state, &allocation, site) {
        Ok(scope) => scope,
        Err(error) => {
            return Err(match allocation.discard_unlaunched() {
                Ok(()) => match state
                    .state_store
                    .clear_process_resource_reservation(&reservation)
                {
                    Ok(()) => error,
                    Err(clear) => error.context(format!(
                        "discarded unlaunched resource scope but retained reservation cleanup failed: {clear:#}"
                    )),
                },
                Err(cleanup) => error.context(format!(
                    "unlaunched process resource scope cleanup remains unproved: {cleanup}"
                )),
            });
        }
    };
    let recovery = scope.recovery().clone();
    if let Err(error) =
        state
            .state_store
            .bind_process_resource_scope(owner_kind, owner_coordinate, &recovery)
    {
        return Err(match scope.retire_unlaunched(control_timeout) {
            Ok(()) => match state
                .state_store
                .clear_process_resource_reservation(&reservation)
            {
                Ok(()) => error,
                Err(clear) => error.context(format!(
                    "retired unlaunched resource scope but reservation cleanup failed: {clear:#}"
                )),
            },
            Err(cleanup) => error.context(format!(
                "bound process resource scope cleanup remains unproved: {cleanup}"
            )),
        });
    }
    reservation.launch_authority.bind_local_scope(&recovery)?;
    let scope = match state.isolation.job_scope_limits() {
        Some(limits) => match limit_job_scope(state, scope, limits) {
            Ok(scope) => scope,
            Err(refusal) => {
                return Err(
                    match cleanup_process_resource_reservation(state, &reservation) {
                        Ok(()) => anyhow::Error::new(refusal),
                        Err(cleanup) => anyhow::Error::new(refusal).context(format!(
                            "unlaunched limited resource scope cleanup remains unproved: \
                             {cleanup:#}"
                        )),
                    },
                );
            }
        },
        None => scope,
    };
    Ok(Some(PreparedProcessResourceScope {
        reservation,
        scope: Some(scope),
    }))
}

/// Reserve resources against a scope whose creation is already durably
/// journaled by the enclosing dedicated-session owner.  This preserves one
/// generic contention index without duplicating the dedicated launch journal.
pub fn reserve_bound_process_resource_scope(
    state: &crate::state::AppState,
    selected: &SelectedExecutionResources,
    owner_kind: &str,
    owner_coordinate: &str,
    allocation: &lillux::ProcessScopeAllocation,
    recovery: &lillux::ProcessScopeRecovery,
) -> anyhow::Result<Option<crate::runtime_db::ProcessResourceReservationRecord>> {
    if selected.selections.is_empty() {
        return Ok(None);
    }
    if !recovery.matches_allocation(allocation) {
        bail!("dedicated process scope differs from its allocation intent");
    }
    let reservation = crate::runtime_db::ProcessResourceReservationRecord {
        owner_kind: owner_kind.to_owned(),
        owner_coordinate: owner_coordinate.to_owned(),
        daemon_generation_id: crate::runtime_db::daemon_generation_id().to_owned(),
        selections: selected.selections.clone(),
        allocation_limit: selected
            .max_concurrent_exclusive_allocations
            .context("resource-bearing launch lacks an allocation ceiling")?,
        runtime_custody: None,
        launch_authority: crate::runtime_db::ProcessResourceLaunchAuthority::LocalProcessScope {
            allocation: allocation.clone(),
            recovery: Some(recovery.clone()),
        },
    };
    state
        .state_store
        .reserve_process_resource_launch(&reservation)?;
    Ok(Some(reservation))
}

/// Prove a retained pre-contact scope empty/dead and release the exact
/// reservation. This is safe both before spawn and after a held-spawn failure;
/// it never infers cleanup from a PID or a caller assertion.
pub fn cleanup_process_resource_reservation(
    state: &crate::state::AppState,
    reservation: &crate::runtime_db::ProcessResourceReservationRecord,
) -> anyhow::Result<()> {
    match &reservation.launch_authority {
        crate::runtime_db::ProcessResourceLaunchAuthority::LocalProcessScope {
            allocation,
            recovery,
        } => match recovery {
            Some(recovery) => {
                recovery
                    .terminate_and_wait(state.isolation.process_scope_control_timeout()?)
                    .map_err(anyhow::Error::msg)?;
                retire_terminated_scope(recovery);
            }
            None => allocation
                .discard_unlaunched()
                .map_err(anyhow::Error::msg)?,
        },
        crate::runtime_db::ProcessResourceLaunchAuthority::TrustedProcessGroup {
            phase: crate::runtime_db::TrustedResourceLaunchPhase::Reserved,
            ..
        } => {}
        crate::runtime_db::ProcessResourceLaunchAuthority::TrustedProcessGroup {
            phase: crate::runtime_db::TrustedResourceLaunchPhase::SpawnIntent,
            ..
        } => {
            bail!(
                "trusted spawn intent is quarantined: process and driver retirement are unproved"
            );
        }
    }
    state
        .state_store
        .clear_process_resource_reservation(reservation)
}

pub fn cleanup_process_resource_reservation_for_owner(
    state: &crate::state::AppState,
    owner_kind: &str,
    owner_coordinate: &str,
) -> anyhow::Result<()> {
    if let Some(reservation) = state
        .state_store
        .process_resource_reservation(owner_kind, owner_coordinate)?
    {
        cleanup_process_resource_reservation(state, &reservation)?;
    }
    Ok(())
}

impl PreparedResourceFinancialOperations {
    pub fn bindings(&self) -> &[ryeos_accounting::ResourceOperationBinding] {
        &self.bindings
    }

    pub fn occupancy_start(&self) -> Option<lillux::time::OccupancyCoordinate> {
        self.occupancy_start.clone()
    }

    pub fn occupancy_limit(&self) -> Option<lillux::time::OccupancyLimit> {
        self.occupancy_limit.clone()
    }

    pub fn cleanup_allowance_ms(&self) -> Option<u64> {
        self.cleanup_allowance_ms
    }
}

/// Reserve every selected resource under the launch's existing financial
/// scope, then sample the platform-neutral occupancy start through Lillux.
/// The held process has not been released at this boundary.
pub fn reserve_process_resource_operations(
    state: &crate::state::AppState,
    selected: &SelectedExecutionResources,
    scope: Option<&ryeos_state::objects::AdmittedAccountingScope>,
    root_chain_id: &str,
    thread_id: &str,
    launch_generation: &str,
    owner_identity: &crate::process::ExecutionProcessIdentity,
) -> anyhow::Result<PreparedResourceFinancialOperations> {
    if selected.selections.is_empty() {
        return Ok(PreparedResourceFinancialOperations {
            bindings: Vec::new(),
            occupancy_start: None,
            occupancy_limit: None,
            cleanup_allowance_ms: None,
        });
    }
    if selected.selections.len() != selected.accounting.len() {
        bail!("selected resource/accounting cardinality is inconsistent");
    }
    let maximum_occupancy_milliseconds = selected
        .accounting
        .iter()
        .map(|authority| {
            authority
                .as_ref()
                .context("selected resource has no admitted accounting authority")
        })
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_iter()
        .filter_map(|authority| match authority.spend {
            ryeos_accounting::ResourceSpendAuthority::Bounded {
                maximum_occupancy_milliseconds,
                ..
            } => Some(maximum_occupancy_milliseconds),
            ryeos_accounting::ResourceSpendAuthority::Advisory => None,
        })
        .min();
    let cleanup_allowance_ms = maximum_occupancy_milliseconds
        .map(|maximum| {
            let allowance = selected
                .cleanup_allowance_ms
                .context("bounded resource execution lacks its node cleanup allowance")?;
            if allowance >= maximum {
                bail!("resource cleanup allowance consumes the finite occupancy maximum");
            }
            maximum
                .checked_mul(1_000_000)
                .context("resource occupancy limit overflows nanoseconds")?;
            Ok(allowance)
        })
        .transpose()?;
    let accounting = state
        .accounting
        .as_ref()
        .context("resource-bearing execution requires the shared accounting ledger")?;
    let scope = scope.context("resource-bearing execution lacks admitted accounting scope")?;
    scope.validate()?;
    let owner_incarnation = owner_identity.owner_incarnation_digest()?;
    let owner_gate_id = accounting.open_resource_owner_accounting_gate(
        owner_identity,
        &scope.execution_budget_id,
        scope.directive_budget_id.as_deref(),
        root_chain_id,
        root_chain_id,
        lillux::time::timestamp_millis(),
    )?;
    let fence_owner_gate = || {
        accounting.release_unattached_resource_owner_gate(
            owner_gate_id.as_str(),
            owner_incarnation.as_str(),
            lillux::time::timestamp_millis(),
        )
    };
    let mut bindings = Vec::with_capacity(selected.selections.len());
    for (selection, authority) in selected.selections.iter().zip(&selected.accounting) {
        let authority = authority.as_ref().with_context(|| {
            format!(
                "selected resource `{}` has no admitted accounting authority",
                selection.stable_id
            )
        })?;
        let request = serde_json::json!({
            "version": 2,
            "owner_gate_id": owner_gate_id,
            "thread_id": thread_id,
            "launch_generation": launch_generation,
            "root_chain_id": root_chain_id,
            "execution_budget_id": scope.execution_budget_id,
            "directive_budget_id": scope.directive_budget_id,
            "owner_incarnation": owner_incarnation,
            "stable_resource_id": selection.stable_id,
            "authority_digest": authority.authority_digest,
        });
        let request_digest =
            ryeos_accounting::HexDigest::of_canonical_json(&request).map_err(anyhow::Error::msg)?;
        let operation_id = ryeos_accounting::HexDigest::of_canonical_json(&serde_json::json!({
            "kind": "resource_occupancy_operation",
            "request_digest": request_digest,
        }))
        .map_err(anyhow::Error::msg)?;
        let outcome = match accounting.reserve_resource_operation(
            crate::accounting_db::ReserveResourceOperationArgs {
                owner_gate_id: owner_gate_id.as_str(),
                operation_id: operation_id.as_str(),
                request_digest: request_digest.as_str(),
                execution_budget_id: &scope.execution_budget_id,
                directive_budget_id: scope.directive_budget_id.as_deref(),
                root_chain_id,
                audit_chain_root_id: root_chain_id,
                thread_id,
                launch_generation,
                owner_incarnation: owner_incarnation.as_str(),
                authority,
                now_ms: lillux::time::timestamp_millis(),
            },
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                return Err(match fence_owner_gate() {
                    Ok(()) => error,
                    Err(cleanup) => error.context(format!(
                        "resource reservation cleanup remained incomplete: {cleanup:#}"
                    )),
                });
            }
        };
        match outcome {
            crate::accounting_db::ResourceOperationReserveOutcome::Reserved { .. }
            | crate::accounting_db::ResourceOperationReserveOutcome::Advisory { .. } => {}
            crate::accounting_db::ResourceOperationReserveOutcome::Denied { .. } => {
                fence_owner_gate()?;
                bail!("resource financial reservation was denied");
            }
            crate::accounting_db::ResourceOperationReserveOutcome::ReleasedUnissued { .. } => {
                fence_owner_gate()?;
                bail!("resource financial operation was already released unissued");
            }
        }
        bindings.push(ryeos_accounting::ResourceOperationBinding {
            version: ryeos_accounting::RESOURCE_OPERATION_BINDING_VERSION,
            owner_gate_id: owner_gate_id.clone(),
            operation_id,
            request_digest,
            owner_incarnation: ryeos_accounting::HexDigest::new(owner_incarnation.clone())
                .map_err(anyhow::Error::msg)?,
            stable_resource_id: selection.stable_id.clone(),
            authority_digest: authority.authority_digest.clone(),
            meter_contract_digest: authority.meter.contract_digest.clone(),
            clock_contract_digest: authority.meter.clock_contract_digest.clone(),
            maximum_occupancy_milliseconds: match authority.spend {
                ryeos_accounting::ResourceSpendAuthority::Bounded {
                    maximum_occupancy_milliseconds,
                    ..
                } => Some(maximum_occupancy_milliseconds),
                ryeos_accounting::ResourceSpendAuthority::Advisory => None,
            },
        });
    }
    let occupancy_start = match lillux::time::occupancy_now()
        .map_err(anyhow::Error::msg)
        .context("sample resource occupancy start after financial reservation")
    {
        Ok(start) => start,
        Err(error) => {
            return Err(match fence_owner_gate() {
                Ok(()) => error,
                Err(cleanup) => error.context(format!(
                    "occupancy sampling failed and reservation cleanup failed: {cleanup:#}"
                )),
            });
        }
    };
    let occupancy_limit = maximum_occupancy_milliseconds
        .map(|maximum| {
            maximum
                .checked_mul(1_000_000)
                .ok_or_else(|| anyhow::anyhow!("resource occupancy limit overflows nanoseconds"))
                .and_then(|maximum_ns| {
                    lillux::time::OccupancyLimit::new(occupancy_start.clone(), maximum_ns)
                        .map_err(anyhow::Error::msg)
                })
        })
        .transpose();
    let occupancy_limit = match occupancy_limit {
        Ok(limit) => limit,
        Err(error) => {
            return match fence_owner_gate() {
                Ok(()) => Err(error),
                Err(cleanup) => Err(error.context(format!(
                    "occupancy-limit construction failed and reservation cleanup failed: {cleanup:#}"
                ))),
            };
        }
    };
    Ok(PreparedResourceFinancialOperations {
        bindings,
        occupancy_start: Some(occupancy_start),
        occupancy_limit,
        cleanup_allowance_ms,
    })
}

pub fn issue_process_resource_operations(
    state: &crate::state::AppState,
    bindings: &[ryeos_accounting::ResourceOperationBinding],
) -> anyhow::Result<()> {
    if bindings.is_empty() {
        return Ok(());
    }
    let accounting = state
        .accounting
        .as_ref()
        .context("resource operation issue requires the shared accounting ledger")?;
    for binding in bindings {
        accounting.issue_resource_operation(
            binding.operation_id.as_str(),
            binding.request_digest.as_str(),
            lillux::time::timestamp_millis(),
        )?;
    }
    Ok(())
}

/// Preserve the SAME original window when issuing the retained operation.
/// The financial anchor's filesystem work is not claimed bounded by SQL hooks.
pub fn issue_process_resource_operations_until(
    state: &crate::state::AppState,
    bindings: &[ryeos_accounting::ResourceOperationBinding],
    deadline: lillux::time::MonotonicDeadline,
) -> anyhow::Result<()> {
    if bindings.is_empty() {
        return Ok(());
    }
    let accounting = state
        .accounting
        .as_ref()
        .context("resource operation issue requires the shared accounting ledger")?;
    for binding in bindings {
        accounting.issue_resource_operation_until(
            binding.operation_id.as_str(),
            binding.request_digest.as_str(),
            lillux::time::timestamp_millis(),
            deadline,
        )?;
    }
    Ok(())
}

/// Revalidate the exact financial owner immediately before live process
/// release. This is deliberately separate from issuing the operation: an
/// idempotent historical issue result is not a current release capability.
pub fn authorize_process_resource_release(
    state: &crate::state::AppState,
    bindings: &[ryeos_accounting::ResourceOperationBinding],
) -> anyhow::Result<()> {
    if bindings.is_empty() {
        return Ok(());
    }
    state
        .accounting
        .as_ref()
        .context("resource-owner release requires the shared accounting ledger")?
        .authorize_resource_owner_release(bindings, lillux::time::timestamp_millis())
}

/// Revalidate existing release bindings under the SAME original window.
pub fn authorize_process_resource_release_until(
    state: &crate::state::AppState,
    bindings: &[ryeos_accounting::ResourceOperationBinding],
    deadline: lillux::time::MonotonicDeadline,
) -> anyhow::Result<()> {
    if bindings.is_empty() {
        return Ok(());
    }
    state
        .accounting
        .as_ref()
        .context("resource-owner release requires the shared accounting ledger")?
        .authorize_resource_owner_release_until(
            bindings,
            lillux::time::timestamp_millis(),
            deadline,
        )
}

pub fn release_unissued_process_resource_operations(
    state: &crate::state::AppState,
    bindings: &[ryeos_accounting::ResourceOperationBinding],
) -> anyhow::Result<()> {
    if bindings.is_empty() {
        return Ok(());
    }
    let accounting = state
        .accounting
        .as_ref()
        .context("resource operation release requires the shared accounting ledger")?;
    for binding in bindings {
        accounting.release_unissued_resource_operation(
            binding.operation_id.as_str(),
            binding.request_digest.as_str(),
            lillux::time::timestamp_millis(),
        )?;
    }
    Ok(())
}

pub fn abandon_prepared_process_resource_operations(
    state: &crate::state::AppState,
    bindings: &[ryeos_accounting::ResourceOperationBinding],
) -> anyhow::Result<()> {
    if bindings.is_empty() {
        return Ok(());
    }
    let owner_gate_id = &bindings[0].owner_gate_id;
    let owner_incarnation = &bindings[0].owner_incarnation;
    if bindings.iter().any(|binding| {
        binding.owner_gate_id != *owner_gate_id || binding.owner_incarnation != *owner_incarnation
    }) {
        bail!("prepared resource operations use multiple owner identities");
    }
    state
        .accounting
        .as_ref()
        .context("prepared resource cleanup requires the shared accounting ledger")?
        .release_unattached_resource_owner_gate(
            owner_gate_id.as_str(),
            owner_incarnation.as_str(),
            lillux::time::timestamp_millis(),
        )
}

/// Reconcile every resource operation after the exact process occurrence has
/// been proved cleaned. Reserved operations return their hold; issued ones
/// retain complete or explicitly partial Lillux occupancy evidence.
pub fn settle_process_resource_operations_after_cleanup(
    state: &crate::state::AppState,
    identity: &crate::process::ExecutionProcessIdentity,
    evidence: &crate::runtime_db::ProcessResourceCleanupEvidence,
) -> anyhow::Result<()> {
    settle_process_resource_operations_with_accounting(
        state.accounting.as_deref(),
        identity,
        evidence,
    )
}

pub fn settle_process_resource_operations_with_accounting(
    accounting: Option<&crate::accounting_db::AccountingDb>,
    identity: &crate::process::ExecutionProcessIdentity,
    evidence: &crate::runtime_db::ProcessResourceCleanupEvidence,
) -> anyhow::Result<()> {
    if identity.resource_operations.is_empty() {
        return Ok(());
    }
    let accounting =
        accounting.context("resource cleanup settlement requires the shared accounting ledger")?;
    let owner_gate_id = &identity.resource_operations[0].owner_gate_id;
    if identity
        .resource_operations
        .iter()
        .any(|binding| binding.owner_gate_id != *owner_gate_id)
    {
        bail!("resource-bearing process has multiple owner accounting gates");
    }
    let owner_incarnation = &identity.resource_operations[0].owner_incarnation;
    let start = identity
        .resource_occupancy_start
        .as_ref()
        .context("resource-bearing process lacks retained occupancy start")?;
    let end = evidence.occupancy_end.as_ref();
    let states = identity
        .resource_operations
        .iter()
        .map(|binding| accounting.resource_operation_state(binding.operation_id.as_str()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let retains_unknown_advisory_liability =
        end.is_none() && states.contains(&ryeos_accounting::ResourceBudgetState::AdvisoryIssued);
    accounting.mark_resource_owner_cleanup_proved(
        owner_gate_id.as_str(),
        owner_incarnation.as_str(),
        !retains_unknown_advisory_liability,
        lillux::time::timestamp_millis(),
    )?;
    for (binding, state) in identity.resource_operations.iter().zip(states) {
        match state {
            ryeos_accounting::ResourceBudgetState::Reserved
            | ryeos_accounting::ResourceBudgetState::AdvisoryPending => {
                accounting.release_unissued_resource_operation(
                    binding.operation_id.as_str(),
                    binding.request_digest.as_str(),
                    lillux::time::timestamp_millis(),
                )?;
            }
            ryeos_accounting::ResourceBudgetState::Issued
            | ryeos_accounting::ResourceBudgetState::AdvisoryIssued
            | ryeos_accounting::ResourceBudgetState::ChargedReservedMaximum => {
                let (coverage, intervals, incarnation) = match end {
                    Some(end) if end.elapsed_nanoseconds_since(start).is_ok() => (
                        ryeos_accounting::ResourceUsageCoverage::Complete,
                        vec![ryeos_accounting::ResourceUsageInterval {
                            start_tick_ns: start.tick_ns,
                            end_tick_ns: end.tick_ns,
                        }],
                        end.incarnation_digest.clone(),
                    ),
                    _ => (
                        ryeos_accounting::ResourceUsageCoverage::Partial,
                        Vec::new(),
                        start.incarnation_digest.clone(),
                    ),
                };
                let usage = ryeos_accounting::ResourceUsageObservation {
                    version: ryeos_accounting::RESOURCE_USAGE_OBSERVATION_VERSION,
                    operation_id: binding.operation_id.as_str().to_owned(),
                    owner_incarnation: binding.owner_incarnation.as_str().to_owned(),
                    stable_resource_id: binding.stable_resource_id.clone(),
                    clock_incarnation_digest: ryeos_accounting::HexDigest::new(incarnation)
                        .map_err(anyhow::Error::msg)?,
                    meter_contract_digest: binding.meter_contract_digest.clone(),
                    clock_contract_digest: binding.clock_contract_digest.clone(),
                    coverage,
                    intervals,
                };
                accounting.settle_resource_operation(
                    binding.operation_id.as_str(),
                    &usage,
                    lillux::time::timestamp_millis(),
                )?;
            }
            ryeos_accounting::ResourceBudgetState::ReservationDenied
            | ryeos_accounting::ResourceBudgetState::ReleasedUnissued
            | ryeos_accounting::ResourceBudgetState::AdvisoryReleasedUnissued
            | ryeos_accounting::ResourceBudgetState::Reconciled
            | ryeos_accounting::ResourceBudgetState::ReservationBoundViolated
            | ryeos_accounting::ResourceBudgetState::AdvisoryReconciled => {}
        }
    }
    if retains_unknown_advisory_liability {
        Ok(())
    } else {
        accounting.fence_resource_owner_accounting_gate(
            owner_gate_id.as_str(),
            "owner_cleaned",
            lillux::time::timestamp_millis(),
        )
    }
}

fn resource_matches(
    descriptor: &NodeExecutionResourceDescriptor,
    requirement: &ExecutionResourceRequirement,
) -> bool {
    if descriptor.class != requirement.class {
        return false;
    }
    let exact = requirement.exact_facts.iter().all(|(key, expected)| {
        descriptor.facts.get(key) == Some(&ExecutionResourceFactValue::Text(expected.clone()))
    });
    let minimum = requirement.minimum_facts.iter().all(|(key, expected)| {
        matches!(
            descriptor.facts.get(key),
            Some(ExecutionResourceFactValue::Integer(actual)) if actual >= expected
        )
    });
    exact && minimum
}

fn matched_facts(
    descriptor: &NodeExecutionResourceDescriptor,
    requirement: &ExecutionResourceRequirement,
) -> BTreeMap<String, ExecutionResourceFactValue> {
    requirement
        .exact_facts
        .keys()
        .chain(requirement.minimum_facts.keys())
        .filter_map(|key| {
            descriptor
                .facts
                .get(key)
                .cloned()
                .map(|value| (key.clone(), value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn completion(
        status: ryeos_engine::contracts::ThreadTerminalStatus,
    ) -> ryeos_engine::contracts::ExecutionCompletion {
        serde_json::from_value(serde_json::json!({
            "status": status,
            "outcome_code": "exit_1",
            "error": {"message": "exited 137"},
        }))
        .unwrap()
    }

    fn outcome(oom_kill: u64, limit_bytes: Option<u64>) -> lillux::ScopeMemoryOutcome {
        lillux::ScopeMemoryOutcome {
            events: lillux::ScopeMemoryEvents {
                max: oom_kill,
                oom: oom_kill,
                oom_kill,
                oom_group_kill: 0,
            },
            limit_bytes,
        }
    }

    #[test]
    fn a_declared_bound_above_the_ceiling_is_refused_naming_both() {
        assert_eq!(admit_declared_memory_bound(7 << 30, 7 << 30), Ok(()));
        let refused = admit_declared_memory_bound((7 << 30) + 1, 7 << 30).unwrap_err();
        let text = refused.to_string();
        assert!(text.starts_with(JOB_MEMORY_BOUND_ABOVE_CEILING), "{text}");
        assert!(text.contains(&((7_u64 << 30) + 1).to_string()), "{text}");
        assert!(text.contains(&(7_u64 << 30).to_string()), "{text}");
    }

    #[test]
    fn a_kill_at_the_scope_limit_is_the_typed_failure_never_the_exit() {
        use ryeos_engine::contracts::ThreadTerminalStatus;
        let mut killed = completion(ThreadTerminalStatus::Failed);
        apply_job_memory_outcome(&mut killed, Ok(outcome(1, Some(7 << 30))));
        assert_eq!(
            killed.outcome_code.as_deref(),
            Some(JOB_MEMORY_LIMIT_EXCEEDED)
        );
        assert_eq!(
            killed.error.as_ref().unwrap()["code"],
            JOB_MEMORY_LIMIT_EXCEEDED
        );
        assert_eq!(killed.error.as_ref().unwrap()["limit_bytes"], 7_u64 << 30);
        assert!(matches!(killed.status, ThreadTerminalStatus::Failed));

        // No kill: the exit-derived outcome stands, whatever the exit was.
        let mut clean = completion(ThreadTerminalStatus::Failed);
        apply_job_memory_outcome(&mut clean, Ok(outcome(0, Some(7 << 30))));
        assert_eq!(clean.outcome_code.as_deref(), Some("exit_1"));

        // A kill with no limit of the scope's own is not this failure; the
        // exit stands and the metadata says why.
        let mut unbounded = completion(ThreadTerminalStatus::Failed);
        apply_job_memory_outcome(&mut unbounded, Ok(outcome(1, None)));
        assert_eq!(unbounded.outcome_code.as_deref(), Some("exit_1"));
        assert_eq!(
            unbounded.metadata.as_ref().unwrap()[MEMORY_EVENTS_UNAVAILABLE],
            "the scope was killed for memory but recorded no limit of its own"
        );

        // A kill raised by an enclosing limit (the scope's own `oom` is 0)
        // keeps the exit and records the counters.
        let mut enclosing = completion(ThreadTerminalStatus::Failed);
        let mut record = outcome(1, Some(7 << 30));
        record.events.oom = 0;
        apply_job_memory_outcome(&mut enclosing, Ok(record));
        assert_eq!(enclosing.outcome_code.as_deref(), Some("exit_1"));
        let metadata = enclosing.metadata.as_ref().unwrap();
        assert_eq!(metadata[MEMORY_KILLED_BY_ENCLOSING_OOM]["oom_kill"], 1);
        assert_eq!(
            metadata[MEMORY_KILLED_BY_ENCLOSING_OOM]["oom_group_kill"],
            0
        );

        // An unreadable record never guesses an OOM.
        let mut unread = completion(ThreadTerminalStatus::Completed);
        apply_job_memory_outcome(&mut unread, Err("scope gone".to_owned()));
        assert_eq!(unread.outcome_code.as_deref(), Some("exit_1"));
        assert!(matches!(unread.status, ThreadTerminalStatus::Completed));
        assert_eq!(
            unread.metadata.as_ref().unwrap()[MEMORY_EVENTS_UNAVAILABLE],
            "scope gone"
        );
    }
    use ryeos_engine::contracts::{ExecutionResourceAllocation, ExecutionTargetLimits};

    fn descriptor() -> NodeExecutionResourceDescriptor {
        let facts = BTreeMap::new();
        let character_devices = vec![lillux::CharacterDeviceSpec {
            role: "assignment".to_owned(),
            source: "/dev/null".into(),
            destination: "/dev/assigned-resource".into(),
            access: lillux::CharacterDeviceAccess::ReadWrite,
        }];
        let observed = lillux::CharacterDeviceSet::observe(&character_devices).unwrap();
        let observation_contract_digest = lillux::resource_observation_contract_digest(
            "device-a",
            "accelerator",
            &facts,
            observed.identities(),
        )
        .unwrap();
        let clock = lillux::time::OccupancyClockContract::current().unwrap();
        let meter = ryeos_accounting::ResourceMeterContract {
            version: ryeos_accounting::RESOURCE_METER_CONTRACT_VERSION,
            kind: ryeos_accounting::ResourceMeterKind::OccupancyDuration,
            clock_contract_digest: ryeos_accounting::HexDigest::new(clock.contract_digest).unwrap(),
            contract_digest: ryeos_accounting::HexDigest::new("0".repeat(64)).unwrap(),
        }
        .sealed()
        .unwrap();
        let tariff = ryeos_accounting::ResourceTariffDocument {
            version: ryeos_accounting::RESOURCE_TARIFF_VERSION,
            unit: "usd".to_string(),
            pricing_generation: "test".to_string(),
            charge_class: ryeos_accounting::ResourceChargeClass::InternalAllocation,
            rate_per_million_milliseconds: ryeos_accounting::UsdNanos::from_nanos(1).unwrap(),
            billing_quantum_milliseconds: 1,
            minimum_billable_milliseconds: 0,
            expires_at_ms: None,
        };
        let authority = ryeos_accounting::ResourceAccountingAuthority {
            version: ryeos_accounting::RESOURCE_ACCOUNTING_AUTHORITY_VERSION,
            authority_digest: ryeos_accounting::HexDigest::new("0".repeat(64)).unwrap(),
            stable_resource_id: "device-a".to_string(),
            resource_class: "accelerator".to_string(),
            observation_contract_digest: ryeos_accounting::HexDigest::new(
                observation_contract_digest.clone(),
            )
            .unwrap(),
            meter,
            tariff,
            spend: ryeos_accounting::ResourceSpendAuthority::Advisory,
        }
        .sealed()
        .unwrap();
        NodeExecutionResourceDescriptor {
            stable_id: "device-a".to_string(),
            class: "accelerator".to_string(),
            observation_contract_digest,
            facts,
            character_devices,
            accounting: Some(authority),
        }
    }

    fn policy() -> NodeExecutionResourcePolicy {
        NodeExecutionResourcePolicy {
            admission: ryeos_engine::contracts::ExecutionResourceAdmissionPolicy {
                limits: ExecutionTargetLimits {
                    max_requirements: 1,
                    max_resource_count: 1,
                    max_facts_per_requirement: 4,
                },
                max_total_resource_count: 1,
                max_concurrent_exclusive_allocations: 1,
                allowed_classes: vec!["accelerator".to_string()],
                allowed_allocations: vec![ExecutionResourceAllocation::Exclusive],
                allowed_access: vec![ExecutionResourceAccess::DeploymentVisible],
            },
            cleanup_allowance_ms: 1_000,
            trusted_cleanup_contract_digest: None,
            resources: vec![descriptor()],
        }
    }

    #[test]
    fn platform_only_target_has_no_resource_authority() {
        let pool = ExecutionResourcePool::observe(Some(&policy())).unwrap();
        let target = ExecutionTargetRequirement {
            os: lillux::platform::current_target().os.to_string(),
            arch: lillux::platform::current_target().arch.to_string(),
            resources: Vec::new(),
        };
        for selected in [
            pool.select(None).unwrap(),
            pool.select(Some(&target)).unwrap(),
        ] {
            assert!(selected.selections().is_empty());
            assert!(selected.devices().is_none());
            assert!(selected.accounting_authorities().is_empty());
            assert_eq!(selected.max_concurrent_exclusive_allocations(), None);
            assert_eq!(selected.cleanup_allowance_ms(), None);

            // Pure shape check: these coordinates are not a live process
            // claim. The same binding owner used after held spawn must accept
            // the empty selection without relaxing its resource invariant.
            let mut identity: crate::process::ExecutionProcessIdentity =
                serde_json::from_value(serde_json::json!({
                        "schema_version": crate::process::PROCESS_IDENTITY_SCHEMA_VERSION,
                        "boot_id": "fixture-boot", "target_pid": 40,
                        "target_start_time_ticks": 200, "group_leader_pid": 39,
                        "group_leader_start_time_ticks": 190, "pid_namespace": lillux::current_pid_namespace().unwrap(), "process_scope": null,
                        "resource_selections": [], "resource_operations": [],
                "resource_settlement_authority": null,
                        "resource_allocation_limit": null,
                        "resource_occupancy_start": null, "resource_occupancy_limit": null,
                        "resource_cleanup_allowance_ms": null,
                    }))
                .unwrap();
            identity
                .bind_execution_resources(
                    selected.selections().to_vec(),
                    Vec::new(),
                    selected.max_concurrent_exclusive_allocations(),
                    None,
                    None,
                    selected.cleanup_allowance_ms(),
                )
                .unwrap();
            identity.resource_allocation_limit = Some(1);
            assert!(crate::process::validate_execution_process_identity_shape(&identity).is_err());
        }
    }

    #[test]
    fn platform_only_target_still_rejects_another_platform() {
        let pool = ExecutionResourcePool::observe(Some(&policy())).unwrap();
        let current = lillux::platform::current_target();
        let mut target = ExecutionTargetRequirement {
            os: if current.os == "linux" {
                "macos"
            } else {
                "linux"
            }
            .to_owned(),
            arch: current.arch.to_owned(),
            resources: Vec::new(),
        };
        assert!(pool.select(Some(&target)).is_err());
        target.os = current.os.to_owned();
        target.arch = if current.arch == "x86_64" {
            "aarch64"
        } else {
            "x86_64"
        }
        .to_owned();
        assert!(pool.select(Some(&target)).is_err());
    }

    #[test]
    fn selection_retains_lillux_observed_assignment() {
        let pool = ExecutionResourcePool::observe(Some(&policy())).unwrap();
        let target = ExecutionTargetRequirement {
            os: lillux::platform::current_target().os.to_string(),
            arch: lillux::platform::current_target().arch.to_string(),
            resources: vec![ExecutionResourceRequirement {
                class: "accelerator".to_string(),
                count: 1,
                allocation: ExecutionResourceAllocation::Exclusive,
                access: ExecutionResourceAccess::DeploymentVisible,
                exact_facts: BTreeMap::new(),
                minimum_facts: BTreeMap::new(),
            }],
        };
        let selected = pool.select(Some(&target)).unwrap();
        assert_eq!(selected.max_concurrent_exclusive_allocations(), Some(1));
        assert_eq!(selected.cleanup_allowance_ms(), Some(1_000));
        assert_eq!(selected.selections().len(), 1);
        assert!(selected.selections()[0].matched_facts.is_empty());
        assert_eq!(selected.selections()[0].stable_id, "device-a");
        assert_ne!(
            selected.selections()[0].device_binding_digest,
            "0".repeat(64)
        );
    }

    #[test]
    fn restricted_selection_uses_observed_descriptor_authority() {
        let pool = ExecutionResourcePool::observe(Some(&policy())).unwrap();
        let target = ExecutionTargetRequirement {
            os: lillux::platform::current_target().os.to_string(),
            arch: lillux::platform::current_target().arch.to_string(),
            resources: vec![ExecutionResourceRequirement {
                class: "accelerator".to_string(),
                count: 1,
                allocation: ExecutionResourceAllocation::Exclusive,
                access: ExecutionResourceAccess::ExecutionRestricted,
                exact_facts: BTreeMap::new(),
                minimum_facts: BTreeMap::new(),
            }],
        };
        let selected = pool.select(Some(&target)).unwrap();
        assert_eq!(selected.selections()[0].character_devices.len(), 1);
        assert_eq!(
            selected.selections()[0].enforcement,
            ExecutionResourceEnforcement::CharacterDeviceGrant
        );
    }

    #[test]
    fn authored_semantic_facts_are_not_treated_as_observation() {
        let mut policy = policy();
        policy.resources[0].facts.insert(
            "memory_bytes".to_owned(),
            ExecutionResourceFactValue::Integer(96),
        );
        assert!(ExecutionResourcePool::observe(Some(&policy)).is_err());
    }

    #[test]
    fn finite_occupancy_reserves_a_strict_cleanup_interval() {
        let mut policy = policy();
        let authority = policy.resources[0].accounting.as_mut().unwrap();
        let maximum_occupancy_milliseconds = policy.cleanup_allowance_ms;
        authority.spend = ryeos_accounting::ResourceSpendAuthority::Bounded {
            maximum_occupancy_milliseconds,
            maximum: authority
                .tariff
                .charge_for_nanoseconds(maximum_occupancy_milliseconds * 1_000_000)
                .unwrap(),
        };
        authority.authority_digest = authority.compute_digest().unwrap();
        assert!(policy.validate().is_err());

        let authority = policy.resources[0].accounting.as_mut().unwrap();
        let maximum_occupancy_milliseconds = policy.cleanup_allowance_ms + 1;
        authority.spend = ryeos_accounting::ResourceSpendAuthority::Bounded {
            maximum_occupancy_milliseconds,
            maximum: authority
                .tariff
                .charge_for_nanoseconds(maximum_occupancy_milliseconds * 1_000_000)
                .unwrap(),
        };
        authority.authority_digest = authority.compute_digest().unwrap();
        policy.validate().unwrap();
    }
}
