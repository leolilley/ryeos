//! Daemon-side parallel to the engine's `SubprocessSpec`: captures
//! everything the runner allocates / decides at spawn-time that the
//! engine does NOT own.
//!
//! Engine-known data (argv, env, cwd, execution decorations like
//! `native_async`) lives in `ryeos_engine::contracts::SubprocessSpec`.
//! Spawn-time-allocated data (cancellation policy snapshot for cancel
//! routing, checkpoint dir, original params, snapshot/base hash,
//! executor chain refs, vault references…) lives here.
//!
//! Persisted as an exact-epoch JSON blob in
//! `runtime_db.thread_runtime.launch_metadata`. Shape changes advance the
//! epoch and require the explicit owned-runtime reset; no compatibility
//! normalizer interprets predecessor authority.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::Context as _;
use ryeos_engine::contracts::{
    CancellationMode, EffectivePrincipal, ExecutionHints, NativeResumeSpec, PlanSubprocessSpec,
    ProjectContext,
};
use serde::{Deserialize, Serialize};

use crate::execution_provenance::ExecutionProvenance;
use crate::thread_lifecycle::SealedRootExecutionRequest;

fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

fn validate_canonical_capabilities(label: &str, capabilities: &[String]) -> anyhow::Result<()> {
    if capabilities.iter().any(|capability| {
        capability.trim() != capability
            || capability.is_empty()
            || capability.bytes().any(|byte| byte.is_ascii_control())
    }) {
        anyhow::bail!("{label} contain an empty, untrimmed, or control-bearing value");
    }
    let mut canonical = capabilities.to_vec();
    canonical.sort();
    canonical.dedup();
    if canonical != capabilities {
        anyhow::bail!("{label} are not sorted and de-duplicated");
    }
    Ok(())
}

/// Exact durable launch metadata contract persisted into
/// `runtime_db.thread_runtime.launch_metadata`. Any change to an embedded
/// authority shape bumps it; a stored record of any other version is refused
/// before its nested authority is decoded, and the execution-history reset
/// discards it.
pub const LAUNCH_METADATA_SCHEMA_VERSION: u32 = 43;

/// Per-thread daemon-owned state directory.
///
/// Holds artifacts the daemon must survive a restart with — most
/// notably the `checkpoints/` subdir written by replay-aware
/// subprocesses and read by the resume path.
///
/// Lives under `config.app_root` (daemon-owned, persistent, NOT in
/// CAS) rather than under the project working dir, because the
/// working dir is an ephemeral CAS checkout and fold-back skips
/// `state/` and dotfile paths.
///
/// Runtime-specific transcript writers own any project-relative output that
/// should fold back into CAS. This helper is only for daemon state that must
/// remain outside that fold-back boundary.
///
/// `RuntimeLaunchMetadata` and the resume-attempts counter both live
/// in `runtime_db.thread_runtime` — the daemon's runtime ledger,
/// which is intentionally separate from the CAS projection
/// (`state_db`) because it holds OS-level facts (pids, pgids,
/// runtime decisions) that have no CAS source to project from.
pub fn daemon_thread_state_dir(app_root: &std::path::Path, thread_id: &str) -> std::path::PathBuf {
    app_root.join("threads").join(thread_id)
}

/// Subdirectory of [`daemon_thread_state_dir`] holding a replay-aware
/// runtime's checkpoints. For call sites that already hold the thread state
/// dir; everyone else goes through [`daemon_checkpoint_dir`].
pub const CHECKPOINTS_SUBDIR: &str = "checkpoints";

/// Per-thread checkpoint directory for replay-aware runtimes, under
/// [`daemon_thread_state_dir`]. Every reader/writer of checkpoints
/// (allocation, machine-continuation copy-forward, follow-resume splice,
/// GC) must derive the path through here — scattered hand-joined spellings
/// of the same location are how state roots silently diverge.
pub fn daemon_checkpoint_dir(app_root: &std::path::Path, thread_id: &str) -> std::path::PathBuf {
    daemon_thread_state_dir(app_root, thread_id).join(CHECKPOINTS_SUBDIR)
}

/// Durable runtime-state bootstrap for a machine continuation.
///
/// This is deliberately generic execution metadata. It describes which layer
/// supplied the successor's state; it does not identify a worker kind, a state
/// format, or a provider. The higher-level authority that selects
/// `ExternallyRestoredState` must durably prove and install that state before
/// the continuation row becomes observable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinuationRuntimeBootstrap {
    /// The managed runtime copies the predecessor's native checkpoint into the
    /// successor checkpoint directory and launches with `RYEOS_RESUME=1`.
    PredecessorNativeCheckpoint,
    /// An authoritative caller has already restored the successor's state at
    /// its admitted non-runtime boundary. The managed runtime cold-starts: it
    /// neither copies a predecessor checkpoint nor receives `RYEOS_RESUME=1`.
    ExternallyRestoredState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLaunchMetadata {
    /// Exact persisted schema version. Missing or older shapes fail decoding;
    /// there is no compatibility/default reader.
    pub schema_version: u32,

    /// Digest (`sha256:<hex>`) of the node policy generation this launch was
    /// admitted under. Required: a stored record without it is refused. A
    /// continuation or successor copies its source's value. Default metadata
    /// carries an empty value that validation refuses, so every launch path
    /// must set it.
    pub admitted_policy_generation: String,

    /// Exact executor boundary selected at admission. Recovery must dispatch
    /// from this field rather than inferring behavior from item kinds, optional
    /// refs, or canonical-ref prefixes.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub launch_driver: Option<ryeos_state::objects::ExecutionLaunchDriver>,

    /// Exact ownership/recovery authority for an in-process handler. Managed
    /// subprocess launches carry this inside `resume_context`; in-process
    /// handlers have no resume capsule and therefore require this dedicated,
    /// current-schema field.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub in_process_lifecycle_authority: Option<ryeos_state::objects::ExecutionLifecycleAuthority>,

    /// Stop policy resolved for this launch and snapshotted here so the
    /// daemon can route cancellation without re-loading the spec: the
    /// `native_async` declaration, else the signed execution config's
    /// `cancellation_mode` / `cancellation_grace_secs`. Every managed launch
    /// records one. `None` remains only where no subprocess policy applies
    /// (in-process handlers, metadata-free attaches); a stop then uses the
    /// node's named fallback, `process::UNRECORDED_STOP_POLICY_GRACE_SECS`.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub cancellation_mode: Option<CancellationMode>,

    /// Resume policy carried over from `SubprocessSpec.execution.native_resume`.
    /// Presence ⇒ this thread is replay-aware. The daemon allocates
    /// `checkpoint_dir`, injects `RYEOS_CHECKPOINT_DIR` into the spawn
    /// env, and on restart consults `reconcile.rs` for auto-resume.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub native_resume: Option<NativeResumeSpec>,

    /// Per-thread checkpoint directory (`<thread_state_dir>/checkpoints/`).
    /// Allocated by the daemon at spawn time when `native_resume` is set.
    /// Carried in the manifest so reconcile/resume paths can find it
    /// without rederiving paths.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub checkpoint_dir: Option<PathBuf>,

    /// Minimum context required to reconstruct the thread's launch identity —
    /// for `reconcile.rs` to re-spawn it under the same `thread_id` after a
    /// daemon restart, and for a continuation/follow-resume successor to
    /// relaunch it. Populated at managed launch time for continuation-capable
    /// OR native-resume launches. `None` for threads that are neither.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub resume_context: Option<ResumeContext>,

    /// Immutable source identity for a continuation runtime seed. Present only
    /// while/after a successor is created from a settled source and used by
    /// startup reconciliation to reject thread-id collisions.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub continuation_source_thread_id: Option<String>,

    /// Exact state-bootstrap mode for a machine continuation. Required for a
    /// machine successor, absent for roots, operator follow-ups, and structural
    /// follow-resume successors. Persisting this choice closes the crash gap
    /// between higher-level state installation and subprocess attachment.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub continuation_runtime_bootstrap: Option<ContinuationRuntimeBootstrap>,

    /// Complete sealed fresh-root request used only while a created child has
    /// not crossed its first-launch boundary. Recovery consumes this exact
    /// authority and never re-resolves the item source.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub sealed_root_request: Option<SealedRootExecutionRequest>,

    /// Project authority sealed into the immutable admitted-launch capsule.
    /// For a fresh root this equals `resume_context.project_authority`. A
    /// continuation keeps this birth authority exactly while its operational
    /// pinned-COW generation may advance in `resume_context`.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub admitted_project_authority: Option<ryeos_state::objects::ExecutionProjectAuthority>,

    /// Exact runtime/protocol/executable closure admitted before thread birth.
    /// Names remain diagnostic only; recovery must reproduce this identity
    /// byte-for-byte before it may spawn.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub admitted_artifact_identity: Option<ryeos_state::objects::AdmittedLaunchArtifactIdentity>,

    /// Exact wire schema of the CAS-rooted admitted launch capsule.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub admitted_launch_capsule_schema: Option<u32>,

    /// Exact secret-free managed launch-preparation result rooted in the
    /// admitted capsule. Runtime SQLite carries an operational copy only;
    /// recovery reads the authoritative value from CAS.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub admitted_execution_closure: Option<ryeos_state::objects::AdmittedExecutionClosure>,

    /// CAS hash of the exact admitted execution realization sealed by the
    /// launch capsule. Required for every sealed subprocess launch.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub execution_realization_hash: Option<String>,

    /// Validated parent execution seed used when a detached follow child is
    /// admitted later, after the live callback context is gone.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub follow_parent_context: Option<PersistedParentExecutionContext>,

    /// Durable launch-window policy for crash repair before admission.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub follow_launch_window: Option<FollowLaunchWindow>,

    /// Exact secret-free isolation generation and, after spawn compilation,
    /// the redacted plan identity used at the process boundary. A held remote
    /// placement may carry the target admission class with `plan_digest: null`
    /// before process authority exists; the concrete attempt must remain in
    /// that class. `None` is reserved for paths that have not promised or
    /// compiled subprocess isolation.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub isolation: Option<ryeos_engine::isolation::IsolationLaunchProvenance>,

    /// Immutable daemon-minted accounting scope sealed with the admitted
    /// launch capsule. `None` only for launches whose runtime declares no
    /// financial authority. Continuations and recovery copy this forward
    /// exactly; it is never reconstructed from configured limits.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub accounting_scope: Option<ryeos_state::objects::AdmittedAccountingScope>,

    /// Exact durable-effect grant selected from the signed caller program for
    /// an independently awaited managed root. This is daemon-derived launch
    /// authority, never a producer parameter or producer stdout field.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub effect_authority: Option<ryeos_effect_contract::PreparedEffectDispatchAuthority>,

    /// The principal whose scopes covered this thread's declared capabilities
    /// at admission, and the authorized-key grant it authenticated under.
    /// Recorded so live work can be found when a grant is revoked or replaced.
    /// An operator follow-up records its own sender; machine continuations
    /// keep the admitting principal. `None` for launches that no
    /// grant-bearing caller admitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covering_authority: Option<CoveringAuthority>,

    /// How much of the execution tree's run deadline this thread leaves to
    /// its ancestors, in milliseconds. Sealed at the thread's first launch and
    /// copied unchanged to every continuation, resume and follow successor, so
    /// a continued child keeps the window its parent reserved. `None` until
    /// the first launch seals it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_hold_back_ms: Option<u64>,
    /// The reserve window this thread keeps for its own wrap-up before its
    /// effective end, in milliseconds. Sealed once, at the thread's first
    /// launch, from the limits that launch computed; every later launch of the
    /// thread reads it and every continuation seed copies it, so the run's
    /// terms are the sealed ones even if the limits or node caps change. The
    /// key is always present; `null` only until the first launch seals it.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub deadline_reserve_ms: Option<u64>,
}

/// The caller that lent a thread its declared capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoveringAuthority {
    /// Fingerprint of the covering principal.
    pub principal: String,
    /// Digest (`source_file_hash`) of the authorized-key grant the principal
    /// authenticated under; `None` when the caller was not grant-backed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowLaunchWindow {
    pub key: String,
    pub width: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedParentExecutionContext {
    pub parent_thread_id: String,
    pub hard_limits: serde_json::Value,
    pub depth: u32,
    /// Parent accounting scope captured at admission for detached follow
    /// children admitted after the live callback context is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounting_scope: Option<ryeos_state::objects::AdmittedAccountingScope>,
    /// Parent's workload ceiling, already narrowed for this spawn. The child
    /// can never hold a wider one.
    pub thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
}

/// The origin chain a launch made from inside an execution records: the
/// launching thread's own sealed origin when it has one, otherwise the launching
/// thread's own chain root. This is the one rule every launching site shares, so
/// a launch made from inside any execution names where it came from. A null
/// origin is left only to a launch no execution made, a person's root launch.
pub fn child_launch_origin_chain(
    launcher_sealed_origin: Option<&str>,
    launcher_chain_root_id: &str,
) -> String {
    launcher_sealed_origin
        .unwrap_or(launcher_chain_root_id)
        .to_owned()
}

/// A fixture digest for builds that exercise launch metadata without an
/// admitting node.
#[cfg(any(test, feature = "test-support"))]
pub const TEST_ADMITTED_POLICY_GENERATION: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

impl RuntimeLaunchMetadata {
    /// Launch metadata with every field at its empty value, admitted under
    /// `admitted_policy_generation`. This is the one place the field list is
    /// spelled out for a base value.
    fn base(admitted_policy_generation: String) -> Self {
        Self {
            schema_version: LAUNCH_METADATA_SCHEMA_VERSION,
            admitted_policy_generation,
            launch_driver: None,
            in_process_lifecycle_authority: None,
            cancellation_mode: None,
            native_resume: None,
            checkpoint_dir: None,
            resume_context: None,
            continuation_source_thread_id: None,
            continuation_runtime_bootstrap: None,
            sealed_root_request: None,
            admitted_project_authority: None,
            admitted_artifact_identity: None,
            admitted_launch_capsule_schema: None,
            execution_realization_hash: None,
            admitted_execution_closure: None,
            follow_parent_context: None,
            follow_launch_window: None,
            isolation: None,
            accounting_scope: None,
            effect_authority: None,
            covering_authority: None,
            deadline_hold_back_ms: None,
            deadline_reserve_ms: None,
        }
    }

    /// The metadata of a launch admitted under the node policy generation
    /// `admitted_policy_generation` (`sha256:<hex>`), before any other fact is
    /// set. There is no way to build launch metadata in a production build
    /// without naming the generation.
    pub fn admitted(admitted_policy_generation: impl Into<String>) -> Self {
        Self::base(admitted_policy_generation.into())
    }
}

/// Test builds start from the fixture digest.
#[cfg(any(test, feature = "test-support"))]
impl Default for RuntimeLaunchMetadata {
    fn default() -> Self {
        Self::base(TEST_ADMITTED_POLICY_GENERATION.to_owned())
    }
}

/// Snapshot identity of a pushed-head original spawn — exactly what the
/// resume path needs to rebuild `ExecutionProvenance::root_pushed_head`
/// (re-materialize the pinned checkout, look up/build the per-snapshot
/// overlay engine, and key HEAD fold-back) without consulting the
/// principal's current HEAD, which may have advanced since spawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginalPushedHeadRef {
    /// CAS `ProjectSnapshot` hash the original spawn ran against.
    pub snapshot_hash: String,
    /// Operator-side absolute project path (the HEAD-ref key) captured
    /// from the root provenance at spawn.
    pub original_project_path: PathBuf,
}

/// Stable attribution and authorization identity for a project. This is never
/// an execution cwd and never grants permission to open a path on this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StableProjectIdentity {
    pub normalized_logical_key: String,
    pub origin_site: String,
    pub display_path: PathBuf,
}

impl StableProjectIdentity {
    pub fn from_path(path: &std::path::Path, origin_site: &str) -> anyhow::Result<Self> {
        if !path.is_absolute() {
            anyhow::bail!(
                "stable project identity path must be absolute: {}",
                path.display()
            );
        }
        let display = path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("stable project identity path is not UTF-8"))?;
        if display.bytes().any(|byte| byte.is_ascii_control())
            || origin_site.is_empty()
            || origin_site.bytes().any(|byte| byte.is_ascii_control())
        {
            anyhow::bail!("stable project identity contains invalid control characters");
        }
        Ok(Self {
            normalized_logical_key: format!("{origin_site}:{display}"),
            origin_site: origin_site.to_string(),
            display_path: path.to_path_buf(),
        })
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let canonical = Self::from_path(&self.display_path, &self.origin_site)?;
        if canonical.normalized_logical_key != self.normalized_logical_key {
            anyhow::bail!("stable project identity logical key is not canonical");
        }
        Ok(())
    }
}

impl OriginalPushedHeadRef {
    /// Derive the persistable pushed-head identity from a launch's
    /// provenance. `Some` only for a root pushed-head spawn: borrowed
    /// children never own snapshot lineage (rebuilding them as pushed
    /// roots would turn on pin/foldback/HEAD-advance their parent owns),
    /// and live-fs spawns have no snapshot to pin.
    pub fn from_provenance(provenance: &ExecutionProvenance) -> Option<Self> {
        if !provenance.advances_project_head() {
            return None;
        }
        match provenance {
            ExecutionProvenance::RootPinnedGeneration {
                original_project_path,
                snapshot_hash,
                ..
            } => Some(Self {
                snapshot_hash: snapshot_hash.clone(),
                original_project_path: original_project_path.clone(),
            }),
            ExecutionProvenance::Projectless { .. }
            | ExecutionProvenance::RootLiveProject { .. }
            | ExecutionProvenance::ChildLiveProject { .. }
            | ExecutionProvenance::ChildPinnedGeneration { .. }
            | ExecutionProvenance::ChildImmutableWorkspaceInput { .. } => None,
        }
    }
}

/// Minimum data the daemon needs to reconstruct an `ExecutionParams`
/// for an existing thread.
///
/// **Pinned-snapshot resume policy:** `project_context` is captured
/// at original spawn time and reused verbatim on resume. If the
/// daemon allocated a base snapshot at spawn (the
/// `prepare_cas_context` `base_snapshot_hash`), it is persisted as
/// `original_snapshot_hash`. The reconciler prefers the snapshot hash
/// over the live LocalPath when reconstructing the resume request, so
/// resume runs against the project version that was current at the
/// time the checkpoint was written, NOT the current head of the
/// working directory. See
/// `.ryeos/knowledge/ryeos/future/native-resume-snapshot-pinning.md`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeContext {
    pub kind: String,
    pub item_ref: String,
    /// Complete canonical secondary execution identity. Required on disk;
    /// absence is a schema error, never an empty-map fallback.
    pub ref_bindings: BTreeMap<String, String>,
    /// Exact invocation product selectors. Required even when empty so restart
    /// and continuation checks cannot erase a selected witness implicitly.
    pub product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    pub launch_mode: String,
    pub parameters: serde_json::Value,
    /// Full engine `ProjectContext` from the original `PlanContext`.
    /// Carries enough information for the engine resolver to identify
    /// the project (LocalPath / SnapshotHash / ProjectRef).
    pub project_context: ProjectContext,
    /// Canonical typed execution authority. Paths and optional snapshot fields
    /// below are retained only as launch/reconstruction details and must agree
    /// with this value.
    pub project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    /// Owner and restart contract sealed at admission. Response timing is not
    /// persisted because returning early never changes daemon ownership.
    pub lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    /// Stable logical identity. It survives materialization and resume and is
    /// never treated as an effective filesystem path.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub stable_project_identity: Option<StableProjectIdentity>,
    /// Admission-validated node-local root used only for local overlays such as
    /// `.env`. Remote attribution paths never populate this field.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub local_overlay_root: Option<PathBuf>,
    /// Snapshot hash captured by the runner at original spawn time
    /// (`prepare_cas_context`'s `base_snapshot_hash`). When set, the
    /// reconciler prefers a `ProjectContext::SnapshotHash` form over
    /// the original LocalPath so resume targets the pinned project
    /// version, not the current head. `None` when the original spawn
    /// went through the live-FS path with no allocated snapshot.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub original_snapshot_hash: Option<String>,
    /// Pushed-head identity captured at original spawn time — set iff the
    /// spawn's provenance was `RootPinnedGeneration`. The resume path uses it to
    /// rebuild the snapshot-scoped overlay engine + checkout instead of
    /// resolving against the daemon's live engine. `None` for LocalPath
    /// spawns. NOT interchangeable with `original_snapshot_hash`, which is
    /// the LocalPath native-resume pin allocated by the runner.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub original_pushed_head_ref: Option<OriginalPushedHeadRef>,
    /// Deliberate runtime state-root override captured at original spawn
    /// time (`/execute` `state_root`). Re-applied to the rebuilt provenance
    /// on resume so a crashed overridden run keeps writing its state — and
    /// advertising its callback identity — under the override instead of
    /// silently reverting into the source project.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub state_root: Option<std::path::PathBuf>,
    pub current_site_id: String,
    pub origin_site_id: String,
    /// Full engine principal from the original `PlanContext`.
    /// Carries scopes / delegation envelope so the resumed thread is
    /// re-planned under the same principal that launched it.
    pub requested_by: EffectivePrincipal,
    /// `ExecutionHints` from the original `PlanContext`. Carried
    /// verbatim so executor-specific flags survive resume.
    pub execution_hints: ExecutionHints,
    /// Immutable daemon-authored scheduler coordinate. Required as an
    /// explicit nullable field so persisted resume authority cannot silently
    /// lose whether this chain belongs to a scheduled fire.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub scheduled_fire: Option<ryeos_engine::contracts::ScheduledFireContext>,
    /// Composed CHILD `effective_caps` captured at original spawn time. The
    /// reconciler re-mints a callback token for the resumed subprocess and
    /// the daemon enforces caps on every callback dispatch — this set is
    /// what gets enforced. Empty `Vec` means deny-all.
    ///
    pub effective_caps: Vec<String>,
    /// Delegating parent's effective capability ceiling for a follow/detached
    /// child. This is distinct from the child's own `effective_caps`; recovery
    /// must reapply the same parent bound without ever treating parent grants
    /// as capabilities held by the child.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub parent_delegation_caps: Option<Vec<String>>,
    /// Bound on the workload authority of every tool call made from this
    /// thread's tree. Sealed into the admitted launch capsule and carried on
    /// the thread's callback bearer; recovery and continuation copy it, a
    /// spawn only narrows it. Required: only a launch with no parent
    /// execution context states `Unbounded`.
    pub thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    /// Parent workspace generation a detached child reads as data. This is
    /// the reader's record of what the process saw: the project authority
    /// describes the child's own pinned workspace, which the process is never
    /// given, while the process sees a private scratch copy of this
    /// generation. It is
    /// mounted read-only into the child's process by hash, re-attached on
    /// recovery, sealed into the admitted launch capsule, and its objects stay
    /// reachable for GC exactly while the thread is live. Required-nullable:
    /// `None` states the launch received no workspace input.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub workspace_input: Option<ryeos_state::objects::WorkspaceGenerationPair>,
    /// Chain root of the session this launch originated from. A detached
    /// child records its parent session's chain here; a continuation copies
    /// it. Required-nullable: `None` states no session origin.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub evaluator_origin_chain: Option<String>,
    /// Persisted executor identity (`native:<binary>`) of the runtime that
    /// launched this thread. Runtime-registry (delegate) kinds — directive,
    /// graph — carry no item `executor_id`, so a continuation successor
    /// reconstructs its launch identity from this. Captured at fresh managed
    /// launch; preferred over re-deriving from the registry so a later default
    /// change cannot silently switch runtimes.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub executor_ref: Option<String>,
    /// Persisted canonical ref (`runtime:<name>`) of the runtime that launched
    /// this thread, so a successor reattaches by-ref rather than re-resolving
    /// the default for the kind.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub runtime_ref: Option<String>,
    /// Identity of the live project directory as the launch admitted it, read
    /// from the open directory's descriptor with the boot it was read in.
    /// Present exactly when `project_authority` is a live project. Resume
    /// compares it with the re-admitted directory only within the same boot;
    /// across a reboot the numbers prove nothing and are not compared. A
    /// continuation copies it from its source unchanged.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub live_root_identity: Option<lillux::DirectoryIdentity>,
    /// The workspace a fixed route confined the launch to, when its live root
    /// was admitted through the confined walk below that workspace instead of
    /// a registration. Present only for a live project. Resume admits the
    /// root the same way against this workspace, and never falls back to a
    /// registration. A continuation and a spawned child copy it from the run
    /// they continue or belong to.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub confined_workspace: Option<PathBuf>,
}

impl ResumeContext {
    /// The live root identity a launch records: the identity of the directory
    /// its admission opened, read from the descriptor the provenance holds,
    /// and nothing for any authority that is not a live project. A live
    /// authority whose provenance holds no admitted directory is refused: the
    /// identity is never taken from a second open of the path. A continuation
    /// copies its source's value instead of calling this.
    pub fn live_root_identity_for(
        project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
        provenance: &crate::execution_provenance::ExecutionProvenance,
    ) -> anyhow::Result<Option<lillux::DirectoryIdentity>> {
        if !matches!(
            project_authority,
            ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. }
        ) {
            return Ok(None);
        }
        provenance
            .admitted_live_root_identity()?
            .map(Some)
            .ok_or_else(|| {
                anyhow::anyhow!("a live project launch holds no admitted directory of its root")
            })
    }

    /// The live root identity a spawned child records. A child borrows its
    /// parent's workspace and shares the parent's admitted directory, so the
    /// identity is read from that held directory. The child is refused when
    /// the path its authority names no longer opens that same directory: a
    /// folder replaced between the parent's launch and the child's is not the
    /// project the parent was admitted on, and nothing runs in it.
    pub fn live_root_identity_for_child(
        project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
        provenance: &crate::execution_provenance::ExecutionProvenance,
    ) -> anyhow::Result<Option<lillux::DirectoryIdentity>> {
        let Some(held) = Self::live_root_identity_for(project_authority, provenance)? else {
            return Ok(None);
        };
        let ryeos_state::objects::ExecutionProjectAuthority::LiveProject { canonical_root, .. } =
            project_authority
        else {
            return Ok(None);
        };
        let now = lillux::PinnedDirectory::open(canonical_root)
            .with_context(|| {
                format!(
                    "open live project root {} to check it is still the admitted directory",
                    canonical_root.display()
                )
            })?
            .map(|directory| lillux::DirectoryIdentity::of(&directory))
            .transpose()?;
        if now != Some(held.clone()) {
            anyhow::bail!(
                "live_root_replaced: the live project root {} is no longer the directory its launch was admitted on",
                canonical_root.display()
            );
        }
        Ok(Some(held))
    }

    /// A fixture's live root identity, read by opening the root now. Tests
    /// only: a launch takes it from the directory its admission held.
    #[cfg(any(test, feature = "test-support"))]
    pub fn live_root_identity_for_test(
        project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    ) -> anyhow::Result<Option<lillux::DirectoryIdentity>> {
        let ryeos_state::objects::ExecutionProjectAuthority::LiveProject { canonical_root, .. } =
            project_authority
        else {
            return Ok(None);
        };
        let directory = lillux::PinnedDirectory::open(canonical_root)?
            .ok_or_else(|| anyhow::anyhow!("fixture root is not a directory"))?;
        Ok(Some(lillux::DirectoryIdentity::of(&directory)?))
    }

    /// Return the exact captured principal identifier for resumed planning and
    /// row authority. The captured `EffectivePrincipal` is exhaustive, so a
    /// resume never needs to invent a fallback identity.
    pub fn principal_identifier(&self) -> &str {
        self.requested_by.acting_fingerprint()
    }

    /// Snapshot that can reconstruct this project as a fresh, non-lineage
    /// workspace. A locally pinned snapshot wins; a pushed-root snapshot is an
    /// equivalent immutable source when a borrowed child must not inherit the
    /// parent's pushed-head ownership semantics.
    pub fn durable_project_snapshot_hash(&self) -> Option<&str> {
        self.original_snapshot_hash.as_deref().or_else(|| {
            self.original_pushed_head_ref
                .as_ref()
                .map(|pinned| pinned.snapshot_hash.as_str())
        })
    }

    /// Verify the exact typed authority transition for a continuation.
    ///
    /// Machine/follow successors inherit the complete admitted launch
    /// envelope. An operator follow-up may replace only its stimulus and
    /// authenticated caller principal. Either form may additionally advance a
    /// pinned COW source to the exact terminal generation produced by that
    /// source. No other project, capability, runtime, or invocation field may
    /// drift.
    pub(crate) fn validate_continuation_transition_from(
        &self,
        source: &Self,
        source_result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
        transition_kind: ContinuationAuthorityTransitionKind,
    ) -> anyhow::Result<()> {
        if let Some(generation) = source_result_generation {
            generation.validate()?;
        }
        let transition = match source_result_generation {
            Some(generation) => {
                ryeos_state::objects::OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &generation.snapshot_hash,
                }
            }
            None => ryeos_state::objects::OperationalProjectAuthorityTransition::InheritContinuation,
        };
        let mut expected = source.clone();
        expected.project_authority = match source_result_generation
            .and_then(|generation| generation.output_capture_hash.as_deref())
        {
            Some(capture_hash) => source
                .project_authority
                .transition_operational_generation_with_workspace_capture(
                    transition,
                    capture_hash,
                )?,
            None => source
                .project_authority
                .transition_operational_generation(transition)?,
        };
        if let Some(generation) = source_result_generation {
            expected.original_snapshot_hash = Some(generation.snapshot_hash.clone());
            expected.original_pushed_head_ref = None;
        }
        match &transition_kind {
            ContinuationAuthorityTransitionKind::Inherit => {}
            ContinuationAuthorityTransitionKind::OperatorFollowUp => {
                expected.parameters = self.parameters.clone();
                expected.requested_by = self.requested_by.clone();
            }
            ContinuationAuthorityTransitionKind::OperatorRebind { names } => {
                expected.parameters = self.parameters.clone();
                expected.requested_by = self.requested_by.clone();
                if names.is_empty() {
                    anyhow::bail!("an operator rebind continuation names no ref binding");
                }
                for name in names {
                    // A rebind names a different item at a binding the
                    // operator states; an unchanged or dropped entry is not
                    // one, so the named set is exactly what changed.
                    let rebound = self.ref_bindings.get(name).ok_or_else(|| {
                        anyhow::anyhow!(
                            "operator rebind continuation states no ref binding `{name}`"
                        )
                    })?;
                    if source.ref_bindings.get(name) == Some(rebound) {
                        anyhow::bail!(
                            "operator rebind continuation leaves ref binding `{name}` unchanged"
                        );
                    }
                    expected.ref_bindings.insert(name.clone(), rebound.clone());
                }
            }
        }
        if self != &expected {
            anyhow::bail!(
                "continuation launch authority differs from the admitted source outside its declared typed transition"
            );
        }
        self.authoritative_project_identity()?;
        Ok(())
    }

    /// Canonical project identity persisted into authoritative thread
    /// snapshots. This deliberately distinguishes every ProjectContext shape:
    /// local paths retain their path attribution and optional immutable launch
    /// pin, while remote/reference contexts must resolve to an immutable CAS
    /// snapshot before a continuation can be committed.
    pub fn authoritative_project_identity(
        &self,
    ) -> anyhow::Result<(Option<PathBuf>, Option<String>)> {
        ryeos_state::external_content::products::composition::validate_product_selection_inputs(
            &self.product_selections,
        )?;
        // Remote-origin provenance survives local recovery. Locality is checked
        // against the serving node by product admission, never by comparing the
        // origin with the current placement or rewriting either identity here.
        if !self.product_selections.is_empty() && self.scheduled_fire.is_some() {
            anyhow::bail!(
                "product selectors are retained only for unscheduled roots in the first composition lane"
            );
        }
        if let Some(scheduled_fire) = &self.scheduled_fire {
            scheduled_fire
                .validate()
                .context("validate resumed scheduled fire context")?;
        }
        self.project_authority.validate()?;
        self.lifecycle_authority.validate()?;
        if let Some(input) = &self.workspace_input {
            input.validate()?;
        }
        if let Some(chain) = &self.evaluator_origin_chain
            && (chain.is_empty() || chain.trim() != chain || chain.chars().any(char::is_control))
        {
            anyhow::bail!("resume evaluator origin chain is empty, untrimmed, or control-bearing");
        }
        if let Some(identity) = &self.stable_project_identity {
            identity.validate()?;
        }
        match self.project_authority.environment() {
            ryeos_state::objects::EnvironmentAuthority::ProjectOverlay {
                source_identity, ..
            } => {
                let authority_root = self
                    .project_authority
                    .project_root_projection()
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "project-overlay environment authority has no local project root"
                        )
                    })?;
                let overlay_root = self.local_overlay_root.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "project-overlay environment authority has no sealed local overlay root"
                    )
                })?;
                if overlay_root != authority_root {
                    anyhow::bail!(
                        "sealed local overlay root {} contradicts project authority root {}",
                        overlay_root.display(),
                        authority_root.display()
                    );
                }
                let expected_source = format!("dotenv:{}", overlay_root.join(".env").display());
                if source_identity != &expected_source {
                    anyhow::bail!(
                        "project-overlay source identity {source_identity:?} contradicts sealed root {}",
                        overlay_root.display()
                    );
                }
            }
            ryeos_state::objects::EnvironmentAuthority::None
            | ryeos_state::objects::EnvironmentAuthority::Vault { .. }
            | ryeos_state::objects::EnvironmentAuthority::Delegated { .. }
            | ryeos_state::objects::EnvironmentAuthority::ProviderEnvironment {
                declared_names: _,
                recipient_principal: _,
                recipient_scopes: _,
                name_authority: _,
            } => {
                if self.local_overlay_root.is_some() {
                    anyhow::bail!(
                        "launch authority without a project overlay carries a local overlay root"
                    );
                }
            }
        }
        match (&self.project_authority, &self.project_context) {
            (
                ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. },
                ProjectContext::None,
            ) => {
                if self.stable_project_identity.is_some() {
                    anyhow::bail!(
                        "projectless execution authority cannot carry stable project identity"
                    );
                }
                if self.live_root_identity.is_some() {
                    anyhow::bail!(
                        "projectless execution authority cannot carry a live root identity"
                    );
                }
                if self.confined_workspace.is_some() {
                    anyhow::bail!(
                        "projectless execution authority cannot be confined to a workspace"
                    );
                }
                if self.durable_project_snapshot_hash().is_some() {
                    anyhow::bail!(
                        "projectless execution authority cannot carry a project snapshot"
                    );
                }
                Ok((None, None))
            }
            (
                ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
                    canonical_root, ..
                },
                ProjectContext::LocalPath { path },
            ) => {
                if path != canonical_root {
                    anyhow::bail!(
                        "live project context {} contradicts canonical authority root {}",
                        path.display(),
                        canonical_root.display()
                    );
                }
                let expected_identity =
                    StableProjectIdentity::from_path(canonical_root, &self.origin_site_id)?;
                match &self.stable_project_identity {
                    Some(identity) if identity == &expected_identity => {}
                    None if self.lifecycle_authority.recovery
                        != ryeos_state::objects::ExecutionRecoveryAuthority::RestartRecoverable => {
                    }
                    Some(_) => anyhow::bail!(
                        "stable project identity contradicts live project authority root"
                    ),
                    None => anyhow::bail!(
                        "restartable live project authority has no stable project identity"
                    ),
                }
                if self.durable_project_snapshot_hash().is_some() {
                    anyhow::bail!("live project authority contradicts immutable snapshot pin");
                }
                if self.live_root_identity.is_none() {
                    anyhow::bail!("live project authority has no live root identity");
                }
                Ok((Some(canonical_root.clone()), None))
            }
            (
                ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                    display_path,
                    snapshot_hash,
                    ..
                },
                ProjectContext::LocalPath { .. } | ProjectContext::SnapshotHash { .. },
            ) => {
                if self.durable_project_snapshot_hash() != Some(snapshot_hash.as_str()) {
                    anyhow::bail!("pinned project authority contradicts durable launch snapshot");
                }
                if self.live_root_identity.is_some() {
                    anyhow::bail!("pinned project authority cannot carry a live root identity");
                }
                if self.confined_workspace.is_some() {
                    anyhow::bail!("pinned project authority cannot be confined to a workspace");
                }
                Ok((display_path.clone(), Some(snapshot_hash.clone())))
            }
            _ => anyhow::bail!(
                "project_context {:?} has no exact immutable execution authority",
                self.project_context
            ),
        }
    }
}

/// The continuation authority changes admitted by the lifecycle.
///
/// This tag is supplied by the already-separated machine/follow and
/// operator state boundaries; it is never inferred from changed fields in an
/// untrusted successor envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContinuationAuthorityTransitionKind {
    Inherit,
    OperatorFollowUp,
    /// An operator follow-up that also binds a different item at each named
    /// ref binding. The successor keeps the admitted program and re-admits
    /// only what launch preparation derives from those bindings.
    OperatorRebind {
        names: std::collections::BTreeSet<String>,
    },
}

impl RuntimeLaunchMetadata {
    pub fn lifecycle_authority(
        &self,
    ) -> anyhow::Result<Option<ryeos_state::objects::ExecutionLifecycleAuthority>> {
        match (
            self.launch_driver,
            self.in_process_lifecycle_authority,
            self.resume_context
                .as_ref()
                .map(|resume| resume.lifecycle_authority),
        ) {
            (
                Some(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler),
                Some(authority),
                None,
            ) => {
                authority.validate()?;
                Ok(Some(authority))
            }
            (Some(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler), _, _) => {
                anyhow::bail!("in-process launch has contradictory lifecycle authority")
            }
            (_, None, authority) => Ok(authority),
            (_, Some(_), _) => {
                anyhow::bail!("non-in-process launch carries in-process lifecycle authority")
            }
        }
    }

    /// Merge subprocess-produced attempt facts into launch authority already
    /// seeded at admission. Overlapping durable fields must agree exactly;
    /// missing attempt fields inherit the authoritative value. Isolation is an
    /// attempt fact and may be replaced by the newly compiled attempt.
    pub fn merge_for_process_attach(&self, attempt: &Self) -> anyhow::Result<Self> {
        if self.schema_version != LAUNCH_METADATA_SCHEMA_VERSION
            || attempt.schema_version != LAUNCH_METADATA_SCHEMA_VERSION
        {
            anyhow::bail!("cannot merge non-current launch metadata at process attach");
        }

        fn exact<T>(
            label: &str,
            authoritative: &Option<T>,
            attempt: &Option<T>,
        ) -> anyhow::Result<Option<T>>
        where
            T: Clone + Serialize,
        {
            if let (Some(authoritative), Some(attempt)) = (authoritative, attempt)
                && serde_json::to_value(authoritative)? != serde_json::to_value(attempt)?
            {
                anyhow::bail!("process attach changed admitted {label}");
            }
            Ok(authoritative.clone().or_else(|| attempt.clone()))
        }

        let merged = Self {
            schema_version: LAUNCH_METADATA_SCHEMA_VERSION,
            admitted_policy_generation: {
                // An attempt carries no admission of its own: its value is the
                // node's generation at attach time, which may have moved since
                // the launch was admitted. The admitted value stands.
                self.admitted_policy_generation.clone()
            },
            launch_driver: exact("launch driver", &self.launch_driver, &attempt.launch_driver)?,
            in_process_lifecycle_authority: exact(
                "in-process lifecycle authority",
                &self.in_process_lifecycle_authority,
                &attempt.in_process_lifecycle_authority,
            )?,
            cancellation_mode: exact(
                "cancellation policy",
                &self.cancellation_mode,
                &attempt.cancellation_mode,
            )?,
            native_resume: exact(
                "native-resume policy",
                &self.native_resume,
                &attempt.native_resume,
            )?,
            checkpoint_dir: exact(
                "checkpoint directory",
                &self.checkpoint_dir,
                &attempt.checkpoint_dir,
            )?,
            resume_context: exact(
                "resume authority",
                &self.resume_context,
                &attempt.resume_context,
            )?,
            continuation_source_thread_id: exact(
                "continuation source",
                &self.continuation_source_thread_id,
                &attempt.continuation_source_thread_id,
            )?,
            continuation_runtime_bootstrap: exact(
                "continuation runtime bootstrap",
                &self.continuation_runtime_bootstrap,
                &attempt.continuation_runtime_bootstrap,
            )?,
            sealed_root_request: exact(
                "sealed admitted request",
                &self.sealed_root_request,
                &attempt.sealed_root_request,
            )?,
            admitted_project_authority: exact(
                "admitted project authority",
                &self.admitted_project_authority,
                &attempt.admitted_project_authority,
            )?,
            admitted_artifact_identity: exact(
                "admitted launch artifacts",
                &self.admitted_artifact_identity,
                &attempt.admitted_artifact_identity,
            )?,
            admitted_launch_capsule_schema: exact(
                "admitted launch capsule schema",
                &self.admitted_launch_capsule_schema,
                &attempt.admitted_launch_capsule_schema,
            )?,
            admitted_execution_closure: exact(
                "admitted prepared launch",
                &self.admitted_execution_closure,
                &attempt.admitted_execution_closure,
            )?,
            execution_realization_hash: exact(
                "execution realization",
                &self.execution_realization_hash,
                &attempt.execution_realization_hash,
            )?,
            follow_parent_context: exact(
                "follow parent authority",
                &self.follow_parent_context,
                &attempt.follow_parent_context,
            )?,
            follow_launch_window: exact(
                "follow launch window",
                &self.follow_launch_window,
                &attempt.follow_launch_window,
            )?,
            isolation: attempt.isolation.clone().or_else(|| self.isolation.clone()),
            accounting_scope: exact(
                "accounting scope",
                &self.accounting_scope,
                &attempt.accounting_scope,
            )?,
            effect_authority: exact(
                "durable effect authority",
                &self.effect_authority,
                &attempt.effect_authority,
            )?,
            covering_authority: exact(
                "covering authority",
                &self.covering_authority,
                &attempt.covering_authority,
            )?,
            deadline_hold_back_ms: exact(
                "deadline hold-back",
                &self.deadline_hold_back_ms,
                &attempt.deadline_hold_back_ms,
            )?,
            deadline_reserve_ms: exact(
                "deadline reserve",
                &self.deadline_reserve_ms,
                &attempt.deadline_reserve_ms,
            )?,
        };
        merged.validate()?;
        Ok(merged)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema_version != LAUNCH_METADATA_SCHEMA_VERSION {
            anyhow::bail!(
                "launch metadata schema {} is not current schema {}",
                self.schema_version,
                LAUNCH_METADATA_SCHEMA_VERSION
            );
        }
        if self.admitted_policy_generation.is_empty()
            || self.admitted_policy_generation.trim() != self.admitted_policy_generation
            || self
                .admitted_policy_generation
                .chars()
                .any(char::is_control)
        {
            anyhow::bail!("launch metadata has no admitted policy generation");
        }
        if self.launch_driver == Some(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
        {
            let lifecycle_authority = self.in_process_lifecycle_authority.ok_or_else(|| {
                anyhow::anyhow!("in-process handler launch metadata has no lifecycle authority")
            })?;
            lifecycle_authority.validate()?;
            if lifecycle_authority
                != ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_NON_RECOVERABLE
            {
                anyhow::bail!(
                    "in-process handler lifecycle authority must be daemon-owned and non-recoverable"
                );
            }
            if self.cancellation_mode.is_some()
                || self.native_resume.is_some()
                || self.checkpoint_dir.is_some()
                || self.resume_context.is_some()
                || self.continuation_source_thread_id.is_some()
                || self.continuation_runtime_bootstrap.is_some()
                || self.sealed_root_request.is_some()
                || self.admitted_project_authority.is_some()
                || self.admitted_artifact_identity.is_some()
                || self.admitted_launch_capsule_schema.is_some()
                || self.admitted_execution_closure.is_some()
                || self.execution_realization_hash.is_some()
                || self.follow_parent_context.is_some()
                || self.follow_launch_window.is_some()
                || self.isolation.is_some()
                || self.effect_authority.is_some()
                || self.deadline_hold_back_ms.is_some()
                || self.deadline_reserve_ms.is_some()
            {
                anyhow::bail!(
                    "in-process handler launch metadata contains subprocess-only authority"
                );
            }
        } else if self.in_process_lifecycle_authority.is_some() {
            anyhow::bail!(
                "in-process lifecycle authority requires the in-process handler launch driver"
            );
        }
        if let Some(resume) = &self.resume_context {
            resume.authoritative_project_identity()?;
        }
        if let Some(effect_authority) = &self.effect_authority {
            effect_authority.validate()?;
            if self.launch_driver
                != Some(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
                || self.resume_context.is_none()
                || self.sealed_root_request.is_none()
            {
                anyhow::bail!("durable effect authority requires a sealed managed runtime launch");
            }
        }
        if self.resume_context.is_some() && self.launch_driver.is_none() {
            anyhow::bail!("recoverable launch metadata has no admitted launch driver");
        }
        if self.sealed_root_request.is_some() && self.resume_context.is_none() {
            anyhow::bail!("sealed launch metadata has no resume authority");
        }
        if self.sealed_root_request.is_some() && self.admitted_project_authority.is_none() {
            anyhow::bail!("sealed launch metadata has no immutable admitted project authority");
        }
        if self.sealed_root_request.is_some() && self.admitted_artifact_identity.is_none() {
            anyhow::bail!("sealed launch metadata has no immutable admitted artifact identity");
        }
        if self.sealed_root_request.is_some() && self.execution_realization_hash.is_none() {
            anyhow::bail!("sealed launch metadata has no admitted execution realization");
        }
        if let Some(hash) = &self.execution_realization_hash {
            ryeos_state::objects::thread_snapshot::validate_canonical_hash(
                "launch metadata execution realization hash",
                hash,
            )?;
            if self.sealed_root_request.is_none() {
                anyhow::bail!(
                    "launch metadata has an execution realization without a sealed request"
                );
            }
        }
        if self.sealed_root_request.is_none() && self.admitted_project_authority.is_some() {
            anyhow::bail!(
                "launch metadata has admitted project authority without a sealed request"
            );
        }
        if self.sealed_root_request.is_none() && self.admitted_artifact_identity.is_some() {
            anyhow::bail!("launch metadata has admitted artifacts without a sealed request");
        }
        if let Some(schema) = self.admitted_launch_capsule_schema {
            if schema != ryeos_state::objects::ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION {
                anyhow::bail!(
                    "admitted launch capsule is not the exact current contract: stored schema={schema}, current schema={}",
                    ryeos_state::objects::ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION
                );
            }
            if self.sealed_root_request.is_none() {
                anyhow::bail!("launch metadata has a capsule schema without a sealed request");
            }
        }
        if self.sealed_root_request.is_some() && self.admitted_launch_capsule_schema.is_none() {
            anyhow::bail!("sealed launch metadata has no admitted capsule schema");
        }
        if let Some(admitted) = &self.admitted_project_authority {
            admitted.validate()?;
        }
        if let Some(artifacts) = &self.admitted_artifact_identity {
            artifacts.validate()?;
            if self.launch_driver != Some(artifacts.launch_driver()) {
                anyhow::bail!("admitted artifact identity contradicts launch driver");
            }
        }
        if let Some(resume) = &self.resume_context {
            validate_canonical_capabilities("effective capabilities", &resume.effective_caps)?;
            if let Some(parent_caps) = &resume.parent_delegation_caps {
                validate_canonical_capabilities("parent delegation capabilities", parent_caps)?;
            } else if self.follow_parent_context.is_some() {
                anyhow::bail!(
                    "persisted parent execution context has no parent delegation capabilities"
                );
            }
        }
        if self.follow_launch_window.is_some() && self.follow_parent_context.is_none() {
            anyhow::bail!("follow launch window has no parent execution context");
        }
        if self.continuation_source_thread_id.is_some() && self.resume_context.is_none() {
            anyhow::bail!("continuation launch metadata has no resume authority");
        }
        if self.continuation_runtime_bootstrap.is_some()
            && self.continuation_source_thread_id.is_none()
        {
            anyhow::bail!("continuation runtime bootstrap has no continuation source");
        }
        if self.sealed_root_request.is_some() {
            self.admitted_launch_capsule()?;
        }
        Ok(())
    }

    /// Build metadata from a finalized engine `SubprocessSpec`.
    ///
    /// Captures the compiled stop policy (`native_async`, else the
    /// execution-config policy) and the `native_resume` policy, both of
    /// which are spec-level
    /// `DecorateSpec`-phase outputs the daemon needs to route
    /// shutdown / resume without re-loading the spec.
    ///
    /// `checkpoint_dir` is left `None` here — it's a daemon-allocated
    /// path that depends on the spawn-time thread state directory. The
    /// runner fills it in via [`Self::with_checkpoint_dir`] after
    /// allocation.
    pub fn from_spec(
        spec: &PlanSubprocessSpec,
        admitted_policy_generation: impl Into<String>,
    ) -> Self {
        Self {
            // The plan describes the subprocess, not which admitted daemon
            // boundary owns it. The caller seals ManagedRuntime versus
            // DirectItemExecutor before thread birth.
            cancellation_mode: spec.execution.stop_policy(),
            native_resume: spec.execution.native_resume.clone(),
            ..Self::base(admitted_policy_generation.into())
        }
    }

    /// True when this carries no spawn-time metadata — i.e. a wire caller (a UDS
    /// `runtime.attach_process` self-attach, which sends only thread identity) let the
    /// fields default. `attach_process` uses this to avoid clobbering metadata
    /// already seeded on the row at spawn (resume context).
    pub fn is_empty(&self) -> bool {
        self.cancellation_mode.is_none()
            && self.launch_driver.is_none()
            && self.in_process_lifecycle_authority.is_none()
            && self.native_resume.is_none()
            && self.checkpoint_dir.is_none()
            && self.resume_context.is_none()
            && self.continuation_source_thread_id.is_none()
            && self.continuation_runtime_bootstrap.is_none()
            && self.sealed_root_request.is_none()
            && self.admitted_project_authority.is_none()
            && self.admitted_artifact_identity.is_none()
            && self.admitted_launch_capsule_schema.is_none()
            && self.admitted_execution_closure.is_none()
            && self.execution_realization_hash.is_none()
            && self.follow_parent_context.is_none()
            && self.follow_launch_window.is_none()
            && self.isolation.is_none()
            && self.accounting_scope.is_none()
            && self.effect_authority.is_none()
            && self.deadline_hold_back_ms.is_none()
            && self.deadline_reserve_ms.is_none()
    }

    /// Build the immutable CAS launch closure at admission. The runtime ledger
    /// remains the operational copy; this object is the authoritative,
    /// chain-reachable identity used to prove recovery did not re-resolve
    /// mutable source. Spawn-attempt isolation provenance is deliberately not
    /// part of this object: it is compiled after birth and remains an audited
    /// attempt fact, while this capsule must be atomically rooted by birth.
    pub fn admitted_launch_capsule(
        &self,
    ) -> anyhow::Result<Option<ryeos_state::objects::AdmittedLaunchCapsule>> {
        let Some(sealed) = self.sealed_root_request.as_ref() else {
            return Ok(None);
        };
        let resume = self
            .resume_context
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("sealed launch has no persisted resume authority"))?;
        if let Err(error) = sealed.validate_invocation_against_resume(resume) {
            let role = if self.continuation_source_thread_id.is_some() {
                "continuation successor"
            } else {
                "launch source"
            };
            anyhow::bail!("{role} admitted capsule invocation/resume validation: {error:#}");
        }
        let admitted_project_authority = self
            .admitted_project_authority
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("sealed launch has no admitted project authority"))?;
        if sealed.project_authority() != admitted_project_authority {
            anyhow::bail!("sealed invocation and admitted project authority disagree");
        }
        let mut effective_caps = resume.effective_caps.clone();
        effective_caps.sort();
        effective_caps.dedup();
        let exact_program = sealed.admitted_program_value()?;
        let source_binding_hash =
            ryeos_state::objects::AdmittedLaunchCapsule::source_binding_hash_in_program(
                &exact_program,
            )?;
        let capsule = ryeos_state::objects::AdmittedLaunchCapsule {
            schema: self
                .admitted_launch_capsule_schema
                .ok_or_else(|| anyhow::anyhow!("sealed launch has no admitted capsule schema"))?,
            kind: "admitted_launch_capsule".to_string(),
            exact_program,
            exact_program_hash: sealed.admitted_program_hash()?,
            sealed_invocation: serde_json::to_value(sealed)
                .context("serialize sealed admitted invocation")?,
            project_authority: admitted_project_authority.clone(),
            lifecycle_authority: resume.lifecycle_authority,
            launch_driver: self
                .launch_driver
                .ok_or_else(|| anyhow::anyhow!("sealed launch has no admitted launch driver"))?,
            artifact_identity: self.admitted_artifact_identity.clone().ok_or_else(|| {
                anyhow::anyhow!("sealed launch has no admitted artifact identity")
            })?,
            execution_closure: self.admitted_execution_closure.clone().ok_or_else(|| {
                anyhow::anyhow!("sealed launch has no admitted execution closure")
            })?,
            execution_realization_hash: self.execution_realization_hash.clone().ok_or_else(
                || anyhow::anyhow!("sealed launch has no admitted execution realization"),
            )?,
            source_binding_hash,
            accounting_scope: self.accounting_scope.clone(),
            thread_ceiling: resume.thread_ceiling,
            workspace_input: resume.workspace_input.clone(),
            evaluator_origin_chain: resume.evaluator_origin_chain.clone(),
            effective_caps,
            parent_delegation_caps: resume.parent_delegation_caps.clone(),
            runtime_ref: sealed.runtime_ref().to_string(),
            executor_ref: sealed.executor_ref().to_string(),
        };
        capsule.validate()?;
        Ok(Some(capsule))
    }

    /// Seal the daemon-minted accounting scope for this launch.
    pub fn with_accounting_scope(
        mut self,
        scope: ryeos_state::objects::AdmittedAccountingScope,
    ) -> Self {
        self.accounting_scope = Some(scope);
        self
    }

    /// Set the daemon-allocated checkpoint directory.
    pub fn with_checkpoint_dir(mut self, dir: PathBuf) -> Self {
        self.checkpoint_dir = Some(dir);
        self
    }

    /// Set the replay-aware `native_resume` policy. Runtime-registry launches
    /// read it from the serving runtime's YAML; the subprocess path reads it
    /// from the spec.
    pub fn with_native_resume(mut self, spec: NativeResumeSpec) -> Self {
        self.native_resume = Some(spec);
        self
    }

    /// Set the resume context (origin params + project context) so
    /// `reconcile.rs` can re-spawn this thread after a daemon restart.
    pub fn with_resume_context(mut self, ctx: ResumeContext) -> Self {
        self.resume_context = Some(ctx);
        self
    }

    pub fn with_admitted_policy_generation(mut self, digest: impl Into<String>) -> Self {
        self.admitted_policy_generation = digest.into();
        self
    }

    pub fn with_launch_driver(
        mut self,
        driver: ryeos_state::objects::ExecutionLaunchDriver,
    ) -> Self {
        self.launch_driver = Some(driver);
        self
    }

    pub fn with_in_process_lifecycle_authority(
        mut self,
        authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    ) -> Self {
        self.in_process_lifecycle_authority = Some(authority);
        self
    }

    pub fn with_admitted_artifact_identity(
        mut self,
        identity: ryeos_state::objects::AdmittedLaunchArtifactIdentity,
    ) -> Self {
        self.admitted_artifact_identity = Some(identity);
        self
    }

    pub fn with_admitted_execution_closure(
        mut self,
        closure: ryeos_state::objects::AdmittedExecutionClosure,
    ) -> Self {
        self.admitted_execution_closure = Some(closure);
        self
    }

    pub fn with_execution_realization_hash(mut self, hash: String) -> Self {
        self.execution_realization_hash = Some(hash);
        self
    }

    pub fn admitted_launch_authority(
        &self,
    ) -> anyhow::Result<Option<ryeos_state::objects::AdmittedLaunchAuthority>> {
        let Some(sealed) = self.sealed_root_request.as_ref() else {
            return Ok(None);
        };
        let resume = self
            .resume_context
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("sealed launch has no persisted resume authority"))?;
        let mut effective_caps = resume.effective_caps.clone();
        effective_caps.sort();
        effective_caps.dedup();
        let authority = ryeos_state::objects::AdmittedLaunchAuthority {
            exact_program_hash: sealed.admitted_program_hash()?,
            project_authority: self.admitted_project_authority.clone().ok_or_else(|| {
                anyhow::anyhow!("sealed launch has no admitted project authority")
            })?,
            lifecycle_authority: resume.lifecycle_authority,
            launch_driver: self
                .launch_driver
                .ok_or_else(|| anyhow::anyhow!("sealed launch has no admitted launch driver"))?,
            artifact_identity: self.admitted_artifact_identity.clone().ok_or_else(|| {
                anyhow::anyhow!("sealed launch has no admitted artifact identity")
            })?,
            execution_closure: self.admitted_execution_closure.clone().ok_or_else(|| {
                anyhow::anyhow!("sealed launch has no admitted execution closure")
            })?,
            accounting_scope: self.accounting_scope.clone(),
            thread_ceiling: resume.thread_ceiling,
            workspace_input: resume.workspace_input.clone(),
            evaluator_origin_chain: resume.evaluator_origin_chain.clone(),
            effective_caps,
            parent_delegation_caps: resume.parent_delegation_caps.clone(),
            runtime_ref: sealed.runtime_ref().to_owned(),
            executor_ref: sealed.executor_ref().to_owned(),
        };
        authority.validate()?;
        Ok(Some(authority))
    }

    pub fn with_continuation_source(mut self, source_thread_id: impl Into<String>) -> Self {
        self.continuation_source_thread_id = Some(source_thread_id.into());
        self
    }

    pub fn with_continuation_runtime_bootstrap(
        mut self,
        bootstrap: ContinuationRuntimeBootstrap,
    ) -> Self {
        self.continuation_runtime_bootstrap = Some(bootstrap);
        self
    }

    /// Derive the durable launch seed for a continuation successor. Runtime
    /// policy and the exact admitted program survive the handoff. A
    /// replay-aware successor gets its own checkpoint directory rather than
    /// inheriting the source path.
    pub fn for_continuation_successor(
        &self,
        source_thread_id: &str,
        checkpoint_dir: PathBuf,
    ) -> Self {
        let admitted_project_authority = self
            .sealed_root_request
            .as_ref()
            .and(self.resume_context.as_ref())
            .map(|resume| resume.project_authority.clone());
        Self {
            schema_version: self.schema_version,
            launch_driver: self.launch_driver,
            in_process_lifecycle_authority: self.in_process_lifecycle_authority,
            cancellation_mode: self.cancellation_mode,
            native_resume: self.native_resume.clone(),
            checkpoint_dir: self.native_resume.as_ref().map(|_| checkpoint_dir),
            resume_context: self.resume_context.clone(),
            continuation_source_thread_id: Some(source_thread_id.to_string()),
            continuation_runtime_bootstrap: None,
            sealed_root_request: self.sealed_root_request.clone(),
            admitted_project_authority,
            admitted_artifact_identity: self.admitted_artifact_identity.clone(),
            admitted_launch_capsule_schema: self.admitted_launch_capsule_schema,
            admitted_execution_closure: self.admitted_execution_closure.clone(),
            execution_realization_hash: self.execution_realization_hash.clone(),
            follow_parent_context: None,
            follow_launch_window: None,
            // Isolation is compiled against one concrete spawn and verified
            // bundle generation. The successor receives fresh provenance when
            // its own launch plan is compiled.
            isolation: None,
            // A continuation is another segment of the same execution and
            // retains the execution budget authority it was admitted under
            // (no allowance reset).
            accounting_scope: self.accounting_scope.clone(),
            effect_authority: self.effect_authority.clone(),
            covering_authority: self.covering_authority.clone(),
            deadline_hold_back_ms: self.deadline_hold_back_ms,
            deadline_reserve_ms: self.deadline_reserve_ms,
            // A continuation is part of the same admitted launch.
            admitted_policy_generation: self.admitted_policy_generation.clone(),
        }
    }

    /// Project this thread's execution-level policy into a newly-created
    /// continuation successor.
    ///
    /// A continuation is another segment of the same managed execution, so its
    /// cancellation, native-resume, and exact admitted execution closure remain
    /// authoritative. The checkpoint directory and follow-child admission
    /// fields are owned by one concrete thread, however, and must never be
    /// copied to a different thread identity. Launch preparation allocates the
    /// successor's own checkpoint directory before it attaches.
    pub fn continuation_successor_seed(&self, resume_context: ResumeContext) -> Self {
        let admitted_project_authority = self
            .sealed_root_request
            .as_ref()
            .map(|_| resume_context.project_authority.clone());
        Self {
            launch_driver: self.launch_driver,
            in_process_lifecycle_authority: self.in_process_lifecycle_authority,
            cancellation_mode: self.cancellation_mode,
            native_resume: self.native_resume.clone(),
            resume_context: Some(resume_context),
            sealed_root_request: self.sealed_root_request.clone(),
            admitted_project_authority,
            admitted_artifact_identity: self.admitted_artifact_identity.clone(),
            admitted_launch_capsule_schema: self.admitted_launch_capsule_schema,
            admitted_execution_closure: self.admitted_execution_closure.clone(),
            execution_realization_hash: self.execution_realization_hash.clone(),
            // A continuation is another segment of the SAME execution and
            // retains the execution budget authority it was admitted under.
            // Dropping this would mint a fresh allowance per segment — the
            // exact "hard cap resets at every continuation" failure the
            // ledger exists to prevent (plan constraint 6, §10.3).
            accounting_scope: self.accounting_scope.clone(),
            effect_authority: self.effect_authority.clone(),
            covering_authority: self.covering_authority.clone(),
            deadline_hold_back_ms: self.deadline_hold_back_ms,
            deadline_reserve_ms: self.deadline_reserve_ms,
            // The seed is written by this build, in this build's format.
            schema_version: LAUNCH_METADATA_SCHEMA_VERSION,
            // A continuation is part of the same admitted launch, so it keeps
            // the policy generation that launch was admitted under.
            admitted_policy_generation: self.admitted_policy_generation.clone(),
            // A checkpoint directory belongs to one thread; launch preparation
            // allocates the successor's own before it attaches.
            checkpoint_dir: None,
            // The successor's source is recorded by the continuation that
            // attaches it, not by the seed.
            continuation_source_thread_id: None,
            // A runtime bootstrap is chosen for one successor by the caller
            // that builds it (`with_continuation_runtime_bootstrap`).
            continuation_runtime_bootstrap: None,
            // Follow-child admission is owned by one concrete thread and is
            // never copied to a different thread identity.
            follow_parent_context: None,
            follow_launch_window: None,
            // Isolation is compiled against one concrete spawn; the successor
            // receives its own when its launch plan is compiled.
            isolation: None,
        }
    }

    /// Require that this operational launch metadata still describes the
    /// launch `admitted` rooted in the state store.
    ///
    /// Launch metadata is the runtime database's working copy; the capsule is
    /// the authority. A continuation seed derived from metadata that drifted
    /// from its capsule would feed unadmitted bindings, closure or
    /// capabilities to whatever reads the seed next.
    pub fn require_admitted_by(
        &self,
        admitted: &ryeos_state::objects::AdmittedLaunchCapsule,
    ) -> anyhow::Result<()> {
        let operational = self.admitted_launch_capsule()?.ok_or_else(|| {
            anyhow::anyhow!("operational launch metadata has no admitted launch capsule")
        })?;
        if !admitted.same_continuation_admission(&operational)? {
            anyhow::bail!(
                "operational launch metadata differs from its authoritative CAS admission"
            );
        }
        Ok(())
    }

    /// Derive the launch seed of an operator rebind successor.
    ///
    /// `source_capsule` is the source's capsule as rooted in the state store.
    /// This metadata must still describe that capsule, or no seed is derived:
    /// the ordinary continuation makes the same comparison before it reads
    /// descriptors or credentials, and a rebind, which prepares the launch
    /// again from this seed, must not start from anything the capsule did
    /// not admit.
    ///
    /// The seed is otherwise the ordinary continuation seed: everything a
    /// continuation copies from its source (runtime policy, admitted closure,
    /// accounting scope, deadline hold-back, effect authority) is copied the
    /// same way. The one difference is the sealed invocation, rebased onto
    /// the ref bindings the operator named. The seed's closure and
    /// realization are still the source's; launch preparation replaces the
    /// binding-derived part and the state boundary compares the result with
    /// the source.
    pub fn operator_rebind_successor_seed(
        &self,
        source_thread_id: &str,
        source_capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
        resume_context: ResumeContext,
        handler_context: &crate::handler_context::HandlerContext,
        names: &std::collections::BTreeSet<String>,
    ) -> anyhow::Result<Self> {
        self.require_admitted_by(source_capsule)
            .with_context(|| format!("operator rebind source {source_thread_id}"))?;
        let sealed = self
            .sealed_root_request
            .as_ref()
            .ok_or_else(|| {
                anyhow::anyhow!("source {source_thread_id} has no admitted launch capsule")
            })?
            .for_operator_rebind_invocation(&resume_context, handler_context, names)?;
        Ok(self
            .continuation_successor_seed(resume_context)
            .with_continuation_source(source_thread_id)
            .with_sealed_root_request(sealed))
    }

    /// Record the principal (and grant digest, when grant-backed) that covered
    /// this thread's declared capabilities.
    /// Seal the share of the run deadline this thread leaves to its ancestors.
    pub fn with_deadline_hold_back_ms(mut self, hold_back_ms: u64) -> Self {
        self.deadline_hold_back_ms = Some(hold_back_ms);
        self
    }

    /// Carry a sealed reserve window into a seed built from a predecessor.
    pub fn with_deadline_reserve_ms(mut self, reserve_ms: u64) -> Self {
        self.deadline_reserve_ms = Some(reserve_ms);
        self
    }

    pub fn with_covering_authority(mut self, authority: CoveringAuthority) -> Self {
        self.covering_authority = Some(authority);
        self
    }

    pub fn with_sealed_root_request(mut self, request: SealedRootExecutionRequest) -> Self {
        self.set_sealed_root_request(request);
        self
    }

    pub fn set_sealed_root_request(&mut self, request: SealedRootExecutionRequest) {
        let first_seal = self.sealed_root_request.is_none();
        // Every continuation segment gets its own capsule. Bind the outer
        // admitted authority to the already-derived sealed invocation instead
        // of retaining the source segment's operational generation.
        self.admitted_project_authority = Some(request.project_authority().clone());
        if first_seal && self.admitted_launch_capsule_schema.is_none() {
            self.admitted_launch_capsule_schema =
                Some(ryeos_state::objects::ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION);
        }
        self.sealed_root_request = Some(request);
    }

    /// True iff the spec declared `native_resume`. NOTE: this is a
    /// pure factual check on the persisted spec — actual reconciler
    /// eligibility additionally requires `resume_context.is_some()`,
    /// and lives in `reconcile::decide_resume`.
    pub fn declares_native_resume(&self) -> bool {
        self.native_resume.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_engine::contracts::{
        ExecutionDecorations, NativeAsyncSpec, NativeResumeSpec, Principal,
    };
    use std::collections::HashMap;

    #[test]
    fn in_process_handler_metadata_has_exact_lifecycle_and_no_launch_capsule() {
        let metadata = RuntimeLaunchMetadata::default()
            .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
            .with_in_process_lifecycle_authority(
                ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_NON_RECOVERABLE,
            );
        metadata.validate().unwrap();
        assert!(metadata.admitted_launch_capsule().unwrap().is_none());

        let mut contradictory = metadata;
        contradictory.admitted_project_authority =
            Some(ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS);
        let error = contradictory.validate().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("contains subprocess-only authority")
        );
    }

    #[test]
    fn in_process_handler_metadata_rejects_missing_or_recoverable_lifecycle_authority() {
        let missing = RuntimeLaunchMetadata::default()
            .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler);
        assert!(
            missing
                .validate()
                .unwrap_err()
                .to_string()
                .contains("has no lifecycle authority")
        );

        let recoverable = RuntimeLaunchMetadata::default()
            .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
            .with_in_process_lifecycle_authority(
                ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
            );
        let error = recoverable
            .validate()
            .expect_err("in-process handlers must never acquire replay authority");
        let message = error.to_string();
        assert!(message.contains("daemon-owned"));
        assert!(message.contains("non-recoverable"));

        let no_driver = RuntimeLaunchMetadata::default().with_in_process_lifecycle_authority(
            ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_NON_RECOVERABLE,
        );
        assert!(
            no_driver
                .validate()
                .unwrap_err()
                .to_string()
                .contains("requires the in-process handler launch driver")
        );
    }

    #[test]
    fn launch_metadata_rejects_predecessor_schema_epoch() {
        let predecessor = RuntimeLaunchMetadata {
            schema_version: LAUNCH_METADATA_SCHEMA_VERSION - 1,
            ..RuntimeLaunchMetadata::default()
        };
        let error = predecessor.validate().unwrap_err();
        assert!(error.to_string().contains(&format!(
            "schema {} is not current schema {}",
            LAUNCH_METADATA_SCHEMA_VERSION - 1,
            LAUNCH_METADATA_SCHEMA_VERSION
        )));
    }

    #[test]
    fn launch_metadata_current_schema_requires_explicit_driver_and_in_process_authority_fields() {
        for field in [
            "launch_driver",
            "in_process_lifecycle_authority",
            "admitted_launch_capsule_schema",
            "continuation_runtime_bootstrap",
        ] {
            let mut value = serde_json::to_value(RuntimeLaunchMetadata::default()).unwrap();
            value
                .as_object_mut()
                .expect("launch metadata object")
                .remove(field);
            assert!(
                serde_json::from_value::<RuntimeLaunchMetadata>(value).is_err(),
                "current launch metadata accepted missing field {field}"
            );
        }
    }

    fn empty_spec() -> PlanSubprocessSpec {
        PlanSubprocessSpec {
            cmd: "/bin/true".to_string(),
            verified_command: None,
            args: Vec::new(),
            cwd: None,
            env: HashMap::new(),
            env_sources: HashMap::new(),
            stdin: None,
            timeout_secs: 60,
            execution: ExecutionDecorations::default(),
        }
    }

    fn local_principal() -> EffectivePrincipal {
        EffectivePrincipal::Local(Principal {
            fingerprint: "fp:test".to_string(),
            scopes: vec!["execute".to_string()],
        })
    }

    fn local_path_ctx() -> ProjectContext {
        ProjectContext::LocalPath {
            path: PathBuf::from("/tmp/proj"),
        }
    }

    fn resume_context(project_context: ProjectContext) -> ResumeContext {
        let stable_project_identity = match &project_context {
            ProjectContext::LocalPath { path } => {
                Some(StableProjectIdentity::from_path(path, "site:test").unwrap())
            }
            _ => None,
        };
        let project_authority = match &project_context {
            ProjectContext::None | ProjectContext::ProjectRef { .. } => {
                ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS
            }
            ProjectContext::LocalPath { path } => {
                ryeos_state::objects::ExecutionProjectAuthority::live(
                    path.clone(),
                    format!("local:{}", path.display()),
                    ryeos_state::objects::LiveProjectAccess::ReadWrite,
                    ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents(),
                    ryeos_state::objects::EnvironmentAuthority::None,
                    Vec::new(),
                )
                .unwrap()
            }
            ProjectContext::SnapshotHash { hash } => {
                ryeos_state::objects::ExecutionProjectAuthority::pinned(
                    format!("snapshot:{hash}"),
                    None,
                    hash.clone(),
                    ryeos_state::objects::PinnedProjectRealization::Cow {
                        terminal_publication:
                            ryeos_state::objects::PinnedTerminalPublication::Discard,
                    },
                    ryeos_state::objects::EnvironmentAuthority::None,
                    Vec::new(),
                )
                .unwrap()
            }
        };
        let original_snapshot_hash = project_authority
            .operational_snapshot_projection()
            .map(str::to_owned);
        let lifecycle_authority =
            ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE;
        let live_root_identity = matches!(
            &project_authority,
            ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. }
        )
        .then(|| lillux::DirectoryIdentity {
            boot_id: None,
            dev: 1,
            ino: 1,
        });
        ResumeContext {
            kind: "tool_run".to_string(),
            item_ref: "tool:test/run".to_string(),
            ref_bindings: BTreeMap::new(),
            product_selections: Vec::new(),
            launch_mode: "detached".to_string(),
            parameters: serde_json::json!({}),
            project_context,
            project_authority,
            lifecycle_authority,
            stable_project_identity,
            local_overlay_root: None,
            original_snapshot_hash,
            original_pushed_head_ref: None,
            state_root: None,
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            requested_by: local_principal(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            effective_caps: Vec::new(),
            parent_delegation_caps: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            workspace_input: None,
            evaluator_origin_chain: None,
            executor_ref: Some("native:test".to_string()),
            runtime_ref: None,
            live_root_identity,
            confined_workspace: None,
        }
    }

    #[test]
    fn a_stored_launch_metadata_must_state_its_admitted_policy_generation() {
        let metadata = RuntimeLaunchMetadata::default()
            .with_admitted_policy_generation(format!("sha256:{}", "b".repeat(64)));
        metadata.validate().unwrap();
        let mut value = serde_json::to_value(&metadata).unwrap();
        assert_eq!(
            serde_json::from_value::<RuntimeLaunchMetadata>(value.clone())
                .unwrap()
                .admitted_policy_generation,
            format!("sha256:{}", "b".repeat(64))
        );
        value
            .as_object_mut()
            .unwrap()
            .remove("admitted_policy_generation");
        assert!(serde_json::from_value::<RuntimeLaunchMetadata>(value).is_err());
    }

    #[test]
    fn validation_refuses_an_empty_admitted_policy_generation() {
        let metadata = RuntimeLaunchMetadata::default().with_admitted_policy_generation("");
        let error = metadata.validate().unwrap_err();
        assert!(
            error.to_string().contains("no admitted policy generation"),
            "{error}"
        );
    }

    #[test]
    fn process_attach_keeps_the_admitted_generation_whatever_the_attempt_carries() {
        let admitted = RuntimeLaunchMetadata::admitted(format!("sha256:{}", "c".repeat(64)));
        let attempt = RuntimeLaunchMetadata::admitted(format!("sha256:{}", "d".repeat(64)));
        assert_eq!(
            admitted
                .merge_for_process_attach(&attempt)
                .unwrap()
                .admitted_policy_generation,
            admitted.admitted_policy_generation
        );
    }

    #[test]
    fn the_live_root_identity_is_present_exactly_for_a_live_project() {
        // A live project authority requires its root to exist as a directory.
        let root = tempfile::TempDir::new().unwrap();
        let live = resume_context(ProjectContext::LocalPath {
            path: root.path().to_path_buf(),
        });
        assert!(live.live_root_identity.is_some());
        live.authoritative_project_identity().unwrap();

        let mut missing = live.clone();
        missing.live_root_identity = None;
        let error = missing.authoritative_project_identity().unwrap_err();
        assert!(
            error.to_string().contains("no live root identity"),
            "{error}"
        );

        let identity = live.live_root_identity.clone();
        let mut projectless = resume_context(ProjectContext::None);
        assert!(projectless.live_root_identity.is_none());
        projectless.authoritative_project_identity().unwrap();
        projectless.live_root_identity = identity.clone();
        assert!(projectless.authoritative_project_identity().is_err());

        let mut pinned = resume_context(ProjectContext::SnapshotHash {
            hash: "a".repeat(64),
        });
        assert!(pinned.live_root_identity.is_none());
        pinned.authoritative_project_identity().unwrap();
        pinned.live_root_identity = identity;
        let error = pinned.authoritative_project_identity().unwrap_err();
        assert!(error.to_string().contains("live root identity"), "{error}");
    }

    #[test]
    fn a_stored_resume_context_must_state_its_live_root_identity_even_when_null() {
        // A live project authority requires its root to exist as a directory.
        let root = tempfile::TempDir::new().unwrap();
        let live = resume_context(ProjectContext::LocalPath {
            path: root.path().to_path_buf(),
        });
        let mut value = serde_json::to_value(&live).unwrap();
        assert_eq!(
            serde_json::from_value::<ResumeContext>(value.clone()).unwrap(),
            live
        );
        value.as_object_mut().unwrap().remove("live_root_identity");
        assert!(serde_json::from_value::<ResumeContext>(value.clone()).is_err());
        value["live_root_identity"] = serde_json::Value::Null;
        assert!(
            serde_json::from_value::<ResumeContext>(value)
                .unwrap()
                .live_root_identity
                .is_none()
        );
        // A stored context must also state its confined workspace, even null.
        let mut value = serde_json::to_value(&live).unwrap();
        value.as_object_mut().unwrap().remove("confined_workspace");
        assert!(serde_json::from_value::<ResumeContext>(value).is_err());
        assert_eq!(LAUNCH_METADATA_SCHEMA_VERSION, 43);
    }

    fn remote_origin_product_resume_context() -> ResumeContext {
        let mut context = resume_context(ProjectContext::SnapshotHash {
            hash: "a".repeat(64),
        });
        context.current_site_id = "site:target".to_owned();
        context.origin_site_id = "site:source".to_owned();
        // EffectivePrincipal::Local represents the admitted configured operator,
        // not proof that its authenticated origin is this execution site.
        context.requested_by = EffectivePrincipal::Local(Principal {
            fingerprint: format!("fp:{}", "b".repeat(64)),
            scopes: vec!["ryeos.execute.tool.test/run".to_owned()],
        });
        context.product_selections = serde_json::from_value(serde_json::json!([{
            "target": {"kind": "root"},
            "selection": {
                "declaration_id": "runtime",
                "witness_hash": "c".repeat(64),
                "witness_source": {"kind": "local_capture"},
                "qualification_hash": null,
                "remote_testimony": null
            }
        }]))
        .unwrap();
        context
    }

    #[test]
    fn target_local_product_resume_preserves_distinct_origin_and_exact_selectors() {
        // This exercises retained launch-authority validation, not fresh grant
        // authentication or witness admission. Those remain their own owners.
        let context = remote_origin_product_resume_context();
        assert_eq!(
            context.authoritative_project_identity().unwrap(),
            (None, Some("a".repeat(64)))
        );
        let metadata = RuntimeLaunchMetadata::default().with_resume_context(context.clone());
        let retained: RuntimeLaunchMetadata =
            serde_json::from_value(serde_json::to_value(metadata).unwrap()).unwrap();
        let restored = retained.resume_context.unwrap();
        assert_eq!(restored, context);
        assert_eq!(restored.current_site_id, "site:target");
        assert_eq!(restored.origin_site_id, "site:source");
        restored.authoritative_project_identity().unwrap();
        restored
            .validate_continuation_transition_from(
                &context,
                None,
                ContinuationAuthorityTransitionKind::Inherit,
            )
            .unwrap();
        for field in ["origin", "target", "owner", "witness"] {
            let mut changed = restored.clone();
            match field {
                "origin" => changed.origin_site_id = "site:another-source".to_owned(),
                "target" => changed.current_site_id = "site:another-target".to_owned(),
                "owner" => changed.requested_by = local_principal(),
                "witness" => changed.product_selections[0].selection.witness_hash = "d".repeat(64),
                _ => unreachable!(),
            }
            assert!(
                changed
                    .validate_continuation_transition_from(
                        &context,
                        None,
                        ContinuationAuthorityTransitionKind::Inherit,
                    )
                    .is_err(),
                "retained product continuation changed {field}"
            );
        }
    }

    #[test]
    fn remote_origin_does_not_relax_scheduled_product_or_selector_validation() {
        let context = remote_origin_product_resume_context();
        let mut scheduled = context.clone();
        scheduled.scheduled_fire = Some(
            ryeos_engine::contracts::ScheduledFireContext::new(
                "nightly.solve".to_owned(),
                "nightly.solve@1700000000000".to_owned(),
                1_700_000_000_000,
                1_700_000_000_100,
                "normal".to_owned(),
                "a".repeat(64),
            )
            .unwrap(),
        );
        assert!(
            scheduled
                .authoritative_project_identity()
                .unwrap_err()
                .to_string()
                .contains("scheduled")
        );
        let mut malformed = context.clone();
        malformed.product_selections[0].selection.witness_hash = "not-a-hash".to_owned();
        assert!(malformed.authoritative_project_identity().is_err());
        let mut duplicate = context;
        duplicate
            .product_selections
            .push(duplicate.product_selections[0].clone());
        assert!(duplicate.authoritative_project_identity().is_err());
    }

    #[test]
    fn a_continuation_successor_keeps_the_bounded_ceiling_and_cannot_widen_it() {
        let project = tempfile::tempdir().unwrap();
        let bounded = ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
            max_effect_class: ryeos_state::objects::ThreadEffectCeiling::Recorded,
            workspace_access:
                ryeos_state::objects::ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
        };
        let mut source = resume_context(ProjectContext::LocalPath {
            path: project.path().to_path_buf(),
        });
        source.thread_ceiling = bounded;

        // The seed a continuation derives keeps the sealed ceiling, not an
        // unbounded one.
        let metadata = RuntimeLaunchMetadata {
            resume_context: Some(source.clone()),
            ..RuntimeLaunchMetadata::default()
        };
        let seed = metadata
            .for_continuation_successor("T-source", PathBuf::from("/state/successor/checkpoints"));
        assert_eq!(
            seed.resume_context
                .as_ref()
                .map(|resume| resume.thread_ceiling),
            Some(bounded)
        );
        let machine_seed = metadata.continuation_successor_seed(source.clone());
        assert_eq!(
            machine_seed
                .resume_context
                .as_ref()
                .map(|resume| resume.thread_ceiling),
            Some(bounded)
        );

        // A successor that states the same ceiling is the same authority; one
        // that states a wider ceiling differs outside its typed transition.
        source
            .clone()
            .validate_continuation_transition_from(
                &source,
                None,
                ContinuationAuthorityTransitionKind::OperatorFollowUp,
            )
            .unwrap();
        let mut widened = source.clone();
        widened.thread_ceiling = ryeos_state::objects::ThreadWorkloadCeiling::node_root();
        assert!(
            widened
                .validate_continuation_transition_from(
                    &source,
                    None,
                    ContinuationAuthorityTransitionKind::OperatorFollowUp,
                )
                .is_err()
        );
    }

    #[test]
    fn a_continuation_inherits_workspace_input_and_origin_chain_and_cannot_change_them() {
        let project = tempfile::tempdir().unwrap();
        let mut source = resume_context(ProjectContext::LocalPath {
            path: project.path().to_path_buf(),
        });
        source.workspace_input = Some(ryeos_state::objects::WorkspaceGenerationPair {
            snapshot_hash: "a".repeat(64),
            output_capture_hash: Some("b".repeat(64)),
        });
        source.evaluator_origin_chain = Some("T-session-root".to_string());
        let metadata = RuntimeLaunchMetadata {
            resume_context: Some(source.clone()),
            ..RuntimeLaunchMetadata::default()
        };
        let seed = metadata
            .for_continuation_successor("T-source", PathBuf::from("/state/successor/checkpoints"));
        let inherited = seed.resume_context.as_ref().expect("successor resume");
        assert_eq!(inherited.workspace_input, source.workspace_input);
        assert_eq!(
            inherited.evaluator_origin_chain,
            source.evaluator_origin_chain
        );
        source
            .clone()
            .validate_continuation_transition_from(
                &source,
                None,
                ContinuationAuthorityTransitionKind::Inherit,
            )
            .unwrap();
        let mut dropped = source.clone();
        dropped.workspace_input = None;
        let mut rechained = source.clone();
        rechained.evaluator_origin_chain = Some("T-other-root".to_string());
        for drifted in [dropped, rechained] {
            assert!(
                drifted
                    .validate_continuation_transition_from(
                        &source,
                        None,
                        ContinuationAuthorityTransitionKind::Inherit,
                    )
                    .is_err()
            );
        }
        let mut malformed = source.clone();
        malformed.workspace_input.as_mut().unwrap().snapshot_hash = "nope".to_string();
        assert!(malformed.authoritative_project_identity().is_err());
    }

    #[test]
    fn continuation_transition_keeps_machine_authority_exact() {
        let project = tempfile::tempdir().unwrap();
        let source = resume_context(ProjectContext::LocalPath {
            path: project.path().to_path_buf(),
        });
        let mut changed = source.clone();
        changed.parameters = serde_json::json!({"input": "new"});
        assert!(
            changed
                .validate_continuation_transition_from(
                    &source,
                    None,
                    ContinuationAuthorityTransitionKind::Inherit,
                )
                .is_err()
        );
    }

    fn output_resume_context() -> ResumeContext {
        use ryeos_state::objects::{
            EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
            PinnedTerminalPublication, WORKSPACE_OUTPUT_PARTITION_SCHEMA, WorkspaceOutputPartition,
            WorkspaceOutputRoot,
        };
        let mut context = resume_context(ProjectContext::SnapshotHash {
            hash: "a".repeat(64),
        });
        let bounds = ryeos_state::external_content::products::ProductBounds {
            maximum_entries: 8,
            maximum_depth: 4,
            maximum_file_bytes: 1024,
            maximum_total_bytes: 4096,
        };
        let mut partition = WorkspaceOutputPartition {
            schema: WORKSPACE_OUTPUT_PARTITION_SCHEMA.to_owned(),
            recipe_binding: "product_recipe".to_owned(),
            recipe_ref: "config:test/products".to_owned(),
            recipe_raw_content_digest: "1".repeat(64),
            declarations_hash: "2".repeat(64),
            project_snapshot_policy_hash: "3".repeat(64),
            roots: vec![WorkspaceOutputRoot {
                name: "runtime".to_owned(),
                path: "products/runtime".to_owned(),
                storage: ryeos_state::external_content::products::ProductStorage::Content,
                declared_bounds: bounds.clone(),
                effective_bounds: bounds,
                effective_blob_file_bytes: 32 * 1024 * 1024,
                effective_manifest_bytes: 1024 * 1024,
            }],
            products: Vec::new(),
            partition_identity: String::new(),
            capture_policy_digest: "4".repeat(64),
        };
        partition.partition_identity = partition.derived_partition_identity().unwrap();
        context.project_authority = ExecutionProjectAuthority::pinned(
            format!("snapshot:{}", "a".repeat(64)),
            None,
            "a".repeat(64),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::RetainResult,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap()
        .condition_initial_workspace_outputs(partition)
        .unwrap();
        context
    }

    #[test]
    fn continuation_transition_preserves_the_exact_output_generation_pair() {
        use ryeos_state::objects::{
            OperationalProjectAuthorityTransition, WorkspaceGenerationPair,
        };
        let source = output_resume_context();
        let generation = WorkspaceGenerationPair {
            snapshot_hash: "b".repeat(64),
            output_capture_hash: Some("c".repeat(64)),
        };
        let mut successor = source.clone();
        successor.project_authority = source
            .project_authority
            .transition_operational_generation_with_workspace_capture(
                OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &generation.snapshot_hash,
                },
                generation.output_capture_hash.as_deref().unwrap(),
            )
            .unwrap();
        successor.original_snapshot_hash = Some(generation.snapshot_hash.clone());
        successor
            .validate_continuation_transition_from(
                &source,
                Some(&generation),
                ContinuationAuthorityTransitionKind::Inherit,
            )
            .unwrap();
        let mut source_only = generation.clone();
        source_only.output_capture_hash = None;
        assert!(
            successor
                .validate_continuation_transition_from(
                    &source,
                    Some(&source_only),
                    ContinuationAuthorityTransitionKind::Inherit,
                )
                .is_err()
        );
        let mut wrong_capture = generation.clone();
        wrong_capture.output_capture_hash = Some("d".repeat(64));
        assert!(
            successor
                .validate_continuation_transition_from(
                    &source,
                    Some(&wrong_capture),
                    ContinuationAuthorityTransitionKind::Inherit,
                )
                .is_err()
        );
        assert!(
            successor
                .validate_continuation_transition_from(
                    &source,
                    None,
                    ContinuationAuthorityTransitionKind::Inherit,
                )
                .is_err()
        );
        // An already admitted operational input can be inherited unchanged;
        // it is not relabelled as a new terminal capture for this segment.
        successor
            .validate_continuation_transition_from(
                &successor,
                None,
                ContinuationAuthorityTransitionKind::Inherit,
            )
            .unwrap();
    }

    #[test]
    fn operator_continuation_changes_only_stimulus_and_authenticated_principal() {
        let project = tempfile::tempdir().unwrap();
        let source = resume_context(ProjectContext::LocalPath {
            path: project.path().to_path_buf(),
        });
        let mut operator = source.clone();
        operator.parameters = serde_json::json!({"input": "continue"});
        operator.requested_by = EffectivePrincipal::Local(Principal {
            fingerprint: "fp:operator".to_string(),
            scopes: vec!["execute".to_string()],
        });
        operator
            .validate_continuation_transition_from(
                &source,
                None,
                ContinuationAuthorityTransitionKind::OperatorFollowUp,
            )
            .unwrap();

        operator.item_ref = "tool:test/other".to_string();
        assert!(
            operator
                .validate_continuation_transition_from(
                    &source,
                    None,
                    ContinuationAuthorityTransitionKind::OperatorFollowUp,
                )
                .is_err()
        );
    }

    #[test]
    fn operator_rebind_changes_only_the_named_ref_bindings_beside_an_operator_follow_up() {
        let project = tempfile::tempdir().unwrap();
        let mut source = resume_context(ProjectContext::LocalPath {
            path: project.path().to_path_buf(),
        });
        source.ref_bindings = BTreeMap::from([
            (
                "model".to_string(),
                "directive:test/models/first".to_string(),
            ),
            ("guard".to_string(), "directive:test/guard".to_string()),
        ]);
        let rebind = |names: &[&str]| ContinuationAuthorityTransitionKind::OperatorRebind {
            names: names.iter().map(|name| (*name).to_string()).collect(),
        };
        let mut rebound = source.clone();
        rebound.parameters = serde_json::json!({"input": "continue"});
        rebound.ref_bindings.insert(
            "model".to_string(),
            "directive:test/models/second".to_string(),
        );
        rebound
            .validate_continuation_transition_from(&source, None, rebind(&["model"]))
            .unwrap();

        // The change is admitted only under the typed rebind transition.
        for kind in [
            ContinuationAuthorityTransitionKind::Inherit,
            ContinuationAuthorityTransitionKind::OperatorFollowUp,
        ] {
            assert!(
                rebound
                    .validate_continuation_transition_from(&source, None, kind)
                    .is_err()
            );
        }
        // Naming nothing, an unchanged binding, or an absent one is refused.
        for names in [
            &[][..],
            &["guard"][..],
            &["guard", "model"][..],
            &["absent"][..],
        ] {
            assert!(
                rebound
                    .validate_continuation_transition_from(&source, None, rebind(names))
                    .is_err(),
                "{names:?}"
            );
        }
        // A binding outside the named set cannot change with it.
        let mut widened = rebound.clone();
        widened.ref_bindings.insert(
            "guard".to_string(),
            "directive:test/other-guard".to_string(),
        );
        assert!(
            widened
                .validate_continuation_transition_from(&source, None, rebind(&["model"]))
                .is_err()
        );
        // Nor can any other launch field.
        let mut other = rebound.clone();
        other.item_ref = "tool:test/other".to_string();
        assert!(
            other
                .validate_continuation_transition_from(&source, None, rebind(&["model"]))
                .is_err()
        );
        let mut caps = rebound.clone();
        caps.effective_caps.push("ryeos.execute.*".to_string());
        assert!(
            caps.validate_continuation_transition_from(&source, None, rebind(&["model"]))
                .is_err()
        );
    }

    #[test]
    fn from_spec_no_native_async_yields_none() {
        let m = RuntimeLaunchMetadata::from_spec(&empty_spec(), TEST_ADMITTED_POLICY_GENERATION);
        assert!(m.cancellation_mode.is_none());
        assert!(m.checkpoint_dir.is_none());
        assert_eq!(m.schema_version, LAUNCH_METADATA_SCHEMA_VERSION);
    }

    #[test]
    fn from_spec_without_native_async_records_execution_config_policy() {
        let mut spec = empty_spec();
        spec.execution.cancellation_mode = Some(CancellationMode::Graceful { grace_secs: 2 });
        let m = RuntimeLaunchMetadata::from_spec(&spec, TEST_ADMITTED_POLICY_GENERATION);
        assert_eq!(
            m.cancellation_mode,
            Some(CancellationMode::Graceful { grace_secs: 2 })
        );
    }

    #[test]
    fn from_spec_native_async_declaration_owns_the_stop_policy() {
        let mut spec = empty_spec();
        spec.execution.native_async = Some(NativeAsyncSpec {
            cancellation_mode: CancellationMode::Hard,
        });
        spec.execution.cancellation_mode = Some(CancellationMode::Graceful { grace_secs: 2 });
        let m = RuntimeLaunchMetadata::from_spec(&spec, TEST_ADMITTED_POLICY_GENERATION);
        assert_eq!(m.cancellation_mode, Some(CancellationMode::Hard));
    }

    #[test]
    fn from_spec_native_async_hard_propagates() {
        let mut spec = empty_spec();
        spec.execution.native_async = Some(NativeAsyncSpec {
            cancellation_mode: CancellationMode::Hard,
        });
        let m = RuntimeLaunchMetadata::from_spec(&spec, TEST_ADMITTED_POLICY_GENERATION);
        assert_eq!(m.cancellation_mode, Some(CancellationMode::Hard));
    }

    #[test]
    fn from_spec_native_async_graceful_propagates() {
        let mut spec = empty_spec();
        spec.execution.native_async = Some(NativeAsyncSpec {
            cancellation_mode: CancellationMode::Graceful { grace_secs: 12 },
        });
        let m = RuntimeLaunchMetadata::from_spec(&spec, TEST_ADMITTED_POLICY_GENERATION);
        assert_eq!(
            m.cancellation_mode,
            Some(CancellationMode::Graceful { grace_secs: 12 })
        );
    }

    #[test]
    fn json_roundtrip_preserves_fields() {
        let m = RuntimeLaunchMetadata {
            admitted_policy_generation: crate::launch_metadata::TEST_ADMITTED_POLICY_GENERATION
                .to_owned(),
            schema_version: LAUNCH_METADATA_SCHEMA_VERSION,
            launch_driver: None,
            in_process_lifecycle_authority: None,
            cancellation_mode: Some(CancellationMode::Graceful { grace_secs: 7 }),
            native_resume: None,
            checkpoint_dir: Some(PathBuf::from("/tmp/ckpt")),
            resume_context: None,
            continuation_source_thread_id: None,
            continuation_runtime_bootstrap: None,
            sealed_root_request: None,
            admitted_project_authority: None,
            admitted_artifact_identity: None,
            admitted_launch_capsule_schema: None,
            execution_realization_hash: None,
            admitted_execution_closure: None,
            follow_parent_context: None,
            follow_launch_window: None,
            isolation: None,
            accounting_scope: None,
            effect_authority: None,
            covering_authority: Some(CoveringAuthority {
                principal: "fp:caller".to_string(),
                grant_digest: Some("a".repeat(64)),
            }),
            deadline_hold_back_ms: Some(30_000),
            deadline_reserve_ms: Some(20_000),
        };
        let json = serde_json::to_string(&m).unwrap();
        let back: RuntimeLaunchMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(
            serde_json::to_value(&m).unwrap(),
            serde_json::to_value(&back).unwrap()
        );
    }

    #[test]
    fn json_roundtrip_default_emits_schema_version() {
        let m = RuntimeLaunchMetadata::default();
        let json = serde_json::to_string(&m).unwrap();
        let back: RuntimeLaunchMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(back.schema_version, LAUNCH_METADATA_SCHEMA_VERSION);
        assert_eq!(
            serde_json::to_value(&m).unwrap(),
            serde_json::to_value(&back).unwrap()
        );
    }

    #[test]
    fn from_spec_native_resume_propagates() {
        let mut spec = empty_spec();
        spec.execution.native_resume = Some(NativeResumeSpec {
            checkpoint_interval_secs: 60,
            max_auto_resume_attempts: 3,
        });
        let m = RuntimeLaunchMetadata::from_spec(&spec, TEST_ADMITTED_POLICY_GENERATION);
        let nr = m.native_resume.as_ref().expect("native_resume");
        assert_eq!(nr.checkpoint_interval_secs, 60);
        assert_eq!(nr.max_auto_resume_attempts, 3);
        assert!(m.declares_native_resume());
    }

    #[test]
    fn declares_native_resume_false_without_native_resume() {
        let m = RuntimeLaunchMetadata::from_spec(&empty_spec(), TEST_ADMITTED_POLICY_GENERATION);
        assert!(!m.declares_native_resume());
    }

    #[test]
    fn continuation_successor_seed_preserves_admission_and_clears_thread_owned_state() {
        let native_resume = NativeResumeSpec {
            checkpoint_interval_secs: 17,
            max_auto_resume_attempts: 4,
        };
        let live_dir = tempfile::tempdir().unwrap();
        let execution_closure = ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch: serde_json::json!({"runtime": "sealed"}),
            runtime_descriptor_document: "# signature: sealed\nruntime\n".to_string(),
            protocol_descriptor_document: "# signature: sealed\nprotocol\n".to_string(),
            executor_blob_hash: "c".repeat(64),
        };
        let source = RuntimeLaunchMetadata {
            cancellation_mode: Some(CancellationMode::Hard),
            native_resume: Some(native_resume.clone()),
            checkpoint_dir: Some(PathBuf::from("/state/threads/source/checkpoints")),
            resume_context: Some(resume_context(ProjectContext::LocalPath {
                path: live_dir.path().to_path_buf(),
            })),
            continuation_source_thread_id: Some("earlier-source".to_string()),
            follow_parent_context: Some(PersistedParentExecutionContext {
                parent_thread_id: "follow-parent".to_string(),
                hard_limits: serde_json::json!({"max_depth": 2}),
                depth: 1,
                accounting_scope: None,
                thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            }),
            follow_launch_window: Some(FollowLaunchWindow {
                key: "follow:source".to_string(),
                width: 2,
            }),
            accounting_scope: Some(ryeos_state::objects::AdmittedAccountingScope {
                budget_authority_site_id: "S-test".to_string(),
                ledger_epoch: 1,
                execution_budget_id: "B-source".to_string(),
                directive_budget_id: Some("D-source".to_string()),
            }),
            admitted_execution_closure: Some(execution_closure.clone()),
            deadline_hold_back_ms: Some(40_000),
            deadline_reserve_ms: Some(20_000),
            ..RuntimeLaunchMetadata::default()
        };
        let successor_resume = resume_context(ProjectContext::SnapshotHash {
            hash: "a".repeat(64),
        });

        let successor = source.continuation_successor_seed(successor_resume.clone());

        assert_eq!(successor.cancellation_mode, Some(CancellationMode::Hard));
        assert_eq!(successor.native_resume, Some(native_resume));
        assert_eq!(successor.resume_context, Some(successor_resume));
        assert!(successor.checkpoint_dir.is_none());
        assert!(successor.continuation_source_thread_id.is_none());
        assert!(successor.continuation_runtime_bootstrap.is_none());
        assert!(successor.sealed_root_request.is_none());
        assert!(
            successor.admitted_project_authority.is_none(),
            "an unsealed continuation cannot acquire admitted project authority"
        );
        assert!(successor.follow_parent_context.is_none());
        assert!(successor.follow_launch_window.is_none());
        assert_eq!(
            successor.admitted_execution_closure,
            Some(execution_closure),
            "continuation must carry the exact admitted execution closure forward"
        );
        // No allowance reset: the successor retains the exact execution
        // budget authority it was admitted under.
        assert_eq!(
            successor.accounting_scope, source.accounting_scope,
            "continuation must carry the accounting scope forward"
        );
        assert!(successor.accounting_scope.is_some());
        assert_eq!(
            successor.deadline_hold_back_ms,
            Some(40_000),
            "a continued child keeps the window its parent reserved"
        );
        assert_eq!(
            successor.deadline_reserve_ms, source.deadline_reserve_ms,
            "a continuation keeps the reserve its predecessor sealed"
        );
    }

    #[test]
    fn continuation_runtime_bootstrap_requires_a_source_and_roundtrips_exactly() {
        let bootstrap = ContinuationRuntimeBootstrap::ExternallyRestoredState;
        let without_source =
            RuntimeLaunchMetadata::default().with_continuation_runtime_bootstrap(bootstrap);
        assert!(
            without_source
                .validate()
                .unwrap_err()
                .to_string()
                .contains("has no continuation source")
        );

        let metadata = RuntimeLaunchMetadata::default()
            .with_continuation_source("T-source")
            .with_continuation_runtime_bootstrap(bootstrap);
        let value = serde_json::to_value(&metadata).unwrap();
        assert_eq!(
            value["continuation_runtime_bootstrap"],
            serde_json::json!("externally_restored_state")
        );
        let decoded: RuntimeLaunchMetadata = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.continuation_runtime_bootstrap, Some(bootstrap));
    }

    #[test]
    fn with_checkpoint_dir_assigns_path() {
        let m = RuntimeLaunchMetadata::default()
            .with_checkpoint_dir(PathBuf::from("/var/state/T-x/checkpoints"));
        assert_eq!(
            m.checkpoint_dir,
            Some(PathBuf::from("/var/state/T-x/checkpoints"))
        );
    }

    #[test]
    fn original_pushed_head_ref_derived_only_from_pushed_root_provenance() {
        use std::sync::Arc;

        let engine = || {
            Arc::new(ryeos_engine::engine::Engine::new(
                ryeos_engine::kind_registry::KindRegistry::empty(),
                ryeos_engine::parsers::dispatcher::ParserDispatcher::new(
                    ryeos_engine::parsers::registry::ParserRegistry::empty(),
                    Arc::new(ryeos_engine::handlers::registry::HandlerRegistry::empty()),
                ),
                vec![],
            ))
        };

        let live_dir = tempfile::tempdir().unwrap();
        let live_authority = crate::execution_policy::resolve_standard_local_live_authority(
            live_dir.path(),
            vec![
                crate::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY.to_string(),
                crate::execution_policy::OPERATOR_VAULT_CAPABILITY.to_string(),
            ],
            "fp:test",
            &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
        )
        .unwrap()
        .project;
        let live_root = ExecutionProvenance::root_live_fs(
            crate::live_project_path::AdmittedLiveProject::for_test(
                &live_dir.path().canonicalize().unwrap(),
            )
            .unwrap(),
            engine(),
            live_authority,
        )
        .unwrap();
        assert!(OriginalPushedHeadRef::from_provenance(&live_root).is_none());
        assert!(
            OriginalPushedHeadRef::from_provenance(&live_root.clone_for_borrowed_child()).is_none()
        );

        let dir = tempfile::tempdir().unwrap();
        let lifeline = Arc::new(crate::temp_dir_guard::TempDirGuard::new(
            dir.path().to_path_buf(),
        ));
        let snapshot_hash = "a".repeat(64);
        let pinned_authority = |terminal_publication| {
            ryeos_state::objects::ExecutionProjectAuthority::pinned(
                "site:test:/laptop/proj".to_string(),
                Some(PathBuf::from("/laptop/proj")),
                snapshot_hash.clone(),
                ryeos_state::objects::PinnedProjectRealization::Cow {
                    terminal_publication,
                },
                ryeos_state::objects::EnvironmentAuthority::None,
                Vec::new(),
            )
            .unwrap()
        };
        let retained_root = ExecutionProvenance::root_pushed_head_for_test(
            dir.path().to_path_buf(),
            PathBuf::from("/laptop/proj"),
            engine(),
            lifeline.clone(),
            snapshot_hash.clone(),
            pinned_authority(ryeos_state::objects::PinnedTerminalPublication::RetainResult),
        )
        .unwrap();
        assert!(OriginalPushedHeadRef::from_provenance(&retained_root).is_none());
        let pushed_root = ExecutionProvenance::root_pushed_head_for_test(
            dir.path().to_path_buf(),
            PathBuf::from("/laptop/proj"),
            engine(),
            lifeline,
            snapshot_hash.clone(),
            pinned_authority(
                ryeos_state::objects::PinnedTerminalPublication::AdvanceHead {
                    head_ref: "refs/heads/main".to_string(),
                    expected_hash: snapshot_hash.clone(),
                },
            ),
        )
        .unwrap();
        assert_eq!(
            OriginalPushedHeadRef::from_provenance(&pushed_root),
            Some(OriginalPushedHeadRef {
                snapshot_hash,
                original_project_path: PathBuf::from("/laptop/proj"),
            })
        );
        // A borrowed pushed child never owns the snapshot lineage.
        assert!(
            OriginalPushedHeadRef::from_provenance(&pushed_root.clone_for_borrowed_child())
                .is_none()
        );
    }

    #[test]
    fn daemon_thread_state_dir_is_under_app_root() {
        let dir = daemon_thread_state_dir(std::path::Path::new("/var/lib/ryeosd"), "T-abc");
        assert_eq!(dir, PathBuf::from("/var/lib/ryeosd/threads/T-abc"));
    }

    #[test]
    fn resume_context_full_roundtrip_through_metadata() {
        let ctx = ResumeContext {
            kind: "tool_run".to_string(),
            item_ref: "ns/foo".to_string(),
            ref_bindings: BTreeMap::new(),
            product_selections: Vec::new(),
            launch_mode: "detached".to_string(),
            parameters: serde_json::json!({"x": 1}),
            project_context: local_path_ctx(),
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                signer_project: ryeos_state::project_identity::LogicalProject::Absent(
                    ryeos_state::project_identity::LogicalProjectAbsence::NotStated,
                ),
                workspace_outputs: None,
                stable_project_identity: "site:a:/tmp/proj".to_string(),
                display_path: Some(PathBuf::from("/tmp/proj")),
                base_snapshot_hash: "abc123".to_string(),
                snapshot_hash: "abc123".to_string(),
                realization: ryeos_state::objects::PinnedProjectRealization::Cow {
                    terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
                },
                environment: ryeos_state::objects::EnvironmentAuthority::None,
                capability_ceiling: vec!["ryeos.execute.tool.test".to_string()],
                child_policy: ryeos_state::objects::ChildProjectAuthorityPolicy::Inherit,
            },
            lifecycle_authority:
                ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
            stable_project_identity: Some(
                StableProjectIdentity::from_path(std::path::Path::new("/tmp/proj"), "site:a")
                    .unwrap(),
            ),
            local_overlay_root: Some(PathBuf::from("/tmp/proj")),
            original_snapshot_hash: Some("abc123".to_string()),
            original_pushed_head_ref: Some(OriginalPushedHeadRef {
                snapshot_hash: "snap-ph".to_string(),
                original_project_path: PathBuf::from("/tmp/orig"),
            }),
            state_root: Some(PathBuf::from("/tmp/smoke-state")),
            current_site_id: "site:a".to_string(),
            origin_site_id: "site:a".to_string(),
            requested_by: local_principal(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: Some(
                ryeos_engine::contracts::ScheduledFireContext::new(
                    "nightly.solve".to_owned(),
                    "nightly.solve@1700000000000".to_owned(),
                    1_700_000_000_000,
                    1_700_000_000_100,
                    "normal".to_owned(),
                    "a".repeat(64),
                )
                .unwrap(),
            ),
            effective_caps: vec!["ryeos.execute.tool.test".to_string()],
            parent_delegation_caps: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            workspace_input: None,
            evaluator_origin_chain: None,
            executor_ref: Some("native:test-runtime".to_string()),
            runtime_ref: Some("runtime:test".to_string()),
            live_root_identity: None,
            confined_workspace: None,
        };
        let m = RuntimeLaunchMetadata::default().with_resume_context(ctx);
        let json = serde_json::to_string(&m).unwrap();
        let back: RuntimeLaunchMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(
            serde_json::to_value(&m).unwrap(),
            serde_json::to_value(&back).unwrap()
        );
        let mut missing_scheduled_fire = serde_json::to_value(&m).unwrap();
        missing_scheduled_fire["resume_context"]
            .as_object_mut()
            .unwrap()
            .remove("scheduled_fire");
        assert!(serde_json::from_value::<RuntimeLaunchMetadata>(missing_scheduled_fire).is_err());
        let mut missing_product_selections = serde_json::to_value(&m).unwrap();
        missing_product_selections["resume_context"]
            .as_object_mut()
            .unwrap()
            .remove("product_selections");
        assert!(
            serde_json::from_value::<RuntimeLaunchMetadata>(missing_product_selections).is_err()
        );
        let back_ctx = back.resume_context.expect("resume_context");
        assert_eq!(back_ctx.kind, "tool_run");
        assert_eq!(back_ctx.item_ref, "ns/foo");
        assert_eq!(back_ctx.original_snapshot_hash.as_deref(), Some("abc123"));
        assert_eq!(
            back_ctx
                .scheduled_fire
                .as_ref()
                .map(|fire| fire.fire_id.as_str()),
            Some("nightly.solve@1700000000000")
        );
        assert_eq!(
            back_ctx.original_pushed_head_ref,
            Some(OriginalPushedHeadRef {
                snapshot_hash: "snap-ph".to_string(),
                original_project_path: PathBuf::from("/tmp/orig"),
            })
        );
        match back_ctx.requested_by {
            EffectivePrincipal::Local(p) => {
                assert_eq!(p.fingerprint, "fp:test");
                assert_eq!(p.scopes, vec!["execute".to_string()]);
            }
            _ => panic!("expected Local principal"),
        }
        match back_ctx.project_context {
            ProjectContext::LocalPath { path } => {
                assert_eq!(path, PathBuf::from("/tmp/proj"));
            }
            _ => panic!("expected LocalPath"),
        }
        // V5.5 P2: effective_caps survive resume serialization so the
        // reconciler restores the same daemon-enforced cap set.
        assert_eq!(
            back_ctx.effective_caps,
            vec!["ryeos.execute.tool.test".to_string()]
        );
    }

    #[test]
    fn authoritative_project_identity_none_is_explicitly_empty() {
        let context = resume_context(ProjectContext::None);
        assert_eq!(
            context.authoritative_project_identity().unwrap(),
            (None, None)
        );

        let mut contradictory = context;
        contradictory.original_snapshot_hash = Some("a".repeat(64));
        assert!(contradictory.authoritative_project_identity().is_err());
    }

    #[test]
    fn authoritative_project_identity_local_path_carries_path_and_optional_pin() {
        let live_dir = tempfile::tempdir().unwrap();
        let mut context = resume_context(ProjectContext::LocalPath {
            path: live_dir.path().to_path_buf(),
        });
        assert_eq!(
            context.authoritative_project_identity().unwrap(),
            (Some(live_dir.path().to_path_buf()), None)
        );
        context.original_snapshot_hash = Some("b".repeat(64));
        assert!(context.authoritative_project_identity().is_err());
    }

    #[test]
    fn live_restartable_authority_roundtrips_without_a_snapshot_pin() {
        let live_dir = tempfile::tempdir().unwrap();
        let context = resume_context(ProjectContext::LocalPath {
            path: live_dir.path().to_path_buf(),
        });
        assert_eq!(
            context.lifecycle_authority,
            ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE
        );
        assert!(matches!(
            context.project_authority,
            ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. }
        ));
        assert!(context.original_snapshot_hash.is_none());
        context.authoritative_project_identity().unwrap();

        let encoded = serde_json::to_vec(&context).unwrap();
        let decoded: ResumeContext = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, context);
        assert!(decoded.original_snapshot_hash.is_none());
    }

    #[test]
    fn live_restartable_authority_requires_exact_context_and_stable_identity() {
        let live_dir = tempfile::tempdir().unwrap();
        let other_dir = tempfile::tempdir().unwrap();
        let mut context = resume_context(ProjectContext::LocalPath {
            path: live_dir.path().to_path_buf(),
        });
        context.project_context = ProjectContext::LocalPath {
            path: other_dir.path().to_path_buf(),
        };
        assert!(context.authoritative_project_identity().is_err());

        context.project_context = ProjectContext::LocalPath {
            path: live_dir.path().to_path_buf(),
        };
        context.stable_project_identity = None;
        assert!(context.authoritative_project_identity().is_err());
    }

    #[test]
    fn projectless_authority_rejects_stable_project_identity() {
        let mut context = resume_context(ProjectContext::None);
        context.stable_project_identity = Some(
            StableProjectIdentity::from_path(
                std::path::Path::new("/tmp/not-a-project"),
                "site:test",
            )
            .unwrap(),
        );
        assert!(context.authoritative_project_identity().is_err());
    }

    #[test]
    fn authoritative_project_identity_snapshot_hash_is_the_pin() {
        let hash = "c".repeat(64);
        let context = resume_context(ProjectContext::SnapshotHash { hash: hash.clone() });
        assert_eq!(
            context.authoritative_project_identity().unwrap(),
            (None, Some(hash))
        );

        let mut contradictory = context;
        contradictory.original_snapshot_hash = Some("d".repeat(64));
        assert!(contradictory.authoritative_project_identity().is_err());
    }

    #[test]
    fn authoritative_project_identity_rejects_project_ref_without_typed_resolution_evidence() {
        let mut context = resume_context(ProjectContext::ProjectRef {
            principal: "fp:test".to_string(),
            ref_name: "projects/demo".to_string(),
        });
        assert!(context.authoritative_project_identity().is_err());

        context.original_snapshot_hash = Some("e".repeat(64));
        assert!(context.authoritative_project_identity().is_err());
        context.project_authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
            "project-ref:fp:test:projects/demo".to_string(),
            None,
            "e".repeat(64),
            ryeos_state::objects::PinnedProjectRealization::ReadOnly,
            ryeos_state::objects::EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        assert!(context.authoritative_project_identity().is_err());
    }
}
