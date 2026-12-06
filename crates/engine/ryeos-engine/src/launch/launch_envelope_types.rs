//! Launch envelope and runtime result types — single source of truth in
//! the engine crate.
//!
//! Moved from `crates/engine/ryeos-runtime/src/envelope.rs` so the protocol vocabulary
//! module (in this crate) can reference them without creating a dependency
//! cycle. `ryeos-runtime` re-exports these engine-owned protocol types for
//! runtime consumers.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use crate::effective_program::FinalizedEffectiveProgram;
use crate::resolution::EffectiveDefinitionDigest;
use crate::resolution::ResolutionOutput;
use crate::trust::{TrustStore, TrustedSignerEntry, trusted_signers_digest};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

// `ItemDescriptor` is defined in the engine (where it's produced by
// `Engine::build_inventory_for_launching_kind`) and re-exported here
// so runtimes have a single canonical import for the launch-contract
// shape.
pub use crate::inventory::ItemDescriptor;

// Money on the cost wire is exact fixed-point USD nanos, serialized as a
// canonical decimal string. Re-exported so every crate consuming the launch
// contract names the one money type without a direct accounting dependency.
pub use ryeos_accounting::UsdNanos;

/// Envelope shipped from daemon to runtime over stdin.
///
/// `EnvelopeTarget` has been deleted: the daemon used to embed a second
/// snapshot of the root item (path + digest) computed from
/// `resolved.resolved_item`, while `resolution.root` shipped a *third*
/// snapshot loaded inside `run_resolution_pipeline`. They could disagree,
/// and the runtime would have no way to tell which to trust. Now there
/// is exactly one root snapshot — `resolution.root` — and every consumer
/// reads `path` / `digest` / `kind` / `item_id` from there.
pub const MANAGED_LAUNCH_ENVELOPE_SCHEMA_VERSION: u32 = 6;

fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct LaunchEnvelope {
    pub(crate) schema_version: u32,
    pub invocation_id: String,
    pub thread_id: String,
    pub roots: EnvelopeRoots,
    pub request: EnvelopeRequest,
    pub policy: EnvelopePolicy,
    pub callback: EnvelopeCallback,
    /// Pre-resolved extends/references DAGs and per-step outputs, plus
    /// the verified root payload itself. Always present — empty
    /// `ResolutionOutput.ancestors` if the kind has no extends step,
    /// never `null`. Runtimes consume this directly instead of
    /// re-walking the chain themselves *or* re-reading the root from
    /// disk.
    pub(crate) resolution: ResolutionOutput,
    pub(crate) effective_definition_digest: EffectiveDefinitionDigest,
    /// Pre-baked **inventory** of items the launching kind asked the
    /// daemon to resolve on its behalf. Keyed by inventoried kind
    /// (`"tool"`, `"knowledge"`, `"graph_node"`, …); each entry is a
    /// fully-parsed `ItemDescriptor` produced via
    /// `Engine::build_inventory_for_launching_kind`.
    ///
    /// Runtimes consume this directly — no re-scanning, no extension
    /// switching, no duplicate parser dispatch in agent code. The set
    /// of inventoried kinds is declared by the launching kind's
    /// schema (`inventory_kinds:` block); a kind that declares none
    /// receives an empty map. Each runtime project-specifically
    /// re-shapes the descriptors into its own typed view (e.g. the
    /// directive-runtime maps `inventory["tool"]` into its
    /// `ToolSchema`).
    #[serde(default)]
    pub inventory: HashMap<String, Vec<ItemDescriptor>>,
    /// Runtime-owned, launch-prepared data. Keys and value shapes are declared
    /// by the serving runtime's signed launch contract; the engine treats both
    /// as opaque and only enforces the declared key set.
    pub runtime_data: BTreeMap<String, Value>,
    /// Exact operational copy of the sealed financial authority for runtimes
    /// whose launch contract declares one. The daemon ledger — not this copy —
    /// is the balance/reservation authority; the runtime uses it to prepare
    /// verifier proofs and attribute attempts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub financial_authority: Option<Value>,
    /// Immutable accounting scope identities minted by the daemon. Never a
    /// prompt parameter; never accepted back from runtime fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounting_scope: Option<EnvelopeAccountingScope>,
}

impl LaunchEnvelope {
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Refuse an envelope of another schema version or whose signer list does
    /// not match its sealed digest. Runtimes call this before using any field.
    pub fn validate_wire(&self) -> Result<(), String> {
        if self.schema_version != MANAGED_LAUNCH_ENVELOPE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported managed launch envelope schema version {} (this runtime requires {})",
                self.schema_version, MANAGED_LAUNCH_ENVELOPE_SCHEMA_VERSION
            ));
        }
        self.roots.validate_trusted_signers()
    }

    pub fn resolution(&self) -> &ResolutionOutput {
        &self.resolution
    }

    pub fn effective_definition_digest(&self) -> &EffectiveDefinitionDigest {
        &self.effective_definition_digest
    }
}

/// Daemon-minted budget scope identities carried to the runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeAccountingScope {
    pub budget_authority_site_id: String,
    pub ledger_epoch: u64,
    pub execution_budget_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive_budget_id: Option<String>,
}

/// Builder for [`LaunchEnvelope`].
///
/// Centralizes envelope construction so that new fields added to
/// `LaunchEnvelope` only need to be updated in one place. The builder
/// requires all mandatory fields; optional fields default sensibly.
///
/// # Example
///
/// ```ignore
/// let envelope = LaunchEnvelopeBuilder::new(
///     "inv-123".to_string(),
///     "T-456".to_string(),
///     roots,
///     EnvelopeRequest::simple(inputs),
///     EnvelopePolicy::new(caps, limits),
///     EnvelopeCallback::new(socket, token),
///     resolution,
/// )
/// .runtime_data(runtime_data)
/// .inventory(inv)
/// .build();
/// ```
#[derive(Debug, Clone)]
pub struct LaunchEnvelopeBuilder {
    invocation_id: String,
    thread_id: String,
    roots: EnvelopeRoots,
    request: EnvelopeRequest,
    policy: EnvelopePolicy,
    callback: EnvelopeCallback,
    effective_program: FinalizedEffectiveProgram,
    inventory: HashMap<String, Vec<ItemDescriptor>>,
    runtime_data: BTreeMap<String, Value>,
    financial_authority: Option<Value>,
    accounting_scope: Option<EnvelopeAccountingScope>,
}

impl LaunchEnvelopeBuilder {
    /// Create a new builder with all mandatory fields.
    pub fn new(
        invocation_id: String,
        thread_id: String,
        roots: EnvelopeRoots,
        request: EnvelopeRequest,
        policy: EnvelopePolicy,
        callback: EnvelopeCallback,
        effective_program: FinalizedEffectiveProgram,
    ) -> Self {
        Self {
            invocation_id,
            thread_id,
            roots,
            request,
            policy,
            callback,
            effective_program,
            inventory: HashMap::new(),
            runtime_data: BTreeMap::new(),
            financial_authority: None,
            accounting_scope: None,
        }
    }

    /// Set runtime-owned data prepared for the serving runtime.
    pub fn runtime_data(mut self, runtime_data: BTreeMap<String, Value>) -> Self {
        self.runtime_data = runtime_data;
        self
    }

    /// Attach the sealed financial authority operational copy.
    pub fn financial_authority(mut self, financial_authority: Option<Value>) -> Self {
        self.financial_authority = financial_authority;
        self
    }

    /// Attach the daemon-minted accounting scope identities.
    pub fn accounting_scope(mut self, accounting_scope: Option<EnvelopeAccountingScope>) -> Self {
        self.accounting_scope = accounting_scope;
        self
    }

    /// Set the pre-baked inventory map.
    pub fn inventory(mut self, inventory: HashMap<String, Vec<ItemDescriptor>>) -> Self {
        self.inventory = inventory;
        self
    }

    /// Build the final `LaunchEnvelope`.
    pub fn build(self) -> LaunchEnvelope {
        let (resolution, effective_definition_digest) = self.effective_program.into_parts();
        LaunchEnvelope {
            schema_version: MANAGED_LAUNCH_ENVELOPE_SCHEMA_VERSION,
            invocation_id: self.invocation_id,
            thread_id: self.thread_id,
            roots: self.roots,
            request: self.request,
            policy: self.policy,
            callback: self.callback,
            resolution,
            effective_definition_digest,
            inventory: self.inventory,
            runtime_data: self.runtime_data,
            financial_authority: self.financial_authority,
            accounting_scope: self.accounting_scope,
        }
    }
}

impl EnvelopeRequest {
    /// Construct a simple request with just inputs and no parent context.
    pub fn simple(inputs: Value) -> Self {
        Self {
            inputs,
            previous_thread_id: None,
            parent_thread_id: None,
            parent_capabilities: None,
            depth: 0,
            suppress_stimulus: false,
            scheduled_fire: None,
        }
    }
}

impl EnvelopePolicy {
    /// Construct a policy from effective capabilities and hard limits.
    pub fn new(effective_caps: Vec<String>, hard_limits: HardLimits) -> Self {
        Self {
            effective_caps,
            hard_limits,
        }
    }
}

impl EnvelopeCallback {
    /// Construct a callback from socket path and token.
    pub fn new(socket_path: PathBuf, token: String) -> Self {
        Self { socket_path, token }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeRoots {
    /// Process workspace selected by the daemon. Depending on the admitted
    /// execution policy this may be the live project, a pinned generation, or
    /// a private exact-input view; it is never fresh resolution authority.
    pub project_root: PathBuf,
    pub bundle_roots: Vec<PathBuf>,
    /// Signers the runtime trusts, as scoped entries taken from the node's
    /// verified signer registry. Runtimes build their trust store from this
    /// list alone; they never read trust directories from disk.
    pub trusted_signers: Vec<TrustedSignerEntry>,
    /// Digest of `trusted_signers` (see [`trusted_signers_digest`]). Sealed
    /// by the daemon at launch; an envelope whose list does not hash to it is
    /// refused.
    pub trusted_signers_digest: String,
}

impl EnvelopeRoots {
    /// Build roots from a signer list, computing the sealed digest. The list
    /// carries the launch's frozen endorsements on its authoring signers.
    pub fn new(
        project_root: PathBuf,
        bundle_roots: Vec<PathBuf>,
        trusted_signers: Vec<TrustedSignerEntry>,
    ) -> Self {
        let trusted_signers_digest = trusted_signers_digest(&trusted_signers);
        Self {
            project_root,
            bundle_roots,
            trusted_signers,
            trusted_signers_digest,
        }
    }

    /// Refuse roots whose signer list does not hash to the sealed digest.
    pub fn validate_trusted_signers(&self) -> Result<(), String> {
        let observed = trusted_signers_digest(&self.trusted_signers);
        if observed != self.trusted_signers_digest {
            return Err(format!(
                "launch envelope trusted signer list does not match its sealed digest: \
                 envelope={}, observed={}",
                self.trusted_signers_digest, observed
            ));
        }
        Ok(())
    }
}

/// Scoped signer entries for a trust store, without endorsements. A launch of
/// a project builds its list with `TrustStore::launch_signer_entries` instead,
/// so its authoring signers carry the request's frozen endorsements; this plain
/// form is for trees that are not an operator's project (a release source
/// generation, whose configs are publisher-signed and never authored). Like
/// every launch list it carries each retired signer with its retirement.
pub fn trusted_signer_entries(store: &TrustStore) -> Vec<TrustedSignerEntry> {
    store.runtime_signer_entries()
}

/// Intentionally open payload — shape is kind-defined.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeRequest {
    /// Intentionally open — directive/graph inputs are user-defined per-kind.
    #[serde(default)]
    pub inputs: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_capabilities: Option<Vec<String>>,
    #[serde(default)]
    pub depth: u32,
    /// Machine continuation (limit cut-off): fold the chain and resume with NO
    /// new stimulus — the run was cut off mid-task, nothing new is being asked.
    /// An operator follow-up or a fresh launch leaves this `false`, injecting
    /// `inputs` as the opening `cognition_in`. Only consulted on the resume
    /// branch (`previous_thread_id` present); a fresh launch always injects.
    #[serde(default)]
    pub suppress_stimulus: bool,
    /// Daemon-authored scheduled-fire coordinate. It is separate from
    /// `inputs`, so user parameters cannot forge or shadow it.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub scheduled_fire: Option<crate::scheduled_fire_context::ScheduledFireContext>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(Default)]
pub struct AggregateExecutionLimits {
    /// Whole execution-tree wall-clock window. The daemon converts this
    /// relative limit into one durable absolute deadline when it mints the
    /// root execution budget. Descendants inherit that deadline; restart does
    /// not restart the clock.
    #[serde(default)]
    pub duration_seconds: u64,
    /// Total logical persistent worker executions admitted beneath the root.
    /// Physical worker recovery does not consume another unit.
    #[serde(default)]
    pub worker_executions: u32,
    /// Total external turn contacts admitted for bounded hosted workers.
    /// Verified-uncontacted command attempts consume no unit.
    #[serde(default)]
    pub provider_contacts: u32,
}

impl AggregateExecutionLimits {
    pub fn is_unlimited(&self) -> bool {
        self.duration_seconds == 0 && self.worker_executions == 0 && self.provider_contacts == 0
    }
}

/// One execution's share of the tree-wide run deadline.
///
/// The tree deadline itself is the absolute instant the daemon mints into the
/// execution budget from `aggregate.duration_seconds`. Each level of the tree
/// holds back the window its ancestors need for their own wrap-up, so a parent
/// is never stopped in the same instant as its child.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeadlineLimits {
    /// Time this execution keeps for its own work after its descendants are
    /// due, in seconds. `0` keeps nothing back.
    #[serde(default)]
    pub reserve_seconds: u64,
    /// How much of the tree deadline this execution leaves to its ancestors,
    /// in milliseconds. Sealed at first launch and carried unchanged through
    /// continuations and resumes.
    #[serde(default)]
    pub hold_back_ms: u64,
    /// This execution's effective end (tree deadline minus `hold_back_ms`) as
    /// Unix milliseconds. The daemon stamps it on the launch envelope only;
    /// absent when the tree has no deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_ms: Option<i64>,
}

impl DeadlineLimits {
    /// This execution's reserve window in milliseconds.
    pub fn reserve_ms(&self) -> u64 {
        self.reserve_seconds.saturating_mul(1_000)
    }

    /// The effective end of an execution that holds back `hold_back_ms` of a
    /// tree deadline.
    pub fn effective_at_ms(tree_deadline_at_ms: i64, hold_back_ms: u64) -> i64 {
        tree_deadline_at_ms.saturating_sub(i64::try_from(hold_back_ms).unwrap_or(i64::MAX))
    }

    /// The hold-back a child launched at `now_ms` receives from this parent.
    ///
    /// A child launched before the parent's reserve window opens ends when the
    /// window opens, so the parent keeps its whole reserve. A child launched
    /// inside the window (the parent's own fallback work) may use what remains
    /// of the parent's share. A child can therefore never end after its parent.
    pub fn child_hold_back_ms(&self, tree_deadline_at_ms: i64, now_ms: i64) -> u64 {
        let reserved = self.hold_back_ms.saturating_add(self.reserve_ms());
        let window_opens_at = Self::effective_at_ms(tree_deadline_at_ms, reserved);
        if now_ms < window_opens_at {
            reserved
        } else {
            self.hold_back_ms
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardLimits {
    #[serde(default)]
    pub turns: u32,
    #[serde(default)]
    pub tokens: u64,
    /// Per-unit spend caps, a map from unit to canonical decimal string on
    /// the wire (`{"usd": "4"}`). This is a CAP set: a unit that is absent
    /// has no cap, and `"0"` present is an explicit unlimited cap in that
    /// unit, kept on the wire. Authoritative money never passes through
    /// `f64`; JSON numbers are rejected here.
    #[serde(default, skip_serializing_if = "ryeos_accounting::AmountSet::is_empty")]
    pub spend: ryeos_accounting::AmountSet,
    #[serde(default)]
    pub spawns: u32,
    #[serde(default)]
    pub depth: u32,
    #[serde(default)]
    pub duration_seconds: u64,
    /// Execution-tree ceilings settled under the shared daemon-minted
    /// execution budget. These complement, rather than replace, the fields
    /// above: ordinary limits remain per execution while aggregate limits are
    /// consumed once across every descendant carrying the same accounting
    /// scope.
    #[serde(default)]
    pub aggregate: AggregateExecutionLimits,
    /// This execution's share of the tree-wide run deadline.
    #[serde(default)]
    pub deadline: DeadlineLimits,
    /// Runtime-declared numeric dimensions, keyed by opaque names from the
    /// serving runtime's signed descriptor. `0` is the unlimited sentinel.
    #[serde(default)]
    pub runtime: BTreeMap<String, u64>,
    /// Signed runtime-limit contract that gives the opaque keys above their
    /// inheritance identity. Absent when no runtime dimensions are active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_contract: Option<String>,
}

impl HardLimits {
    pub fn runtime_limit(&self, name: &str) -> u64 {
        self.runtime.get(name).copied().unwrap_or(0)
    }
}

impl Default for HardLimits {
    fn default() -> Self {
        Self {
            turns: 0,
            tokens: 0,
            spend: ryeos_accounting::AmountSet::new(),
            spawns: 0,
            depth: 0,
            duration_seconds: 0,
            aggregate: AggregateExecutionLimits::default(),
            deadline: DeadlineLimits::default(),
            runtime: BTreeMap::new(),
            runtime_contract: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopePolicy {
    #[serde(default)]
    pub effective_caps: Vec<String>,
    pub hard_limits: HardLimits,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeCallback {
    pub socket_path: PathBuf,
    pub token: String,
}

/// Closed terminal status domain for a runtime process result.
///
/// Kind-specific outcomes belong in [`RuntimeResult::result`]. For example, a
/// graph may report `completed_with_errors` or `max_steps_exceeded` in its
/// typed graph result, while the runtime envelope settles as `completed` or
/// `failed`. Keeping this field terminal-only lets the executor map it to the
/// thread lifecycle without aliases or an unknown-status fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeResultStatus {
    Completed,
    Failed,
    Cancelled,
    Continued,
    Killed,
    TimedOut,
}

impl RuntimeResultStatus {
    /// Canonical spelling at text-only persistence and process boundaries.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Continued => "continued",
            Self::Killed => "killed",
            Self::TimedOut => "timed_out",
        }
    }

    /// Whether this status represents a successfully completed runtime.
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Completed)
    }
}

impl From<crate::contracts::ThreadTerminalStatus> for RuntimeResultStatus {
    fn from(status: crate::contracts::ThreadTerminalStatus) -> Self {
        match status {
            crate::contracts::ThreadTerminalStatus::Completed => Self::Completed,
            crate::contracts::ThreadTerminalStatus::Failed => Self::Failed,
            crate::contracts::ThreadTerminalStatus::Cancelled => Self::Cancelled,
            crate::contracts::ThreadTerminalStatus::Continued => Self::Continued,
            crate::contracts::ThreadTerminalStatus::Killed => Self::Killed,
            crate::contracts::ThreadTerminalStatus::TimedOut => Self::TimedOut,
        }
    }
}

/// Intentionally open payload — the runtime's final output is kind-defined.
#[derive(Debug, Clone, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeResult {
    pub success: bool,
    pub status: RuntimeResultStatus,
    pub thread_id: String,
    /// Terminal payload from the runtime. `Value` (not `String`) so
    /// runtimes that produce structured terminal output (graph
    /// runtime's `GraphResult`, directive runtime's tool/assistant
    /// final value, knowledge runtime's projection) can ship it
    /// without lossy stringification. The daemon passes this through
    /// verbatim into the `/execute` response envelope.
    ///
    /// Intentionally open — the shape is kind-defined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Intentionally open — same as result.
    pub outputs: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost: Option<RuntimeCost>,
    /// Non-fatal contract drift surfaced by the runtime — e.g. a
    /// callback `append_event` returned an error (event-vocabulary
    /// rejection, transient transport hiccup, …). Failed callbacks
    /// no longer terminate the runtime, but they MUST appear here so
    /// the daemon and operator can see what was dropped. Empty when
    /// no warnings.
    pub warnings: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecodedRuntimeResult {
    success: bool,
    status: RuntimeResultStatus,
    thread_id: String,
    result: Option<Value>,
    outputs: Value,
    cost: Option<RuntimeCost>,
    warnings: Vec<String>,
}

impl<'de> Deserialize<'de> for RuntimeResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let decoded = DecodedRuntimeResult::deserialize(deserializer)?;
        let expected_success = decoded.status.is_success();
        if decoded.success != expected_success {
            return Err(serde::de::Error::custom(format!(
                "runtime result `success`={} contradicts `status` `{}`; expected `success`={expected_success}",
                decoded.success,
                decoded.status.as_str(),
            )));
        }
        if let Some(cost) = decoded.cost.as_ref() {
            cost.validate().map_err(serde::de::Error::custom)?;
        }

        Ok(Self {
            success: decoded.success,
            status: decoded.status,
            thread_id: decoded.thread_id,
            result: decoded.result,
            outputs: decoded.outputs,
            cost: decoded.cost,
            warnings: decoded.warnings,
        })
    }
}

/// `RuntimeCost::basis` value for an aggregate of child threads' costs.
/// Each child is also finalized with its own cost, so a rollup is a
/// display figure — summing `final_cost` across a thread tree
/// double-counts. Absent basis = cost this thread itself incurred.
pub const COST_BASIS_ROLLUP: &str = "rollup";

pub use ryeos_accounting::UsageStatus;

/// A runtime cost failed the shared accounting contract.
///
/// Cost is security- and billing-sensitive data: callers must never wrap token
/// counters, admit negative/non-finite spend, or silently reinterpret an
/// unknown aggregation basis.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuntimeCostError {
    #[error(transparent)]
    Amount(#[from] ryeos_accounting::AmountArithmeticError),
    #[error("runtime cost spend carries a zero entry for unit `{unit}`; a total omits zero units")]
    ZeroUnitInTotal { unit: String },
    #[error("runtime cost input token count overflow")]
    InputTokensOverflow,
    #[error("runtime cost output token count overflow")]
    OutputTokensOverflow,
    #[error("runtime cost input_tokens exceeds the settlement storage maximum")]
    InputTokensOutOfRange,
    #[error("runtime cost output_tokens exceeds the settlement storage maximum")]
    OutputTokensOutOfRange,
    #[error("runtime cost basis `{0}` is invalid; expected `rollup` or null")]
    InvalidBasis(String),
    #[error(transparent)]
    InvalidUsageStatus(#[from] ryeos_accounting::InvalidUsageStatus),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCost {
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Exact fixed-point spend per unit (a map from unit to canonical decimal
    /// string on the wire). This is a TOTAL: a unit with zero spend is
    /// omitted, and no spend at all writes no key. A JSON number here is
    /// rejected at decode: lossy float money is what allowed representation
    /// drift between independently serialized copies of the same cost, so the
    /// type forbids it rather than tolerating it.
    #[serde(default, skip_serializing_if = "ryeos_accounting::AmountSet::is_empty")]
    pub spend: ryeos_accounting::AmountSet,
    /// How this figure relates to the thread: `None` = incurred by the
    /// thread's own provider calls; [`COST_BASIS_ROLLUP`] = aggregated
    /// from children it dispatched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    /// Whether the figure covers all the usage it claims to. Serialized only
    /// when not `complete`.
    #[serde(default, skip_serializing_if = "UsageStatus::is_complete")]
    pub usage_status: UsageStatus,
}

impl RuntimeCost {
    /// Mark this aggregate partial because a member reported no cost at all.
    pub fn note_missing_member(&mut self) {
        self.usage_status = UsageStatus::Partial;
    }

    /// Validate one independently reported cost before it can enter accounting
    /// or SQLite-backed settlement. Token counters use `u64` in memory, but the
    /// durable projection is signed-integer SQLite; the accepted wire domain is
    /// therefore capped at `i64::MAX` at this earliest shared boundary.
    /// `spend` needs no range check: `UsdNanos` is finite and non-negative by
    /// construction; a zero entry is refused (a total is canonical).
    pub fn validate(&self) -> Result<(), RuntimeCostError> {
        if let Some((unit, _)) = self.spend.iter().find(|(_, nanos)| nanos.is_zero()) {
            return Err(RuntimeCostError::ZeroUnitInTotal {
                unit: unit.to_string(),
            });
        }
        if self.input_tokens > i64::MAX as u64 {
            return Err(RuntimeCostError::InputTokensOutOfRange);
        }
        if self.output_tokens > i64::MAX as u64 {
            return Err(RuntimeCostError::OutputTokensOutOfRange);
        }
        match self.basis.as_deref() {
            None | Some(COST_BASIS_ROLLUP) => {}
            Some(basis) => return Err(RuntimeCostError::InvalidBasis(basis.to_string())),
        }
        Ok(())
    }

    /// Add `cost` transactionally. On failure, `self` is unchanged.
    pub fn checked_accumulate(&mut self, cost: &Self) -> Result<(), RuntimeCostError> {
        self.validate()?;
        cost.validate()?;
        let input_tokens = self
            .input_tokens
            .checked_add(cost.input_tokens)
            .ok_or(RuntimeCostError::InputTokensOverflow)?;
        let output_tokens = self
            .output_tokens
            .checked_add(cost.output_tokens)
            .ok_or(RuntimeCostError::OutputTokensOverflow)?;
        if input_tokens > i64::MAX as u64 {
            return Err(RuntimeCostError::InputTokensOutOfRange);
        }
        if output_tokens > i64::MAX as u64 {
            return Err(RuntimeCostError::OutputTokensOutOfRange);
        }
        // Exact integer-nano addition: the rollup total is deterministic
        // regardless of accumulation order, so an independently recomputed
        // rollup can be compared with plain equality.
        // Per-unit, transactional; a second unit inside one total is refused
        // `amount_unit_mismatch` at `arithmetic`, never summed.
        let mut spend = self.spend.clone();
        spend.checked_accumulate(&cost.spend)?;

        self.input_tokens = input_tokens;
        self.output_tokens = output_tokens;
        self.spend = spend;
        self.usage_status = self.usage_status.combine(cost.usage_status);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_round_trip() {
        let envelope = LaunchEnvelope {
            schema_version: MANAGED_LAUNCH_ENVELOPE_SCHEMA_VERSION,
            invocation_id: "inv-abc".to_string(),
            thread_id: "T-test".to_string(),
            roots: EnvelopeRoots::new(PathBuf::from("/project"), vec![], vec![]),
            request: EnvelopeRequest {
                inputs: serde_json::json!({}),
                previous_thread_id: None,
                parent_thread_id: None,
                parent_capabilities: None,
                depth: 0,
                suppress_stimulus: false,
                scheduled_fire: Some(
                    crate::scheduled_fire_context::ScheduledFireContext::new(
                        "nightly.solve".to_owned(),
                        "nightly.solve@1700000000000".to_owned(),
                        1_700_000_000_000,
                        1_700_000_000_100,
                        "normal".to_owned(),
                        "a".repeat(64),
                    )
                    .unwrap(),
                ),
            },
            policy: EnvelopePolicy {
                effective_caps: vec!["ryeos.execute.tool.*".to_string()],
                hard_limits: HardLimits::default(),
            },
            callback: EnvelopeCallback {
                socket_path: PathBuf::from("/tmp/ryeosd.sock"),
                token: "cbt-test".to_string(),
            },
            inventory: HashMap::new(),
            runtime_data: BTreeMap::new(),
            financial_authority: None,
            accounting_scope: None,
            effective_definition_digest: crate::resolution::EffectiveDefinitionDigest::parse(
                "0".repeat(64),
            )
            .unwrap(),
            resolution: ResolutionOutput {
                root: crate::resolution::ResolvedAncestor {
                    requested_id: "directive:my/agent".to_string(),
                    resolved_ref: "directive:my/agent".to_string(),
                    source_path: PathBuf::from("/project/.ryeos/directives/my/agent.directive.md"),
                    source_space: crate::contracts::ItemSpace::Project,
                    source_root: crate::contracts::ItemSourceRoot::Project,
                    trust_class: crate::resolution::TrustClass::Unsigned,
                    signer_fingerprint: None,
                    alias_resolution: None,
                    added_by: crate::resolution::ResolutionStepName::PipelineInit,
                    raw_content: String::new(),
                    source_content_digest:
                        "0000000000000000000000000000000000000000000000000000000000000000"
                            .to_string(),
                    raw_content_digest:
                        "0000000000000000000000000000000000000000000000000000000000000000"
                            .to_string(),
                },
                ancestors: vec![],
                references_edges: vec![],
                step_outputs: std::collections::HashMap::new(),
                effective_trust_class: crate::resolution::TrustClass::Unsigned,
                composed: crate::resolution::KindComposedView::identity(serde_json::json!({})),
                referenced_items: vec![],
            },
        };
        let json = serde_json::to_string(&envelope).unwrap();
        let parsed: LaunchEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.thread_id, "T-test");
        assert!(parsed.resolution.ancestors.is_empty());
        assert_eq!(
            parsed.resolution.effective_trust_class,
            crate::resolution::TrustClass::Unsigned
        );
        assert!(parsed.resolution.composed.derived.is_empty());
        assert!(parsed.resolution.composed.policy_facts.is_empty());
        assert_eq!(
            parsed.request.scheduled_fire.unwrap().fire_id,
            "nightly.solve@1700000000000"
        );
    }

    #[test]
    fn envelope_request_requires_explicit_scheduled_fire_slot() {
        let value = serde_json::json!({
            "inputs": {},
            "depth": 0,
            "suppress_stimulus": false
        });
        let error = serde_json::from_value::<EnvelopeRequest>(value).unwrap_err();
        assert!(error.to_string().contains("scheduled_fire"));
    }

    #[test]
    fn runtime_result_round_trip() {
        let result = RuntimeResult {
            success: true,
            status: RuntimeResultStatus::Completed,
            thread_id: "T-test".to_string(),
            result: Some(serde_json::json!("Done")),
            outputs: serde_json::json!({"answer": "42"}),
            cost: Some(RuntimeCost {
                input_tokens: 100,
                output_tokens: 50,
                spend: usd_set("0.01"),
                basis: None,
                usage_status: Default::default(),
            }),
            warnings: Vec::new(),
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"warnings\":[]"));
        let parsed: RuntimeResult = serde_json::from_str(&json).unwrap();
        assert!(parsed.success);
        assert_eq!(parsed.status, RuntimeResultStatus::Completed);
        assert_eq!(parsed.cost.unwrap().input_tokens, 100);
    }

    #[test]
    fn runtime_result_rejects_unknown_status() {
        let json = serde_json::json!({
            "success": false,
            "status": "errored",
            "thread_id": "T-test",
            "outputs": null,
            "warnings": [],
        });

        let error = serde_json::from_value::<RuntimeResult>(json).unwrap_err();
        assert!(error.to_string().contains("unknown variant `errored`"));
    }

    #[test]
    fn runtime_result_requires_outputs_and_warnings() {
        let complete = serde_json::json!({
            "success": true,
            "status": "completed",
            "thread_id": "T-test",
            "outputs": null,
            "warnings": [],
        });
        let mut missing_outputs = complete.clone();
        missing_outputs
            .as_object_mut()
            .expect("runtime result object")
            .remove("outputs");
        let mut missing_warnings = complete;
        missing_warnings
            .as_object_mut()
            .expect("runtime result object")
            .remove("warnings");

        assert!(serde_json::from_value::<RuntimeResult>(missing_outputs).is_err());
        assert!(serde_json::from_value::<RuntimeResult>(missing_warnings).is_err());
    }

    #[test]
    fn runtime_result_rejects_success_status_contradictions() {
        for (success, status) in [
            (false, RuntimeResultStatus::Completed),
            (true, RuntimeResultStatus::Failed),
            (true, RuntimeResultStatus::Cancelled),
            (true, RuntimeResultStatus::Continued),
            (true, RuntimeResultStatus::Killed),
            (true, RuntimeResultStatus::TimedOut),
        ] {
            let json = serde_json::json!({
                "success": success,
                "status": status,
                "thread_id": "T-test",
                "outputs": null,
                "warnings": [],
            });

            let error = serde_json::from_value::<RuntimeResult>(json).unwrap_err();
            assert!(error.to_string().contains("contradicts `status`"));
        }
    }

    #[test]
    fn runtime_result_rejects_invalid_cost_before_finalization() {
        for cost in [
            // Lossy JSON-number money is rejected at decode: only the
            // canonical decimal string form is a valid wire cost.
            serde_json::json!({
                "input_tokens": 1,
                "output_tokens": 2,
                "spend": {"usd": 0.01},
            }),
            serde_json::json!({
                "input_tokens": 1,
                "spend": {"usd": "0.01"},
            }),
            serde_json::json!({
                "input_tokens": 1,
                "output_tokens": 2,
                "spend": {"usd": "-0.01"},
            }),
            serde_json::json!({
                "input_tokens": 1,
                "output_tokens": 2,
                "spend": {"usd": "0.01"},
                "basis": "estimated",
            }),
            serde_json::json!({
                "input_tokens": i64::MAX as u64 + 1,
                "output_tokens": 2,
                "spend": {"usd": "0.01"},
            }),
            serde_json::json!({
                "input_tokens": 1,
                "output_tokens": i64::MAX as u64 + 1,
                "spend": {"usd": "0.01"},
            }),
        ] {
            let value = serde_json::json!({
                "success": true,
                "status": "completed",
                "thread_id": "T-test",
                "outputs": null,
                "warnings": [],
                "cost": cost,
            });

            assert!(serde_json::from_value::<RuntimeResult>(value).is_err());
        }

        let non_finite = r#"
success: true
status: completed
thread_id: T-test
outputs: null
warnings: []
cost:
  input_tokens: 1
  output_tokens: 2
  spend:
    usd: .nan
"#;
        let error = serde_yaml::from_str::<RuntimeResult>(non_finite).unwrap_err();
        // Money is a canonical decimal string; a non-finite float cannot even
        // type as a USD amount, let alone validate.
        assert!(error.to_string().contains("canonical decimal string"));
    }

    fn usd(s: &str) -> UsdNanos {
        UsdNanos::parse_canonical(s).unwrap()
    }

    fn usd_set(s: &str) -> ryeos_accounting::AmountSet {
        ryeos_accounting::AmountSet::single("usd", usd(s)).unwrap()
    }

    #[test]
    fn checked_cost_accumulation_is_transactional() {
        let mut total = RuntimeCost {
            input_tokens: i64::MAX as u64,
            output_tokens: 7,
            spend: usd_set("1.5"),
            basis: Some(COST_BASIS_ROLLUP.to_string()),
            usage_status: Default::default(),
        };
        let error = total
            .checked_accumulate(&RuntimeCost {
                input_tokens: 1,
                output_tokens: 3,
                spend: usd_set("0.5"),
                basis: None,
                usage_status: Default::default(),
            })
            .unwrap_err();

        assert_eq!(error, RuntimeCostError::InputTokensOutOfRange);
        assert_eq!(total.input_tokens, i64::MAX as u64);
        assert_eq!(total.output_tokens, 7);
        assert_eq!(total.spend, usd_set("1.5"));
    }

    #[test]
    fn accumulated_usage_status_is_partial_unless_all_members_agree() {
        let member = |usage_status| RuntimeCost {
            input_tokens: 1,
            output_tokens: 1,
            spend: usd_set("0.1"),
            basis: None,
            usage_status,
        };
        let fold = |statuses: &[UsageStatus]| {
            let mut total = member(statuses[0]);
            for status in &statuses[1..] {
                total.checked_accumulate(&member(*status)).unwrap();
            }
            total.usage_status
        };
        use UsageStatus::{Complete, Partial, Unavailable};
        assert_eq!(fold(&[Complete, Complete]), Complete);
        assert_eq!(fold(&[Unavailable, Unavailable, Unavailable]), Unavailable);
        assert_eq!(fold(&[Complete, Partial]), Partial);
        assert_eq!(fold(&[Complete, Unavailable]), Partial);
        assert_eq!(fold(&[Unavailable, Complete, Unavailable]), Partial);
        assert_eq!(fold(&[Partial, Unavailable]), Partial);

        let mut total = member(Complete);
        total.note_missing_member();
        assert_eq!(total.usage_status, Partial);
    }

    #[test]
    fn usage_status_is_serialized_only_when_not_complete() {
        let cost = |usage_status| RuntimeCost {
            input_tokens: 1,
            output_tokens: 2,
            spend: usd_set("0.5"),
            basis: None,
            usage_status,
        };
        let complete = serde_json::to_string(&cost(UsageStatus::Complete)).unwrap();
        assert!(!complete.contains("usage_status"));
        let round: RuntimeCost = serde_json::from_str(&complete).unwrap();
        assert_eq!(round.usage_status, UsageStatus::Complete);
        let partial = serde_json::to_value(cost(UsageStatus::Partial)).unwrap();
        assert_eq!(partial["usage_status"], "partial");
        assert!(UsageStatus::from_facet(Some("bogus")).is_err());
        assert_eq!(
            UsageStatus::from_facet(None).unwrap(),
            UsageStatus::Complete
        );
    }

    #[test]
    fn hard_limits_spend_is_a_sorted_unit_map_and_old_key_is_refused() {
        let limits: HardLimits = serde_json::from_value(serde_json::json!({
            "turns": 6,
            "spend": {"usd": "0.25", "eur": "0"},
        }))
        .unwrap();
        // An explicit "0" cap is kept on the wire; units are sorted.
        let wire = serde_json::to_string(&limits.spend).unwrap();
        assert_eq!(wire, r#"{"eur":"0","usd":"0.25"}"#);
        let back: HardLimits =
            serde_json::from_value(serde_json::to_value(&limits).unwrap()).unwrap();
        assert_eq!(back.spend, limits.spend);
        // An absent unit set is omitted from the wire.
        let none = serde_json::to_value(HardLimits::default()).unwrap();
        assert!(none.get("spend").is_none());
        // The old key, a JSON number, a duplicate unit and a bad unit are refused.
        assert!(
            serde_json::from_value::<HardLimits>(serde_json::json!({"spend_usd": "1"})).is_err()
        );
        assert!(
            serde_json::from_value::<HardLimits>(serde_json::json!({"spend": {"usd": 1}})).is_err()
        );
        assert!(serde_json::from_str::<HardLimits>(r#"{"spend":{"usd":"1","usd":"2"}}"#).is_err());
        assert!(
            serde_json::from_value::<HardLimits>(serde_json::json!({"spend": {"USD": "1"}}))
                .is_err()
        );
    }

    #[test]
    fn runtime_cost_totals_per_unit_omit_zero_units() {
        let mut cost = RuntimeCost {
            input_tokens: 1,
            output_tokens: 2,
            spend: ryeos_accounting::AmountSet::new(),
            basis: None,
            usage_status: Default::default(),
        };
        // No spend: the key is absent.
        assert!(serde_json::to_value(&cost).unwrap().get("spend").is_none());
        cost.validate().unwrap();
        // A zero entry in a total is refused.
        cost.spend = ryeos_accounting::AmountSet::single("usd", UsdNanos::ZERO).unwrap();
        assert_eq!(
            cost.validate().unwrap_err(),
            RuntimeCostError::ZeroUnitInTotal {
                unit: "usd".to_string()
            }
        );
    }

    #[test]
    fn runtime_cost_total_usd_is_refused_at_decode() {
        let value = serde_json::json!({
            "input_tokens": 1,
            "output_tokens": 2,
            "total_usd": "0.01",
        });
        assert!(serde_json::from_value::<RuntimeCost>(value).is_err());
    }

    #[test]
    fn a_mixed_unit_cost_accumulate_is_amount_unit_mismatch_at_arithmetic() {
        let member = |unit: &str| RuntimeCost {
            input_tokens: 1,
            output_tokens: 1,
            spend: ryeos_accounting::AmountSet::single(unit, usd("1")).unwrap(),
            basis: None,
            usage_status: Default::default(),
        };
        let mut total = member("usd");
        match total.checked_accumulate(&member("eur")).unwrap_err() {
            RuntimeCostError::Amount(ryeos_accounting::AmountArithmeticError::Mismatch(
                mismatch,
            )) => {
                assert_eq!(mismatch.code(), "amount_unit_mismatch");
                assert_eq!(mismatch.at, ryeos_accounting::RefusalAt::Arithmetic);
                assert_eq!(
                    (mismatch.left_unit.as_str(), mismatch.right_unit.as_str()),
                    ("usd", "eur")
                );
            }
            other => panic!("expected a unit mismatch, got {other:?}"),
        }
        assert_eq!(total.input_tokens, 1);
        assert_eq!(total.spend, usd_set("1"));
        total.checked_accumulate(&member("usd")).unwrap();
        assert_eq!(total.spend, usd_set("2"));
    }

    #[test]
    fn hard_limits_defaults() {
        let limits = HardLimits::default();
        assert_eq!(limits.turns, 0);
        assert_eq!(limits.runtime_limit("example"), 0);
        assert_eq!(limits.tokens, 0);
        assert_eq!(limits.spawns, 0);
    }

    #[test]
    fn child_hold_back_keeps_the_parent_reserve_until_its_window_opens() {
        let parent = DeadlineLimits {
            reserve_seconds: 30,
            hold_back_ms: 10_000,
            at_ms: None,
        };
        let tree_deadline = 1_000_000;
        // Parent window opens at 1_000_000 - 40_000.
        assert_eq!(parent.child_hold_back_ms(tree_deadline, 900_000), 40_000);
        assert_eq!(parent.child_hold_back_ms(tree_deadline, 959_999), 40_000);
        // Inside the window the child may use the parent's remaining share.
        assert_eq!(parent.child_hold_back_ms(tree_deadline, 960_000), 10_000);
        assert_eq!(parent.child_hold_back_ms(tree_deadline, 999_000), 10_000);
    }

    #[test]
    fn a_child_never_ends_after_its_parent() {
        let parent = DeadlineLimits {
            reserve_seconds: 5,
            hold_back_ms: 2_000,
            at_ms: None,
        };
        let tree_deadline = 500_000;
        let parent_end = DeadlineLimits::effective_at_ms(tree_deadline, parent.hold_back_ms);
        for now in [0, 400_000, 492_999, 493_000, 497_999, 499_999] {
            let child_end = DeadlineLimits::effective_at_ms(
                tree_deadline,
                parent.child_hold_back_ms(tree_deadline, now),
            );
            assert!(child_end <= parent_end, "now={now}");
        }
    }

    #[test]
    fn zero_reserve_passes_the_hold_back_through_unchanged() {
        let parent = DeadlineLimits {
            reserve_seconds: 0,
            hold_back_ms: 7_000,
            at_ms: None,
        };
        assert_eq!(parent.child_hold_back_ms(100_000, 0), 7_000);
        assert_eq!(parent.child_hold_back_ms(100_000, 99_999), 7_000);
    }

    #[test]
    fn hard_limits_without_a_deadline_share_default_to_none() {
        let limits: HardLimits = serde_json::from_value(serde_json::json!({
            "turns": 1
        }))
        .unwrap();
        assert_eq!(limits.deadline, DeadlineLimits::default());
        let value = serde_json::to_value(&limits).unwrap();
        assert!(value["deadline"].get("at_ms").is_none());
    }

    #[test]
    fn hard_limits_without_runtime_dimensions_default_to_unlimited() {
        let limits: HardLimits = serde_json::from_value(serde_json::json!({
            "turns": 6,
            "tokens": 65_536,
            "spend": {"usd": "0"},
            "spawns": 0,
            "depth": 5,
            "duration_seconds": 120
        }))
        .unwrap();

        assert_eq!(limits.turns, 6);
        assert_eq!(limits.runtime_limit("example"), 0);
        assert_eq!(limits.tokens, 65_536);
    }

    #[test]
    fn builder_produces_same_envelope() {
        let resolution = ResolutionOutput {
            root: crate::resolution::ResolvedAncestor {
                requested_id: "directive:test".to_string(),
                resolved_ref: "directive:test".to_string(),
                source_path: PathBuf::from("/project/.ryeos/directives/test.directive.md"),
                source_space: crate::contracts::ItemSpace::Project,
                source_root: crate::contracts::ItemSourceRoot::Project,
                trust_class: crate::resolution::TrustClass::Unsigned,
                signer_fingerprint: None,
                alias_resolution: None,
                added_by: crate::resolution::ResolutionStepName::PipelineInit,
                raw_content: String::new(),
                source_content_digest:
                    "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
                raw_content_digest:
                    "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            },
            ancestors: vec![],
            references_edges: vec![],
            step_outputs: std::collections::HashMap::new(),
            effective_trust_class: crate::resolution::TrustClass::Unsigned,
            composed: crate::resolution::KindComposedView::identity(serde_json::json!({})),
            referenced_items: vec![],
        };

        let envelope = LaunchEnvelopeBuilder::new(
            "inv-builder".to_string(),
            "T-builder".to_string(),
            EnvelopeRoots::new(PathBuf::from("/project"), vec![], vec![]),
            EnvelopeRequest::simple(serde_json::json!({"key": "value"})),
            EnvelopePolicy::new(vec!["ryeos.execute.*".to_string()], HardLimits::default()),
            EnvelopeCallback::new(PathBuf::from("/tmp/ryeosd.sock"), "token-abc".to_string()),
            crate::effective_program::finalized_test_fixture(resolution).unwrap(),
        )
        .build();

        assert_eq!(envelope.invocation_id, "inv-builder");
        assert_eq!(envelope.thread_id, "T-builder");
        assert_eq!(envelope.request.depth, 0);
        assert!(envelope.request.previous_thread_id.is_none());
        assert_eq!(envelope.policy.effective_caps, vec!["ryeos.execute.*"]);
        assert_eq!(
            envelope.callback.socket_path,
            PathBuf::from("/tmp/ryeosd.sock")
        );
        assert!(envelope.inventory.is_empty());

        // Round-trip through JSON
        let json = serde_json::to_string(&envelope).unwrap();
        let parsed: LaunchEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.thread_id, "T-builder");
    }

    #[test]
    fn roots_refuse_signer_list_that_does_not_match_digest() {
        let mut roots = EnvelopeRoots::new(PathBuf::from("/project"), vec![], vec![]);
        roots.validate_trusted_signers().unwrap();
        roots.trusted_signers_digest = "sha256:deadbeef".to_string();
        let err = roots.validate_trusted_signers().unwrap_err();
        assert!(err.contains("sealed digest"), "{err}");
    }
}
