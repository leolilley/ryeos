use std::path::PathBuf;
use std::sync::Arc;

/// Wire code of [`EngineError::InterpreterNotAdmitted`].
pub const INTERPRETER_NOT_ADMITTED_CODE: &str = "interpreter_not_admitted";

/// Wire code of [`EngineError::RealizationIdDeclaredTwice`].
pub const REALIZATION_ID_DECLARED_TWICE_CODE: &str = "realization_id_declared_twice";

/// Wire code of [`EngineError::SlotInterpreterWithoutDeclaredSlot`].
pub const SLOT_INTERPRETER_WITHOUT_DECLARED_SLOT_CODE: &str =
    "slot_interpreter_without_declared_slot";

/// Wire code of [`EngineError::DeclaredSlotWithoutSlotInterpreter`].
pub const DECLARED_SLOT_WITHOUT_SLOT_INTERPRETER_CODE: &str =
    "declared_slot_without_slot_interpreter";

/// Wire code of [`EngineError::SlotStandingRecordMissing`].
pub const SLOT_STANDING_RECORD_MISSING_CODE: &str = "slot_standing_record_missing";

/// Wire code of [`EngineError::PinnedSlotRealizationMissing`].
pub const PINNED_SLOT_REALIZATION_MISSING_CODE: &str = "pinned_slot_realization_missing";

/// Wire code of [`EngineError::RuntimeDeclarerNotSignedBundle`].
pub const RUNTIME_DECLARER_NOT_SIGNED_BUNDLE_CODE: &str = "runtime_declarer_not_signed_bundle";

/// Wire code of [`EngineError::RuntimeBinaryNotFound`].
pub const RUNTIME_BINARY_NOT_FOUND_CODE: &str = "runtime_binary_not_found";

/// The node rule an interpreter failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterpreterRule {
    /// The interpreter is neither an admitted realization member, inside the
    /// live project, nor on the node's system runtime surface.
    OutsideRuntimeSurfaces,
    /// Private admitted-input execution never runs an interpreter taken from
    /// the live project.
    ProjectInterpreterForPrivateInput,
}

impl std::fmt::Display for InterpreterRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OutsideRuntimeSurfaces => f.write_str(
                "this node runs an interpreter only as an admitted realization member, \
                 from inside the live project, or from the system runtime surface \
                 (/usr, /bin, /lib, /lib64); a virtual environment outside those is not admitted",
            ),
            Self::ProjectInterpreterForPrivateInput => f.write_str(
                "private admitted-input execution never runs an interpreter from the live \
                 project; declare the interpreter and its dependencies as admitted runtime \
                 content or use a system interpreter",
            ),
        }
    }
}

/// Structured engine errors.
///
/// Every resolution failure, trust failure, and planning failure is a
/// concrete variant — no silent fallbacks, no "try another format" paths.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("{0}")]
    Shared(Arc<EngineError>),
    // ── Ref parsing ──────────────────────────────────────────────────
    #[error("malformed ref `{input}`: {reason}")]
    MalformedRef { input: String, reason: String },

    #[error("bare ref rejected (canonical refs required): `{input}`")]
    BareRefRejected { input: String },

    #[error("unsupported kind: `{kind}`")]
    UnsupportedKind { kind: String },

    #[error("invalid suffix on ref `{input}`: {reason}")]
    InvalidSuffix { input: String, reason: String },

    // ── Resolution ───────────────────────────────────────────────────
    #[error("registered bundle `{name}` cannot be selected: {refusal}")]
    RegisteredBundleSelectionRefused {
        name: String,
        refusal: crate::item_resolution::RegisteredBundleSelectionRefusal,
    },

    #[error("item not found: `{canonical_ref}` (searched: {searched_spaces:?})")]
    ItemNotFound {
        canonical_ref: String,
        searched_spaces: Vec<String>,
    },

    #[error("item resolution unavailable for `{canonical_ref}` at `{path}`: {source}")]
    ItemResolutionUnavailable {
        canonical_ref: String,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "ambiguous resolution for `{canonical_ref}`: multiple candidates in {space} ({candidates:?})"
    )]
    AmbiguousResolution {
        canonical_ref: String,
        space: String,
        candidates: Vec<PathBuf>,
    },

    #[error(
        "project item `{canonical_ref}` at {project_path} is inside namespace `{namespace}` owned by (or named for) installed bundle `{bundle}`; a project cannot shadow an installed bundle's namespace or name"
    )]
    ReservedNamespaceShadow {
        canonical_ref: String,
        namespace: String,
        bundle: String,
        project_path: PathBuf,
    },

    /// A project file and an installed bundle file answer for one ref of a
    /// kind whose signed schema declares `project_shadowing: refuse`. Neither
    /// is served: the ref is unavailable until the project file moves.
    #[error(
        "project item `{canonical_ref}` at {project_path} shadows the item of the same ref supplied by installed bundle `{bundle}` at {bundle_path}; the `{kind}` kind does not let a project replace a bundle item, so `{canonical_ref}` is unavailable until the project file is renamed or removed"
    )]
    ProjectShadowsBundleItem {
        canonical_ref: String,
        kind: String,
        bundle: String,
        project_path: PathBuf,
        bundle_path: PathBuf,
    },

    #[error("pinned version not found for `{canonical_ref}`: {reason}")]
    PinnedVersionNotFound {
        canonical_ref: String,
        reason: String,
    },

    #[error("invalid project context: {reason}")]
    InvalidProjectContext { reason: String },

    /// A mutable launch-policy dependency changed between capture and the
    /// final authority proof. Admission callers may retry the complete capture
    /// under one new snapshot; they must never reuse the rejected candidate.
    #[error("mutable effective-program authority changed during finalization")]
    MutableEffectiveProgramAuthorityChanged,

    #[error("effective validator rejected `{canonical_ref}` ({code}): {message}")]
    EffectiveValidationRejected {
        canonical_ref: String,
        code: String,
        message: String,
    },

    #[error("project context materialization failed: {reason}")]
    ProjectContextMaterializationFailed { reason: String },

    #[error("bundle discovery failed: {reason}")]
    BundleDiscoveryFailed { reason: String },

    // ── Extension registry ───────────────────────────────────────────
    #[error("no extensions registered for kind `{kind}` — extractor YAML missing or empty")]
    NoExtensionsForKind { kind: String },

    #[error("schema loader error: {reason}")]
    SchemaLoaderError { reason: String },

    #[error("parser not registered: `{parser_id}`")]
    ParserNotRegistered { parser_id: String },

    // ── Trust & verification ─────────────────────────────────────────
    #[error("signature missing on `{canonical_ref}`")]
    SignatureMissing { canonical_ref: String },

    #[error("signature verification failed for `{canonical_ref}`: {reason}")]
    SignatureVerificationFailed {
        canonical_ref: String,
        reason: String,
    },

    #[error("untrusted signer `{fingerprint}` for `{canonical_ref}`")]
    UntrustedSigner {
        canonical_ref: String,
        fingerprint: String,
    },

    /// A typed signer-registry refusal (unsigned or tampered record, revoked
    /// signer, signer outside its scope). The code and cure ride in the text.
    #[error("{0}")]
    Trust(#[from] crate::trust::TrustError),

    #[error("content hash mismatch for `{canonical_ref}`: expected {expected}, got {actual}")]
    ContentHashMismatch {
        canonical_ref: String,
        expected: String,
        actual: String,
    },

    // ── Planning ─────────────────────────────────────────────────────
    #[error("executor not found: `{executor_id}`")]
    ExecutorNotFound { executor_id: String },

    #[error("invalid metadata on `{canonical_ref}`: {reason}")]
    InvalidMetadata {
        canonical_ref: String,
        reason: String,
    },

    // ── Effective item resolution ──────────────────────────────────────
    #[error("effective item not found: `{canonical_ref}`")]
    EffectiveItemNotFound { canonical_ref: String },

    #[error(
        "effective item kind mismatch for `{canonical_ref}`: expected `{expected}`, got `{found}`"
    )]
    EffectiveItemWrongKind {
        canonical_ref: String,
        expected: String,
        found: String,
    },

    #[error("effective item `{canonical_ref}` is not trusted (fingerprint: `{fingerprint}`)")]
    EffectiveItemUntrusted {
        canonical_ref: String,
        fingerprint: String,
    },

    #[error("effective item composition failed for `{canonical_ref}`: {reason}")]
    EffectiveItemCompositionFailed {
        canonical_ref: String,
        reason: String,
    },

    #[error("effective item parse failed for `{canonical_ref}`: {reason}")]
    EffectiveItemParseFailed {
        canonical_ref: String,
        reason: String,
    },

    /// Path-anchoring validator caught a mismatch between metadata
    /// and on-disk location (or a missing required field). The inner
    /// `MetadataAnchoringError` carries the structured detail; the
    /// canonical ref pins which item triggered the failure.
    #[error("metadata anchoring failed for `{canonical_ref}`: {source}")]
    MetadataAnchoringFailed {
        canonical_ref: String,
        #[source]
        source: Box<crate::kind_registry::MetadataAnchoringError>,
    },

    #[error("unresolved nested ref `{nested_ref}` during planning of `{parent_ref}`: {reason}")]
    UnresolvedNestedRef {
        parent_ref: String,
        nested_ref: String,
        reason: String,
    },

    #[error("invalid parameter expression: {reason}")]
    InvalidParameterExpression { reason: String },

    #[error("disallowed capability requirement `{capability}` on `{canonical_ref}`")]
    DisallowedCapability {
        canonical_ref: String,
        capability: String,
    },

    #[error("cycle detected during planning: {cycle:?}")]
    CycleDetected { cycle: Vec<String> },

    #[error("executor chain exceeded max depth {max_depth}; chain: {chain:?}")]
    ChainTooDeep {
        max_depth: usize,
        chain: Vec<String>,
    },

    #[error("invalid runtime config in {path}: {reason}")]
    InvalidRuntimeConfig { path: String, reason: String },

    #[error("multiple runtime configs in chain: {chain:?}")]
    MultipleRuntimeConfigs { chain: Vec<String> },

    #[error("no runtime config found in executor chain: {chain:?}")]
    NoRuntimeConfig { chain: Vec<String> },

    #[error("invalid `bin:` prefix in command `{raw}`: {detail}")]
    InvalidBinPrefix { raw: String, detail: String },

    #[error("binary `{bin}` not found in bundle (searched: {searched})")]
    BinNotFound { bin: String, searched: String },

    #[error("bundle manifest missing: no refs/bundles/manifest under bundle root at {bundle_root}")]
    BinManifestMissing { bundle_root: String },

    #[error("binary `{bin}` bundle executor manifest is invalid: {reason}")]
    BinManifestInvalid { bin: String, reason: String },

    #[error("binary `{bin}` not in manifest (triple {triple})")]
    BinNotInManifest { bin: String, triple: String },

    #[error(
        "binary `{bin}` hash mismatch: manifest declares {declared}, on-disk computed {computed}"
    )]
    BinHashMismatch {
        bin: String,
        declared: String,
        computed: String,
    },

    #[error(
        "binary `{bin}` not trusted: signature from fingerprint `{fingerprint}` not in trust store"
    )]
    BinUntrusted { bin: String, fingerprint: String },

    #[error(
        "binary `{bin}` resolves outside the bundle bin directory: resolved `{resolved}` is not under `{bin_dir}`"
    )]
    BinOutsideBundle {
        bin: String,
        resolved: String,
        bin_dir: String,
    },

    #[error("binary `{bin}` is not a regular file (symlink/FIFO/device outside bundle bin dir)")]
    BinNotRegularFile { bin: String },

    #[error("binary `{bin}` item-source sidecar invalid: {reason}")]
    BinSidecarInvalid { bin: String, reason: String },

    #[error(
        "qualified binary target bundle `{bundle}` not found (searched: {searched:?}; skipped invalid manifests: {skipped:?})"
    )]
    QualifiedBinBundleNotFound {
        bundle: String,
        searched: Vec<String>,
        /// Registered bundles skipped because their signed manifest failed to
        /// verify/parse — surfaced so a broken bundle registration is not
        /// silently indistinguishable from a genuinely absent target.
        skipped: Vec<String>,
    },

    #[error("qualified binary target bundle `{bundle}` is ambiguous (matches: {roots:?})")]
    QualifiedBinBundleAmbiguous { bundle: String, roots: Vec<PathBuf> },

    #[error(
        "bundle `{source_bundle}` may not use binary bundle `{target_bundle}`: source requires/uses no kind provided by target"
    )]
    QualifiedBinDependencyMissing {
        source_bundle: String,
        target_bundle: String,
    },

    #[error("bundle manifest at {path} is invalid for qualified binary resolution: {reason}")]
    QualifiedBinManifestInvalid { path: String, reason: String },

    #[error("invalid rye-expr/1 runtime template: {reason}")]
    RuntimeTemplateExpression { reason: String },

    #[error("invalid typed subprocess stdin: {reason}")]
    InvalidPlanStdin { reason: String },

    #[error(
        "unknown runtime block `{key}` on kind `{kind}` at {source_path:?} \
             (no handler registered and not in the kind schema's `runtime.ignored_keys`)"
    )]
    UnknownRuntimeBlock {
        key: String,
        kind: String,
        source_path: PathBuf,
    },

    #[error(
        "runtime block `{key}` is declared as Singleton but appears on \
             multiple chain elements: {paths:?}"
    )]
    DuplicateSingletonBlock { key: String, paths: Vec<PathBuf> },

    #[error("parameter validation failed for `{tool}`:\n  - {}", errors.join("\n  - "))]
    ParameterValidationFailed { tool: String, errors: Vec<String> },

    #[error("runtime binary not found: {binary}")]
    RuntimeBinaryNotFound { binary: String },

    /// An interpreter the node will not run, with the rule that refused it.
    /// Its wire code is [`INTERPRETER_NOT_ADMITTED_CODE`].
    #[error(
        "interpreter not admitted: `{}` resolves to `{}`; {rule}",
        command.display(),
        canonical.display()
    )]
    InterpreterNotAdmitted {
        command: PathBuf,
        canonical: PathBuf,
        rule: InterpreterRule,
    },

    /// A launched tool and its executor runtime both declare the same external
    /// realization id, so a `realization:` command would have two owners.
    /// Its wire code is [`REALIZATION_ID_DECLARED_TWICE_CODE`].
    #[error(
        "realization id `{id}` is declared by both the launched item and its executor runtime; \
         a realization command resolves in exactly one owner's declarations"
    )]
    RealizationIdDeclaredTwice { id: String },

    /// A runtime's `slot` interpreter names a slot id the same runtime does not
    /// declare in its `external_product_slots`. Its wire code is
    /// [`SLOT_INTERPRETER_WITHOUT_DECLARED_SLOT_CODE`].
    #[error(
        "slot interpreter of `{runtime_ref}` names slot `{slot_id}`, which the runtime does not declare"
    )]
    SlotInterpreterWithoutDeclaredSlot {
        runtime_ref: String,
        slot_id: String,
    },

    /// A runtime declares product slots but its interpreter is not a `slot`
    /// interpreter, so nothing could choose between a pinned and a host
    /// interpreter for them. Its wire code is
    /// [`DECLARED_SLOT_WITHOUT_SLOT_INTERPRETER_CODE`].
    #[error(
        "runtime `{runtime_ref}` declares product slots but its interpreter is not a slot interpreter"
    )]
    DeclaredSlotWithoutSlotInterpreter { runtime_ref: String },

    /// The launch carries no standing realization record for a runtime's slot
    /// interpreter, so neither arm may be chosen. Its wire code is
    /// [`SLOT_STANDING_RECORD_MISSING_CODE`].
    #[error(
        "no standing realization is recorded for slot `{slot_id}` of `{runtime_ref}`; its interpreter arm cannot be chosen"
    )]
    SlotStandingRecordMissing {
        runtime_ref: String,
        slot_id: String,
    },

    /// A pinned standing record names slot `{slot_id}` but this launch's
    /// admitted realizations hold no matching realization for it. The host
    /// interpreter is never used instead. Its wire code is
    /// [`PINNED_SLOT_REALIZATION_MISSING_CODE`].
    #[error(
        "slot `{slot_id}` of `{runtime_ref}` is pinned but this launch admitted no matching realization for it"
    )]
    PinnedSlotRealizationMissing {
        runtime_ref: String,
        slot_id: String,
    },

    /// An executor runtime that declares external content or product slots is
    /// not supplied by a signed bundle. Only a bundle runtime has that
    /// authority; a project or node runtime has none, whatever its kind
    /// contract allows. Its wire code is
    /// [`RUNTIME_DECLARER_NOT_SIGNED_BUNDLE_CODE`].
    #[error(
        "an executor runtime may declare external content or product slots only from a signed bundle, not from {source_root} in {space} space"
    )]
    RuntimeDeclarerNotSignedBundle { source_root: String, space: String },

    #[error("runtime config uses reserved env key: {key}")]
    ReservedEnvKey { key: String },

    #[error(
        "host env passthrough ${{{var}}} not allowed by daemon policy (RYEOS_TOOL_ENV_PASSTHROUGH allowlist)"
    )]
    HostEnvPassthroughNotAllowed { var: String },

    #[error(
        "host env passthrough ${{{var}}} is allowed but {var} is unset in the daemon process env"
    )]
    HostEnvPassthroughMissing { var: String },

    #[error("reserved host env passthrough ${{{var}}} is not allowed (RYEOS_* prefix is reserved)")]
    ReservedHostEnvPassthrough { var: String },

    #[error("unknown executor alias `{alias}` for kind `{kind}`")]
    UnknownAlias { alias: String, kind: String },

    #[error("item `{item_ref}` does not declare an executor_id")]
    MissingExecutorId { item_ref: String },

    #[error(
        "root item `{item_ref}` is not directly executable because it has no root executor_id or declares `executor_id: null`; terminal executors end an executor chain. Define a wrapper tool with `executor_id: \"@subprocess\"` and a `config:` block, then execute the wrapper."
    )]
    RootExecutorMissingOrTerminal { item_ref: String },

    #[error("kind `{kind}` is not executable (no execution block in kind schema)")]
    KindNotExecutable { kind: String },

    #[error("effective item `{canonical_ref}` violates composed value contract: {report}")]
    ComposedValueContractViolation {
        canonical_ref: String,
        report: crate::contracts::InstanceValidationReport,
    },

    // ── Execution ────────────────────────────────────────────────────
    #[error("execution failed: {reason}")]
    ExecutionFailed { reason: String },

    /// Preserve the release owner's exact cleanup outcome. An error alone
    /// does not prove that its process scope and wrapper have been reaped.
    #[error("attachment release failed: {source}")]
    AttachmentReleaseFailed {
        #[source]
        source: lillux::AttachmentReleaseError,
    },

    /// Generic held-process launch failure. Preserve Lillux's exact cleanup
    /// testimony; callers must not manufacture it from diagnostic strings.
    #[error("subprocess launch failed: {reason}")]
    SubprocessSpawnFailed {
        reason: String,
        aborted_before_attachment: Option<lillux::AbortedProcess>,
        /// The isolation adapter's typed overlay placeholder refusal at
        /// creation, decoded strictly from its launch refusal.
        placeholder_refusal: Option<lillux::LinuxOverlayPlaceholderRefusal>,
    },

    #[error("budget exhausted for thread `{thread_id}`")]
    BudgetExhausted { thread_id: String },

    // ── Scope & budget ─────────────────────────────────────────────
    #[error("insufficient scope: required `{required}`, available: {available:?}")]
    InsufficientScope {
        required: String,
        available: Vec<String>,
    },

    #[error("invalid budget: {reason}")]
    InvalidBudget { reason: String },

    #[error("isolation policy refused execution: {reason}")]
    IsolationPolicyRefused { reason: String },

    /// A mount placeholder was refused, with its closed reason and
    /// project-relative path: an overlay placeholder decoded strictly from the
    /// adapter's refusal document, or a mount target the executor would not
    /// place in an admitted-input root.
    #[error("mount placeholder {path} refused: {}", reason.as_str())]
    OverlayPlaceholderRefused {
        reason: lillux::LinuxOverlayPlaceholderReason,
        path: String,
    },

    #[error(
        "isolation policy field `{field}` is {value_ms} ms, above the maximum of {maximum_ms} ms"
    )]
    IsolationPolicyValueAboveMaximum {
        field: &'static str,
        value_ms: u64,
        maximum_ms: u64,
    },

    // ── Lifecycle ────────────────────────────────────────────────────
    #[error("invalid state transition from `{from}` on event `{event}`")]
    InvalidStateTransition { from: String, event: String },

    // ── Runtime registry ─────────────────────────────────────────────
    #[error("runtime YAML invalid at {path}: {reason}")]
    RuntimeYamlInvalid { path: PathBuf, reason: String },

    #[error("runtime `{runtime}` declares abi_version `{found}` but daemon supports `{expected}`")]
    AbiVersionMismatch {
        runtime: String,
        expected: String,
        found: String,
    },

    #[error("no runtime registered for kind `{kind}`")]
    NoRuntimeFor { kind: String },

    #[error(
        "kind `{kind}` has multiple registered runtimes ({}) but none is marked `default: true`; \
         caller must use an explicit `runtime:` override",
        candidates.join(", ")
    )]
    RuntimeDefaultRequired {
        kind: String,
        candidates: Vec<String>,
    },

    #[error(
        "kind `{kind}` has multiple runtimes marked `default: true`: {}",
        defaults.join(", ")
    )]
    MultipleRuntimeDefaults { kind: String, defaults: Vec<String> },

    #[error("runtime `{runtime}` serves unknown kind `{kind}`")]
    RuntimeServesUnknownKind { kind: String, runtime: String },

    #[error("runtime `{runtime}` serves kind `{kind}` which has no `execution:` block")]
    RuntimeServesKindNoExecution { kind: String, runtime: String },

    #[error("duplicate runtime canonical ref `{canonical_ref}` across bundle roots")]
    DuplicateRuntimeRef { canonical_ref: String },

    // ── Inventory ────────────────────────────────────────────────────
    /// A per-item failure during inventory construction. The inner
    /// `EngineError` is preserved verbatim so the launcher can map
    /// resolution / parser / verification failures to the appropriate
    /// classification (4xx vs 5xx) without re-parsing strings.
    #[error("inventory[{kind}:{bare_id}]: {source}")]
    InventoryItemFailed {
        kind: String,
        bare_id: String,
        #[source]
        source: Box<EngineError>,
    },

    /// Two inventoried items in the same kind produced the same
    /// flattened API-safe name. Silent shadowing here would let one
    /// tool overwrite another in runtime dispatchers — fail loud.
    #[error(
        "inventory[{kind}]: duplicate flattened name `{flattened}` from \
         `{first_item_id}` and `{second_item_id}` (rename one of the source items)"
    )]
    DuplicateInventoryName {
        kind: String,
        flattened: String,
        first_item_id: String,
        second_item_id: String,
    },

    // ── Internal ─────────────────────────────────────────────────────
    #[error("internal engine error: {0}")]
    Internal(String),

    // ── Handler subprocess dispatch ──────────────────────────────────
    #[error("parser `{parser_id}` failed: {kind:?}: {message}")]
    ParserFailed {
        parser_id: String,
        kind: ParseErrKind,
        message: String,
    },

    #[error("handler `{handler}` spawn failed: {detail}")]
    HandlerSpawnFailed { handler: String, detail: String },

    /// The handler process could not be created because fork-sensitive
    /// descriptor authority stayed retained past the setup deadline. No
    /// process ran; the same request may succeed once the holders release.
    /// `detail` names the holder sites for the daemon log only.
    #[error("process creation is busy for `{subject}`: {detail}")]
    ProcessCreationBusy { subject: String, detail: String },

    #[error("handler `{handler}` exited with code {exit_code}; stderr: {stderr}")]
    HandlerExitNonZero {
        handler: String,
        exit_code: i32,
        stderr: String,
    },

    #[error("handler `{handler}` returned malformed response: {detail}")]
    HandlerProtocolViolation { handler: String, detail: String },

    #[error("launch preparer `{handler}` is unavailable: {detail}")]
    LaunchPreparerUnavailable { handler: String, detail: String },

    #[error("launch preparer `{handler}` returned invalid protocol output: {detail}")]
    LaunchPreparerProtocolInvalid { handler: String, detail: String },

    #[error("launch preparer `{handler}` exceeded a protocol limit: {detail}")]
    LaunchPreparerLimitExceeded { handler: String, detail: String },

    #[error("launch config input `{input}` is missing: {detail}")]
    LaunchConfigMissing { input: String, detail: String },

    #[error("launch config input `{input}` is forbidden by signed policy ({code}): {detail}")]
    LaunchConfigPolicyDenied {
        code: String,
        input: String,
        detail: String,
    },

    #[error(
        "handler binary missing: `{binary_ref}` for handler `{handler}` — {reason}. {remediation}"
    )]
    HandlerBinaryMissing {
        handler: String,
        binary_ref: String,
        reason: String,
        remediation: String,
    },

    #[error("handler error: {0}")]
    Handler(Box<crate::handlers::HandlerError>),

    // ── Protocol references ────────────────────────────────────────
    #[error("kind `{kind}` references unknown protocol `{protocol_ref}`: {source}")]
    KindReferencesUnknownProtocol {
        kind: String,
        protocol_ref: String,
        #[source]
        source: Box<crate::protocols::ProtocolError>,
    },
}

impl EngineError {
    /// Whether this failure, or the engine failure it shares or wraps, is the
    /// transient process-creation refusal.
    pub fn is_process_creation_busy(&self) -> bool {
        match self {
            Self::ProcessCreationBusy { .. } => true,
            Self::Shared(error) => error.is_process_creation_busy(),
            Self::InventoryItemFailed { source, .. } => source.is_process_creation_busy(),
            _ => false,
        }
    }
}

impl From<crate::handlers::HandlerError> for EngineError {
    fn from(e: crate::handlers::HandlerError) -> Self {
        Self::Handler(Box::new(e))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ParseErrKind {
    Syntax,
    Schema,
    Internal,
}

impl ParseErrKind {
    pub fn from_wire(wire: ryeos_handler_protocol::ParseErrKind) -> Self {
        match wire {
            ryeos_handler_protocol::ParseErrKind::Syntax => Self::Syntax,
            ryeos_handler_protocol::ParseErrKind::Schema => Self::Schema,
            ryeos_handler_protocol::ParseErrKind::Internal => Self::Internal,
        }
    }
}
