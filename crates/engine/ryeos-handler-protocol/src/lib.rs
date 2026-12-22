//! Wire protocol for handler binaries (parsers, composers, and launch
//! preparers).
//!
//! Handler binaries read a single `HandlerRequest` from stdin as a
//! single JSON object (one-shot, pipe closed), do their work, and
//! write a single `HandlerResponse` to stdout (one-shot, then
//! exit). Tracing / logging goes to STDERR ONLY. Stdout is reserved
//! for the response envelope.
//!
//! Exit code:
//!   - 0 on a well-formed response (whether `Ok` or `Err`).
//!   - non-zero ONLY for unrecoverable failures that prevent
//!     producing any response (panic, OOM, malformed stdin).
//!
//! Timeout enforced by the engine; binaries do not need to set their
//! own.

use serde::de::{DeserializeOwned, DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fmt;

mod stdio;
pub use stdio::run_handler;

pub const HANDLER_PROTOCOL_JSON_MAX_DEPTH: usize = 32;
pub const HANDLER_PROTOCOL_SCHEMA_VERSION: u32 = 6;

pub const EXECUTION_EVIDENCE_MAX_REQUEST_BYTES: u32 = 2 * 1024 * 1024;
pub const EXECUTION_EVIDENCE_MAX_RESPONSE_BYTES: u32 = 2 * 1024 * 1024;
pub const EXECUTION_EVIDENCE_MAX_EVENTS: u16 = 128;
pub const EXECUTION_EVIDENCE_MAX_EVENT_BYTES: u32 = 64 * 1024;
pub const EXECUTION_EVIDENCE_MAX_CALLS: u16 = 16;
pub const EXECUTION_EVIDENCE_MAX_CALL_BYTES: u32 = 64 * 1024;
pub const EXECUTION_EVIDENCE_MAX_CALL_ID_BYTES: usize = 128;

// ── Request / Response envelope ──────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum HandlerRequest {
    Parse(ParseRequest),
    EditSource(EditSourceRequest),
    ValidateParserConfig(ValidateParserConfigRequest),
    Compose(ComposeRequest),
    ValidateComposerConfig(ValidateComposerConfigRequest),
    LaunchPrepare(LaunchPrepareRequest),
    ValidateLaunchPreparerConfig(ValidateLaunchPreparerConfigRequest),
    EffectiveValidate(EffectiveValidateRequest),
    ExecutionEvidenceDescribe(ExecutionEvidenceDescribeRequest),
    ExecutionEvidenceProject(ExecutionEvidenceProjectRequest),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum HandlerResponse {
    ParseOk {
        value: Value,
    },
    ParseErr {
        kind: ParseErrKind,
        message: String,
    },
    EditSourceOk {
        content: String,
        value: Value,
    },
    EditSourceErr {
        kind: ParseErrKind,
        message: String,
    },
    ValidateOk,
    /// Composer-specific validation success. Unlike the parser-only
    /// `ValidateOk`, this echoes the exact field-semantics requirements the
    /// composer validated. That makes an old or permissive composer unable to
    /// silently acknowledge a new security-sensitive composition contract.
    ValidateComposerOk {
        field_requirements: Vec<ComposerFieldRequirement>,
    },
    ValidateErr {
        message: String,
    },
    ComposeOk(ComposeSuccess),
    ComposeErr {
        step: ResolutionStepNameWire,
        reason: String,
    },
    LaunchPrepare {
        response: LaunchPrepareResponse,
    },
    ValidateLaunchPreparerConfig {
        response: ValidateLaunchPreparerConfigResponse,
    },
    EffectiveValidate {
        response: EffectiveValidateResponse,
    },
    ExecutionEvidenceDescribe {
        response: ExecutionEvidenceDescribeResponse,
    },
    ExecutionEvidenceProject {
        response: ExecutionEvidenceProjectResponse,
    },
}

// ── Execution evidence projection ───────────────────────────────

/// Signed, mechanically bounded selection of a pure execution-evidence
/// projector. Runtime and protocol descriptors embed this same declaration;
/// the daemon selects it through the exact admitted artifact contract rather
/// than through an executable-kind branch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceProjectorDeclWire {
    pub handler: String,
    pub config: Value,
    pub limits: ExecutionEvidenceLimitsWire,
}

impl ExecutionEvidenceProjectorDeclWire {
    pub fn validate(&self) -> Result<(), String> {
        if self.handler.is_empty()
            || self.handler.len() > 512
            || self.handler.trim() != self.handler
            || !self.handler.starts_with("handler:")
            || self.handler.chars().any(char::is_control)
        {
            return Err(
                "execution evidence handler must be a canonical bounded handler ref".to_owned(),
            );
        }
        self.limits.validate()?;
        let config_bytes = serde_json::to_vec(&self.config)
            .map_err(|error| format!("encode execution evidence config: {error}"))?
            .len();
        if config_bytes > self.limits.max_request_bytes as usize {
            return Err(format!(
                "execution evidence config is {config_bytes} bytes (max {})",
                self.limits.max_request_bytes
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceLimitsWire {
    pub max_request_bytes: u32,
    pub max_response_bytes: u32,
    pub max_events: u16,
    pub max_event_bytes: u32,
    pub max_calls: u16,
    pub max_call_bytes: u32,
}

impl ExecutionEvidenceLimitsWire {
    pub fn validate(&self) -> Result<(), String> {
        for (label, value, maximum) in [
            (
                "max_request_bytes",
                self.max_request_bytes,
                EXECUTION_EVIDENCE_MAX_REQUEST_BYTES,
            ),
            (
                "max_response_bytes",
                self.max_response_bytes,
                EXECUTION_EVIDENCE_MAX_RESPONSE_BYTES,
            ),
            (
                "max_event_bytes",
                self.max_event_bytes,
                EXECUTION_EVIDENCE_MAX_EVENT_BYTES,
            ),
            (
                "max_call_bytes",
                self.max_call_bytes,
                EXECUTION_EVIDENCE_MAX_CALL_BYTES,
            ),
        ] {
            if value == 0 || value > maximum {
                return Err(format!(
                    "execution evidence {label} must be within 1..={maximum}"
                ));
            }
        }
        if self.max_events == 0 || self.max_events > EXECUTION_EVIDENCE_MAX_EVENTS {
            return Err(format!(
                "execution evidence max_events must be within 1..={EXECUTION_EVIDENCE_MAX_EVENTS}"
            ));
        }
        if self.max_calls == 0 || self.max_calls > EXECUTION_EVIDENCE_MAX_CALLS {
            return Err(format!(
                "execution evidence max_calls must be within 1..={EXECUTION_EVIDENCE_MAX_CALLS}"
            ));
        }
        if self.max_event_bytes > self.max_request_bytes {
            return Err("execution evidence max_event_bytes exceeds max_request_bytes".to_owned());
        }
        if self.max_call_bytes > self.max_response_bytes {
            return Err("execution evidence max_call_bytes exceeds max_response_bytes".to_owned());
        }
        Ok(())
    }
}

/// Bounded semantic program view supplied to the owning projector. The
/// effective resolution remains daemon-authenticated; this wire is not an
/// authority-bearing replacement for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceProgramWire {
    pub canonical_ref: String,
    pub effective_definition_digest: String,
    pub composed: LaunchComposedViewWire,
    pub ancestor_requested_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceDescribeRequest {
    pub config: Value,
    pub effective_program: ExecutionEvidenceProgramWire,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceRequiredCallWire {
    /// Opaque projector-local identifier used to join Describe and Project.
    pub call_id: String,
    /// Normalized static call request. The daemon decodes, hashes and
    /// authorizes this value independently; a handler cannot grant a call.
    pub request: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionEvidenceDescribeResponse {
    Described {
        required_calls: Vec<ExecutionEvidenceRequiredCallWire>,
    },
    Refused {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceTerminalWire {
    pub status: String,
    /// Explicit JSON null represents an absent terminal result.
    pub result: Value,
    /// Explicit JSON null represents an absent terminal error.
    pub error: Value,
    pub artifacts: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceEventWire {
    pub thread_seq: u64,
    pub event_type: String,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceProjectRequest {
    pub config: Value,
    pub effective_program: ExecutionEvidenceProgramWire,
    pub terminal: ExecutionEvidenceTerminalWire,
    pub events: Vec<ExecutionEvidenceEventWire>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceCandidateCallWire {
    pub call_id: String,
    pub operation_id: String,
    pub action_digest: String,
    pub child_thread_id: String,
    pub result_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionEvidenceCandidateScopedAttemptWire {
    pub attempt_id: String,
    pub scenario_id: String,
    pub observation_object_hash: String,
}

/// References interpreted by the signed projector, never execution authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionEvidenceCandidateSubordinateAttemptWire {
    ScopedProducer {
        coordinate: ExecutionEvidenceCandidateScopedAttemptWire,
    },
    RemoteConsumer {
        operation_id: String,
        evidence_sha256: String,
        termination_operation_id: String,
        terminal_observation_sha256: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionEvidenceProjectResponse {
    Projected {
        result: Value,
        calls: Vec<ExecutionEvidenceCandidateCallWire>,
        /// Handler interpretation of one subordinate process coordinate.
        /// The daemon must corroborate it against the exact attempt journal.
        #[serde(deserialize_with = "deserialize_required_nullable")]
        subordinate_attempt: Option<ExecutionEvidenceCandidateSubordinateAttemptWire>,
    },
    Refused {
        message: String,
    },
}

fn deserialize_required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Mandatory versioned request envelope. Handler ABI v2 has no decoder for
/// the unversioned v1 wire shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlerRequestEnvelope {
    pub schema_version: u32,
    pub request: HandlerRequest,
}

impl HandlerRequestEnvelope {
    pub fn new(request: HandlerRequest) -> Self {
        Self {
            schema_version: HANDLER_PROTOCOL_SCHEMA_VERSION,
            request,
        }
    }

    pub fn into_request(self) -> Result<HandlerRequest, String> {
        if self.schema_version != HANDLER_PROTOCOL_SCHEMA_VERSION {
            return Err(format!(
                "unsupported handler request schema {}; expected {}",
                self.schema_version, HANDLER_PROTOCOL_SCHEMA_VERSION
            ));
        }
        Ok(self.request)
    }
}

/// Mandatory versioned response envelope. The engine rejects every other
/// schema before interpreting a handler result.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlerResponseEnvelope {
    pub schema_version: u32,
    pub response: HandlerResponse,
}

impl HandlerResponseEnvelope {
    pub fn new(response: HandlerResponse) -> Self {
        Self {
            schema_version: HANDLER_PROTOCOL_SCHEMA_VERSION,
            response,
        }
    }

    pub fn into_response(self) -> Result<HandlerResponse, String> {
        if self.schema_version != HANDLER_PROTOCOL_SCHEMA_VERSION {
            return Err(format!(
                "unsupported handler response schema {}; expected {}",
                self.schema_version, HANDLER_PROTOCOL_SCHEMA_VERSION
            ));
        }
        Ok(self.response)
    }
}

// ── Parser ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParseRequest {
    pub parser_config: Value,
    pub content: String,
    /// Optional file path for diagnostics. Wire format only — handlers
    /// must not assume the file exists at this path on their fs.
    #[serde(default)]
    pub source_path: Option<String>,
}

/// Parser-owned byte-preserving authoring edit. JSON pointers name values in
/// the parser's semantic output; `expected` makes the edit conditional and
/// prevents a source span from being applied to a different document shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditSourceRequest {
    pub parser_config: Value,
    pub content: String,
    pub edits: Vec<SourceScalarEdit>,
    #[serde(default)]
    pub source_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceScalarEdit {
    pub pointer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateParserConfigRequest {
    pub parser_config: Value,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ParseErrKind {
    Syntax,
    Schema,
    Internal,
}

// ── Composer ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeRequest {
    pub composer_config: Value,
    pub root: ComposeInput,
    /// Deepest ancestor first. Same semantic order as the engine
    /// in-process compose call site uses today.
    #[serde(default)]
    pub ancestors: Vec<ComposeInput>,
}

/// Slim ancestor payload. Strips raw_content / raw_content_digest /
/// alias_resolution / added_by / source_path / source_space from
/// ResolvedAncestor —
/// composers only need identity + trust + parsed value.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeInput {
    pub item: ComposeItemContext,
    pub parsed: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeItemContext {
    pub requested_id: String,
    pub resolved_ref: String,
    pub trust_class: TrustClassWire,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TrustClassWire {
    TrustedBundle,
    TrustedProject,
    TrustedNode,
    UntrustedProject,
    Unsigned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateComposerConfigRequest {
    pub composer_config: Value,
    /// Exact top-level fields whose composition behavior is security- or
    /// lifecycle-sensitive. The engine derives these requirements from the
    /// verified kind schema; the verified composer must reject any config that
    /// cannot provide the requested semantics.
    pub field_requirements: Vec<ComposerFieldRequirement>,
}

/// One generic, top-level composition invariant requested by the engine.
///
/// This protocol deliberately knows nothing about the consumer of the field.
/// History retention, authorization, and future policy consumers all use the
/// same exact-value semantics rather than teaching the engine composer names
/// or strategy strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposerFieldRequirement {
    pub path: Vec<String>,
    pub semantics: ComposerFieldSemantics,
}

/// Required behavior for one composed top-level field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ComposerFieldSemantics {
    /// The final field is exactly the root's value, or absent when the root
    /// omits it. The composer may not merge, normalize, synthesize, or inspect
    /// the value.
    RootVerbatim,
    /// The final field is exactly the root's complete value when present;
    /// otherwise it is exactly the nearest ancestor's complete value. No
    /// partial/deep merge or value reinterpretation is permitted.
    InheritOrReplace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposeSuccess {
    pub composed: Value,
    #[serde(default)]
    pub derived: HashMap<String, Value>,
    #[serde(default)]
    pub policy_facts: HashMap<String, Value>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ResolutionStepNameWire {
    PipelineInit,
    ResolveExtendsChain,
    ResolveReferences,
}

// ── Effective-program semantic validation ──────────────────────

/// Generic, path-free input to a kind-declared effective validator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveValidateRequest {
    pub validator_config: Value,
    pub canonical_ref: String,
    pub composed: LaunchComposedViewWire,
    /// Deepest ancestor first, preserving the exact identifier authored at
    /// each `extends` edge. These are provenance identities, not a second
    /// executable payload channel.
    pub ancestor_requested_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum EffectiveValidateResponse {
    Valid {
        normalized: Value,
        effect_authorizations: Vec<ryeos_effect_contract::EffectAuthorizationProjection>,
        /// Statically named callees of recorded nodes, for the engine to read
        /// each callee's own declaration. Absent in older handler responses.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        recorded_callees: Vec<RecordedCallee>,
    },
    Invalid {
        code: String,
        message: String,
    },
}

/// One recorded node and the canonical ref of the item it calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedCallee {
    pub node: String,
    pub callee_ref: String,
}

// ── Launch preparation ──────────────────────────────────────────

/// Complete verified input to a pure, threadless launch preparer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPrepareRequest {
    pub handler_config: Value,
    pub primary: LaunchPreparedItemWire,
    pub ref_bindings: BTreeMap<String, LaunchPreparedItemWire>,
    pub config_inputs: BTreeMap<String, LaunchConfigSnapshotWire>,
}

/// One independently resolved primary or bound execution identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPreparedItemWire {
    pub canonical_ref: String,
    pub source_space: ItemSpaceWire,
    pub effective_trust_class: TrustClassWire,
    pub composed: LaunchComposedViewWire,
    /// Opaque, daemon-computed as-launched resolution digest.
    pub resolution_digest: Value,
}

/// Path-free composed view exposed to the launch preparer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchComposedViewWire {
    pub composed: Value,
    pub derived: BTreeMap<String, Value>,
    pub policy_facts: BTreeMap<String, Value>,
}

/// One verified, provenance-bearing launch configuration input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchConfigSnapshotWire {
    Item {
        present: bool,
        value: Option<Value>,
        value_digest: Option<String>,
        contributors: Vec<LaunchConfigContributorWire>,
    },
    Catalog {
        entries: BTreeMap<String, LaunchConfigEntryWire>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchConfigEntryWire {
    pub value: Value,
    pub value_digest: String,
    pub contributors: Vec<LaunchConfigContributorWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchConfigContributorWire {
    pub space: ItemSpaceWire,
    pub root_label: String,
    pub canonical_id: String,
    pub content_digest: String,
    pub trust_class: TrustClassWire,
    /// Signer the signature header declares, for the contributor whose content
    /// hash was verified. The signature itself is checked only against a
    /// pinned key, so for an untrusted contributor this is a claim. Retained so
    /// recovery can apply
    /// current trust-store revocation without re-resolving the config name.
    pub signer_fingerprint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ItemSpaceWire {
    Bundle,
    Project,
    Node,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPrepareSuccess {
    pub runtime_data: BTreeMap<String, Value>,
    pub required_secrets: Vec<LaunchSecretRequirement>,
    pub runtime_facts: BTreeMap<String, Value>,
    /// Exact executable dependencies selected by the kind-owned launch
    /// preparer. The generic launch layer resolves and captures each request
    /// under the signed policy below; handlers cannot supply resolution bytes,
    /// trust, executable identity, or realization claims.
    pub execution_dependencies: BTreeMap<String, LaunchExecutionDependencyRequestWire>,
    // Do not add deferred/child execution contexts here. A launch preparer
    // describes the program this managed runtime is admitting now. Later
    // child dispatches are ordinary ryeos executions with their own resolved
    // effective program, external realizations, capsule, and isolation
    // authority. Retaining those here would create a parallel child-admission
    // authority inside the parent capsule.
    /// Exact non-executable bound items selected by the kind-owned preparer
    /// to contribute retained external realizations to named execution
    /// dependencies. The generic launch layer resolves only an already
    /// admitted ref-binding; handlers cannot supply bytes, paths, trust, or
    /// manifest claims.
    pub content_dependencies: BTreeMap<String, LaunchContentDependencyRequestWire>,
    /// Path-free subprocess-environment contributions for named execution
    /// dependencies. These are independent of content dependencies: literal
    /// and runtime-view values require no external content, while a content
    /// path must explicitly name the content dependency granting it.
    pub environment_contributions: BTreeMap<String, LaunchEnvironmentContributionRequestWire>,
    /// Financial authority result declared by the runtime launch contract.
    /// Required — an absent field is a protocol error, never a default.
    /// The executor validates the payload strictly against the declared
    /// kind, canonicalizes it, hashes it, and seals it in the admitted
    /// launch capsule; the handler protocol treats the payload as bounded
    /// opaque JSON.
    pub financial_authority: FinancialAuthorityResultWire,
    /// External-effect authority declared by the signed runtime launch
    /// contract. Required on the wire so a preparer cannot silently omit a
    /// newly introduced admission boundary. Its family is opaque here.
    pub external_effect_authority: ExternalEffectAuthorityResultWire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchExecutionDependencyRequestWire {
    pub item_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchContentDependencyRequestWire {
    pub binding: String,
    pub targets: Vec<String>,
    pub executable_search: Vec<ExecutableSearchPathEntryWire>,
}

/// One exact bundle-event attachment requested as an immutable worker input.
///
/// This is an authored request coordinate only. The launch admission layer
/// verifies the event, attachment, capability, and destination before sealing
/// a prepared binding; runtimes must never treat this value as filesystem or
/// CAS authority on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceAttachmentRequestWire {
    pub binding_id: String,
    pub bundle_id: String,
    pub event_kind: String,
    pub chain_id: String,
    pub event_hash: String,
    pub attachment_name: String,
    pub blob_hash: String,
    pub destination_path: String,
    pub access: EvidenceAttachmentAccessWire,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceAttachmentAccessWire {
    ReadOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchEnvironmentContributionRequestWire {
    pub targets: Vec<String>,
    pub variables: BTreeMap<String, LaunchEnvironmentValueWire>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableSearchPathEntryWire {
    pub realization_id: String,
    pub relative_directory: String,
}

/// Path-free environment value selected by a signed launch preparer. Generic
/// launch code retains this declaration; the target session substrate resolves
/// path-bearing variants only from its already-pinned realization and
/// runtime-workspace authorities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchEnvironmentValueWire {
    Literal {
        value: String,
    },
    ContentPath {
        content_dependency: String,
        realization_id: String,
        relative_path: String,
        path_kind: LaunchEnvironmentPathKindWire,
    },
    RuntimeViewDirectory {
        relative_path: String,
    },
    /// A secret name the session owner's admitted environment authority
    /// delivers at session start. Carries no value.
    DeliveredSecret {
        name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchEnvironmentPathKindWire {
    File,
    Directory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalEffectAuthorityResultWire {
    None,
    External { authority: Value },
}

/// Financial authority produced by launch preparation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FinancialAuthorityResultWire {
    /// The runtime exercises no direct financial boundary.
    None,
    /// A sealed current accounting-contract payload.
    Accounting { authority: Value },
}

/// Contract-side declaration of the required financial authority kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FinancialAuthorityDeclWire {
    None,
    Accounting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalEffectAuthorityDeclWire {
    None,
    External,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchPrepareResponse {
    Success { result: LaunchPrepareSuccess },
    Error { error: LaunchPrepareError },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchSecretRequirement {
    pub name: String,
    pub origin: LaunchSecretOriginWire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchSecretOriginWire {
    Binding {
        name: String,
    },
    ConfigInput {
        name: String,
        canonical_id: String,
        value_digest: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPrepareError {
    pub code: String,
    pub message: String,
    pub classification: LaunchPrepareErrorClass,
    pub binding: Option<String>,
    pub details: BTreeMap<String, LaunchDiagnosticScalarWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum LaunchDiagnosticScalarWire {
    Bool(bool),
    Integer(i64),
    String(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchPrepareErrorClass {
    Caller,
    Configuration,
    Internal,
}

// ── Launch-preparer configuration validation ────────────────────

/// Protocol-owned mirror of the normalized signed launch contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateLaunchPreparerConfigRequest {
    pub handler_config: Value,
    pub primary_allowed_kinds: Vec<String>,
    pub primary_allowed_spaces: Vec<ItemSpaceWire>,
    pub primary_allowed_trust: Vec<TrustClassWire>,
    pub ref_bindings: BTreeMap<String, RefBindingDeclWire>,
    pub config_inputs: BTreeMap<String, LaunchConfigInputDeclWire>,
    pub secret_policy: LaunchSecretPolicyDeclWire,
    pub required_runtime_data: Vec<String>,
    pub runtime_facts: BTreeMap<String, RuntimeFactDeclWire>,
    // This wire type mirrors the launch contract for the managed runtime being
    // prepared. Keep future-child program/environment authority out of this
    // mirror as well as `LaunchPrepareSuccess`; a protocol mirror must not
    // become an accidental second admission surface.
    pub execution_dependencies: LaunchExecutionDependencyPolicyWire,
    /// Signed ceiling for already-bound non-executable content selected by
    /// the preparer. Kind/space/trust remain owned by `ref_bindings` and are
    /// deliberately not repeated here.
    pub content_dependencies: LaunchContentDependencyPolicyWire,
    /// Signed ceiling for invocation-supplied bundle-event attachments. The
    /// handler only acknowledges this policy; generic launch admission reads
    /// and verifies the authored requests.
    pub evidence_attachments: LaunchEvidenceAttachmentPolicyWire,
    /// Signed ceiling for path-free environment contributions selected by the
    /// preparer. The executor remains authoritative for resolving and applying
    /// the selected values to their named execution dependencies.
    pub environment_contributions: LaunchEnvironmentContributionPolicyWire,
    /// Required financial-authority contract term. A preparer that does not
    /// understand this term fails strict decoding instead of silently
    /// acknowledging a contract it cannot satisfy.
    pub financial_authority: FinancialAuthorityDeclWire,
    pub external_effect_authority: ExternalEffectAuthorityDeclWire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchExecutionDependencyPolicyWire {
    pub max_dependencies: u16,
    pub allowed_kinds: Vec<String>,
    pub allowed_spaces: Vec<ItemSpaceWire>,
    pub allowed_trust: Vec<TrustClassWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchContentDependencyPolicyWire {
    pub max_dependencies: u16,
    pub allowed_bindings: Vec<String>,
    pub max_targets_per_dependency: u16,
    pub max_executable_search_entries: u16,
    pub external_content: Option<LaunchContentExternalPolicyWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchEvidenceAttachmentPolicyWire {
    pub max_attachments: u16,
    pub max_total_bytes: u64,
    pub target: Option<String>,
    pub destination_prefix: Option<String>,
    pub allowed_access: Vec<EvidenceAttachmentAccessWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchEnvironmentContributionPolicyWire {
    pub max_contributions: u16,
    pub max_targets_per_contribution: u16,
    pub max_variables_per_contribution: u16,
    /// Signed ceiling on distinct `delivered_secret` names across all
    /// contributions. Zero refuses the kind.
    pub max_delivered_secrets: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchContentExternalPolicyWire {
    pub max_declarations: u16,
    pub large_content_max_total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefBindingDeclWire {
    pub required: bool,
    pub source: RefBindingSourceWire,
    pub project_result_requirement: ProjectResultRequirement,
    pub allowed_kinds: Vec<String>,
    pub allowed_spaces: Vec<ItemSpaceWire>,
    pub allowed_trust: Vec<TrustClassWire>,
    pub continuation_rebind: ContinuationRebindWire,
}

/// Who may replace a ref binding on a continuation of an admitted thread.
/// The engine always states it, so a preparer that does not know the term
/// fails strict decoding instead of acknowledging a contract it cannot read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinuationRebindWire {
    Never,
    Operator,
}

/// Restrictive condition activated by a present resolved ref binding. This
/// selects no policy and grants no project access; admission checks the
/// execution's independently selected project and workspace ownership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectResultRequirement {
    None,
    RetainedGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RefBindingSourceWire {
    Caller,
    CallerOrPrimaryRef,
    PrimaryField { path: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchConfigInputDeclWire {
    Item {
        id: String,
        required: bool,
        merge: ConfigMergeModeWire,
        allowed_spaces: Vec<ItemSpaceWire>,
        allowed_trust: Vec<TrustClassWire>,
        /// What a contributor from a space outside `allowed_spaces` does to
        /// this input: `refuse` the launch (the default, not serialized), or
        /// `skip` it here because a sibling input of the same item admits it.
        #[serde(
            default,
            skip_serializing_if = "LaunchConfigOtherSpacesWire::is_refuse"
        )]
        other_spaces: LaunchConfigOtherSpacesWire,
    },
    Catalog {
        prefix: String,
        required: bool,
        entry_merge: ConfigMergeModeWire,
        allowed_spaces: Vec<ItemSpaceWire>,
        allowed_trust: Vec<TrustClassWire>,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LaunchConfigOtherSpacesWire {
    #[default]
    Refuse,
    Skip,
}

impl LaunchConfigOtherSpacesWire {
    pub fn is_refuse(&self) -> bool {
        *self == Self::Refuse
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigMergeModeWire {
    DeepMerge,
    FirstMatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchSecretPolicyDeclWire {
    pub max_requirements: u16,
    pub allowed_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeFactDeclWire {
    pub required: bool,
    pub kind: RuntimeFactKindWire,
    /// Maximum length of the fact's canonical JSON representation, in bytes.
    pub max_bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeFactKindWire {
    Bool,
    Integer,
    String,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateLaunchPreparerConfigSuccess {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ValidateLaunchPreparerConfigResponse {
    Valid {
        result: ValidateLaunchPreparerConfigSuccess,
    },
    Invalid {
        code: String,
        message: String,
    },
}

// ── Strict JSON decoding ────────────────────────────────────────

/// Decode handler protocol JSON while rejecting duplicate object keys at
/// every nesting level. `serde_json`'s normal map deserializer is
/// last-write-wins, which is not acceptable for control-plane requests or
/// responses.
pub fn from_json_slice_strict<T>(input: &[u8]) -> Result<T, serde_json::Error>
where
    T: DeserializeOwned,
{
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let value = StrictJsonValue { depth: 0 }.deserialize(&mut deserializer)?;
    deserializer.end()?;
    serde_json::from_value(value)
}

pub fn from_json_str_strict<T>(input: &str) -> Result<T, serde_json::Error>
where
    T: DeserializeOwned,
{
    from_json_slice_strict(input.as_bytes())
}

struct StrictJsonValue {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictJsonValue {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonValueVisitor { depth: self.depth })
    }
}

struct StrictJsonValueVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictJsonValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= HANDLER_PROTOCOL_JSON_MAX_DEPTH {
            return Err(A::Error::custom(format!(
                "JSON nesting exceeds {} levels",
                HANDLER_PROTOCOL_JSON_MAX_DEPTH
            )));
        }
        let mut values = Vec::with_capacity(sequence.size_hint().unwrap_or(0));
        while let Some(value) = sequence.next_element_seed(StrictJsonValue {
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut mapping: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= HANDLER_PROTOCOL_JSON_MAX_DEPTH {
            return Err(A::Error::custom(format!(
                "JSON nesting exceeds {} levels",
                HANDLER_PROTOCOL_JSON_MAX_DEPTH
            )));
        }
        let mut values = serde_json::Map::new();
        while let Some(key) = mapping.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(A::Error::custom(format!(
                    "duplicate JSON object key `{key}`"
                )));
            }
            let value = mapping.next_value_seed(StrictJsonValue {
                depth: self.depth + 1,
            })?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_older_valid_response_without_recorded_callees_still_decodes() {
        let older = serde_json::json!({
            "status": "valid",
            "normalized": {"schema": "fixture"},
            "effect_authorizations": [],
        });
        let EffectiveValidateResponse::Valid {
            recorded_callees, ..
        } = serde_json::from_value(older).unwrap()
        else {
            panic!("an older valid response stays valid");
        };
        assert!(recorded_callees.is_empty());
    }

    #[test]
    fn parse_request_round_trips() {
        let req = HandlerRequest::Parse(ParseRequest {
            parser_config: serde_json::json!({"strict": true}),
            content: "key: value\n".into(),
            source_path: Some("/tmp/x.yaml".into()),
        });
        let s = serde_json::to_string(&req).unwrap();
        let back: HandlerRequest = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, HandlerRequest::Parse(_)));
    }

    #[test]
    fn compose_request_strips_to_slim_input() {
        let req = HandlerRequest::Compose(ComposeRequest {
            composer_config: serde_json::json!({}),
            root: ComposeInput {
                item: ComposeItemContext {
                    requested_id: "@alias".into(),
                    resolved_ref: "directive:foo".into(),
                    trust_class: TrustClassWire::TrustedBundle,
                },
                parsed: serde_json::json!({"body": "hi"}),
            },
            ancestors: vec![],
        });
        let s = serde_json::to_string(&req).unwrap();
        // Must NOT contain raw_content / source_path / added_by /
        // alias_resolution — confirm the slim shape.
        assert!(!s.contains("raw_content"));
        assert!(!s.contains("source_path"));
        assert!(!s.contains("added_by"));
        assert!(!s.contains("alias_resolution"));
    }

    #[test]
    fn handler_response_variants_serialize_with_result_tag() {
        let r = HandlerResponse::ParseOk {
            value: serde_json::json!(42),
        };
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains(r#""result":"parse_ok""#));
    }

    #[test]
    fn handler_v3_envelopes_accept_only_the_current_schema() {
        let request = HandlerRequest::Parse(ParseRequest {
            parser_config: serde_json::json!({}),
            content: String::new(),
            source_path: None,
        });
        let encoded = serde_json::to_value(HandlerRequestEnvelope::new(request)).unwrap();
        let decoded: HandlerRequestEnvelope = serde_json::from_value(encoded.clone()).unwrap();
        assert!(decoded.into_request().is_ok());

        let mut old_request = encoded;
        old_request["schema_version"] = serde_json::json!(1);
        let decoded: HandlerRequestEnvelope = serde_json::from_value(old_request).unwrap();
        assert!(decoded.into_request().unwrap_err().contains("unsupported"));
        assert!(
            serde_json::from_value::<HandlerRequestEnvelope>(serde_json::json!({
                "command": "parse",
                "parser_config": {},
                "content": ""
            }))
            .is_err()
        );

        let response = HandlerResponse::ValidateOk;
        let encoded = serde_json::to_value(HandlerResponseEnvelope::new(response)).unwrap();
        let decoded: HandlerResponseEnvelope = serde_json::from_value(encoded.clone()).unwrap();
        assert!(decoded.into_response().is_ok());

        let mut old_response = encoded;
        old_response["schema_version"] = serde_json::json!(1);
        let decoded: HandlerResponseEnvelope = serde_json::from_value(old_response).unwrap();
        assert!(decoded.into_response().unwrap_err().contains("unsupported"));
    }

    #[test]
    fn composer_validation_round_trips_exact_field_requirements() {
        let requirements = vec![ComposerFieldRequirement {
            path: vec!["lifecycle_policy".into()],
            semantics: ComposerFieldSemantics::InheritOrReplace,
        }];
        let request = HandlerRequest::ValidateComposerConfig(ValidateComposerConfigRequest {
            composer_config: serde_json::json!({"fields": []}),
            field_requirements: requirements.clone(),
        });
        let encoded = serde_json::to_string(&request).unwrap();
        assert!(encoded.contains(r#""path":["lifecycle_policy"]"#));
        assert!(!encoded.contains(r#""field""#));
        let decoded: HandlerRequest = serde_json::from_str(&encoded).unwrap();
        match decoded {
            HandlerRequest::ValidateComposerConfig(decoded) => {
                assert_eq!(decoded.field_requirements, requirements);
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let response = HandlerResponse::ValidateComposerOk {
            field_requirements: requirements,
        };
        assert!(
            serde_json::to_string(&response)
                .unwrap()
                .contains("validate_composer_ok")
        );
    }

    #[test]
    fn evidence_attachment_request_is_a_closed_exact_coordinate() {
        let value = serde_json::json!({
            "binding_id": "campaign-input",
            "bundle_id": "observations",
            "event_kind": "report",
            "chain_id": "candidate-7",
            "event_hash": "a".repeat(64),
            "attachment_name": "report-json",
            "blob_hash": "b".repeat(64),
            "destination_path": "evidence/report.json",
            "access": "read_only",
        });
        let decoded: EvidenceAttachmentRequestWire = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(decoded.access, EvidenceAttachmentAccessWire::ReadOnly);

        let mut widened = value;
        widened["replace"] = serde_json::json!(true);
        assert!(serde_json::from_value::<EvidenceAttachmentRequestWire>(widened).is_err());
    }

    #[test]
    fn execution_evidence_limits_are_finite_and_internally_narrowed() {
        let valid = ExecutionEvidenceLimitsWire {
            max_request_bytes: 4096,
            max_response_bytes: 4096,
            max_events: 4,
            max_event_bytes: 1024,
            max_calls: 2,
            max_call_bytes: 1024,
        };
        valid.validate().unwrap();

        let mut zero_calls = valid;
        zero_calls.max_calls = 0;
        assert!(zero_calls.validate().is_err());

        let mut event_exceeds_request = valid;
        event_exceeds_request.max_event_bytes = event_exceeds_request.max_request_bytes + 1;
        assert!(event_exceeds_request.validate().is_err());
    }

    #[test]
    fn execution_evidence_wire_is_closed_and_uses_full_composed_view() {
        let value = serde_json::json!({
            "command": "execution_evidence_describe",
            "config": {},
            "effective_program": {
                "canonical_ref": "graph:test/verifier",
                "effective_definition_digest": "1".repeat(64),
                "composed": {
                    "composed": {"steps": []},
                    "derived": {"effective_hook_plan": {"hooks": []}},
                    "policy_facts": {"effective_caps": []}
                },
                "ancestor_requested_ids": []
            }
        });
        assert!(serde_json::from_value::<HandlerRequest>(value.clone()).is_ok());

        let mut widened = value;
        widened["effective_program"]["hidden_hooks"] = serde_json::json!([]);
        assert!(serde_json::from_value::<HandlerRequest>(widened).is_err());
    }

    #[test]
    fn execution_evidence_subordinate_coordinate_is_required_nullable() {
        let projected = serde_json::json!({
            "status": "projected",
            "result": {"accepted": true},
            "calls": [],
            "subordinate_attempt": null,
        });
        assert!(
            serde_json::from_value::<ExecutionEvidenceProjectResponse>(projected.clone()).is_ok()
        );
        let mut missing = projected.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("subordinate_attempt");
        assert!(serde_json::from_value::<ExecutionEvidenceProjectResponse>(missing).is_err());
        let mut predecessor = projected.clone();
        predecessor
            .as_object_mut()
            .unwrap()
            .remove("subordinate_attempt");
        predecessor["scoped_attempt"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<ExecutionEvidenceProjectResponse>(predecessor).is_err());
        let mut selected = projected.clone();
        selected["subordinate_attempt"] = serde_json::json!({
            "kind": "scoped_producer",
            "coordinate": {
                "attempt_id": format!("scoped-{}", "a".repeat(64)),
                "scenario_id": "native_codex",
                "observation_object_hash": "b".repeat(64),
            },
        });
        assert!(
            serde_json::from_value::<ExecutionEvidenceProjectResponse>(selected.clone()).is_ok()
        );
        selected["subordinate_attempt"]["operation_id"] = serde_json::json!("c".repeat(64));
        assert!(serde_json::from_value::<ExecutionEvidenceProjectResponse>(selected).is_err());

        let mut remote = projected;
        remote["subordinate_attempt"] = serde_json::json!({
            "kind": "remote_consumer",
            "operation_id": "a".repeat(64),
            "evidence_sha256": "b".repeat(64),
            "termination_operation_id": "c".repeat(64),
            "terminal_observation_sha256": "d".repeat(64),
        });
        assert!(serde_json::from_value::<ExecutionEvidenceProjectResponse>(remote.clone()).is_ok());
        remote["subordinate_attempt"]["coordinate"] = serde_json::json!({});
        assert!(serde_json::from_value::<ExecutionEvidenceProjectResponse>(remote).is_err());
    }
}

// X-90 throwaway: whole-repository timing proof, not for merge.
