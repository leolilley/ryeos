//! Directive-kind model/provider schema and pure launch preparation.
//!
//! This crate deliberately has no executor, daemon, vault, thread, handler-runner,
//! filesystem, or environment dependency. The host supplies already-authorized,
//! resolved, trusted composed views and verified configuration snapshots. This
//! crate applies only directive-domain policy and returns opaque launch data,
//! symbolic secret requirements, and bounded audit facts.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use url::Url;

use ryeos_accounting::{
    BillableDimension, ChargeReconciliationAuthority, ClosedBillableDimensionSet, FinalityContract,
    HexDigest, ProviderAccountingAuthority, ProviderChargeCapContract, RefusalAt,
    SpendBoundAuthority, SpendBoundCertificate, SpendTariffDocument, UsdNanos, require_same_unit,
    validate_unit,
};

mod cache_marks;
mod effective;
mod empty_replies;
mod image_input;
mod launch_ceilings;
mod malformed_replies;
mod request_rejections;

pub use cache_marks::{CACHE_MARKS_MAX, CacheMarkPosition, CacheMarksConfig};
pub use effective::{
    ContinuationConfig, ContinuationEnabled, DELEGATE_DEFAULT_WAIT_SECONDS, DELEGATE_MAX_REF_BYTES,
    DELEGATE_MAX_REFS, DELEGATE_MAX_WAIT_SECONDS, DIRECTIVE_EFFECTIVE_HEADER_KEYS, DeadlineSpec,
    DelegateSpec, DirectiveEffectClass, DirectiveHeader, LimitsSpec, OutputSpec,
    PLAN_MAX_STEP_BYTES_CEILING, PLAN_MAX_STEPS_CEILING, PlanSpec, ProviderContact,
    RequiredToolCall, ReturnNudge, TOOL_CHOICE_NAME_MAX_BYTES, ToolChoice, ToolRequirement,
    UnknownOutcomeClass, UnknownOutcomeRetryPolicy, parse_effective_header,
    resolve_external_effect_authority, unknown_outcome_retry_ceiling, validate_tool_choice_support,
};
pub use empty_replies::EmptyRepliesPolicy;
pub use image_input::{
    ImageAcceptConfig, ImageCostConfig, ImageInputConfig, ToolResultImagePlacement,
    UnsupportedImagePolicy, render_note,
};
pub use launch_ceilings::{
    CAPABILITY_RISK_FLOOR_INPUT, CAPABILITY_RISK_FLOOR_KEY, CAPABILITY_RISK_INPUT,
    CAPABILITY_RISK_KEY, CONTINUATION_CEILING_FIELDS, CONTINUATION_CEILING_INPUT,
    CONTINUATION_INPUT, CeilingField, EFFECTIVE_CONTINUATION_KEY, EFFECTIVE_EXECUTION_KEY,
    EXECUTION_CEILING_FIELDS, EXECUTION_CEILING_INPUT, FieldWidth, ZeroMeans, clamp_field,
    effective_continuation, effective_execution,
};
pub use malformed_replies::MalformedRepliesPolicy;
pub use request_rejections::{
    REQUEST_REJECTION_CODE_PREFIX, RequestRejectionRow, classify_request_rejection,
    validate_request_rejections,
};

pub const MODEL_BINDING: &str = "model";
pub const MODEL_ROUTING_INPUT: &str = "model_routing";
pub const MODEL_PROVIDERS_INPUT: &str = "model_providers";
pub const EXECUTION_INPUT: &str = "execution";
pub const PROVIDER_SNAPSHOT_KEY: &str = "provider_snapshot";
pub const PROVIDER_CONFIG_PREFIX: &str = "ryeos-runtime/model-providers";

/// Shared default for `execution.max_provider_output_tokens_per_turn`.
/// Launch preparation and the runtime must derive the same effective output
/// bound from the same absent-field default.
pub const DEFAULT_MAX_PROVIDER_OUTPUT_TOKENS_PER_TURN: u64 = 32_768;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSpec {
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub context_window: Option<u64>,
    #[serde(default)]
    pub sampling: Option<SamplingConfig>,
    #[serde(default)]
    pub reasoning: Option<ReasoningConfig>,
}

pub use ryeos_runtime::model_target::{
    EffortSchemaFacts, ProviderEffortInputs, ReasoningConfig, ReasoningMode, SamplingConfig,
    judge_binding_effort,
};
use ryeos_runtime::model_target::{
    validate_context_window, validate_model_name, validate_nonempty, validate_provider_id,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoutingConfig {
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub tiers: BTreeMap<String, TierConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierConfig {
    pub provider: String,
    pub model: String,
    pub context_window: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    #[serde(default)]
    pub category: Option<String>,
    pub family: ProtocolFamily,
    pub transport: ProviderTransportConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub schemas: Option<SchemasConfig>,
    #[serde(default)]
    pub pricing: Option<PricingConfig>,
    /// Signed spend authority: billing subject identities plus the tariff or
    /// provider-cap contract a hard spend certificate can be derived from.
    /// Absent means the route is advisory-only (or explicitly free through
    /// `pricing.explicitly_free`).
    #[serde(default)]
    pub spend_authority: Option<SpendAuthorityConfig>,
    #[serde(default)]
    pub extra: HashMap<String, Value>,
    #[serde(default)]
    pub body_template: Option<Value>,
    #[serde(default)]
    pub body_extra: Option<Value>,
    /// Which models take images and in what form. A top-level field, not part
    /// of `schemas`, because a profile's `schemas` replaces the whole block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_input: Option<ImageInputConfig>,
    /// Where the request marks its cacheable prefix. A top-level field, not
    /// part of `schemas`, for the same reason as `image_input`. Absent: the
    /// request carries no mark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_marks: Option<CacheMarksConfig>,
    /// Which refused requests get a named failure code, by status and response
    /// body phrase. A top-level field, not part of `schemas`, for the same
    /// reason as `image_input`. Absent: every refusal is the generic provider
    /// failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_rejections: Option<Vec<RequestRejectionRow>>,
    /// Which replies are malformed (a tool call written as text) and how the
    /// run corrects them. A top-level field, not part of `schemas`, for the
    /// same reason as `image_input`. Absent: no reply is judged malformed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malformed_replies: Option<MalformedRepliesPolicy>,
    /// How the run corrects a reply with no tool call and no text. A top-level
    /// field, not part of `schemas`, for the same reason as `image_input`.
    /// Absent: an empty reply is retried silently, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_replies: Option<EmptyRepliesPolicy>,
    #[serde(default)]
    pub profiles: Vec<ProviderProfile>,
    /// Routing tiers first-run setup writes for this provider, by tier name,
    /// beside the `general` tier the person picks. Every model named must
    /// match a profile whose signed spend authority bounds a finite spend, so
    /// a tier setup writes never routes a finite `limits.spend` to a refusal.
    /// Absent: setup writes only `general`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub setup_tiers: BTreeMap<String, String>,
}

/// What a finite `limits.spend` can rely on for one model of a provider, read
/// from the same signed fields launch preparation seals into the route's
/// financial authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FiniteSpendSupport {
    /// A signed tariff with a non-zero rate; the per-million token rates it
    /// declares, when it declares them.
    Tariff {
        input_per_million: Option<UsdNanos>,
        output_per_million: Option<UsdNanos>,
    },
    /// A provider-enforced request charge cap with this per-request maximum.
    ChargeCap { maximum: UsdNanos },
    /// The signed config declares the route explicitly free.
    ExplicitlyFree,
    /// No signed spend authority bounds a finite spend on this model; a
    /// finite `limits.spend` is refused at launch.
    Unsupported,
}

impl FiniteSpendSupport {
    pub const fn supports_finite_spend(&self) -> bool {
        !matches!(self, Self::Unsupported)
    }
}

/// True when a signed spend authority yields a non-zero mechanically derived
/// or provider-enforced maximum, the condition launch preparation needs to
/// seal a paid spend bound rather than an advisory one.
fn spend_authority_bounds_finite_spend(authority: &SpendAuthorityConfig) -> bool {
    if authority.request_charge_cap.is_some() {
        return true;
    }
    authority.tariff.as_ref().is_some_and(|tariff| {
        [
            tariff.input_per_million,
            tariff.output_per_million,
            tariff.reasoning_per_million,
            tariff.cache_read_per_million,
            tariff.cache_miss_per_million,
            tariff.cache_write_per_million,
            tariff.per_request,
        ]
        .into_iter()
        .flatten()
        .any(|rate| !rate.is_zero())
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderProfile {
    pub name: String,
    pub r#match: Vec<String>,
    #[serde(default)]
    pub family: Option<ProtocolFamily>,
    #[serde(default)]
    pub transport: Option<ProviderTransportConfig>,
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub schemas: Option<SchemasConfig>,
    #[serde(default)]
    pub spend_authority: Option<SpendAuthorityConfig>,
    #[serde(default)]
    pub extra: Option<HashMap<String, Value>>,
    #[serde(default)]
    pub body_template: Option<Value>,
    #[serde(default)]
    pub body_extra: Option<Value>,
    /// Replaces the config's `image_input` whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_input: Option<ImageInputConfig>,
    /// Replaces the config's `cache_marks` whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_marks: Option<CacheMarksConfig>,
    /// Replaces the config's `request_rejections` whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_rejections: Option<Vec<RequestRejectionRow>>,
    /// Replaces the config's `malformed_replies` whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malformed_replies: Option<MalformedRepliesPolicy>,
    /// Replaces the config's `empty_replies` whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_replies: Option<EmptyRepliesPolicy>,
}

/// Provider-domain transport selection. The remote and admitted-worker paths
/// are mechanically distinct and therefore form a closed enum; provider IDs,
/// URL spelling, and pricing never infer this choice.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderTransportConfig {
    RemoteHttp {
        base_url: String,
    },
    AdmittedLocalWorker {
        execute: String,
        effect_class_ceiling: ryeos_effect_contract::EffectClass,
    },
}

impl ProviderTransportConfig {
    pub fn remote_base_url(&self) -> Option<&str> {
        match self {
            Self::RemoteHttp { base_url } => Some(base_url),
            Self::AdmittedLocalWorker { .. } => None,
        }
    }

    pub fn admitted_local_worker_ref(&self) -> Option<&str> {
        match self {
            Self::AdmittedLocalWorker { execute, .. } => Some(execute),
            Self::RemoteHttp { .. } => None,
        }
    }

    /// Maximum durable call semantics currently proven by this transport.
    /// Sealed local execution requires retained qualification evidence and
    /// cannot be minted by authored provider configuration alone.
    pub const fn effect_class_ceiling(&self) -> ryeos_effect_contract::EffectClass {
        match self {
            Self::RemoteHttp { .. } | Self::AdmittedLocalWorker { .. } => {
                ryeos_effect_contract::EffectClass::Recorded
            }
        }
    }

    fn validate(&self, context: &str) -> Result<()> {
        match self {
            Self::RemoteHttp { base_url } => {
                if base_url.trim().is_empty() {
                    bail!("provider config{context} has an empty remote base_url");
                }
                let probe = base_url.replace("{model}", "transport-probe");
                let parsed = Url::parse(&probe).map_err(|error| {
                    anyhow::anyhow!(
                        "provider config{context} has an invalid remote base_url: {error}"
                    )
                })?;
                if !matches!(parsed.scheme(), "http" | "https")
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.fragment().is_some()
                {
                    bail!("provider config{context} remote transport violates URL policy");
                }
            }
            Self::AdmittedLocalWorker {
                execute,
                effect_class_ceiling,
            } => {
                if execute.is_empty()
                    || execute.len() > 512
                    || !execute.contains(':')
                    || execute.bytes().any(|byte| {
                        byte.is_ascii_whitespace() || byte.is_ascii_control() || byte == b'\\'
                    })
                {
                    bail!("provider config{context} worker ref is not canonical");
                }
                if *effect_class_ceiling != ryeos_effect_contract::EffectClass::Recorded {
                    bail!(
                        "provider config{context} admitted worker cannot claim sealed effects without qualification evidence"
                    );
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub env_var: Option<String>,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ProtocolFamily {
    ChatCompletions,
    AnthropicMessages,
    GoogleGenerateContent,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TextPlacement {
    #[default]
    String,
    PartsArray,
    BlocksArray,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AssistantToolCallsPlacement {
    #[default]
    TopLevelField,
    InlineBlocks,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ToolResultWrapMode {
    #[default]
    Direct,
    Parts,
    ContentBlocks,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SystemMessageMode {
    #[default]
    BodyField,
    BodyInject,
    MessageRole,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemasConfig {
    #[serde(default)]
    pub accounting: Option<ProviderAccountingConfig>,
    #[serde(default)]
    pub messages: Option<MessageSchemas>,
    #[serde(default)]
    pub tools: Option<ToolSchemaConfig>,
    /// How a required tool call is written into this protocol's request body.
    /// Absent means the protocol cannot express one, and a directive that
    /// requires a call is refused at admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoiceSchemaConfig>,
    #[serde(default)]
    pub streaming: Option<StreamingConfig>,
    #[serde(default)]
    pub output_limit: Option<OutputLimitConfig>,
    #[serde(default)]
    pub reasoning: Option<ReasoningSchemaConfig>,
    /// Which parts of the request frame a provider refuses to see change
    /// mid-conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_stability: Option<FrameStabilityConfig>,
}

/// Frame components a provider refuses to see change within one
/// conversation. A resume or continuation whose launch frame differs in a
/// listed component fails with `frame_change_refused` instead of recording a
/// new frame.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrameStabilityConfig {
    #[serde(default)]
    pub refuse_change_of: Vec<ryeos_runtime::cognition::FrameComponent>,
}

/// Signed mapping from provider-neutral reasoning policy to provider-native
/// request fields, and the signed rules for capturing and replaying what a
/// provider returns as reasoning. The runtime follows only these declared
/// paths, values and rules; provider and model identities never influence
/// request mutation, capture or replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningSchemaConfig {
    #[serde(default)]
    pub mode: Option<ReasoningModeSchemaConfig>,
    #[serde(default)]
    pub effort: Option<ReasoningEffortSchemaConfig>,
    /// What to read out of a streamed response. Empty reads nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capture: Vec<ReasoningCaptureRule>,
    /// What to send back on later requests. Absent sends nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<ReasoningReplayConfig>,
}

/// One capture rule, applied to every chunk of a `delta_merge` stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReasoningCaptureRule {
    /// String delta fields that carry the visible reasoning text. The first
    /// listed field present in a chunk is taken.
    TextDelta { id: String, fields: Vec<String> },
    /// An array field in the delta whose items assemble into one opaque
    /// artefact per block.
    Blocks {
        id: String,
        field: String,
        /// Key holding an item's block type. Defaults to `type`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        type_key: Option<String>,
        /// String keys concatenated across the items of one block.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        merge_keys: Vec<String>,
        /// A key whose presence completes the block.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        close_key: Option<String>,
        /// Item types that are complete on arrival.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        whole_types: Vec<String>,
        /// A key whose value separates interleaved blocks, such as `index`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_key: Option<String>,
        /// A key whose string value is also emitted as reasoning text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text_key: Option<String>,
    },
    /// A field riding on each streamed tool-call entry.
    ToolCallField {
        id: String,
        field: String,
        merge: ToolCallFieldMerge,
    },
}

impl ReasoningCaptureRule {
    pub fn id(&self) -> &str {
        match self {
            Self::TextDelta { id, .. }
            | Self::Blocks { id, .. }
            | Self::ToolCallField { id, .. } => id,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ToolCallFieldMerge {
    /// The latest value replaces earlier ones.
    Last,
    /// Object values merge key by key, later keys winning.
    ObjectMerge,
}

/// How captured reasoning goes back on later requests.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReasoningReplayConfig {
    /// Names the set of entries whose artefacts are interchangeable. An
    /// artefact replays only when the active entry declares the group it was
    /// captured under. Required once any rule captures an artefact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat_group: Option<String>,
    pub placements: Vec<ReplayPlacement>,
}

/// One placement. Authored as `from`, `into: {message_field: key}` or
/// `into: {tool_call_field: key}`, `scope`, and `on_missing` (`omit`,
/// `refuse` or `fill` with a sibling `fill` literal).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(try_from = "RawReplayPlacement", into = "RawReplayPlacement")]
pub struct ReplayPlacement {
    /// The capture rule id whose output is replayed.
    pub from: String,
    pub into: ReplayTarget,
    pub scope: ReplayScope,
    pub on_missing: OnMissing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReplayPlacement {
    from: String,
    into: RawReplayTarget,
    scope: ReplayScope,
    #[serde(default)]
    on_missing: RawOnMissing,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fill: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReplayTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_call_field: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawOnMissing {
    #[default]
    Omit,
    Refuse,
    Fill,
}

impl TryFrom<RawReplayPlacement> for ReplayPlacement {
    type Error = String;

    fn try_from(raw: RawReplayPlacement) -> Result<Self, String> {
        let into = match (raw.into.message_field, raw.into.tool_call_field) {
            (Some(key), None) => ReplayTarget::MessageField(key),
            (None, Some(key)) => ReplayTarget::ToolCallField(key),
            _ => {
                return Err(
                    "replay placement `into` must name exactly one of message_field or tool_call_field"
                        .to_string(),
                );
            }
        };
        let on_missing = match (raw.on_missing, raw.fill) {
            (RawOnMissing::Omit, None) => OnMissing::Omit,
            (RawOnMissing::Refuse, None) => OnMissing::Refuse,
            (RawOnMissing::Fill, Some(value)) => OnMissing::Fill(value),
            (RawOnMissing::Fill, None) => {
                return Err("replay placement on_missing fill needs a `fill` value".to_string());
            }
            (_, Some(_)) => {
                return Err(
                    "replay placement `fill` is only valid with on_missing fill".to_string()
                );
            }
        };
        Ok(Self {
            from: raw.from,
            into,
            scope: raw.scope,
            on_missing,
        })
    }
}

impl From<ReplayPlacement> for RawReplayPlacement {
    fn from(placement: ReplayPlacement) -> Self {
        let (message_field, tool_call_field) = match placement.into {
            ReplayTarget::MessageField(key) => (Some(key), None),
            ReplayTarget::ToolCallField(key) => (None, Some(key)),
        };
        let (on_missing, fill) = match placement.on_missing {
            OnMissing::Omit => (RawOnMissing::Omit, None),
            OnMissing::Refuse => (RawOnMissing::Refuse, None),
            OnMissing::Fill(value) => (RawOnMissing::Fill, Some(value)),
        };
        Self {
            from: placement.from,
            into: RawReplayTarget {
                message_field,
                tool_call_field,
            },
            scope: placement.scope,
            on_missing,
            fill,
        }
    }
}

/// Where a replayed value is written.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplayTarget {
    /// A top-level key of the rendered assistant message.
    MessageField(String),
    /// A top-level key of each rendered tool call that carries a value.
    ToolCallField(String),
}

impl ReplayTarget {
    pub fn key(&self) -> &str {
        match self {
            Self::MessageField(key) | Self::ToolCallField(key) => key,
        }
    }
}

/// Which assistant messages a placement applies to.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReplayScope {
    /// Every assistant message.
    All,
    /// Assistant messages that carry a tool call.
    ToolCallTurns,
    /// Assistant messages after the last user message.
    OpenLoop,
}

/// What a message in scope that proposes a tool call but holds no matching
/// artefact does.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum OnMissing {
    /// Send nothing.
    #[default]
    Omit,
    /// Fail the turn with `reasoning_artefact_missing`.
    Refuse,
    /// Send this literal.
    Fill(Value),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningModeSchemaConfig {
    pub path: String,
    pub values: ReasoningModeValues,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningModeValues {
    pub enabled: Value,
    pub disabled: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningEffortSchemaConfig {
    pub path: String,
    pub values: BTreeMap<String, Value>,
    /// The effort a request runs at when the binding names none, one of the
    /// `values` keys. Absent: the provider applies its own default on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// The efforts from lowest to highest, a permutation of the `values` keys.
    /// Only a binding's `max_effort` ceiling needs it; ordering never comes
    /// from the `values` map or the file's key order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderAccountingConfig {
    /// A completed response must contain structurally valid final token usage.
    /// This policy is independent from the paths/mode used to parse it.
    #[serde(default)]
    pub require_usage: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputLimitConfig {
    /// Dot-separated path in the rendered request body.
    pub path: String,
    pub semantics: OutputLimitSemantics,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OutputLimitSemantics {
    ProviderNativeOutputTokens,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageSchemas {
    #[serde(default)]
    pub role_map: Option<HashMap<String, String>>,
    #[serde(default)]
    pub content_key: Option<String>,
    #[serde(default)]
    pub text_placement: Option<TextPlacement>,
    #[serde(default)]
    pub assistant_tool_calls_placement: Option<AssistantToolCallsPlacement>,
    #[serde(default)]
    pub text_block_template: Option<Value>,
    #[serde(default)]
    pub tool_call_block_template: Option<Value>,
    #[serde(default)]
    pub system_message: Option<SystemMessageConfig>,
    #[serde(default)]
    pub tool_result: Option<ToolResultConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemMessageConfig {
    pub mode: SystemMessageMode,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub template: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolResultConfig {
    pub role: String,
    pub wrap_mode: ToolResultWrapMode,
    pub block_template: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSchemaConfig {
    pub template: Value,
    #[serde(default)]
    pub list_wrap: Option<String>,
}

/// Request-body fragments that require the model to call a tool. Each is
/// deep-merged into the rendered body of a forced turn. `any` requires some
/// call; `named` requires the call of one tool and carries the whole-string
/// placeholder `"{name}"` where the tool's name goes. A form left out is one
/// the protocol cannot express.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolChoiceSchemaConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub named: Option<Value>,
}

/// The placeholder a `named` tool-choice fragment carries for the tool name.
pub const TOOL_CHOICE_NAME_PLACEHOLDER: &str = "{name}";

impl ToolChoiceSchemaConfig {
    pub fn validate(&self, context: &str) -> Result<()> {
        if self.any.is_none() && self.named.is_none() {
            bail!(
                "provider config{context}: schemas.tool_choice declares neither `any` nor `named`"
            );
        }
        for (form, fragment) in [("any", &self.any), ("named", &self.named)] {
            if let Some(fragment) = fragment
                && fragment.as_object().is_none_or(|map| map.is_empty())
            {
                bail!(
                    "provider config{context}: schemas.tool_choice.{form} must be a non-empty mapping merged into the request body"
                );
            }
        }
        if let Some(named) = &self.named
            && !value_has_whole_string(named, TOOL_CHOICE_NAME_PLACEHOLDER)
        {
            bail!(
                "provider config{context}: schemas.tool_choice.named must carry the placeholder \"{TOOL_CHOICE_NAME_PLACEHOLDER}\" where the tool name goes"
            );
        }
        Ok(())
    }

    /// The fragment for one form, or `None` when the protocol cannot express it.
    pub fn fragment(&self, form: ToolChoiceForm) -> Option<&Value> {
        match form {
            ToolChoiceForm::Any => self.any.as_ref(),
            ToolChoiceForm::Named => self.named.as_ref(),
        }
    }
}

/// The two forms of a required tool call a protocol may express.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolChoiceForm {
    Any,
    Named,
}

impl ToolChoiceForm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Named => "named",
        }
    }
}

fn value_has_whole_string(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(text) => text.trim() == needle,
        Value::Array(items) => items
            .iter()
            .any(|item| value_has_whole_string(item, needle)),
        Value::Object(map) => map
            .values()
            .any(|item| value_has_whole_string(item, needle)),
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamingConfig {
    #[serde(default)]
    pub mode: Option<StreamingMode>,
    #[serde(default)]
    pub paths: Option<StreamPaths>,
    #[serde(default)]
    pub metadata: Option<StreamMetadataConfig>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamingMode {
    EventTyped,
    DeltaMerge,
    CompleteChunks,
}

impl StreamingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EventTyped => "event_typed",
            Self::DeltaMerge => "delta_merge",
            Self::CompleteChunks => "complete_chunks",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamMetadataConfig {
    #[serde(default)]
    pub usage: Option<StreamUsageConfig>,
    #[serde(default)]
    pub finish_reason_path: Option<String>,
    #[serde(default)]
    pub error: Option<StreamErrorConfig>,
    #[serde(default)]
    pub response_id_path: Option<String>,
    #[serde(default)]
    pub generation_id_header: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamUsageConfig {
    pub path: String,
    #[serde(default)]
    pub input_tokens_path: Option<String>,
    #[serde(default)]
    pub output_tokens_path: Option<String>,
    #[serde(default)]
    pub reasoning_tokens_path: Option<String>,
    #[serde(default)]
    pub cache_read_tokens_path: Option<String>,
    #[serde(default)]
    pub cache_miss_tokens_path: Option<String>,
    #[serde(default)]
    pub cache_write_tokens_path: Option<String>,
    /// When true, the signed protocol declares that cache-read and cache-miss
    /// tokens are a complete, non-overlapping partition of input tokens.
    #[serde(default)]
    pub cache_partition_of_input: bool,
    #[serde(default)]
    pub reported_cost_path: Option<String>,
    #[serde(default)]
    /// The unit the provider reports its charge in: an opaque label
    /// checked by `validate_unit` at config load and required to equal the
    /// route's tariff or cap unit.
    pub reported_cost_unit: Option<String>,
    #[serde(default)]
    pub cost_details_path: Option<String>,
    #[serde(default)]
    pub is_byok_path: Option<String>,
    #[serde(default)]
    pub reasoning_included_in_output: bool,
    /// When true, the signed protocol declares that `input_tokens` already
    /// contains the cache-read and cache-write counts. A report where those
    /// counts exceed the input is then an anomaly, and a tariff may not bill
    /// the input together with a cache dimension (the cached part would be
    /// billed twice).
    #[serde(default)]
    pub cache_included_in_input: bool,
    #[serde(default)]
    pub aggregation: UsageAggregation,
    /// The signed protocol contract permits exactly one matching usage
    /// snapshot per response.
    #[serde(default)]
    pub single_snapshot: bool,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum UsageAggregation {
    /// Provider frames contain cumulative totals. Each declared counter must
    /// be nondecreasing; regressions are contract violations.
    #[default]
    CumulativeFields,
    /// Each matching frame is a complete authoritative snapshot.
    LatestSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamErrorConfig {
    pub path: String,
    pub message_path: String,
    /// Raw finish-reason values that assert an error object must be present at
    /// `path`. This is a signed protocol contract, not a provider-name rule.
    #[serde(default)]
    pub finish_reasons: Vec<String>,
    #[serde(default)]
    pub code_path: Option<String>,
    #[serde(default)]
    pub metadata_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamPaths {
    pub content_path: String,
    pub text_field: String,
    #[serde(default)]
    pub thought_field: Option<String>,
    #[serde(default)]
    pub tool_call_field: Option<String>,
    #[serde(default)]
    pub tool_call_name_path: Option<String>,
    #[serde(default)]
    pub tool_call_args_path: Option<String>,
    #[serde(default)]
    pub usage_path: Option<String>,
    #[serde(default)]
    pub input_tokens_field: Option<String>,
    #[serde(default)]
    pub output_tokens_field: Option<String>,
    #[serde(default)]
    pub finish_reason_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "PricingConfigWire")]
pub struct PricingConfig {
    /// The unit every rate below is stated in: an opaque label checked by
    /// `validate_unit` and required to equal the route's tariff, charge-cap
    /// and reported-cost units at config load. Required, with no default: a
    /// unit-less rate block is an inferred unit and is refused.
    pub unit: String,
    /// This route is intentionally zero-cost (for example, a local model).
    /// Without this declaration, zero fallback rates mean untracked pricing.
    #[serde(default)]
    pub explicitly_free: bool,
    /// Canonical decimal strings, in `unit`, per million units. JSON/YAML
    /// numbers are rejected at this boundary: authoritative money never
    /// passes `f64`.
    #[serde(default)]
    pub input_per_million: Option<UsdNanos>,
    #[serde(default)]
    pub output_per_million: Option<UsdNanos>,
    #[serde(default)]
    pub cache_read_per_million: Option<UsdNanos>,
    #[serde(default)]
    pub cache_miss_per_million: Option<UsdNanos>,
    #[serde(default)]
    pub models: HashMap<String, ModelPricing>,
}

/// Decode shape of [`PricingConfig`]: `unit` is read as optional so a missing
/// one is refused with the step to take instead of a bare missing-field error.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PricingConfigWire {
    #[serde(default)]
    unit: Option<String>,
    #[serde(default)]
    explicitly_free: bool,
    #[serde(default)]
    input_per_million: Option<UsdNanos>,
    #[serde(default)]
    output_per_million: Option<UsdNanos>,
    #[serde(default)]
    cache_read_per_million: Option<UsdNanos>,
    #[serde(default)]
    cache_miss_per_million: Option<UsdNanos>,
    #[serde(default)]
    models: HashMap<String, ModelPricing>,
}

impl TryFrom<PricingConfigWire> for PricingConfig {
    type Error = String;

    fn try_from(wire: PricingConfigWire) -> std::result::Result<Self, String> {
        let unit = wire.unit.ok_or_else(|| {
            "pricing.unit is required: a pricing block without a unit is an inferred unit and is \
             refused. Add `unit: <label>` under `pricing:` matching the route's tariff unit \
             (for example `unit: usd`), then re-sign the provider config"
                .to_string()
        })?;
        Ok(Self {
            unit,
            explicitly_free: wire.explicitly_free,
            input_per_million: wire.input_per_million,
            output_per_million: wire.output_per_million,
            cache_read_per_million: wire.cache_read_per_million,
            cache_miss_per_million: wire.cache_miss_per_million,
            models: wire.models,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPricing {
    pub input_per_million: UsdNanos,
    pub output_per_million: UsdNanos,
    #[serde(default)]
    pub cache_read_per_million: Option<UsdNanos>,
    #[serde(default)]
    pub cache_miss_per_million: Option<UsdNanos>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSetupConfig {
    pub display_name: String,
    #[serde(default = "default_setup_priority")]
    pub priority: i32,
    #[serde(default)]
    pub recommended: bool,
    #[serde(default)]
    pub credential: Option<ProviderSetupCredential>,
    #[serde(default)]
    pub help_url: Option<String>,
    #[serde(default)]
    pub validation: Option<ProviderSetupValidation>,
    #[serde(default)]
    pub models: Vec<ProviderSetupModel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSetupCredential {
    pub label: String,
    pub secret_name: String,
    pub input: ProviderSetupInput,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSetupInput {
    Secret,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSetupValidation {
    pub r#ref: String,
    pub url: String,
    #[serde(default = "default_validation_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub may_incur_cost: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSetupModel {
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub context_window: Option<u64>,
    #[serde(default)]
    pub recommended: bool,
}

#[derive(Debug, Clone)]
pub struct ProviderSetupProjection {
    pub provider_id: String,
    pub display_name: String,
    pub priority: i32,
    pub recommended: bool,
    pub credential: Option<ProviderSetupCredential>,
    pub help_url: Option<String>,
    pub validation: Option<ProviderSetupValidation>,
    pub models: Vec<ProviderSetupModelProjection>,
    /// The provider's `setup_tiers`, each resolved against the setup model
    /// list.
    pub tiers: Vec<ProviderSetupTierProjection>,
}

#[derive(Debug, Clone)]
pub struct ProviderSetupModelProjection {
    pub name: String,
    pub display_name: String,
    pub context_window: Option<u64>,
    pub recommended: bool,
    pub pricing: Option<ModelPricing>,
    pub spend: FiniteSpendSupport,
}

/// One routing tier the provider asks setup to write, with the context window
/// its setup model list declares.
#[derive(Debug, Clone)]
pub struct ProviderSetupTierProjection {
    pub tier: String,
    pub model: String,
    pub context_window: u64,
    pub spend: FiniteSpendSupport,
}

fn default_setup_priority() -> i32 {
    100
}

fn default_validation_timeout_seconds() -> u64 {
    15
}

impl PricingConfig {
    /// Check the pricing unit at config load: it is a unit, and it equals the
    /// route's reported-cost unit when the provider declares one. Typed
    /// refusals (`amount_unit_invalid`, `amount_unit_mismatch` at `config`)
    /// stay in the error's cause chain. The tariff and charge-cap units are
    /// compared in [`SpendAuthorityConfig::validate_documents`].
    pub fn validate_unit(&self, provider: &ProviderConfig) -> Result<()> {
        validate_unit(&self.unit)?;
        let reported = provider
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.streaming.as_ref())
            .and_then(|streaming| streaming.metadata.as_ref())
            .and_then(|metadata| metadata.usage.as_ref())
            .and_then(|usage| usage.reported_cost_unit.as_deref());
        if let Some(reported) = reported {
            require_same_unit(&self.unit, reported, RefusalAt::Config, None)?;
        }
        if let Some(authority) = &provider.spend_authority {
            for declared in [
                authority.tariff.as_ref().map(|tariff| tariff.unit.as_str()),
                authority
                    .request_charge_cap
                    .as_ref()
                    .map(|cap| cap.unit.as_str()),
            ]
            .into_iter()
            .flatten()
            {
                require_same_unit(&self.unit, declared, RefusalAt::Config, None)?;
            }
        }
        Ok(())
    }

    pub fn for_model(&self, model_name: &str) -> Option<ModelPricing> {
        self.models.get(model_name).cloned().or_else(|| {
            Some(ModelPricing {
                input_per_million: self.input_per_million?,
                output_per_million: self.output_per_million?,
                cache_read_per_million: self.cache_read_per_million,
                cache_miss_per_million: self.cache_miss_per_million,
            })
        })
    }
}

/// Signed spend authority for a provider route: the stable billing subject
/// identities plus the contract a hard spend certificate is derived from.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendAuthorityConfig {
    /// Non-secret stable identity of the billing principal whose negotiated
    /// pricing applies (for example an org or key alias).
    pub billing_principal: String,
    /// Generation label of the credential authority. Operators advance it on
    /// rotation; an attempt freezes the generation it was admitted under.
    pub credential_authority_generation: String,
    /// Non-secret identity of the pricing contract subject.
    pub pricing_contract_subject: String,
    /// Signed tariff for `DerivedWorstCaseCharge` certificates.
    #[serde(default)]
    pub tariff: Option<SpendTariffDocument>,
    /// Server-enforced request charge cap for `ProviderEnforcedChargeCap`
    /// certificates. Preferred over the tariff when both are declared.
    #[serde(default)]
    pub request_charge_cap: Option<ProviderChargeCapContract>,
    /// Contract making the provider's reported final charge authoritative
    /// for settlement.
    #[serde(default)]
    pub reported_final_charge: Option<ReportedFinalChargeConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedFinalChargeConfig {
    pub final_on_response: bool,
    pub max_reported_fraction_digits: u8,
    #[serde(default)]
    pub byok_zero_is_final: bool,
    /// Billable dimensions the reported final charge covers.
    pub covered_dimensions: ClosedBillableDimensionSet,
}

/// Prefix a spend-authority refusal with its provider-config context. The
/// original error stays in the chain, so a typed unit refusal is still found
/// by `AmountUnitInvalid::find` / `AmountUnitMismatch::find`.
fn provider_config_error(error: anyhow::Error, context: &str) -> anyhow::Error {
    let message = format!("provider config{context}: {error}");
    error.context(message)
}

fn validate_subject_label(label: &str, value: &str) -> std::result::Result<(), String> {
    if value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(format!(
            "spend_authority.{label} must be 1-256 bytes without control characters"
        ));
    }
    Ok(())
}

impl SpendAuthorityConfig {
    /// The signed tariff and cap documents, and the units they and the
    /// provider's reported-cost declaration state. A unit that is not a unit,
    /// or a reported-cost unit that differs from the route's tariff or cap
    /// unit, is refused at config load (`amount_unit_invalid`,
    /// `amount_unit_mismatch` with `at: "config"`). Those refusals stay typed
    /// in the error's cause chain.
    pub fn validate_documents(&self, provider: &ProviderConfig) -> Result<()> {
        if let Some(tariff) = &self.tariff {
            tariff.validate()?;
        }
        if let Some(cap) = &self.request_charge_cap {
            cap.validate()?;
        }
        let reported_cost_unit = provider
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.streaming.as_ref())
            .and_then(|streaming| streaming.metadata.as_ref())
            .and_then(|metadata| metadata.usage.as_ref())
            .and_then(|usage| usage.reported_cost_unit.as_deref());
        if let Some(pricing) = &provider.pricing {
            for declared in [
                self.tariff.as_ref().map(|tariff| tariff.unit.as_str()),
                self.request_charge_cap
                    .as_ref()
                    .map(|cap| cap.unit.as_str()),
            ]
            .into_iter()
            .flatten()
            {
                require_same_unit(&pricing.unit, declared, RefusalAt::Config, None)?;
            }
        }
        if let Some(reported) = reported_cost_unit {
            validate_unit(reported)?;
            for declared in [
                self.tariff.as_ref().map(|tariff| tariff.unit.as_str()),
                self.request_charge_cap
                    .as_ref()
                    .map(|cap| cap.unit.as_str()),
            ]
            .into_iter()
            .flatten()
            {
                require_same_unit(reported, declared, RefusalAt::Config, None)?;
            }
        }
        Ok(())
    }

    pub fn validate(&self, provider: &ProviderConfig) -> Result<()> {
        validate_subject_label("billing_principal", &self.billing_principal)
            .map_err(anyhow::Error::msg)?;
        validate_subject_label(
            "credential_authority_generation",
            &self.credential_authority_generation,
        )
        .map_err(anyhow::Error::msg)?;
        validate_subject_label("pricing_contract_subject", &self.pricing_contract_subject)
            .map_err(anyhow::Error::msg)?;
        self.validate_documents(provider)?;
        if provider
            .pricing
            .as_ref()
            .is_some_and(|pricing| pricing.explicitly_free)
            && (self.tariff.is_some() || self.request_charge_cap.is_some())
        {
            bail!(
                "spend_authority tariff/cap contracts cannot be combined with \
                 pricing.explicitly_free"
            );
        }
        if self.reported_final_charge.is_some() {
            let has_reported_cost_path = provider
                .schemas
                .as_ref()
                .and_then(|schemas| schemas.streaming.as_ref())
                .and_then(|streaming| streaming.metadata.as_ref())
                .and_then(|metadata| metadata.usage.as_ref())
                .is_some_and(|usage| usage.reported_cost_path.is_some());
            if !has_reported_cost_path {
                bail!(
                    "spend_authority.reported_final_charge requires streaming metadata \
                     usage.reported_cost_path"
                );
            }
        }
        Ok(())
    }
}

/// Launch-time bounds the derived worst-case certificate is computed from.
#[derive(Debug, Clone, Copy)]
pub struct AccountingAuthorityInputs {
    pub context_window: u64,
    /// Effective provider-native output-token ceiling for one attempt.
    /// `0` means the runtime ceiling is disabled — no bounded output exists,
    /// so no derived certificate can be issued.
    pub max_provider_output_tokens_per_turn: u64,
}

fn subject_digest(value: &str) -> std::result::Result<HexDigest, DirectivePreparationError> {
    HexDigest::new(lillux::sha256_hex(value.as_bytes()))
        .map_err(|error| DirectivePreparationError::internal("accounting_authority_failed", error))
}

fn contract_digest_of<T: Serialize>(
    contract: &T,
) -> std::result::Result<HexDigest, DirectivePreparationError> {
    let value = serde_json::to_value(contract).map_err(|error| {
        DirectivePreparationError::internal("accounting_authority_failed", error.to_string())
    })?;
    HexDigest::of_canonical_json(&value)
        .map_err(|error| DirectivePreparationError::internal("accounting_authority_failed", error))
}

/// Bound one billable dimension to the mechanically valid launch-time unit
/// ceiling: prompt-side dimensions are bounded by the declared context
/// window the provider enforces; generation-side dimensions by the bounded
/// provider-native output ceiling of the prepared request.
fn dimension_bound(
    dim: BillableDimension,
    inputs: &AccountingAuthorityInputs,
) -> Option<(BillableDimension, u64)> {
    match dim {
        BillableDimension::InputTokens
        | BillableDimension::CacheReadTokens
        | BillableDimension::CacheMissTokens
        | BillableDimension::CacheWriteTokens => Some((dim, inputs.context_window)),
        BillableDimension::OutputTokens | BillableDimension::ReasoningTokens => {
            (inputs.max_provider_output_tokens_per_turn != 0)
                .then_some((dim, inputs.max_provider_output_tokens_per_turn))
        }
        BillableDimension::PerRequest => Some((dim, 1)),
    }
}

/// Resolve the sealed financial authority for one prepared route.
///
/// A raw signed maximum without a mechanically derivable proof produces
/// `AdvisoryOnly`, never hard eligibility. Explicitly-free routes bind their
/// zero contract to the exact signed config value digest.
pub fn resolve_accounting_authority(
    snapshot: &ResolvedProviderSnapshot,
    inputs: &AccountingAuthorityInputs,
) -> std::result::Result<ProviderAccountingAuthority, DirectivePreparationError> {
    let provider = &snapshot.provider;
    let spend_authority = provider.spend_authority.as_ref();
    let config_value_digest =
        HexDigest::new(snapshot.config_value_digest.clone()).map_err(|error| {
            DirectivePreparationError::internal("accounting_authority_failed", error)
        })?;

    let (billing_principal_digest, credential_authority_generation, pricing_subject_digest) =
        match spend_authority {
            Some(sa) => (
                subject_digest(&sa.billing_principal)?,
                sa.credential_authority_generation.clone(),
                subject_digest(&sa.pricing_contract_subject)?,
            ),
            None => (
                subject_digest("unscoped")?,
                "unscoped".to_string(),
                subject_digest("unscoped")?,
            ),
        };

    let explicitly_free = provider
        .pricing
        .as_ref()
        .is_some_and(|pricing| pricing.explicitly_free);

    let spend_bound = if explicitly_free {
        SpendBoundAuthority::ExplicitlyFree {
            contract_digest: config_value_digest.clone(),
        }
    } else if let Some(cap) = spend_authority.and_then(|sa| sa.request_charge_cap.as_ref()) {
        SpendBoundAuthority::Paid {
            maximum: cap.maximum,
            certificate: SpendBoundCertificate::ProviderEnforcedChargeCap {
                request_cap_contract_digest: contract_digest_of(cap)?,
                unit: cap.unit.clone(),
            },
        }
    } else if let Some(tariff) = spend_authority.and_then(|sa| sa.tariff.as_ref()) {
        let bounds: Option<Vec<(BillableDimension, u64)>> = tariff
            .covered_dimensions
            .as_slice()
            .iter()
            .map(|dim| dimension_bound(*dim, inputs))
            .collect();
        match bounds {
            None => SpendBoundAuthority::AdvisoryOnly,
            Some(bounds) => {
                let maximum = tariff.worst_case_charge(&bounds).map_err(|error| {
                    DirectivePreparationError::configuration(
                        "accounting_authority_invalid",
                        format!("tariff worst-case charge failed: {error}"),
                    )
                })?;
                if maximum.is_zero() {
                    SpendBoundAuthority::AdvisoryOnly
                } else {
                    let request_limit_digest = contract_digest_of(&serde_json::json!({
                        "context_window": inputs.context_window,
                        "max_provider_output_tokens_per_turn":
                            inputs.max_provider_output_tokens_per_turn,
                        "output_limit_path": provider
                            .schemas
                            .as_ref()
                            .and_then(|schemas| schemas.output_limit.as_ref())
                            .map(|limit| limit.path.clone()),
                    }))?;
                    SpendBoundAuthority::Paid {
                        maximum,
                        certificate: SpendBoundCertificate::DerivedWorstCaseCharge {
                            tariff_contract_digest: contract_digest_of(tariff)?,
                            request_limit_digest,
                            covered_dimensions: tariff.covered_dimensions.clone(),
                            unit: tariff.unit.clone(),
                            pricing_generation: tariff.pricing_generation.clone(),
                            expires_at_ms: tariff.expires_at_ms,
                        },
                    }
                }
            }
        }
    } else {
        SpendBoundAuthority::AdvisoryOnly
    };

    let reconciliation =
        if let Some(rfc) = spend_authority.and_then(|sa| sa.reported_final_charge.as_ref()) {
            let usage_schema = provider
                .schemas
                .as_ref()
                .and_then(|schemas| schemas.streaming.as_ref())
                .and_then(|streaming| streaming.metadata.as_ref())
                .and_then(|metadata| metadata.usage.as_ref())
                .expect("validated: reported_final_charge requires usage schema");
            ChargeReconciliationAuthority::ProviderReportedFinalCharge {
                schema_digest: contract_digest_of(usage_schema)?,
                covered_dimensions: rfc.covered_dimensions.clone(),
                finality_contract: FinalityContract {
                    final_on_response: rfc.final_on_response,
                    max_reported_fraction_digits: rfc.max_reported_fraction_digits,
                    byok_zero_is_final: rfc.byok_zero_is_final,
                },
            }
        } else if let Some(tariff) = spend_authority.and_then(|sa| sa.tariff.as_ref()) {
            // Embed the complete signed tariff so daemon-side settlement is
            // self-contained in the sealed authority.
            ChargeReconciliationAuthority::DeterministicTariff {
                tariff: tariff.clone(),
            }
        } else {
            ChargeReconciliationAuthority::Unavailable
        };

    let placeholder_digest = subject_digest("unsealed")?;
    ProviderAccountingAuthority {
        authority_digest: placeholder_digest,
        config_hash: snapshot.config_hash.clone(),
        config_value_digest,
        billing_principal_digest,
        credential_authority_generation,
        pricing_contract_subject_digest: pricing_subject_digest,
        provider_id: snapshot.provider_id.clone(),
        model_name: snapshot.model_name.clone(),
        matched_profile: snapshot.matched_profile.clone(),
        spend_bound,
        reconciliation,
    }
    .sealed()
    .map_err(|error| DirectivePreparationError::internal("accounting_authority_failed", error))
}

impl ProviderConfig {
    /// The exact URL a provider request is sent to for `model`, or `None` for
    /// a transport that makes no HTTP request. `{model}` in `base_url` is
    /// substituted first. `extra.stream_url` then selects the join: absent
    /// appends `/chat/completions`, empty uses the base unchanged, otherwise
    /// it is appended behind exactly one separating `/`.
    pub fn effective_request_url(&self, model: &str) -> Option<String> {
        let base_url = self.transport.remote_base_url()?;
        let base = base_url.replace("{model}", model);
        let stream_url = self.extra.get("stream_url").and_then(|v| v.as_str());
        Some(match stream_url {
            Some("") => base,
            Some(suffix) => format!(
                "{}{}",
                base.trim_end_matches('/'),
                if suffix.starts_with('/') {
                    suffix.to_string()
                } else {
                    format!("/{suffix}")
                }
            ),
            None => format!("{}/chat/completions", base.trim_end_matches('/')),
        })
    }

    pub fn setup_projection(&self, provider_id: &str) -> Result<ProviderSetupProjection> {
        let setup = match self.extra.get("setup") {
            Some(value) => {
                serde_json::from_value::<ProviderSetupConfig>(value.clone()).map_err(|error| {
                    anyhow::anyhow!("provider '{provider_id}' setup metadata is invalid: {error}")
                })?
            }
            None => {
                ProviderSetupConfig {
                    display_name: provider_id.to_string(),
                    priority: default_setup_priority(),
                    recommended: false,
                    credential: self.auth.env_var.as_ref().map(|secret_name| {
                        ProviderSetupCredential {
                            label: "Credential".to_string(),
                            secret_name: secret_name.clone(),
                            input: ProviderSetupInput::Secret,
                        }
                    }),
                    help_url: None,
                    validation: None,
                    models: self
                        .pricing
                        .as_ref()
                        .map(|pricing| {
                            let mut names = pricing.models.keys().cloned().collect::<Vec<_>>();
                            names.sort();
                            names
                                .into_iter()
                                .map(|name| ProviderSetupModel {
                                    name,
                                    display_name: None,
                                    context_window: None,
                                    recommended: false,
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                }
            }
        };
        if setup.display_name.trim().is_empty()
            || setup.display_name.len() > 160
            || setup.display_name.chars().any(char::is_control)
        {
            bail!("provider '{provider_id}' setup display_name is empty, unsafe, or too long");
        }
        if let Some(credential) = &setup.credential {
            if credential.label.trim().is_empty()
                || credential.label.len() > 160
                || credential.label.chars().any(char::is_control)
                || credential.secret_name.is_empty()
                || credential.secret_name.len() > 128
                || !credential
                    .secret_name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                bail!(
                    "provider '{provider_id}' setup credential fields are empty, unsafe, or too long"
                );
            }
            if self.auth.env_var.as_deref() != Some(credential.secret_name.as_str()) {
                bail!(
                    "provider '{provider_id}' setup secret_name '{}' does not exactly match runtime auth.env_var",
                    credential.secret_name
                );
            }
        }
        if setup.help_url.as_deref().is_some_and(|url| {
            url.len() > 4096 || !(url.starts_with("https://") || url.starts_with("http://"))
        }) {
            bail!("provider '{provider_id}' setup help_url is invalid");
        }
        if let Some(validation) = &setup.validation {
            if validation.r#ref.trim().is_empty()
                || validation.r#ref.len() > 512
                || validation.url.len() > 4096
                || validation.timeout_seconds == 0
                || !(validation.url.starts_with("https://")
                    || validation.url.starts_with("http://"))
            {
                bail!("provider '{provider_id}' setup validation is incomplete");
            }
            let base_url = self.transport.remote_base_url().ok_or_else(|| {
                anyhow::anyhow!(
                    "provider '{provider_id}' admitted worker cannot declare HTTP setup validation"
                )
            })?;
            validate_setup_endpoint(
                provider_id,
                base_url,
                validation,
                setup.credential.is_some(),
            )?;
        }
        let mut seen_models = std::collections::BTreeSet::new();
        let models = setup
            .models
            .into_iter()
            .map(|model| {
                if model.name.trim().is_empty()
                    || model.name.len() > 256
                    || model.name.chars().any(char::is_control)
                    || !seen_models.insert(model.name.clone())
                {
                    bail!("provider '{provider_id}' setup model names must be safe, bounded, and unique");
                }
                if model
                    .display_name
                    .as_deref()
                    .is_some_and(|value| {
                        value.trim().is_empty()
                            || value.len() > 160
                            || value.chars().any(char::is_control)
                    })
                {
                    bail!("provider '{provider_id}' setup model '{}' has an unsafe display_name", model.name);
                }
                if model.context_window == Some(0) {
                    bail!("provider '{provider_id}' setup model '{}' has zero context_window", model.name);
                }
                Ok(ProviderSetupModelProjection {
                    display_name: model
                        .display_name
                        .clone()
                        .unwrap_or_else(|| model.name.clone()),
                    pricing: self.pricing.as_ref().and_then(|pricing| pricing.for_model(&model.name)),
                    spend: self.finite_spend_support(&model.name),
                    name: model.name,
                    context_window: model.context_window,
                    recommended: model.recommended,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        for model in &models {
            let effective = self.resolve_for_model(&model.name);
            match &setup.credential {
                Some(credential)
                    if effective.auth.env_var.as_deref()
                        != Some(credential.secret_name.as_str()) =>
                {
                    bail!(
                        "provider '{provider_id}' setup credential does not match model '{}' runtime auth",
                        model.name
                    );
                }
                None if effective.auth.env_var.is_some() => {
                    bail!(
                        "provider '{provider_id}' model '{}' requires a credential that setup does not declare",
                        model.name
                    );
                }
                _ => {}
            }
            if let Some(validation) = &setup.validation {
                let base_url = effective.transport.remote_base_url().ok_or_else(|| {
                    anyhow::anyhow!("provider '{provider_id}' admitted worker cannot declare HTTP setup validation")
                })?;
                validate_setup_endpoint(
                    provider_id,
                    base_url,
                    validation,
                    setup.credential.is_some(),
                )?;
            }
        }
        // A setup tier is written as a route, so its model must be one the
        // setup list declares with a context window.
        let tiers = self
            .setup_tiers
            .iter()
            .map(|(tier, model_name)| {
                let model = models
                    .iter()
                    .find(|model| &model.name == model_name)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "provider '{provider_id}' setup_tiers.{tier} names model '{model_name}', which its setup model list does not declare"
                        )
                    })?;
                let context_window = model.context_window.ok_or_else(|| {
                    anyhow::anyhow!(
                        "provider '{provider_id}' setup_tiers.{tier} names model '{model_name}', whose setup entry declares no context_window"
                    )
                })?;
                Ok(ProviderSetupTierProjection {
                    tier: tier.clone(),
                    model: model_name.clone(),
                    context_window,
                    spend: model.spend.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(ProviderSetupProjection {
            provider_id: provider_id.to_string(),
            display_name: setup.display_name,
            priority: setup.priority,
            recommended: setup.recommended,
            credential: setup.credential,
            help_url: setup.help_url,
            validation: setup.validation,
            models,
            tiers,
        })
    }

    /// What a finite `limits.spend` can rely on when this provider serves
    /// `model_name`, in the order launch preparation seals the route's spend
    /// bound: explicitly free, then a provider-enforced charge cap, then a
    /// signed tariff with a non-zero rate.
    pub fn finite_spend_support(&self, model_name: &str) -> FiniteSpendSupport {
        let resolved = self.resolve_for_model(model_name);
        if resolved
            .pricing
            .as_ref()
            .is_some_and(|pricing| pricing.explicitly_free)
        {
            return FiniteSpendSupport::ExplicitlyFree;
        }
        let Some(authority) = resolved.spend_authority.as_ref() else {
            return FiniteSpendSupport::Unsupported;
        };
        if let Some(cap) = authority.request_charge_cap.as_ref() {
            return FiniteSpendSupport::ChargeCap {
                maximum: cap.maximum,
            };
        }
        match authority.tariff.as_ref() {
            Some(tariff) if spend_authority_bounds_finite_spend(authority) => {
                FiniteSpendSupport::Tariff {
                    input_per_million: tariff.input_per_million,
                    output_per_million: tariff.output_per_million,
                }
            }
            _ => FiniteSpendSupport::Unsupported,
        }
    }

    /// Every `setup_tiers` model must match a profile, by the same match
    /// rule a route resolves its profile with, whose signed spend authority
    /// bounds a finite spend.
    fn validate_setup_tiers(&self, context: &str) -> Result<()> {
        for (tier, model) in &self.setup_tiers {
            if tier.is_empty()
                || tier.len() > 64
                || !tier
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                bail!(
                    "provider config{context}: setup_tiers tier `{tier}` must be 1-64 ASCII letters, digits, `-` or `_`"
                );
            }
            if model.trim().is_empty() || model.len() > 256 || model.chars().any(char::is_control) {
                bail!(
                    "provider config{context}: setup_tiers.{tier} model must be 1-256 bytes without control characters"
                );
            }
            let bounded = self.matched_profile(model).is_some_and(|profile| {
                profile
                    .spend_authority
                    .as_ref()
                    .is_some_and(spend_authority_bounds_finite_spend)
            });
            if !bounded {
                bail!(
                    "provider config{context}: setup_tiers.{tier} names model `{model}`, which matches no profile with a signed spend_authority that bounds a finite spend"
                );
            }
        }
        Ok(())
    }

    pub fn matched_profile(&self, model_name: &str) -> Option<&ProviderProfile> {
        self.profiles.iter().find(|profile| {
            profile
                .r#match
                .iter()
                .any(|pattern| glob_match(pattern, model_name))
        })
    }

    /// This config's effort-schema inputs (its own and its profiles') in the
    /// shape the shared resolution reads, so the launch and the options read
    /// resolve the effective effort schema with one function.
    pub fn effort_inputs(&self) -> std::result::Result<ProviderEffortInputs, serde_json::Error> {
        serde_json::from_value(serde_json::to_value(self)?)
    }

    pub fn resolve_for_model(&self, model_name: &str) -> ProviderConfig {
        self.matched_profile(model_name)
            .map(|profile| self.merge_profile(profile))
            .unwrap_or_else(|| self.clone())
    }

    pub fn validate(&self, context: &str) -> Result<()> {
        self.transport.validate(context)?;
        if let Some(pricing) = &self.pricing {
            pricing
                .validate_unit(self)
                .map_err(|error| provider_config_error(error, context))?;
        }
        if let Some(image_input) = &self.image_input {
            image_input.validate(context)?;
        }
        if let Some(cache_marks) = &self.cache_marks {
            cache_marks.validate(context)?;
        }
        if let Some(rows) = &self.request_rejections {
            validate_request_rejections(rows, context)?;
        }
        if let Some(policy) = &self.malformed_replies {
            policy.validate(context)?;
        }
        if let Some(policy) = &self.empty_replies {
            policy.validate(context)?;
        }
        for profile in &self.profiles {
            // A profile can change the route (schemas, spend authority) under
            // an entry-level declaration, or add its own; the cross-field
            // rules hold for every resolved profile, not only the one a launch
            // happens to pick.
            let resolved = self.merge_profile(profile);
            let profile_context = format!("{context} profile {}", profile.name);
            resolved.validate_cache_marks_route(&profile_context)?;
            resolved.validate_cache_included_in_input_tariff(&profile_context)?;
            if let Some(spend_authority) = resolved.spend_authority.as_ref() {
                spend_authority
                    .validate_documents(&resolved)
                    .map_err(|error| provider_config_error(error, &profile_context))?;
            }
            if let Some(tool_choice) = resolved
                .schemas
                .as_ref()
                .and_then(|schemas| schemas.tool_choice.as_ref())
            {
                tool_choice.validate(&profile_context)?;
            }
            if let Some(image_input) = &profile.image_input {
                image_input.validate(&format!("{context} profile {}", profile.name))?;
            }
            if let Some(cache_marks) = &profile.cache_marks {
                cache_marks.validate(&format!("{context} profile {}", profile.name))?;
            }
            if let Some(rows) = &profile.request_rejections {
                validate_request_rejections(rows, &format!("{context} profile {}", profile.name))?;
            }
            if let Some(policy) = &profile.malformed_replies {
                policy.validate(&format!("{context} profile {}", profile.name))?;
            }
            if let Some(policy) = &profile.empty_replies {
                policy.validate(&format!("{context} profile {}", profile.name))?;
            }
        }
        if self.body_template.is_none() {
            bail!("provider config{context} has no body_template");
        }
        validate_body_template_placeholders(
            self.body_template
                .as_ref()
                .expect("body_template presence checked"),
            context,
        )?;
        if self.auth.env_var.is_some() != self.auth.header_name.is_some() {
            bail!(
                "provider config{context}: auth.env_var and auth.header_name must both be set or both be absent"
            );
        }
        if matches!(
            &self.transport,
            ProviderTransportConfig::AdmittedLocalWorker { .. }
        ) && (self.auth.env_var.is_some() || !self.headers.is_empty())
        {
            bail!(
                "provider config{context}: admitted worker transport cannot carry HTTP auth or headers"
            );
        }
        if self
            .auth
            .env_var
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
            || self
                .auth
                .header_name
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
        {
            bail!("provider config{context}: auth fields cannot be empty");
        }

        if let Some(messages) = self.schemas.as_ref().and_then(|s| s.messages.as_ref()) {
            if matches!(
                messages.text_placement,
                Some(TextPlacement::PartsArray | TextPlacement::BlocksArray)
            ) && messages.text_block_template.is_none()
            {
                bail!(
                    "provider config{context}: wrapped text placement requires messages.text_block_template"
                );
            }
            if messages.assistant_tool_calls_placement
                == Some(AssistantToolCallsPlacement::InlineBlocks)
                && messages.tool_call_block_template.is_none()
            {
                bail!(
                    "provider config{context}: inline tool calls require messages.tool_call_block_template"
                );
            }
            if let Some(system) = &messages.system_message {
                if system.mode == SystemMessageMode::BodyInject && system.template.is_none() {
                    bail!(
                        "provider config{context}: body_inject system messages require a template"
                    );
                }
                if system.mode == SystemMessageMode::BodyField && system.field.is_none() {
                    bail!("provider config{context}: body_field system messages require a field");
                }
            }
        }

        if let Some(metadata) = self
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.streaming.as_ref())
            .and_then(|streaming| streaming.metadata.as_ref())
        {
            let require_path = |label: &str, value: &str| -> Result<()> {
                if value.trim().is_empty() {
                    bail!("provider config{context}: streaming metadata {label} cannot be empty");
                }
                Ok(())
            };
            if let Some(usage) = metadata.usage.as_ref() {
                require_path("usage.path", &usage.path)?;
                if usage.input_tokens_path.is_none() || usage.output_tokens_path.is_none() {
                    bail!(
                        "provider config{context}: streaming metadata usage requires input_tokens_path and output_tokens_path"
                    );
                }
                if usage.reported_cost_path.is_some() != usage.reported_cost_unit.is_some() {
                    bail!(
                        "provider config{context}: streaming metadata usage reported_cost_path and reported_cost_unit must be declared together"
                    );
                }
                if usage.single_snapshot && usage.aggregation == UsageAggregation::CumulativeFields
                {
                    bail!(
                        "provider config{context}: streaming metadata usage.single_snapshot requires latest_snapshot aggregation"
                    );
                }
                if usage.cache_partition_of_input && usage.cache_included_in_input {
                    bail!(
                        "provider config{context}: streaming metadata usage.cache_partition_of_input and usage.cache_included_in_input cannot both be set: one says input is read plus miss, the other that read plus write sit inside input"
                    );
                }
                if usage.cache_partition_of_input
                    && (usage.cache_read_tokens_path.is_none()
                        || usage.cache_miss_tokens_path.is_none())
                {
                    bail!(
                        "provider config{context}: streaming metadata usage.cache_partition_of_input requires cache_read_tokens_path and cache_miss_tokens_path"
                    );
                }
                for (label, path) in [
                    (
                        "usage.input_tokens_path",
                        usage.input_tokens_path.as_deref(),
                    ),
                    (
                        "usage.output_tokens_path",
                        usage.output_tokens_path.as_deref(),
                    ),
                    (
                        "usage.reasoning_tokens_path",
                        usage.reasoning_tokens_path.as_deref(),
                    ),
                    (
                        "usage.cache_read_tokens_path",
                        usage.cache_read_tokens_path.as_deref(),
                    ),
                    (
                        "usage.cache_miss_tokens_path",
                        usage.cache_miss_tokens_path.as_deref(),
                    ),
                    (
                        "usage.cache_write_tokens_path",
                        usage.cache_write_tokens_path.as_deref(),
                    ),
                    (
                        "usage.reported_cost_path",
                        usage.reported_cost_path.as_deref(),
                    ),
                    (
                        "usage.cost_details_path",
                        usage.cost_details_path.as_deref(),
                    ),
                    ("usage.is_byok_path", usage.is_byok_path.as_deref()),
                ] {
                    if let Some(path) = path {
                        require_path(label, path)?;
                    }
                }
            }
            for (label, path) in [
                ("finish_reason_path", metadata.finish_reason_path.as_deref()),
                ("response_id_path", metadata.response_id_path.as_deref()),
                (
                    "generation_id_header",
                    metadata.generation_id_header.as_deref(),
                ),
            ] {
                if let Some(path) = path {
                    require_path(label, path)?;
                }
            }
            if let Some(error) = metadata.error.as_ref() {
                require_path("error.path", &error.path)?;
                require_path("error.message_path", &error.message_path)?;
                if let Some(path) = error.code_path.as_deref() {
                    require_path("error.code_path", path)?;
                }
                if let Some(path) = error.metadata_path.as_deref() {
                    require_path("error.metadata_path", path)?;
                }
                let mut seen = std::collections::HashSet::new();
                for reason in &error.finish_reasons {
                    require_path("error.finish_reasons", reason)?;
                    if !seen.insert(reason.to_ascii_lowercase()) {
                        bail!(
                            "provider config{context}: streaming metadata error.finish_reasons must be unique"
                        );
                    }
                }
            }
        }

        let streaming = self
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.streaming.as_ref())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "provider config{context}: schemas.streaming is required and must declare a mode"
                )
            })?;
        if streaming.mode.is_none() {
            bail!("provider config{context}: schemas.streaming.mode is required");
        }
        {
            match streaming.mode {
                Some(StreamingMode::EventTyped)
                    if self.family != ProtocolFamily::AnthropicMessages =>
                {
                    bail!(
                        "provider config{context}: streaming mode event_typed requires family anthropic_messages"
                    );
                }
                Some(StreamingMode::DeltaMerge)
                    if self.family != ProtocolFamily::ChatCompletions =>
                {
                    bail!(
                        "provider config{context}: streaming mode delta_merge requires family chat_completions"
                    );
                }
                Some(StreamingMode::CompleteChunks) => {
                    if self.family != ProtocolFamily::GoogleGenerateContent {
                        bail!(
                            "provider config{context}: streaming mode complete_chunks requires family google_generate_content"
                        );
                    }
                    if streaming.paths.is_none() {
                        bail!(
                            "provider config{context}: streaming mode complete_chunks requires streaming.paths"
                        );
                    }
                }
                _ => {}
            }
        }

        if self
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.output_limit.as_ref())
            .is_none()
        {
            bail!("provider config{context}: schemas.output_limit is required");
        }

        if self
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.accounting.as_ref())
            .is_some_and(|accounting| accounting.require_usage)
        {
            let streaming = self
                .schemas
                .as_ref()
                .and_then(|schemas| schemas.streaming.as_ref())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                    "provider config{context}: accounting.require_usage requires schemas.streaming"
                )
                })?;
            let metadata_usage = streaming
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.usage.as_ref())
                .is_some();
            let protocol_usage = match streaming.mode {
                Some(StreamingMode::EventTyped | StreamingMode::DeltaMerge) => true,
                Some(StreamingMode::CompleteChunks) => streaming
                    .paths
                    .as_ref()
                    .and_then(|paths| paths.usage_path.as_ref())
                    .is_some(),
                None => false,
            };
            if !metadata_usage && !protocol_usage {
                bail!(
                    "provider config{context}: accounting.require_usage needs a declared metadata usage schema or a streaming mode with a usage source"
                );
            }
        }

        if let Some(tool_choice) = self
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.tool_choice.as_ref())
        {
            tool_choice.validate(context)?;
        }

        if let Some(output_limit) = self
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.output_limit.as_ref())
            && output_limit
                .path
                .split('.')
                .any(|segment| segment.is_empty())
        {
            bail!(
                "provider config{context}: output_limit.path must contain non-empty dot-separated segments"
            );
        }

        if let Some(reasoning) = self
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.reasoning.as_ref())
        {
            validate_reasoning_schema(reasoning, context)?;
            let delta_merge = self
                .schemas
                .as_ref()
                .and_then(|schemas| schemas.streaming.as_ref())
                .and_then(|streaming| streaming.mode)
                == Some(StreamingMode::DeltaMerge);
            if (!reasoning.capture.is_empty() || reasoning.replay.is_some()) && !delta_merge {
                bail!(
                    "provider config{context}: reasoning capture and replay require streaming mode delta_merge"
                );
            }
        }

        if let Some(stability) = self
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.frame_stability.as_ref())
        {
            let listed = &stability.refuse_change_of;
            if listed.is_empty() {
                bail!(
                    "provider config{context}: schemas.frame_stability must list at least one component in refuse_change_of"
                );
            }
            let distinct: std::collections::BTreeSet<&str> =
                listed.iter().map(|component| component.as_str()).collect();
            if distinct.len() != listed.len() {
                bail!(
                    "provider config{context}: schemas.frame_stability.refuse_change_of lists a component twice"
                );
            }
        }

        if let Some(pricing) = self.pricing.as_ref()
            && pricing.explicitly_free
            && (pricing
                .input_per_million
                .is_some_and(|rate| !rate.is_zero())
                || pricing
                    .output_per_million
                    .is_some_and(|rate| !rate.is_zero())
                || pricing
                    .cache_read_per_million
                    .is_some_and(|rate| !rate.is_zero())
                || pricing
                    .cache_miss_per_million
                    .is_some_and(|rate| !rate.is_zero())
                || !pricing.models.is_empty())
        {
            bail!(
                "provider config{context}: pricing.explicitly_free cannot be combined with non-zero/default or per-model prices"
            );
        }
        if let Some(pricing) = self.pricing.as_ref() {
            if pricing.cache_read_per_million.is_some() != pricing.cache_miss_per_million.is_some()
            {
                bail!(
                    "provider config{context}: default cache_read_per_million and cache_miss_per_million must be declared together"
                );
            }
            for (model, rates) in &pricing.models {
                if rates.cache_read_per_million.is_some() != rates.cache_miss_per_million.is_some()
                {
                    bail!(
                        "provider config{context}: pricing model {model} must declare cache_read_per_million and cache_miss_per_million together"
                    );
                }
            }
        }

        if let Some(spend_authority) = self.spend_authority.as_ref() {
            spend_authority
                .validate(self)
                .map_err(|error| provider_config_error(error, context))?;
        }

        self.validate_cache_marks_route(context)?;
        self.validate_cache_included_in_input_tariff(context)?;
        self.validate_setup_tiers(context)?;

        match self.family {
            ProtocolFamily::AnthropicMessages => {
                if let Some(messages) = self.schemas.as_ref().and_then(|s| s.messages.as_ref())
                    && messages.assistant_tool_calls_placement
                        != Some(AssistantToolCallsPlacement::InlineBlocks)
                {
                    bail!(
                        "provider config{context}: anthropic_messages requires inline_blocks tool calls"
                    );
                }
            }
            ProtocolFamily::GoogleGenerateContent => {
                if let Some(messages) = self.schemas.as_ref().and_then(|s| s.messages.as_ref())
                    && messages.content_key.as_deref() != Some("parts")
                {
                    bail!(
                        "provider config{context}: google_generate_content requires messages.content_key=parts"
                    );
                }
            }
            ProtocolFamily::ChatCompletions => {}
        }

        Ok(())
    }

    /// Marks are written into the Chat Completions message list, so the route
    /// must send that list unrenamed and unextracted, and a tariff on it must
    /// bill the cache dimensions a marked request produces.
    fn validate_cache_marks_route(&self, context: &str) -> Result<()> {
        if self.cache_marks.is_none() {
            return Ok(());
        }
        if self.family != ProtocolFamily::ChatCompletions {
            bail!("provider config{context}: cache_marks requires family chat_completions");
        }
        if let Some(messages) = self.schemas.as_ref().and_then(|s| s.messages.as_ref()) {
            if let Some(role_map) = &messages.role_map {
                for role in ["system", "assistant"] {
                    if role_map.get(role).is_some_and(|mapped| mapped != role) {
                        bail!(
                            "provider config{context}: cache_marks requires messages.role_map to leave the {role} role unrenamed"
                        );
                    }
                }
            }
            if messages
                .system_message
                .as_ref()
                .is_some_and(|system| system.mode != SystemMessageMode::MessageRole)
            {
                bail!(
                    "provider config{context}: cache_marks requires system messages to stay inline (system_message.mode message_role)"
                );
            }
            if messages
                .content_key
                .as_deref()
                .is_some_and(|key| key != "content")
            {
                bail!(
                    "provider config{context}: cache_marks requires messages.content_key content"
                );
            }
            if messages
                .tool_result
                .as_ref()
                .is_some_and(|tool| tool.role != "tool")
            {
                bail!(
                    "provider config{context}: cache_marks requires messages.tool_result.role tool"
                );
            }
            if messages
                .tool_result
                .as_ref()
                .is_some_and(|tool| tool.wrap_mode != ToolResultWrapMode::Direct)
            {
                bail!(
                    "provider config{context}: cache_marks requires messages.tool_result.wrap_mode direct"
                );
            }
        }
        if let Some(tariff) = self
            .spend_authority
            .as_ref()
            .and_then(|authority| authority.tariff.as_ref())
            && !tariff.covered_dimensions.covers(&[
                BillableDimension::CacheReadTokens,
                BillableDimension::CacheWriteTokens,
            ])
        {
            bail!(
                "provider config{context}: a marked request is not billed by input and output alone; the tariff must cover cache_read_tokens and cache_write_tokens"
            );
        }
        Ok(())
    }

    /// When the signed usage schema says `input_tokens` already contains the
    /// cache counts, a tariff that bills the input together with a cache
    /// dimension would bill the cached part twice.
    fn validate_cache_included_in_input_tariff(&self, context: &str) -> Result<()> {
        let included = self
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.streaming.as_ref())
            .and_then(|streaming| streaming.metadata.as_ref())
            .and_then(|metadata| metadata.usage.as_ref())
            .is_some_and(|usage| usage.cache_included_in_input);
        if !included {
            return Ok(());
        }
        if let Some(tariff) = self
            .spend_authority
            .as_ref()
            .and_then(|authority| authority.tariff.as_ref())
        {
            let covered = &tariff.covered_dimensions;
            if covered.contains(BillableDimension::InputTokens)
                && (covered.contains(BillableDimension::CacheReadTokens)
                    || covered.contains(BillableDimension::CacheWriteTokens))
            {
                bail!(
                    "provider config{context}: usage.cache_included_in_input is set, so a tariff covering input_tokens together with cache_read_tokens or cache_write_tokens would bill the cached tokens twice"
                );
            }
        }
        Ok(())
    }

    fn merge_profile(&self, profile: &ProviderProfile) -> ProviderConfig {
        let mut resolved = self.clone();
        if let Some(family) = profile.family {
            resolved.family = family;
        }
        if let Some(transport) = &profile.transport {
            resolved.transport = transport.clone();
        }
        if let Some(auth) = &profile.auth {
            resolved.auth = auth.clone();
        }
        if let Some(headers) = &profile.headers {
            resolved.headers.extend(headers.clone());
        }
        if let Some(schemas) = &profile.schemas {
            resolved.schemas = Some(schemas.clone());
        }
        if let Some(spend_authority) = &profile.spend_authority {
            resolved.spend_authority = Some(spend_authority.clone());
        }
        if let Some(extra) = &profile.extra {
            resolved.extra.extend(extra.clone());
        }
        if let Some(body_template) = &profile.body_template {
            resolved.body_template = Some(body_template.clone());
        }
        if let Some(body_extra) = &profile.body_extra {
            match &mut resolved.body_extra {
                Some(existing) => deep_merge(existing, body_extra),
                None => resolved.body_extra = Some(body_extra.clone()),
            }
        }
        if let Some(image_input) = &profile.image_input {
            resolved.image_input = Some(image_input.clone());
        }
        if let Some(cache_marks) = &profile.cache_marks {
            resolved.cache_marks = Some(cache_marks.clone());
        }
        if let Some(rows) = &profile.request_rejections {
            resolved.request_rejections = Some(rows.clone());
        }
        if let Some(policy) = &profile.malformed_replies {
            resolved.malformed_replies = Some(policy.clone());
        }
        if let Some(policy) = &profile.empty_replies {
            resolved.empty_replies = Some(policy.clone());
        }
        resolved.profiles.clear();
        // Setup tiers describe the whole provider record, not one resolved
        // route; without its profiles they could not be checked.
        resolved.setup_tiers.clear();
        resolved
    }
}

fn validate_setup_endpoint(
    provider_id: &str,
    base_url: &str,
    validation: &ProviderSetupValidation,
    sends_credential: bool,
) -> Result<()> {
    let validation_source = validation.url.replace("{model}", "setup-probe");
    let validation_url = Url::parse(&validation_source).map_err(|error| {
        anyhow::anyhow!("provider '{provider_id}' setup validation URL is invalid: {error}")
    })?;
    let base_source = base_url.replace("{model}", "setup-probe");
    let base = Url::parse(&base_source).map_err(|error| {
        anyhow::anyhow!("provider '{provider_id}' base_url is invalid: {error}")
    })?;
    if validation_url.username() != ""
        || validation_url.password().is_some()
        || base.username() != ""
        || base.password().is_some()
    {
        bail!("provider '{provider_id}' setup URLs cannot contain user information");
    }
    let same_origin = validation_url.scheme() == base.scheme()
        && validation_url.host_str() == base.host_str()
        && validation_url.port_or_known_default() == base.port_or_known_default();
    if !same_origin {
        bail!("provider '{provider_id}' validation URL must use the provider base_url origin");
    }
    if sends_credential && validation_url.scheme() != "https" {
        bail!("provider '{provider_id}' validation must use HTTPS when sending a credential");
    }
    if validation_url.scheme() == "http" {
        let loopback = matches!(
            validation_url.host_str(),
            Some("localhost" | "127.0.0.1" | "::1")
        );
        if !loopback {
            bail!("provider '{provider_id}' permits HTTP validation only for a loopback host");
        }
    }
    Ok(())
}

fn deep_merge(base: &mut Value, overlay: &Value) {
    match (base, overlay) {
        (Value::Object(base), Value::Object(overlay)) => {
            for (key, value) in overlay {
                match base.get_mut(key) {
                    Some(existing) => deep_merge(existing, value),
                    None => {
                        base.insert(key.clone(), value.clone());
                    }
                }
            }
        }
        (base, overlay) => *base = overlay.clone(),
    }
}

fn validate_body_template_placeholders(template: &Value, context: &str) -> Result<()> {
    match template {
        Value::String(value) => {
            let trimmed = value.trim();
            if let Some(placeholder) = trimmed
                .strip_prefix('{')
                .and_then(|rest| rest.strip_suffix('}'))
                && !matches!(placeholder, "model" | "messages" | "tools" | "stream")
            {
                bail!(
                    "provider config{context}: body_template placeholder `{{{placeholder}}}` is not supported"
                );
            }
        }
        Value::Array(values) => {
            for value in values {
                validate_body_template_placeholders(value, context)?;
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                validate_body_template_placeholders(value, context)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn glob_match(pattern: &str, candidate: &str) -> bool {
    ryeos_runtime::model_target::model_glob_match(pattern, candidate)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SnapshotItemSpace {
    Bundle,
    Project,
    Node,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SnapshotTrustClass {
    TrustedBundle,
    TrustedProject,
    TrustedNode,
    UntrustedProject,
    Unsigned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfigSource {
    pub space: SnapshotItemSpace,
    pub root_label: String,
    pub canonical_id: String,
    pub content_digest: String,
    pub trust_class: SnapshotTrustClass,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedProviderSnapshot {
    pub provider_id: String,
    pub model_name: String,
    pub context_window: u64,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub sampling: Option<SamplingConfig>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub reasoning: Option<ReasoningConfig>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub matched_profile: Option<String>,
    pub config_value_digest: String,
    pub config_sources: Vec<ProviderConfigSource>,
    pub config_hash: String,
    pub provider: ProviderConfig,
}

fn deserialize_required_option<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

impl ResolvedProviderSnapshot {
    pub fn compute_hash(provider: &ProviderConfig) -> Result<String> {
        let value = serde_json::to_value(provider)?;
        Ok(lillux::sha256_hex(
            lillux::canonical_json(&value)?.as_bytes(),
        ))
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedConfigItem {
    pub value: Value,
    pub value_digest: String,
    pub contributors: Vec<ProviderConfigSource>,
}

#[derive(Debug, Clone)]
pub struct DirectiveLaunchPreparationInput<'a> {
    pub primary_ref: &'a str,
    pub primary_composed: &'a Value,
    pub model_ref: &'a str,
    pub model_composed: &'a Value,
    pub model_routing: Option<&'a VerifiedConfigItem>,
    pub provider_catalog: &'a BTreeMap<String, VerifiedConfigItem>,
    /// The effective `ryeos-runtime/execution` value the launch seals, when
    /// present. The derived worst-case spend bound freezes its provider-native
    /// output ceiling; absence uses the shared runtime default.
    pub execution: Option<&'a Value>,
}

#[derive(Debug, Clone)]
pub struct PreparedSecretRequirement {
    pub name: String,
    pub config_input: &'static str,
    pub canonical_id: String,
    pub value_digest: String,
}

#[derive(Debug, Clone)]
pub struct DirectiveLaunchPreparation {
    pub snapshot: ResolvedProviderSnapshot,
    pub required_secret: Option<PreparedSecretRequirement>,
    pub runtime_facts: BTreeMap<String, Value>,
    /// Sealed financial authority for the resolved route.
    pub accounting_authority: ProviderAccountingAuthority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectivePreparationErrorClass {
    Caller,
    Configuration,
    Internal,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DirectiveDiagnosticScalar {
    Bool(bool),
    Integer(i64),
    String(String),
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct DirectivePreparationError {
    pub code: &'static str,
    pub message: String,
    pub classification: DirectivePreparationErrorClass,
    pub binding: Option<&'static str>,
    pub details: BTreeMap<String, DirectiveDiagnosticScalar>,
}

impl From<ryeos_runtime::model_target::ModelTargetRefusal> for DirectivePreparationError {
    fn from(refusal: ryeos_runtime::model_target::ModelTargetRefusal) -> Self {
        Self::configuration(refusal.code, refusal.message)
    }
}

impl DirectivePreparationError {
    fn configuration(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            classification: DirectivePreparationErrorClass::Configuration,
            binding: Some(MODEL_BINDING),
            details: BTreeMap::new(),
        }
    }

    fn internal(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            classification: DirectivePreparationErrorClass::Internal,
            binding: None,
            details: BTreeMap::new(),
        }
    }
}

#[derive(Debug)]
struct ResolvedTarget {
    tier: Option<String>,
    provider_id: String,
    model_name: String,
    context_window: u64,
    sampling: Option<SamplingConfig>,
    reasoning: Option<ReasoningConfig>,
}

pub fn prepare_directive_launch(
    input: DirectiveLaunchPreparationInput<'_>,
) -> std::result::Result<DirectiveLaunchPreparation, DirectivePreparationError> {
    if input.primary_ref != input.model_ref
        && input
            .primary_composed
            .as_object()
            .is_some_and(|value| value.contains_key(MODEL_BINDING))
    {
        return Err(DirectivePreparationError::configuration(
            "primary_model_conflict",
            "a distinct primary behavior directive must not compose its own model block",
        ));
    }

    let model_value = input
        .model_composed
        .as_object()
        .and_then(|value| value.get(MODEL_BINDING))
        .ok_or_else(|| {
            DirectivePreparationError::configuration(
                "model_target_missing",
                "the bound model directive must contain a non-null model mapping",
            )
        })?;
    if model_value.is_null() || !model_value.is_object() {
        return Err(DirectivePreparationError::configuration(
            "model_target_invalid",
            "the bound model directive model value must be a non-null mapping",
        ));
    }

    let model: ModelSpec = serde_json::from_value(model_value.clone()).map_err(|error| {
        DirectivePreparationError::configuration(
            "model_target_invalid",
            format!("invalid bound model directive: {error}"),
        )
    })?;
    let target = resolve_target(&model, input.model_routing)?;
    validate_provider_id(&target.provider_id)?;

    let config_id = format!("{PROVIDER_CONFIG_PREFIX}/{}", target.provider_id);
    let provider_entry = input.provider_catalog.get(&config_id).ok_or_else(|| {
        DirectivePreparationError::configuration(
            "provider_config_missing",
            format!("provider config {config_id} is not present in the verified catalog"),
        )
    })?;
    validate_digest("provider config value", &provider_entry.value_digest)?;
    if provider_entry.contributors.is_empty() {
        return Err(DirectivePreparationError::internal(
            "provider_provenance_missing",
            format!("provider config {config_id} has no contributor provenance"),
        ));
    }
    for source in &provider_entry.contributors {
        if source.canonical_id != config_id {
            return Err(DirectivePreparationError::internal(
                "provider_provenance_mismatch",
                format!(
                    "provider config {config_id} has contributor for {}",
                    source.canonical_id
                ),
            ));
        }
        validate_digest("provider config content", &source.content_digest)?;
    }

    let provider: ProviderConfig =
        serde_json::from_value(provider_entry.value.clone()).map_err(|error| {
            DirectivePreparationError::configuration(
                "provider_config_invalid",
                format!("invalid provider config {config_id}: {error}"),
            )
        })?;
    let matched_profile = provider
        .matched_profile(&target.model_name)
        .map(|profile| profile.name.clone());
    if let Some(profile) = &matched_profile
        && (profile.trim().is_empty()
            || profile.len() > 128
            || profile.chars().any(char::is_control))
    {
        return Err(DirectivePreparationError::configuration(
            "provider_config_invalid",
            "the matched provider profile name must be 1-128 bytes without control characters",
        ));
    }
    let resolved_provider = provider.resolve_for_model(&target.model_name);
    resolved_provider
        .validate(&format!(
            " for model {} (provider {})",
            target.model_name, target.provider_id
        ))
        .map_err(|error| {
            DirectivePreparationError::configuration(
                "provider_config_invalid",
                format!("{error:#}"),
            )
        })?;
    validate_reasoning_selection(
        target.reasoning.as_ref(),
        resolved_provider
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.reasoning.as_ref()),
    )?;
    // The effort ceiling is judged over the effort schema the shared
    // resolution gives, the same one the options read resolves.
    let effort_facts = provider
        .effort_inputs()
        .map_err(|error| {
            DirectivePreparationError::internal(
                "provider_effort_inputs_failed",
                format!("could not read the provider effort schema: {error}"),
            )
        })?
        .effective_effort_schema(&target.model_name);
    ryeos_runtime::model_target::judge_binding_effort(
        &target.provider_id,
        target.reasoning.as_ref(),
        effort_facts.as_ref(),
    )
    .map_err(effort_ceiling_error)?;
    // What was judged is what runs: a declared provider default that stands in
    // for an effort the binding does not name is sealed as the effort, so the
    // wire writer sends it instead of the provider's own wire default.
    let sealed_effort = ryeos_runtime::model_target::effective_effort(
        target.reasoning.as_ref(),
        effort_facts.as_ref(),
    );
    let config_hash =
        ResolvedProviderSnapshot::compute_hash(&resolved_provider).map_err(|error| {
            DirectivePreparationError::internal(
                "provider_config_hash_failed",
                format!("could not hash resolved provider config: {error:#}"),
            )
        })?;

    let required_secret =
        resolved_provider
            .auth
            .env_var
            .as_ref()
            .map(|name| PreparedSecretRequirement {
                name: name.clone(),
                config_input: MODEL_PROVIDERS_INPUT,
                canonical_id: config_id.clone(),
                value_digest: provider_entry.value_digest.clone(),
            });

    let snapshot = ResolvedProviderSnapshot {
        provider_id: target.provider_id,
        model_name: target.model_name,
        context_window: target.context_window,
        sampling: target.sampling,
        // The ceiling was judged above; the sealed policy keeps the closed
        // `{mode, effort}` shape the runtime reads.
        reasoning: target.reasoning.map(|reasoning| ReasoningConfig {
            max_effort: None,
            effort: sealed_effort,
            ..reasoning
        }),
        matched_profile,
        config_value_digest: provider_entry.value_digest.clone(),
        config_sources: provider_entry.contributors.clone(),
        config_hash,
        provider: resolved_provider,
    };
    let accounting_inputs = AccountingAuthorityInputs {
        context_window: snapshot.context_window,
        max_provider_output_tokens_per_turn: resolve_output_ceiling(input.execution)?,
    };
    let accounting_authority = resolve_accounting_authority(&snapshot, &accounting_inputs)?;
    let runtime_facts = runtime_facts(&snapshot, &accounting_authority)?;

    Ok(DirectiveLaunchPreparation {
        snapshot,
        required_secret,
        runtime_facts,
        accounting_authority,
    })
}

/// Extract the provider-native output ceiling from the effective execution
/// value, applying the shared default when the value or field is absent. A
/// present field with a non-integer shape is a configuration error, never a
/// silent default.
fn resolve_output_ceiling(
    execution: Option<&Value>,
) -> std::result::Result<u64, DirectivePreparationError> {
    let Some(value) = execution else {
        return Ok(DEFAULT_MAX_PROVIDER_OUTPUT_TOKENS_PER_TURN);
    };
    let Some(object) = value.as_object() else {
        return Err(DirectivePreparationError::configuration(
            "execution_config_invalid",
            "the execution config input must be a mapping",
        ));
    };
    match object.get("max_provider_output_tokens_per_turn") {
        None => Ok(DEFAULT_MAX_PROVIDER_OUTPUT_TOKENS_PER_TURN),
        Some(value) => value.as_u64().ok_or_else(|| {
            DirectivePreparationError::configuration(
                "execution_config_invalid",
                "execution.max_provider_output_tokens_per_turn must be an unsigned integer",
            )
        }),
    }
}

/// Extract the unknown-outcome retry policy from the effective execution
/// value. An absent value or block means such outcomes are never retried; a
/// present block that does not decode strictly or validate is a configuration
/// error.
pub fn resolve_unknown_outcome_policy(
    execution: Option<&Value>,
) -> std::result::Result<Option<UnknownOutcomeRetryPolicy>, DirectivePreparationError> {
    let Some(value) = execution else {
        return Ok(None);
    };
    let Some(object) = value.as_object() else {
        return Err(DirectivePreparationError::configuration(
            "execution_config_invalid",
            "the execution config input must be a mapping",
        ));
    };
    let Some(value) = object.get("unknown_outcome_retry") else {
        return Ok(None);
    };
    let policy: UnknownOutcomeRetryPolicy =
        serde_json::from_value(value.clone()).map_err(|error| {
            DirectivePreparationError::configuration(
                "execution_config_invalid",
                format!("execution.unknown_outcome_retry is invalid: {error}"),
            )
        })?;
    policy.validate().map_err(|error| {
        DirectivePreparationError::configuration("execution_config_invalid", format!("{error:#}"))
    })?;
    Ok(Some(policy))
}

/// Everything a launch resolves a `model` block to: the tier it names (if
/// any), the provider, model and context window, and the sampling and
/// reasoning the block carries.
#[derive(Debug, Clone)]
pub struct ModelTarget {
    pub tier: Option<String>,
    pub provider_id: String,
    pub model_name: String,
    pub context_window: u64,
    pub sampling: Option<SamplingConfig>,
    pub reasoning: Option<ReasoningConfig>,
}

/// Resolve a `model` block against a routing config value exactly as a launch
/// does (the same function launch preparation calls), for a reader that must
/// agree with it. `routing` is the parsed routing configuration, or `None`
/// when the node has none.
///
/// It shares the launch's checks, including `validate_nonempty` on the
/// provider, `validate_model_name` on the model name and
/// `validate_context_window` on the window, for routed tiers and explicit
/// targets alike, and then `validate_provider_id` on the resolved provider id,
/// in the launch's own order. These live in `ryeos_runtime::model_target`, shared with the
/// options read.
pub fn resolve_model_target(
    model: &ModelSpec,
    routing: Option<&Value>,
) -> std::result::Result<ModelTarget, DirectivePreparationError> {
    let item = routing.map(|value| VerifiedConfigItem {
        value: value.clone(),
        value_digest: "0".repeat(64),
        contributors: Vec::new(),
    });
    let target = resolve_target(model, item.as_ref())?;
    validate_provider_id(&target.provider_id)?;
    Ok(ModelTarget {
        tier: target.tier,
        provider_id: target.provider_id,
        model_name: target.model_name,
        context_window: target.context_window,
        sampling: target.sampling,
        reasoning: target.reasoning,
    })
}

fn resolve_target(
    model: &ModelSpec,
    routing: Option<&VerifiedConfigItem>,
) -> std::result::Result<ResolvedTarget, DirectivePreparationError> {
    let has_tier = model.tier.is_some();
    let explicit_count = [
        model.provider.is_some(),
        model.name.is_some(),
        model.context_window.is_some(),
    ]
    .into_iter()
    .filter(|present| *present)
    .count();

    if has_tier && explicit_count != 0 {
        return Err(DirectivePreparationError::configuration(
            "model_target_mixed",
            "model.tier is mutually exclusive with provider, name, and context_window",
        ));
    }
    if !has_tier && explicit_count == 0 {
        return Err(DirectivePreparationError::configuration(
            "model_target_missing",
            "model must declare either a tier or a complete provider/name/context_window target",
        ));
    }
    if !has_tier && explicit_count != 3 {
        return Err(DirectivePreparationError::configuration(
            "model_target_partial",
            "an explicit model target requires provider, name, and context_window together",
        ));
    }

    if let Some(tier) = &model.tier {
        if tier.trim().is_empty() {
            return Err(DirectivePreparationError::configuration(
                "model_tier_invalid",
                "model.tier cannot be empty",
            ));
        }
        let routing = routing.ok_or_else(|| {
            DirectivePreparationError::configuration(
                "model_routing_missing",
                format!("model tier {tier} requires the model_routing config input"),
            )
        })?;
        let routing: ModelRoutingConfig =
            serde_json::from_value(routing.value.clone()).map_err(|error| {
                DirectivePreparationError::configuration(
                    "model_routing_invalid",
                    format!("invalid model_routing config: {error}"),
                )
            })?;
        let selected = routing.tiers.get(tier).ok_or_else(|| {
            DirectivePreparationError::configuration(
                "model_tier_not_found",
                format!("model_routing does not declare tier {tier}"),
            )
        })?;
        validate_nonempty("tier provider", &selected.provider)?;
        validate_model_name("tier model", &selected.model)?;
        validate_context_window(selected.context_window)?;
        return Ok(ResolvedTarget {
            tier: Some(tier.clone()),
            provider_id: selected.provider.clone(),
            model_name: selected.model.clone(),
            context_window: selected.context_window,
            sampling: model.sampling.clone(),
            reasoning: model.reasoning.clone(),
        });
    }

    let provider_id = model.provider.clone().expect("explicit target checked");
    let model_name = model.name.clone().expect("explicit target checked");
    let context_window = model.context_window.expect("explicit target checked");
    validate_nonempty("model.provider", &provider_id)?;
    validate_model_name("model.name", &model_name)?;
    validate_context_window(context_window)?;
    Ok(ResolvedTarget {
        tier: None,
        provider_id,
        model_name,
        context_window,
        sampling: model.sampling.clone(),
        reasoning: model.reasoning.clone(),
    })
}

fn validate_reasoning_selection(
    reasoning: Option<&ReasoningConfig>,
    schema: Option<&ReasoningSchemaConfig>,
) -> std::result::Result<(), DirectivePreparationError> {
    let Some(reasoning) = reasoning else {
        return Ok(());
    };
    if reasoning.mode == ReasoningMode::Disabled && reasoning.effort.is_some() {
        return Err(DirectivePreparationError::configuration(
            "model_reasoning_invalid",
            "model.reasoning.effort cannot be combined with disabled reasoning",
        ));
    }
    if reasoning.mode != ReasoningMode::ProviderDefault
        && schema.and_then(|schema| schema.mode.as_ref()).is_none()
    {
        return Err(DirectivePreparationError::configuration(
            "model_reasoning_unsupported",
            "the selected provider route does not declare a reasoning mode mapping",
        ));
    }
    if let Some(effort) = reasoning.effort.as_deref() {
        validate_reasoning_effort_name(effort).map_err(|message| {
            DirectivePreparationError::configuration("model_reasoning_invalid", message)
        })?;
        let supported = schema
            .and_then(|schema| schema.effort.as_ref())
            .is_some_and(|config| config.values.contains_key(effort));
        if !supported {
            return Err(DirectivePreparationError::configuration(
                "model_reasoning_unsupported",
                format!("the selected provider route does not declare reasoning effort {effort:?}"),
            ));
        }
    }
    Ok(())
}

/// The launch's typed error for a refused effort ceiling: the shared code, and
/// the structured facts as details.
fn effort_ceiling_error(
    refusal: ryeos_runtime::model_target::EffortCeilingRefusal,
) -> DirectivePreparationError {
    let mut error = DirectivePreparationError::configuration(refusal.code, refusal.message);
    error.details.insert(
        "provider_id".to_string(),
        DirectiveDiagnosticScalar::String(refusal.provider_id),
    );
    if let Some(requested) = refusal.requested {
        error.details.insert(
            "requested".to_string(),
            DirectiveDiagnosticScalar::String(requested),
        );
    }
    error.details.insert(
        "ceiling".to_string(),
        DirectiveDiagnosticScalar::String(refusal.ceiling),
    );
    error.details.insert(
        "order".to_string(),
        DirectiveDiagnosticScalar::String(refusal.order.join(",")),
    );
    error
}

fn validate_reasoning_schema(config: &ReasoningSchemaConfig, context: &str) -> Result<()> {
    if config.mode.is_none()
        && config.effort.is_none()
        && config.capture.is_empty()
        && config.replay.is_none()
    {
        bail!(
            "provider config{context}: schemas.reasoning must declare a mode or effort mapping, capture rules or replay"
        );
    }
    validate_reasoning_capture_and_replay(config, context)?;
    if let Some(mode) = config.mode.as_ref() {
        validate_reasoning_path("reasoning.mode.path", &mode.path, context)?;
        validate_reasoning_wire_value(
            "reasoning.mode.values.enabled",
            &mode.values.enabled,
            context,
        )?;
        validate_reasoning_wire_value(
            "reasoning.mode.values.disabled",
            &mode.values.disabled,
            context,
        )?;
        if mode.values.enabled == mode.values.disabled {
            bail!(
                "provider config{context}: reasoning enabled and disabled wire values must differ"
            );
        }
    }
    if let Some(effort) = config.effort.as_ref() {
        validate_reasoning_path("reasoning.effort.path", &effort.path, context)?;
        if effort.values.is_empty() || effort.values.len() > 32 {
            bail!("provider config{context}: reasoning.effort.values must contain 1-32 entries");
        }
        for (name, value) in &effort.values {
            validate_reasoning_effort_name(name).map_err(|message| {
                anyhow::anyhow!("provider config{context}: reasoning effort key: {message}")
            })?;
            validate_reasoning_wire_value("reasoning.effort.values", value, context)?;
        }
        if let Some(default) = effort.default.as_deref()
            && !effort.values.contains_key(default)
        {
            bail!(
                "provider config{context}: reasoning.effort.default {default:?} is not one of the declared values"
            );
        }
        if let Some(order) = effort.order.as_ref() {
            let mut seen = std::collections::BTreeSet::new();
            for name in order {
                if !effort.values.contains_key(name) {
                    bail!(
                        "provider config{context}: reasoning.effort.order names {name:?}, which is not a declared value"
                    );
                }
                if !seen.insert(name.as_str()) {
                    bail!(
                        "provider config{context}: reasoning.effort.order names {name:?} more than once"
                    );
                }
            }
            if seen.len() != effort.values.len() {
                bail!(
                    "provider config{context}: reasoning.effort.order must name every declared value exactly once"
                );
            }
        }
    }
    if let (Some(mode), Some(effort)) = (config.mode.as_ref(), config.effort.as_ref())
        && object_paths_conflict(&mode.path, &effort.path)
    {
        bail!(
            "provider config{context}: reasoning mode and effort paths must not equal or contain one another"
        );
    }
    Ok(())
}

fn validate_reasoning_identifier(label: &str, value: &str, context: &str) -> Result<()> {
    let mut bytes = value.bytes();
    let valid = value.len() <= 64
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if !valid {
        bail!("provider config{context}: {label} must be a 1-64 byte identifier");
    }
    Ok(())
}

fn validate_reasoning_capture_and_replay(
    config: &ReasoningSchemaConfig,
    context: &str,
) -> Result<()> {
    if config.capture.len() > 16 {
        bail!("provider config{context}: reasoning.capture may declare at most 16 rules");
    }
    if config
        .capture
        .iter()
        .filter(|rule| matches!(rule, ReasoningCaptureRule::ToolCallField { .. }))
        .count()
        > 1
    {
        bail!(
            "provider config{context}: reasoning.capture may declare at most one tool_call_field rule, since a call holds one artefact"
        );
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut captures_artefact = false;
    for rule in &config.capture {
        let id = rule.id();
        if id.is_empty()
            || id.len() > 32
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            bail!(
                "provider config{context}: reasoning capture id {id:?} must be 1-32 lowercase ASCII letters, digits or '_'"
            );
        }
        if !ids.insert(id.to_string()) {
            bail!("provider config{context}: reasoning capture id {id:?} is declared twice");
        }
        match rule {
            ReasoningCaptureRule::TextDelta { fields, .. } => {
                if fields.is_empty() || fields.len() > 8 {
                    bail!(
                        "provider config{context}: reasoning capture {id:?} must name 1-8 text fields"
                    );
                }
                for field in fields {
                    validate_reasoning_identifier("reasoning capture field", field, context)?;
                }
            }
            ReasoningCaptureRule::Blocks {
                field,
                type_key,
                merge_keys,
                close_key,
                whole_types,
                group_key,
                text_key,
                ..
            } => {
                captures_artefact = true;
                validate_reasoning_identifier("reasoning capture field", field, context)?;
                for key in type_key
                    .iter()
                    .chain(merge_keys)
                    .chain(close_key)
                    .chain(group_key)
                    .chain(text_key)
                {
                    validate_reasoning_identifier("reasoning capture key", key, context)?;
                }
                if close_key.is_none() && whole_types.is_empty() {
                    bail!(
                        "provider config{context}: reasoning capture {id:?} needs a close_key or whole_types, or no block could ever complete"
                    );
                }
                if whole_types.len() > 8
                    || whole_types
                        .iter()
                        .any(|kind| kind.is_empty() || kind.len() > 64)
                {
                    bail!(
                        "provider config{context}: reasoning capture {id:?} whole_types must hold at most 8 non-empty names"
                    );
                }
            }
            ReasoningCaptureRule::ToolCallField { field, .. } => {
                captures_artefact = true;
                validate_reasoning_identifier("reasoning capture field", field, context)?;
            }
        }
    }
    let Some(replay) = config.replay.as_ref() else {
        if captures_artefact {
            bail!(
                "provider config{context}: reasoning capture that stores an artefact needs a replay block naming a compat_group"
            );
        }
        return Ok(());
    };
    if let Some(group) = replay.compat_group.as_deref()
        && (group.is_empty()
            || group.len() > 64
            || !group.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'_' | b'-' | b'.')
            }))
    {
        bail!(
            "provider config{context}: reasoning replay compat_group must be 1-64 lowercase ASCII letters, digits, '_', '-' or '.'"
        );
    }
    if (captures_artefact || replay_places_artefact(config)) && replay.compat_group.is_none() {
        bail!(
            "provider config{context}: reasoning replay needs a compat_group once any capture rule stores an artefact"
        );
    }
    if replay.placements.is_empty() || replay.placements.len() > 16 {
        bail!("provider config{context}: reasoning replay must declare 1-16 placements");
    }
    let mut targets = std::collections::BTreeSet::new();
    for placement in &replay.placements {
        let Some(rule) = config
            .capture
            .iter()
            .find(|rule| rule.id() == placement.from)
        else {
            bail!(
                "provider config{context}: reasoning replay placement names unknown capture {:?}",
                placement.from
            );
        };
        validate_reasoning_identifier(
            "reasoning replay target key",
            placement.into.key(),
            context,
        )?;
        let kind_matches = matches!(
            (rule, &placement.into),
            (
                ReasoningCaptureRule::TextDelta { .. } | ReasoningCaptureRule::Blocks { .. },
                ReplayTarget::MessageField(_)
            ) | (
                ReasoningCaptureRule::ToolCallField { .. },
                ReplayTarget::ToolCallField(_)
            )
        );
        if !kind_matches {
            bail!(
                "provider config{context}: reasoning replay of capture {:?} cannot go into that kind of target",
                placement.from
            );
        }
        if matches!(rule, ReasoningCaptureRule::TextDelta { .. })
            && !matches!(placement.on_missing, OnMissing::Omit)
        {
            bail!(
                "provider config{context}: reasoning text replay is never missing, so on_missing must stay omit"
            );
        }
        if !targets.insert(placement.into.clone()) {
            bail!("provider config{context}: two reasoning replay placements write the same key");
        }
    }
    for rule in &config.capture {
        if !matches!(rule, ReasoningCaptureRule::TextDelta { .. })
            && !replay
                .placements
                .iter()
                .any(|placement| placement.from == rule.id())
        {
            bail!(
                "provider config{context}: reasoning capture {:?} stores an artefact that no replay placement names",
                rule.id()
            );
        }
    }
    Ok(())
}

fn replay_places_artefact(config: &ReasoningSchemaConfig) -> bool {
    config.replay.as_ref().is_some_and(|replay| {
        replay.placements.iter().any(|placement| {
            config.capture.iter().any(|rule| {
                rule.id() == placement.from
                    && !matches!(rule, ReasoningCaptureRule::TextDelta { .. })
            })
        })
    })
}

fn validate_reasoning_path(label: &str, path: &str, context: &str) -> Result<()> {
    let segments = path.split('.').collect::<Vec<_>>();
    if path.is_empty()
        || path.len() > 256
        || segments.len() > 16
        || segments.iter().any(|segment| {
            segment.is_empty()
                || segment.len() > 64
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        bail!("provider config{context}: {label} must be a bounded dot-separated object path");
    }
    Ok(())
}

fn validate_reasoning_effort_name(value: &str) -> std::result::Result<(), String> {
    if value.is_empty()
        || value.len() > 64
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
    {
        return Err(
            "reasoning effort must be 1-64 lowercase ASCII letters, digits, '_' or '-'".to_string(),
        );
    }
    Ok(())
}

fn validate_reasoning_wire_value(label: &str, value: &Value, context: &str) -> Result<()> {
    if !matches!(value, Value::Bool(_) | Value::Number(_) | Value::String(_)) {
        bail!("provider config{context}: {label} must be a non-null JSON scalar");
    }
    if value
        .as_str()
        .is_some_and(|value| value.len() > 128 || value.chars().any(char::is_control))
    {
        bail!(
            "provider config{context}: {label} string must be at most 128 bytes without control characters"
        );
    }
    Ok(())
}

fn object_paths_conflict(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|suffix| suffix.starts_with('.'))
        || right
            .strip_prefix(left)
            .is_some_and(|suffix| suffix.starts_with('.'))
}

fn validate_digest(label: &str, value: &str) -> std::result::Result<(), DirectivePreparationError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(DirectivePreparationError::internal(
            "provider_provenance_invalid",
            format!("{label} digest is not lowercase SHA-256 hex"),
        ));
    }
    Ok(())
}

fn runtime_facts(
    snapshot: &ResolvedProviderSnapshot,
    accounting_authority: &ProviderAccountingAuthority,
) -> std::result::Result<BTreeMap<String, Value>, DirectivePreparationError> {
    let mut facts = BTreeMap::new();
    facts.insert(
        "authority_digest".to_string(),
        Value::String(accounting_authority.authority_digest.as_str().to_string()),
    );
    facts.insert(
        "spend_bound".to_string(),
        Value::String(
            match &accounting_authority.spend_bound {
                SpendBoundAuthority::Paid { .. } => "paid",
                SpendBoundAuthority::ExplicitlyFree { .. } => "explicitly_free",
                SpendBoundAuthority::AdvisoryOnly => "advisory_only",
            }
            .to_string(),
        ),
    );
    facts.insert(
        "provider_id".to_string(),
        Value::String(snapshot.provider_id.clone()),
    );
    facts.insert(
        "model_name".to_string(),
        Value::String(snapshot.model_name.clone()),
    );
    facts.insert(
        "context_window".to_string(),
        Value::Number(snapshot.context_window.into()),
    );
    facts.insert(
        "sampling".to_string(),
        serde_json::to_value(&snapshot.sampling).map_err(|error| {
            DirectivePreparationError::internal(
                "runtime_facts_failed",
                format!("could not serialize sampling facts: {error}"),
            )
        })?,
    );
    facts.insert(
        "reasoning".to_string(),
        serde_json::to_value(&snapshot.reasoning).map_err(|error| {
            DirectivePreparationError::internal(
                "runtime_facts_failed",
                format!("could not serialize reasoning facts: {error}"),
            )
        })?,
    );
    if let Some(url) = snapshot
        .provider
        .effective_request_url(&snapshot.model_name)
    {
        facts.insert("request_url".to_string(), Value::String(url));
    }
    if let Some(profile) = &snapshot.matched_profile {
        facts.insert(
            "matched_profile".to_string(),
            Value::String(profile.clone()),
        );
    }
    facts.insert(
        "config_hash".to_string(),
        Value::String(snapshot.config_hash.clone()),
    );
    facts.insert(
        "config_value_digest".to_string(),
        Value::String(snapshot.config_value_digest.clone()),
    );
    facts.insert(
        "config_sources".to_string(),
        Value::Array(
            snapshot
                .config_sources
                .iter()
                .map(|source| Value::String(source.root_label.clone()))
                .collect(),
        ),
    );
    Ok(facts)
}

#[cfg(test)]
mod reasoning_tests {
    use super::*;

    fn snapshot(reasoning: Option<ReasoningConfig>) -> ResolvedProviderSnapshot {
        let provider = ProviderConfig {
            category: None,
            family: ProtocolFamily::ChatCompletions,
            transport: ProviderTransportConfig::RemoteHttp {
                base_url: "https://example.invalid".to_string(),
            },
            auth: AuthConfig::default(),
            headers: HashMap::new(),
            schemas: None,
            pricing: Some(PricingConfig {
                unit: "usd".to_string(),
                explicitly_free: true,
                input_per_million: None,
                output_per_million: None,
                cache_read_per_million: None,
                cache_miss_per_million: None,
                models: HashMap::new(),
            }),
            spend_authority: None,
            extra: HashMap::new(),
            body_template: None,
            body_extra: None,
            image_input: None,
            cache_marks: None,
            request_rejections: None,
            malformed_replies: None,
            empty_replies: None,
            profiles: Vec::new(),
            setup_tiers: Default::default(),
        };
        ResolvedProviderSnapshot {
            provider_id: "fixture".to_string(),
            model_name: "fixture-model".to_string(),
            context_window: 16_384,
            sampling: None,
            reasoning,
            matched_profile: None,
            config_value_digest: "0".repeat(64),
            config_sources: vec![ProviderConfigSource {
                space: SnapshotItemSpace::Bundle,
                root_label: "bundle:fixture".to_string(),
                canonical_id: "ryeos-runtime/model-providers/fixture".to_string(),
                content_digest: "1".repeat(64),
                trust_class: SnapshotTrustClass::TrustedBundle,
            }],
            config_hash: ResolvedProviderSnapshot::compute_hash(&provider).expect("provider hash"),
            provider,
        }
    }

    fn launch_provider() -> ProviderConfig {
        serde_json::from_value(serde_json::json!({
            "family": "chat_completions",
            "transport": {"kind": "remote_http", "base_url": "https://example.invalid"},
            "schemas": {
                "streaming": {"mode": "delta_merge"},
                "output_limit": {
                    "path": "max_tokens",
                    "semantics": "provider_native_output_tokens"
                },
                "reasoning": {
                    "mode": {
                        "path": "thinking.type",
                        "values": {"enabled": "on", "disabled": "off"}
                    },
                    "effort": {
                        "path": "reasoning_effort",
                        "values": {"high": "high", "max": "max"}
                    }
                }
            },
            "pricing": {"unit": "usd", "explicitly_free": true},
            "body_template": {
                "model": "{model}",
                "messages": "{messages}",
                "stream": "{stream}"
            }
        }))
        .expect("launch provider fixture")
    }

    fn schema() -> ReasoningSchemaConfig {
        ReasoningSchemaConfig {
            mode: Some(ReasoningModeSchemaConfig {
                path: "thinking.type".to_string(),
                values: ReasoningModeValues {
                    enabled: Value::String("on".to_string()),
                    disabled: Value::String("off".to_string()),
                },
            }),
            effort: Some(ReasoningEffortSchemaConfig {
                path: "reasoning_effort".to_string(),
                values: BTreeMap::from([
                    ("high".to_string(), Value::String("high".to_string())),
                    ("max".to_string(), Value::String("max".to_string())),
                ]),
                default: None,
                order: None,
            }),
            capture: Vec::new(),
            replay: None,
        }
    }

    #[test]
    fn absent_reasoning_policy_preserves_provider_default_without_schema() {
        validate_reasoning_selection(None, None).expect("absent policy must remain compatible");
        validate_reasoning_selection(
            Some(&ReasoningConfig {
                mode: ReasoningMode::ProviderDefault,
                effort: None,
                max_effort: None,
            }),
            None,
        )
        .expect("explicit provider_default must not require a provider mapping");
    }

    #[test]
    fn explicit_reasoning_mode_requires_a_signed_provider_mapping() {
        let error = validate_reasoning_selection(
            Some(&ReasoningConfig {
                mode: ReasoningMode::Disabled,
                effort: None,
                max_effort: None,
            }),
            None,
        )
        .expect_err("unmapped reasoning mode must fail before provider execution");
        assert_eq!(error.code, "model_reasoning_unsupported");
        assert_eq!(
            error.classification,
            DirectivePreparationErrorClass::Configuration
        );
        assert_eq!(error.binding, Some(MODEL_BINDING));
    }

    #[test]
    fn disabled_reasoning_rejects_effort_even_when_both_are_mapped() {
        let error = validate_reasoning_selection(
            Some(&ReasoningConfig {
                mode: ReasoningMode::Disabled,
                effort: Some("high".to_string()),
                max_effort: None,
            }),
            Some(&schema()),
        )
        .expect_err("disabled reasoning plus effort is contradictory");
        assert_eq!(error.code, "model_reasoning_invalid");
    }

    #[test]
    fn unsupported_effort_fails_closed_at_launch_preparation() {
        let error = validate_reasoning_selection(
            Some(&ReasoningConfig {
                mode: ReasoningMode::Enabled,
                effort: Some("low".to_string()),
                max_effort: None,
            }),
            Some(&schema()),
        )
        .expect_err("unmapped effort must fail before provider execution");
        assert_eq!(error.code, "model_reasoning_unsupported");
        assert!(error.message.contains("low"));
    }

    #[test]
    fn provider_reasoning_schema_rejects_conflicting_paths() {
        let mut schema = schema();
        schema.effort.as_mut().expect("effort schema").path = "thinking".to_string();
        let error = validate_reasoning_schema(&schema, " test").expect_err("path conflict");
        assert!(error.to_string().contains("must not equal or contain"));
    }

    #[test]
    fn sealed_provider_snapshot_requires_an_explicit_reasoning_field() {
        let mut value = serde_json::to_value(snapshot(None)).expect("serialize snapshot");
        value
            .as_object_mut()
            .expect("snapshot object")
            .remove("reasoning");
        let error = serde_json::from_value::<ResolvedProviderSnapshot>(value)
            .expect_err("old snapshot shape must fail closed");
        assert!(error.to_string().contains("reasoning"));
    }

    #[test]
    fn reasoning_policy_is_recorded_as_a_sealed_launch_fact() {
        let expected = ReasoningConfig {
            mode: ReasoningMode::Disabled,
            effort: None,
            max_effort: None,
        };
        let snapshot = snapshot(Some(expected.clone()));
        let authority = resolve_accounting_authority(
            &snapshot,
            &AccountingAuthorityInputs {
                context_window: snapshot.context_window,
                max_provider_output_tokens_per_turn: 1024,
            },
        )
        .expect("accounting authority");
        let facts = runtime_facts(&snapshot, &authority).expect("runtime facts");
        assert_eq!(
            facts.get("reasoning"),
            Some(&serde_json::to_value(expected).expect("reasoning fact"))
        );
    }

    #[test]
    fn launch_preparation_resolves_and_seals_reasoning_policy() {
        let composed = serde_json::json!({
            "model": {
                "provider": "fixture",
                "name": "fixture-model",
                "context_window": 16384,
                "reasoning": {"mode": "disabled"}
            }
        });
        let config_id = "ryeos-runtime/model-providers/fixture".to_string();
        let provider_catalog = BTreeMap::from([(
            config_id.clone(),
            VerifiedConfigItem {
                value: serde_json::to_value(launch_provider()).expect("provider value"),
                value_digest: "0".repeat(64),
                contributors: vec![ProviderConfigSource {
                    space: SnapshotItemSpace::Bundle,
                    root_label: "bundle:fixture".to_string(),
                    canonical_id: config_id,
                    content_digest: "1".repeat(64),
                    trust_class: SnapshotTrustClass::TrustedBundle,
                }],
            },
        )]);

        let prepared = prepare_directive_launch(DirectiveLaunchPreparationInput {
            primary_ref: "directive:test/model",
            primary_composed: &composed,
            model_ref: "directive:test/model",
            model_composed: &composed,
            model_routing: None,
            provider_catalog: &provider_catalog,
            execution: None,
        })
        .expect("reasoning policy launch preparation");

        let expected = ReasoningConfig {
            mode: ReasoningMode::Disabled,
            effort: None,
            max_effort: None,
        };
        assert_eq!(prepared.snapshot.reasoning, Some(expected.clone()));
        assert_eq!(
            prepared.runtime_facts.get("reasoning"),
            Some(&serde_json::to_value(expected).expect("reasoning fact"))
        );
    }

    fn effort_provider(extra: Value) -> ProviderConfig {
        let mut value = serde_json::to_value(launch_provider()).expect("provider value");
        let effort = value
            .pointer_mut("/schemas/reasoning/effort")
            .and_then(Value::as_object_mut)
            .expect("effort schema object");
        for (key, item) in extra.as_object().expect("extra keys") {
            effort.insert(key.clone(), item.clone());
        }
        serde_json::from_value(value).expect("provider with effort keys")
    }

    fn prepare_with(
        provider: &ProviderConfig,
        reasoning: Value,
    ) -> std::result::Result<DirectiveLaunchPreparation, DirectivePreparationError> {
        let composed = serde_json::json!({
            "model": {
                "provider": "fixture",
                "name": "fixture-model",
                "context_window": 16384,
                "reasoning": reasoning
            }
        });
        let config_id = "ryeos-runtime/model-providers/fixture".to_string();
        let provider_catalog = BTreeMap::from([(
            config_id.clone(),
            VerifiedConfigItem {
                value: serde_json::to_value(provider).expect("provider value"),
                value_digest: "0".repeat(64),
                contributors: vec![ProviderConfigSource {
                    space: SnapshotItemSpace::Bundle,
                    root_label: "bundle:fixture".to_string(),
                    canonical_id: config_id,
                    content_digest: "1".repeat(64),
                    trust_class: SnapshotTrustClass::TrustedBundle,
                }],
            },
        )]);
        prepare_directive_launch(DirectiveLaunchPreparationInput {
            primary_ref: "directive:test/model",
            primary_composed: &composed,
            model_ref: "directive:test/model",
            model_composed: &composed,
            model_routing: None,
            provider_catalog: &provider_catalog,
            execution: None,
        })
    }

    #[test]
    fn an_order_that_is_not_a_permutation_of_the_values_is_refused_at_config_load() {
        for bad in [
            vec!["high"],
            vec!["high", "high"],
            vec!["high", "max", "low"],
            vec!["high", "max", "max"],
        ] {
            let mut schema = schema();
            schema.effort.as_mut().expect("effort schema").order =
                Some(bad.iter().map(|name| name.to_string()).collect());
            validate_reasoning_schema(&schema, " test")
                .expect_err("an order that is not a permutation must be refused");
        }
        let mut schema = schema();
        schema.effort.as_mut().expect("effort schema").order =
            Some(vec!["max".to_string(), "high".to_string()]);
        validate_reasoning_schema(&schema, " test").expect("a permutation is accepted");
    }

    #[test]
    fn an_effort_default_outside_the_values_is_refused_at_config_load() {
        let mut schema = schema();
        schema.effort.as_mut().expect("effort schema").default = Some("low".to_string());
        validate_reasoning_schema(&schema, " test").expect_err("default outside the values");
        schema.effort.as_mut().expect("effort schema").default = Some("high".to_string());
        validate_reasoning_schema(&schema, " test").expect("default inside the values");
    }

    #[test]
    fn a_provider_config_without_the_new_keys_hashes_as_before() {
        let provider = launch_provider();
        let value = serde_json::to_value(&provider).expect("provider value");
        let effort = value
            .pointer("/schemas/reasoning/effort")
            .and_then(Value::as_object)
            .expect("effort schema object");
        assert!(!effort.contains_key("default"));
        assert!(!effort.contains_key("order"));
        // With the keys declared they are part of the hashed config.
        let ordered = effort_provider(serde_json::json!({"order": ["high", "max"]}));
        assert_ne!(
            ResolvedProviderSnapshot::compute_hash(&provider).expect("hash"),
            ResolvedProviderSnapshot::compute_hash(&ordered).expect("hash")
        );
    }

    #[test]
    fn a_binding_with_max_effort_above_a_providers_order_is_refused_before_contact() {
        // No order declared: refused on the binding.
        let no_order = launch_provider();
        let error = prepare_with(
            &no_order,
            serde_json::json!({"mode": "enabled", "effort": "high", "max_effort": "high"}),
        )
        .expect_err("a ceiling needs an order");
        assert_eq!(error.code, "effort_order_absent");
        assert_eq!(error.binding, Some(MODEL_BINDING));
        assert_eq!(
            error.details.get("provider_id"),
            Some(&DirectiveDiagnosticScalar::String("fixture".to_string()))
        );

        // Order declared: an effort above the ceiling is refused with details.
        let ordered = effort_provider(serde_json::json!({"order": ["high", "max"]}));
        let error = prepare_with(
            &ordered,
            serde_json::json!({"mode": "enabled", "effort": "max", "max_effort": "high"}),
        )
        .expect_err("max is above the ceiling");
        assert_eq!(error.code, "effort_above_ceiling");
        assert_eq!(
            error.details.get("requested"),
            Some(&DirectiveDiagnosticScalar::String("max".to_string()))
        );
        assert_eq!(
            error.details.get("ceiling"),
            Some(&DirectiveDiagnosticScalar::String("high".to_string()))
        );
        assert_eq!(
            error.details.get("order"),
            Some(&DirectiveDiagnosticScalar::String("high,max".to_string()))
        );

        // A provider default above the ceiling is refused too, not clamped.
        let default_max =
            effort_provider(serde_json::json!({"order": ["high", "max"], "default": "max"}));
        let error = prepare_with(
            &default_max,
            serde_json::json!({"mode": "enabled", "max_effort": "high"}),
        )
        .expect_err("the provider default is above the ceiling");
        assert_eq!(error.code, "effort_above_ceiling");

        // At the ceiling it is admitted.
        prepare_with(
            &ordered,
            serde_json::json!({"mode": "enabled", "effort": "high", "max_effort": "high"}),
        )
        .expect("an effort at the ceiling is admitted");
    }

    #[test]
    fn a_snapshot_with_a_ceiling_serializes_the_same_as_one_without() {
        let provider = effort_provider(serde_json::json!({"order": ["high", "max"]}));
        let with_ceiling = prepare_with(
            &provider,
            serde_json::json!({"mode": "enabled", "effort": "high", "max_effort": "max"}),
        )
        .expect("admitted with a ceiling");
        let without = prepare_with(
            &provider,
            serde_json::json!({"mode": "enabled", "effort": "high"}),
        )
        .expect("admitted without a ceiling");
        assert_eq!(
            serde_json::to_value(&with_ceiling.snapshot).expect("snapshot"),
            serde_json::to_value(&without.snapshot).expect("snapshot")
        );
        assert_eq!(with_ceiling.runtime_facts, without.runtime_facts);
        let reasoning = with_ceiling.runtime_facts.get("reasoning").expect("fact");
        assert!(reasoning.get("max_effort").is_none());
    }

    #[test]
    fn the_sealed_snapshot_keeps_its_effort_when_the_provider_default_changes_later() {
        let first =
            effort_provider(serde_json::json!({"order": ["high", "max"], "default": "high"}));
        let reasoning = serde_json::json!({"mode": "enabled"});
        let sealed = prepare_with(&first, reasoning.clone()).expect("first launch");
        let sealed_value = serde_json::to_value(&sealed.snapshot).expect("snapshot");
        // The declared default at launch time is what was sealed.
        assert_eq!(
            sealed
                .snapshot
                .reasoning
                .as_ref()
                .and_then(|r| r.effort.as_deref()),
            Some("high")
        );

        // A later config edit does not touch the sealed snapshot: it is a value
        // a continuation reads back as it was written.
        let changed =
            effort_provider(serde_json::json!({"order": ["high", "max"], "default": "max"}));
        let reread: ResolvedProviderSnapshot =
            serde_json::from_value(sealed_value.clone()).expect("sealed snapshot parses");
        assert_eq!(reread.config_hash, sealed.snapshot.config_hash);
        assert_eq!(reread.reasoning, sealed.snapshot.reasoning);
        assert_eq!(
            serde_json::to_value(&reread).expect("snapshot"),
            sealed_value
        );
        assert_eq!(
            ResolvedProviderSnapshot::compute_hash(&reread.provider).expect("hash"),
            reread.config_hash
        );

        // Preparing again (an operator rebind) reads the changed config and
        // yields a different hash.
        let again = prepare_with(&changed, reasoning).expect("re-prepared launch");
        assert_ne!(again.snapshot.config_hash, sealed.snapshot.config_hash);
        assert_eq!(
            again
                .snapshot
                .reasoning
                .as_ref()
                .and_then(|r| r.effort.as_deref()),
            Some("max")
        );
        // The sealed one still reads back what it was sealed with.
        assert_eq!(
            reread.reasoning.as_ref().and_then(|r| r.effort.as_deref()),
            Some("high")
        );
    }

    #[test]
    fn a_declared_provider_default_effort_is_what_the_launch_seals() {
        let provider =
            effort_provider(serde_json::json!({"order": ["high", "max"], "default": "high"}));
        // No effort named: the declared default is sealed and carried in the
        // runtime facts; a ceiling never enters the snapshot.
        let prepared = prepare_with(
            &provider,
            serde_json::json!({"mode": "enabled", "max_effort": "max"}),
        )
        .expect("admitted");
        let expected = ReasoningConfig {
            mode: ReasoningMode::Enabled,
            effort: Some("high".to_string()),
            max_effort: None,
        };
        assert_eq!(prepared.snapshot.reasoning, Some(expected.clone()));
        assert_eq!(
            prepared.runtime_facts.get("reasoning"),
            Some(&serde_json::to_value(expected).expect("reasoning fact"))
        );

        // An explicit effort keeps its own.
        let explicit = prepare_with(
            &provider,
            serde_json::json!({"mode": "enabled", "effort": "max"}),
        )
        .expect("admitted");
        assert_eq!(
            explicit
                .snapshot
                .reasoning
                .as_ref()
                .and_then(|r| r.effort.as_deref()),
            Some("max")
        );

        // Disabled reasoning sends no effort, so none is sealed.
        let disabled =
            prepare_with(&provider, serde_json::json!({"mode": "disabled"})).expect("admitted");
        assert_eq!(
            disabled
                .snapshot
                .reasoning
                .as_ref()
                .and_then(|r| r.effort.clone()),
            None
        );
    }

    #[test]
    fn a_provider_without_a_default_seals_the_binding_reasoning_unchanged() {
        let provider = effort_provider(serde_json::json!({"order": ["high", "max"]}));
        let prepared =
            prepare_with(&provider, serde_json::json!({"mode": "enabled"})).expect("admitted");
        assert_eq!(
            prepared.snapshot.reasoning,
            Some(ReasoningConfig {
                mode: ReasoningMode::Enabled,
                effort: None,
                max_effort: None,
            })
        );
    }

    // Rebind: threads_input.rs -> launch.rs prepare_operator_rebind_successor_launch -> prepare_rebound_runtime_launch -> prepare_runtime_launch_cached -> directive_launch.rs prepare_inner -> prepare_directive_launch (fresh preparation against the current provider catalog)
    #[test]
    fn a_rebound_prepare_against_the_current_provider_config_refuses_an_effort_above_the_ceiling() {
        // Sealed under a config whose default is within the ceiling.
        let first =
            effort_provider(serde_json::json!({"order": ["high", "max"], "default": "high"}));
        let reasoning = serde_json::json!({"mode": "enabled", "max_effort": "high"});
        prepare_with(&first, reasoning.clone()).expect("admitted under the first config");

        // The current config now defaults above the ceiling: the same binding
        // is refused before any snapshot is produced.
        let current =
            effort_provider(serde_json::json!({"order": ["high", "max"], "default": "max"}));
        let error = prepare_with(&current, reasoning).expect_err("the rebind is refused");
        assert_eq!(error.code, "effort_above_ceiling");
        let detail = |key: &str| {
            error
                .details
                .get(key)
                .cloned()
                .unwrap_or_else(|| panic!("missing detail {key}"))
        };
        let text = |value: &str| DirectiveDiagnosticScalar::String(value.to_string());
        assert_eq!(detail("provider_id"), text("fixture"));
        assert_eq!(detail("requested"), text("max"));
        assert_eq!(detail("ceiling"), text("high"));
        assert_eq!(detail("order"), text("high,max"));
    }
}

#[cfg(test)]
mod shipped_reservation_figure_tests {
    use super::*;

    /// The shipped directive docs (`directives.md` and `follow.md`) quote what
    /// one Claude Haiku 4.5 attempt reserves at the default output ceiling.
    /// When the tariff, the context window or the default changes, this fails
    /// and the figure there is corrected with it.
    #[test]
    fn the_documented_haiku_reservation_is_what_launch_preparation_seals() {
        const MODEL: &str = "claude-haiku-4-5-20251001";
        let value: Value = serde_yaml::from_str(include_str!(
            "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/anthropic.yaml"
        ))
        .expect("shipped Anthropic provider YAML");
        let context_window = value["extra"]["setup"]["models"]
            .as_array()
            .and_then(|models| models.iter().find(|model| model["name"] == MODEL))
            .and_then(|model| model["context_window"].as_u64())
            .expect("the shipped context window");
        let config_id = "ryeos-runtime/model-providers/anthropic".to_string();
        let provider_catalog = BTreeMap::from([(
            config_id.clone(),
            VerifiedConfigItem {
                value,
                value_digest: "0".repeat(64),
                contributors: vec![ProviderConfigSource {
                    space: SnapshotItemSpace::Bundle,
                    root_label: "bundle:directive".to_string(),
                    canonical_id: config_id,
                    content_digest: "1".repeat(64),
                    trust_class: SnapshotTrustClass::TrustedBundle,
                }],
            },
        )]);
        let composed = serde_json::json!({
            "model": {
                "provider": "anthropic",
                "name": MODEL,
                "context_window": context_window
            }
        });

        let prepared = prepare_directive_launch(DirectiveLaunchPreparationInput {
            primary_ref: "directive:test/model",
            primary_composed: &composed,
            model_ref: "directive:test/model",
            model_composed: &composed,
            model_routing: None,
            provider_catalog: &provider_catalog,
            execution: None,
        })
        .expect("launch preparation on the shipped Anthropic route");

        let SpendBoundAuthority::Paid { maximum, .. } = prepared.accounting_authority.spend_bound
        else {
            panic!("the shipped Haiku route carries a signed spend bound");
        };
        assert_eq!(maximum.to_canonical_string(), "0.36384");
    }
}

#[cfg(test)]
mod shipped_provider_config_tests {
    use super::ProviderConfig;

    #[test]
    fn deepseek_config_deserializes_and_validates_for_every_shipped_model() {
        let value: serde_json::Value = serde_yaml::from_str(include_str!(
            "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/deepseek.yaml"
        ))
        .expect("shipped DeepSeek provider YAML");
        let provider: ProviderConfig =
            serde_json::from_value(value).expect("shipped DeepSeek provider config");

        for model in ["deepseek-v4-pro", "deepseek-v4-flash"] {
            provider
                .resolve_for_model(model)
                .validate(&format!(" for shipped model {model}"))
                .unwrap_or_else(|error| panic!("invalid shipped DeepSeek config: {error:#}"));
        }
    }

    #[test]
    fn a_profile_tool_choice_form_is_validated_at_load() {
        let mut value: serde_json::Value = serde_yaml::from_str(include_str!(
            "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/zen.yaml"
        ))
        .expect("shipped Zen provider YAML");
        let provider: ProviderConfig =
            serde_json::from_value(value.clone()).expect("shipped Zen provider config");
        provider
            .validate("")
            .expect("the shipped profiles' forms load");

        let profile = value["profiles"]
            .as_array_mut()
            .and_then(|profiles| profiles.iter_mut().find(|p| p["name"] == "anthropic"))
            .expect("the shipped anthropic profile");
        profile["schemas"]["tool_choice"]["named"] =
            serde_json::json!({"tool_choice": {"type": "tool", "name": "lookup"}});
        let provider: ProviderConfig = serde_json::from_value(value.clone()).unwrap();
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("profile anthropic"), "{error}");
        assert!(error.contains("schemas.tool_choice.named"), "{error}");

        let profile = value["profiles"]
            .as_array_mut()
            .and_then(|profiles| profiles.iter_mut().find(|p| p["name"] == "anthropic"))
            .unwrap();
        profile["schemas"]["tool_choice"]["named"] = serde_json::json!("required");
        let provider: ProviderConfig = serde_json::from_value(value).unwrap();
        assert!(
            provider.validate("").is_err(),
            "a bare string is not a fragment"
        );
    }

    #[test]
    fn effective_request_url_follows_the_family_join_rules() {
        let load = |yaml: &str| -> ProviderConfig {
            serde_json::from_value(serde_yaml::from_str::<serde_json::Value>(yaml).unwrap())
                .expect("shipped provider config")
        };
        let deepseek = load(include_str!(
            "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/deepseek.yaml"
        ));
        assert_eq!(
            deepseek.effective_request_url("deepseek-v4-pro").as_deref(),
            Some("https://api.deepseek.com/chat/completions")
        );
        let anthropic = load(include_str!(
            "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/anthropic.yaml"
        ));
        assert_eq!(
            anthropic.effective_request_url("claude-x").as_deref(),
            Some("https://api.anthropic.com/v1/messages")
        );
        let google = load(include_str!(
            "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/google.yaml"
        ));
        assert_eq!(
            google.effective_request_url("gemini-x").as_deref(),
            Some(
                "https://generativelanguage.googleapis.com/v1beta/models/gemini-x:streamGenerateContent?alt=sse"
            )
        );
    }

    #[test]
    fn admitted_local_worker_is_recorded_only_until_qualification_exists() {
        let value: serde_json::Value = serde_yaml::from_str(include_str!(
            "../../../../bundles/local-inference/.ryeos/config/ryeos-runtime/model-providers/qwen3-0.6b-cpu-4096.yaml"
        ))
        .expect("shipped local worker provider YAML");
        let provider: ProviderConfig =
            serde_json::from_value(value.clone()).expect("shipped local worker provider config");
        provider
            .validate(" for shipped local worker")
            .expect("recorded local worker provider must be admissible");

        let mut unqualified = value;
        unqualified["transport"]["effect_class_ceiling"] = serde_json::json!("sealed");
        let unqualified: ProviderConfig = serde_json::from_value(unqualified)
            .expect("sealed claim remains a syntactically typed effect class");
        let error = unqualified
            .validate(" for unqualified local worker")
            .expect_err("authored local worker config cannot mint sealed evidence");
        assert!(error.to_string().contains("qualification evidence"));
    }
}

#[cfg(test)]
mod shipped_model_binding_tests {
    use super::*;

    /// Every shipped model binding, by the routing tier its file is named for.
    const BINDINGS: &[(&str, &str)] = &[
        (
            "general",
            include_str!("../../../../bundles/directive/.ryeos/directives/ryeos/models/general.md"),
        ),
        (
            "fast",
            include_str!("../../../../bundles/directive/.ryeos/directives/ryeos/models/fast.md"),
        ),
        (
            "high",
            include_str!("../../../../bundles/directive/.ryeos/directives/ryeos/models/high.md"),
        ),
        (
            "orchestrator",
            include_str!(
                "../../../../bundles/directive/.ryeos/directives/ryeos/models/orchestrator.md"
            ),
        ),
        (
            "max",
            include_str!("../../../../bundles/directive/.ryeos/directives/ryeos/models/max.md"),
        ),
        (
            "code",
            include_str!("../../../../bundles/directive/.ryeos/directives/ryeos/models/code.md"),
        ),
        (
            "code_max",
            include_str!(
                "../../../../bundles/directive/.ryeos/directives/ryeos/models/code_max.md"
            ),
        ),
        (
            "cheap",
            include_str!("../../../../bundles/directive/.ryeos/directives/ryeos/models/cheap.md"),
        ),
        (
            "free",
            include_str!("../../../../bundles/directive/.ryeos/directives/ryeos/models/free.md"),
        ),
        (
            "vision",
            include_str!("../../../../bundles/directive/.ryeos/directives/ryeos/models/vision.md"),
        ),
        (
            "vision_fast",
            include_str!(
                "../../../../bundles/directive/.ryeos/directives/ryeos/models/vision_fast.md"
            ),
        ),
    ];
    const OPS_BASE: &str =
        include_str!("../../../../bundles/directive/.ryeos/directives/ryeos/ops/base.md");
    const ROUTING: &str = include_str!(
        "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model_routing.yaml"
    );
    const DEFAULT_TIER: &str = "general";

    /// The frontmatter mapping of a signed directive document.
    fn frontmatter(document: &str) -> Value {
        let mut parts = document.splitn(3, "\n---\n");
        let signature = parts.next().expect("signature envelope");
        assert!(signature.starts_with("<!-- ryeos:signed:"), "{signature}");
        assert!(!signature.contains('\n'), "{signature}");
        let yaml = parts.next().expect("directive frontmatter");
        assert!(parts.next().is_some(), "directive body");
        serde_yaml::from_str(yaml).expect("directive frontmatter YAML")
    }

    fn config_item(canonical_id: &str, yaml: &str) -> VerifiedConfigItem {
        VerifiedConfigItem {
            value: serde_yaml::from_str(yaml).expect("shipped config YAML"),
            value_digest: "0".repeat(64),
            contributors: vec![ProviderConfigSource {
                space: SnapshotItemSpace::Bundle,
                root_label: "bundle:directive".to_string(),
                canonical_id: canonical_id.to_string(),
                content_digest: "1".repeat(64),
                trust_class: SnapshotTrustClass::TrustedBundle,
            }],
        }
    }

    fn routing() -> VerifiedConfigItem {
        config_item("ryeos-runtime/model_routing", ROUTING)
    }

    #[test]
    fn every_shipped_binding_holds_only_a_model_block_that_resolves_its_tier() {
        let routing = routing();
        let tiers: ModelRoutingConfig =
            serde_json::from_value(routing.value.clone()).expect("shipped routing");
        for (tier, document) in BINDINGS {
            let composed = frontmatter(document);
            let keys: std::collections::BTreeSet<&str> = composed
                .as_object()
                .expect("binding frontmatter mapping")
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                keys,
                std::collections::BTreeSet::from(["description", "model", "version"]),
                "binding {tier}"
            );
            assert_eq!(
                composed[MODEL_BINDING],
                serde_json::json!({ "tier": tier }),
                "binding {tier}"
            );
            let model: ModelSpec = serde_json::from_value(composed[MODEL_BINDING].clone())
                .unwrap_or_else(|error| panic!("binding {tier}: {error}"));
            let target = resolve_target(&model, Some(&routing))
                .unwrap_or_else(|error| panic!("binding {tier}: {error}"));
            let routed = &tiers.tiers[*tier];
            assert_eq!(target.provider_id, routed.provider, "binding {tier}");
            assert_eq!(target.model_name, routed.model, "binding {tier}");
            assert_eq!(
                target.context_window, routed.context_window,
                "binding {tier}"
            );
        }
    }

    #[test]
    fn operator_base_directive_takes_its_model_from_the_default_binding() {
        let routing = routing();
        let tiers: ModelRoutingConfig =
            serde_json::from_value(routing.value.clone()).expect("shipped routing");
        let provider_id = tiers.tiers[DEFAULT_TIER].provider.clone();
        // The one provider the shipped routing names for every tier.
        assert_eq!(provider_id, "zen");
        let config_id = format!("{PROVIDER_CONFIG_PREFIX}/{provider_id}");
        let provider_catalog = BTreeMap::from([(
            config_id.clone(),
            config_item(
                &config_id,
                include_str!(
                    "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/zen.yaml"
                ),
            ),
        )]);

        let primary = frontmatter(OPS_BASE);
        assert!(primary.get(MODEL_BINDING).is_none());
        let (_, default_binding) = BINDINGS
            .iter()
            .find(|(tier, _)| *tier == DEFAULT_TIER)
            .expect("default binding");
        let binding = frontmatter(default_binding);

        let prepare = |primary: &Value, model_ref: &str, model: &Value| {
            prepare_directive_launch(DirectiveLaunchPreparationInput {
                primary_ref: "directive:ryeos/ops/base",
                primary_composed: primary,
                model_ref,
                model_composed: model,
                model_routing: Some(&routing),
                provider_catalog: &provider_catalog,
                execution: None,
            })
        };

        let bound = prepare(&primary, "directive:ryeos/models/general", &binding)
            .expect("operator base launch under the default binding");
        assert_eq!(bound.snapshot.provider_id, provider_id);
        assert_eq!(bound.snapshot.model_name, tiers.tiers[DEFAULT_TIER].model);
        assert_eq!(
            bound.snapshot.context_window,
            tiers.tiers[DEFAULT_TIER].context_window
        );

        // The same directive carrying the default tier as its own model block,
        // bound to itself, seals the identical provider snapshot and facts.
        let mut self_modeled = primary.clone();
        self_modeled[MODEL_BINDING] = serde_json::json!({ "tier": DEFAULT_TIER });
        let own = prepare(&self_modeled, "directive:ryeos/ops/base", &self_modeled)
            .expect("self-modeled launch");
        assert_eq!(
            serde_json::to_value(&bound.snapshot).expect("snapshot"),
            serde_json::to_value(&own.snapshot).expect("snapshot")
        );
        assert_eq!(bound.runtime_facts, own.runtime_facts);
        assert_eq!(bound.accounting_authority, own.accounting_authority);

        // Without a binding the directive would model itself, and it no
        // longer carries a model block to do so.
        let unbound = prepare(&primary, "directive:ryeos/ops/base", &primary)
            .expect_err("operator base has no model of its own");
        assert_eq!(unbound.code, "model_target_missing");

        // A behavior directive that keeps its own model block refuses a
        // distinct binding.
        let conflict = prepare(&self_modeled, "directive:ryeos/models/general", &binding)
            .expect_err("a distinct binding over a self-modeled primary");
        assert_eq!(conflict.code, "primary_model_conflict");
    }
}

#[cfg(test)]
mod reasoning_capture_config_tests {
    use super::*;
    use serde_json::json;

    fn provider_with(streaming_mode: &str, reasoning: Value) -> ProviderConfig {
        serde_json::from_value(json!({
            "family": "chat_completions",
            "transport": {"kind": "remote_http", "base_url": "https://example.invalid"},
            "schemas": {
                "streaming": {"mode": streaming_mode},
                "output_limit": {
                    "path": "max_tokens",
                    "semantics": "provider_native_output_tokens"
                },
                "reasoning": reasoning
            },
            "pricing": {"unit": "usd", "explicitly_free": true},
            "body_template": {"model": "{model}", "messages": "{messages}", "stream": "{stream}"}
        }))
        .expect("provider fixture parses")
    }

    fn validate(reasoning: Value) -> Result<()> {
        provider_with("delta_merge", reasoning).validate("")
    }

    fn claude_shape() -> Value {
        json!({
            "capture": [
                {"id": "text", "kind": "text_delta", "fields": ["reasoning_content"]},
                {"id": "blocks", "kind": "blocks", "field": "thinking_blocks",
                 "merge_keys": ["thinking"], "close_key": "signature",
                 "whole_types": ["redacted_thinking"]}
            ],
            "replay": {
                "compat_group": "claude-thinking-1",
                "placements": [{
                    "from": "blocks",
                    "into": {"message_field": "thinking_blocks"},
                    "scope": "open_loop",
                    "on_missing": "refuse"
                }]
            }
        })
    }

    fn gemini_shape() -> Value {
        json!({
            "capture": [
                {"id": "text", "kind": "text_delta", "fields": ["reasoning_content"]},
                {"id": "sig", "kind": "tool_call_field", "field": "extra_content",
                 "merge": "object_merge"}
            ],
            "replay": {
                "compat_group": "gemini-sig-1",
                "placements": [{
                    "from": "sig",
                    "into": {"tool_call_field": "extra_content"},
                    "scope": "open_loop",
                    "on_missing": "fill", "fill": {"signature": "placeholder"}
                }]
            }
        })
    }

    fn text_shape() -> Value {
        json!({
            "capture": [{"id": "text", "kind": "text_delta", "fields": ["reasoning"]}],
            "replay": {"placements": [{
                "from": "text",
                "into": {"message_field": "reasoning_content"},
                "scope": "all"
            }]}
        })
    }

    #[test]
    fn the_documented_shapes_are_accepted() {
        validate(claude_shape()).expect("claude-shaped entry");
        validate(gemini_shape()).expect("gemini-shaped entry");
        validate(text_shape()).expect("text-only entry");
        validate(json!({"capture": [
            {"id": "text", "kind": "text_delta", "fields": ["reasoning_content"]}
        ]}))
        .expect("capture without replay");
    }

    #[test]
    fn an_entry_without_the_new_fields_serialises_without_them() {
        let provider = provider_with(
            "delta_merge",
            json!({"effort": {"path": "reasoning_effort", "values": {"high": "high"}}}),
        );
        let value = serde_json::to_value(&provider).unwrap();
        let reasoning = &value["schemas"]["reasoning"];
        assert!(reasoning.get("capture").is_none());
        assert!(reasoning.get("replay").is_none());
        assert!(value["schemas"].get("frame_stability").is_none());
    }

    #[test]
    fn duplicate_capture_ids_are_refused() {
        let mut shape = claude_shape();
        shape["capture"][1]["id"] = json!("text");
        assert!(validate(shape).is_err());
    }

    #[test]
    fn a_placement_must_name_a_declared_capture() {
        let mut shape = claude_shape();
        shape["replay"]["placements"][0]["from"] = json!("nope");
        assert!(validate(shape).is_err());
    }

    #[test]
    fn an_artefact_placement_needs_a_compat_group() {
        let mut shape = claude_shape();
        shape["replay"]
            .as_object_mut()
            .unwrap()
            .remove("compat_group");
        assert!(validate(shape).is_err());
    }

    #[test]
    fn an_artefact_capture_needs_a_replay_block() {
        let mut shape = claude_shape();
        shape.as_object_mut().unwrap().remove("replay");
        assert!(validate(shape).is_err());
    }

    #[test]
    fn capture_is_refused_outside_delta_merge() {
        let effort = json!({"effort": {"path": "reasoning_effort", "values": {"high": "high"}}});
        let mut control = provider_with("event_typed", effort);
        control.family = ProtocolFamily::AnthropicMessages;
        control.validate("").expect("control validates");
        let mut anthropic = provider_with("event_typed", claude_shape());
        anthropic.family = ProtocolFamily::AnthropicMessages;
        let error = anthropic
            .validate("")
            .expect_err("capture needs delta_merge");
        assert!(error.to_string().contains("delta_merge"), "{error}");
    }

    #[test]
    fn target_keys_must_be_identifiers() {
        let mut shape = claude_shape();
        shape["replay"]["placements"][0]["into"] = json!({"message_field": "a.b"});
        assert!(validate(shape).is_err());
        let mut shape = claude_shape();
        shape["capture"][1]["field"] = json!("");
        assert!(validate(shape).is_err());
    }

    #[test]
    fn a_capture_kind_and_a_target_kind_must_agree() {
        let mut shape = gemini_shape();
        shape["replay"]["placements"][0]["into"] = json!({"message_field": "extra_content"});
        assert!(validate(shape).is_err());
    }

    #[test]
    fn blocks_need_a_way_to_complete() {
        let mut shape = claude_shape();
        let block = shape["capture"][1].as_object_mut().unwrap();
        block.remove("close_key");
        block.remove("whole_types");
        assert!(validate(shape).is_err());
    }

    #[test]
    fn text_replay_is_never_missing() {
        let mut shape = text_shape();
        shape["replay"]["placements"][0]["on_missing"] = json!("refuse");
        assert!(validate(shape).is_err());
    }

    #[test]
    fn two_placements_may_not_write_the_same_key() {
        let mut shape = text_shape();
        let placement = shape["replay"]["placements"][0].clone();
        shape["replay"]["placements"]
            .as_array_mut()
            .unwrap()
            .push(placement);
        assert!(validate(shape).is_err());
    }

    #[test]
    fn fill_goes_with_on_missing_fill_and_nothing_else() {
        let mut shape = claude_shape();
        shape["replay"]["placements"][0]["fill"] = json!({"x": 1});
        assert!(serde_json::from_value::<ReasoningSchemaConfig>(shape).is_err());
        let mut shape = gemini_shape();
        shape["replay"]["placements"][0]
            .as_object_mut()
            .unwrap()
            .remove("fill");
        assert!(serde_json::from_value::<ReasoningSchemaConfig>(shape).is_err());
        let mut shape = text_shape();
        shape["replay"]["placements"][0]["into"] =
            json!({"message_field": "a", "tool_call_field": "b"});
        assert!(serde_json::from_value::<ReasoningSchemaConfig>(shape).is_err());
    }

    #[test]
    fn an_artefact_capture_no_placement_names_is_refused() {
        let mut shape = claude_shape();
        shape["capture"].as_array_mut().unwrap().push(json!(
            {"id": "extra", "kind": "tool_call_field", "field": "x", "merge": "last"}
        ));
        let error = validate(shape).expect_err("unused artefact capture");
        assert!(error.to_string().contains("no replay placement"), "{error}");
    }

    #[test]
    fn frame_stability_refuses_empty_and_duplicate_lists() {
        let with = |list: Value| {
            let mut provider = provider_with("delta_merge", text_shape());
            provider.schemas.as_mut().unwrap().frame_stability =
                Some(serde_json::from_value(json!({"refuse_change_of": list})).unwrap());
            provider.validate("")
        };
        with(json!(["system", "reasoning"])).expect("distinct components");
        assert!(with(json!([])).is_err());
        assert!(with(json!(["tools", "tools"])).is_err());
    }

    #[test]
    fn unknown_capture_fields_are_refused_at_parse() {
        let parsed = serde_json::from_value::<ReasoningSchemaConfig>(json!({
            "capture": [{"id": "t", "kind": "text_delta", "fields": ["a"], "vendor": "x"}]
        }));
        assert!(parsed.is_err());
    }

    #[test]
    fn frame_stability_parses_closed_components() {
        let parsed: FrameStabilityConfig =
            serde_json::from_value(json!({"refuse_change_of": ["system", "tools", "reasoning"]}))
                .unwrap();
        assert_eq!(parsed.refuse_change_of.len(), 3);
        assert!(
            serde_json::from_value::<FrameStabilityConfig>(
                json!({"refuse_change_of": ["sampling"]})
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod image_input_profile_tests {
    use super::*;

    fn load(yaml: &str) -> ProviderConfig {
        serde_json::from_value(serde_yaml::from_str::<Value>(yaml).expect("yaml"))
            .expect("provider config")
    }

    const BASE: &str = r#"
family: chat_completions
transport: {kind: remote_http, base_url: "https://example.invalid"}
body_template: {model: "{model}"}
image_input:
  unsupported: text_note
profiles:
  - name: sees
    match: ["seeing-*"]
    image_input:
      accepts:
        media_types: [image/png]
        max_bytes_per_image: 100
        max_images_per_request: 3
        text_part_template: {type: text, text: "{text}"}
        image_part_template: {type: image_url, image_url: {url: "{data_url}"}}
        tool_result_note: "[{count} image(s) follow]"
        deferred_label: "Image {index} from {call_id}:"
        omitted_note: "[omitted {media_type}]"
        cost: {pixels_per_token: 750, max_tokens: 1600, unknown_dimensions_tokens: 1600}
"#;

    #[test]
    fn a_profile_image_input_replaces_the_config_value_whole() {
        let provider = load(BASE);
        let blind = provider.resolve_for_model("other-model");
        let image_input = blind.image_input.expect("config value kept");
        assert_eq!(image_input.unsupported, UnsupportedImagePolicy::TextNote);
        assert!(image_input.accepts.is_none());
        let seeing = provider.resolve_for_model("seeing-1");
        let image_input = seeing.image_input.expect("profile value");
        // Replaced whole: the profile did not restate `unsupported`.
        assert_eq!(image_input.unsupported, UnsupportedImagePolicy::Refuse);
        assert_eq!(
            image_input.accepts.expect("accepts").max_images_per_request,
            3
        );
    }

    #[test]
    fn an_invalid_profile_image_input_fails_config_validation() {
        let provider =
            load(&BASE.replace("max_images_per_request: 3", "max_images_per_request: 0"));
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("max_images_per_request"), "{error}");
    }
}

#[cfg(test)]
mod cache_marks_config_tests {
    use super::*;

    const MARKS: &str = r#"
cache_marks:
  mark: {cache_control: {type: ephemeral}}
  text_part_template: {type: text, text: "{text}"}
  max_marks: 4
  positions: [system, newest, previous_tail]
"#;

    const PROFILE_MARKS: &str = r#"
    cache_marks:
      mark: {tag: profile}
      text_part_template: {type: text, text: "{text}"}
      max_marks: 2
      positions: [newest]
"#;

    fn load(top: &str, profile: &str, extra: &str) -> ProviderConfig {
        let yaml = format!(
            r#"
family: chat_completions
transport: {{kind: remote_http, base_url: "https://example.invalid"}}
schemas:
  streaming:
    mode: delta_merge
    metadata:
      usage:
        path: usage
        input_tokens_path: prompt_tokens
        output_tokens_path: completion_tokens
        {extra}
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
body_template: {{model: "{{model}}", messages: "{{messages}}", stream: "{{stream}}"}}
{top}
profiles:
  - name: marked
    match: ["marked-*"]
{profile}
"#
        );
        serde_json::from_value(serde_yaml::from_str::<Value>(&yaml).expect("yaml"))
            .expect("provider config")
    }

    fn with_tariff(covered: &str, extra_usage: &str) -> ProviderConfig {
        let mut provider = load(MARKS, "    extra: {}", extra_usage);
        provider.spend_authority = Some(
            serde_json::from_value(serde_json::json!({
                "billing_principal": "p",
                "credential_authority_generation": "g",
                "pricing_contract_subject": "s",
                "tariff": {
                    "schema_version": 2,
                    "unit": "usd",
                    "pricing_generation": "t",
                    "input_per_million": "1",
                    "output_per_million": "2",
                    "cache_read_per_million": "0.1",
                    "cache_write_per_million": "1.25",
                    "covered_dimensions": serde_yaml::from_str::<Value>(covered).unwrap()
                }
            }))
            .expect("spend authority"),
        );
        provider
    }

    #[test]
    fn a_profile_cache_marks_replaces_the_config_value_whole() {
        let provider = load(MARKS, PROFILE_MARKS, "");
        let plain = provider.resolve_for_model("other");
        assert_eq!(plain.cache_marks.expect("config value").max_marks, 4);
        let marked = provider.resolve_for_model("marked-1").cache_marks.unwrap();
        assert_eq!(marked.max_marks, 2);
        assert_eq!(marked.positions, vec![CacheMarkPosition::Newest]);
        provider.validate("").unwrap();
    }

    #[test]
    fn no_cache_marks_is_the_default_and_serialises_nothing() {
        let provider = load("", "    extra: {}", "");
        assert!(provider.cache_marks.is_none());
        provider.validate("").unwrap();
        let value = serde_json::to_value(&provider).unwrap();
        assert!(value.get("cache_marks").is_none());
    }

    #[test]
    fn an_invalid_profile_cache_marks_fails_config_validation() {
        let provider = load(
            "",
            &PROFILE_MARKS.replace("max_marks: 2", "max_marks: 9"),
            "",
        );
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("max_marks"), "{error}");
    }

    #[test]
    fn a_marked_route_must_be_chat_completions_unrenamed_and_inline() {
        let mut provider = load(MARKS, "    extra: {}", "");
        provider.family = ProtocolFamily::AnthropicMessages;
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("chat_completions"), "{error}");

        let mut provider = load(MARKS, "    extra: {}", "");
        provider.schemas.as_mut().unwrap().messages = Some(MessageSchemas {
            role_map: Some(HashMap::from([(
                "assistant".to_string(),
                "model".to_string(),
            )])),
            ..Default::default()
        });
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("role_map"), "{error}");

        let mut provider = load(MARKS, "    extra: {}", "");
        provider.schemas.as_mut().unwrap().messages = Some(MessageSchemas {
            system_message: Some(SystemMessageConfig {
                mode: SystemMessageMode::BodyField,
                field: Some("system".to_string()),
                template: None,
            }),
            ..Default::default()
        });
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("system_message"), "{error}");
    }

    #[test]
    fn a_profile_that_breaks_the_marked_route_fails_at_validate_time() {
        let provider = load(
            MARKS,
            r#"    schemas:
      streaming: {mode: delta_merge}
      output_limit: {path: max_tokens, semantics: provider_native_output_tokens}
      messages:
        role_map: {assistant: model}"#,
            "",
        );
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("role_map"), "{error}");
        assert!(error.contains("profile marked"), "{error}");

        // A profile's own marks over a profile route that renames the role.
        let provider = load(
            "",
            &format!(
                "{PROFILE_MARKS}    schemas:\n      streaming: {{mode: delta_merge}}\n      output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}\n      messages:\n        role_map: {{system: instructions}}\n"
            ),
            "",
        );
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("role_map"), "{error}");
    }

    #[test]
    fn a_marked_route_must_name_its_tool_role_tool() {
        let mut provider = load(MARKS, "    extra: {}", "");
        provider.schemas.as_mut().unwrap().messages = Some(MessageSchemas {
            tool_result: Some(ToolResultConfig {
                role: "function".to_string(),
                wrap_mode: ToolResultWrapMode::Direct,
                block_template: serde_json::json!({"content": "{content}"}),
            }),
            ..Default::default()
        });
        let error = provider.validate("").unwrap_err().to_string();
        assert!(error.contains("tool_result.role"), "{error}");
    }

    #[test]
    fn partition_and_included_in_input_cannot_both_be_declared() {
        let error = load(
            "",
            "    extra: {}",
            "cache_partition_of_input: true\n        cache_read_tokens_path: hit\n        cache_miss_tokens_path: miss\n        cache_included_in_input: true",
        )
        .validate("")
        .unwrap_err()
        .to_string();
        assert!(error.contains("cannot both be set"), "{error}");
    }

    #[test]
    fn a_tariff_on_a_marked_route_must_cover_the_cache_dimensions() {
        let covered = "[input_tokens, output_tokens, cache_read_tokens, cache_write_tokens]";
        with_tariff(covered, "").validate("").unwrap();
        let error = with_tariff("[input_tokens, output_tokens]", "")
            .validate("")
            .unwrap_err()
            .to_string();
        assert!(error.contains("cache_write_tokens"), "{error}");
        let error = with_tariff("[input_tokens, output_tokens, cache_write_tokens]", "")
            .validate("")
            .unwrap_err()
            .to_string();
        assert!(error.contains("cache_read_tokens"), "{error}");
    }

    #[test]
    fn included_in_input_refuses_a_tariff_that_bills_input_and_cache() {
        let included = "cache_included_in_input: true";
        let both = "[input_tokens, output_tokens, cache_read_tokens, cache_write_tokens]";
        let error = with_tariff(both, included)
            .validate("")
            .unwrap_err()
            .to_string();
        assert!(error.contains("twice"), "{error}");
        // Without the flag the same tariff is a valid declaration.
        with_tariff(both, "").validate("").unwrap();
        // Output plus the cache dimensions, with no input dimension, is fine.
        with_tariff(
            "[output_tokens, cache_read_tokens, cache_write_tokens]",
            included,
        )
        .validate("")
        .unwrap();
    }

    const COVERED: &str = "[input_tokens, output_tokens, cache_read_tokens, cache_write_tokens]";

    fn reported_in(unit: &str) -> String {
        format!("reported_cost_path: cost\n        reported_cost_unit: {unit}")
    }

    #[test]
    fn a_reported_cost_unit_must_equal_the_tariff_unit_at_config_load() {
        with_tariff(COVERED, &reported_in("usd"))
            .validate("")
            .unwrap();
        let error = with_tariff(COVERED, &reported_in("eur"))
            .validate("")
            .unwrap_err();
        let mismatch = ryeos_accounting::AmountUnitMismatch::find(&error).expect("typed refusal");
        assert_eq!(mismatch.at, RefusalAt::Config);
        assert_eq!(mismatch.left_unit, "eur");
        assert_eq!(mismatch.right_unit, "usd");
    }

    #[test]
    fn a_reported_cost_unit_that_is_not_a_unit_is_refused_at_config_load() {
        let error = with_tariff(COVERED, &reported_in("USD"))
            .validate("")
            .unwrap_err();
        let invalid = ryeos_accounting::AmountUnitInvalid::find(&error).expect("typed refusal");
        assert_eq!(invalid.unit.as_deref(), Some("USD"));
    }

    fn pricing_in(unit: &str) -> PricingConfig {
        PricingConfig {
            unit: unit.to_string(),
            explicitly_free: false,
            input_per_million: None,
            output_per_million: None,
            cache_read_per_million: None,
            cache_miss_per_million: None,
            models: HashMap::new(),
        }
    }

    #[test]
    fn a_pricing_unit_is_required_and_the_refusal_states_the_step() {
        let error = serde_yaml::from_str::<PricingConfig>(
            "input_per_million: \"1\"\noutput_per_million: \"2\"\n",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("pricing.unit is required"), "{error}");
        assert!(error.contains("Add `unit: <label>`"), "{error}");
        assert!(error.contains("re-sign"), "{error}");
        let parsed: PricingConfig = serde_yaml::from_str(
            "unit: usd\ninput_per_million: \"1\"\noutput_per_million: \"2\"\n",
        )
        .unwrap();
        assert_eq!(parsed.unit, "usd");
        // An unknown field is still refused.
        assert!(serde_yaml::from_str::<PricingConfig>("unit: usd\nextra: 1\n").is_err());
        // The unit survives a serialize round trip.
        let again: PricingConfig =
            serde_json::from_value(serde_json::to_value(&parsed).unwrap()).unwrap();
        assert_eq!(again.unit, "usd");
    }

    #[test]
    fn a_pricing_unit_that_differs_from_the_tariff_or_reported_unit_is_a_config_mismatch() {
        let mut provider = with_tariff(COVERED, "");
        provider.pricing = Some(pricing_in("usd"));
        provider.validate("").unwrap();
        provider.pricing = Some(pricing_in("eur"));
        let error = provider.validate("").unwrap_err();
        let mismatch = ryeos_accounting::AmountUnitMismatch::find(&error).expect("typed refusal");
        assert_eq!(mismatch.at, RefusalAt::Config);
        assert_eq!(mismatch.left_unit, "eur");
        assert_eq!(mismatch.right_unit, "usd");
        // The reported-cost unit is compared too.
        let mut provider = with_tariff(COVERED, &reported_in("usd"));
        provider.pricing = Some(pricing_in("eur"));
        let error = provider.validate("").unwrap_err();
        let mismatch = ryeos_accounting::AmountUnitMismatch::find(&error).expect("typed refusal");
        assert_eq!(mismatch.at, RefusalAt::Config);
        // A pricing unit that is not a unit is refused typed.
        let mut provider = with_tariff(COVERED, "");
        provider.pricing = Some(pricing_in("USD"));
        let error = provider.validate("").unwrap_err();
        let invalid = ryeos_accounting::AmountUnitInvalid::find(&error).expect("typed refusal");
        assert_eq!(invalid.unit.as_deref(), Some("USD"));
    }

    #[test]
    fn a_tariff_with_a_bad_unit_or_version_one_is_refused_at_config_load() {
        let mut provider = with_tariff(COVERED, "");
        if let Some(tariff) = provider
            .spend_authority
            .as_mut()
            .and_then(|authority| authority.tariff.as_mut())
        {
            tariff.unit = "Usd".to_string();
        }
        let error = provider.validate("").unwrap_err();
        let invalid = ryeos_accounting::AmountUnitInvalid::find(&error).expect("typed refusal");
        assert_eq!(invalid.unit.as_deref(), Some("Usd"));

        let mut provider = with_tariff(COVERED, "");
        if let Some(tariff) = provider
            .spend_authority
            .as_mut()
            .and_then(|authority| authority.tariff.as_mut())
        {
            tariff.schema_version = 1;
        }
        let error = provider.validate("").unwrap_err().to_string();
        assert!(
            error.contains("unsupported tariff schema_version 1"),
            "{error}"
        );
    }

    #[test]
    fn a_version_one_tariff_document_does_not_parse() {
        let old = serde_json::json!({
            "billing_principal": "p",
            "credential_authority_generation": "g",
            "pricing_contract_subject": "s",
            "tariff": {
                "schema_version": 1,
                "currency": "usd",
                "pricing_generation": "t",
                "input_per_million": "1",
                "output_per_million": "2",
                "covered_dimensions": ["input_tokens", "output_tokens"]
            }
        });
        assert!(serde_json::from_value::<SpendAuthorityConfig>(old).is_err());
    }

    #[test]
    fn a_profile_tariff_unit_is_checked_against_the_reported_cost_unit() {
        let provider = load(
            "",
            "    spend_authority:\n      billing_principal: p\n      credential_authority_generation: g\n      pricing_contract_subject: s\n      tariff:\n        schema_version: 2\n        unit: eur\n        pricing_generation: t\n        input_per_million: \"1\"\n        output_per_million: \"2\"\n        covered_dimensions: [input_tokens, output_tokens]\n",
            &reported_in("usd"),
        );
        let error = provider.validate("").unwrap_err();
        let mismatch = ryeos_accounting::AmountUnitMismatch::find(&error).expect("typed refusal");
        assert_eq!(mismatch.at, RefusalAt::Config);
        assert!(error.to_string().contains("profile marked"), "{error}");
    }
}

#[cfg(test)]
mod request_rejections_config_tests {
    use super::*;

    const ROWS: &str = r#"
request_rejections:
  - code: provider_context_length_exceeded
    statuses: [400, 413]
    body_contains_any: ["context length"]
"#;

    const PROFILE_ROWS: &str = r#"
    request_rejections:
      - code: provider_profile_rejection
        statuses: [400]
        body_contains_any: ["profile phrase"]
"#;

    fn load(top: &str, profile: &str) -> ProviderConfig {
        let yaml = format!(
            r#"
family: chat_completions
transport: {{kind: remote_http, base_url: "https://example.invalid"}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
body_template: {{model: "{{model}}", messages: "{{messages}}", stream: "{{stream}}"}}
{top}
profiles:
  - name: special
    match: ["special-*"]
{profile}
"#
        );
        serde_json::from_value(serde_yaml::from_str::<Value>(&yaml).expect("yaml"))
            .expect("provider config")
    }

    #[test]
    fn a_profile_replaces_the_rows_whole() {
        let provider = load(ROWS, PROFILE_ROWS);
        provider.validate("").unwrap();
        let plain = provider.resolve_for_model("other").request_rejections;
        assert_eq!(plain.expect("config rows")[0].statuses, vec![400, 413]);
        let special = provider
            .resolve_for_model("special-1")
            .request_rejections
            .expect("profile rows");
        assert_eq!(special.len(), 1);
        assert_eq!(special[0].code, "provider_profile_rejection");
    }

    #[test]
    fn no_rows_is_the_default_and_serialises_nothing() {
        let provider = load("", "    extra: {}");
        assert!(provider.request_rejections.is_none());
        provider.validate("").unwrap();
        let value = serde_json::to_value(&provider).unwrap();
        assert!(value.get("request_rejections").is_none());
    }

    #[test]
    fn invalid_rows_fail_config_validation_in_the_entry_and_in_a_profile() {
        let bad_top = ROWS.replace("provider_context_length_exceeded", "context_length");
        assert!(load(&bad_top, "    extra: {}").validate("").is_err());
        let bad_profile = PROFILE_ROWS.replace("provider_profile_rejection", "nope");
        assert!(load(ROWS, &bad_profile).validate("").is_err());
    }

    #[test]
    fn an_unknown_row_field_is_refused() {
        let yaml = ROWS.replace("statuses:", "status:");
        let parsed: Result<ProviderConfig, _> = serde_json::from_value(
            serde_yaml::from_str::<Value>(&format!(
                "family: chat_completions\ntransport: {{kind: remote_http, base_url: \"https://example.invalid\"}}\n{yaml}"
            ))
            .unwrap(),
        );
        assert!(parsed.is_err());
    }
}

#[cfg(test)]
mod malformed_replies_config_tests {
    use super::*;

    fn load(top: &str, profile: &str) -> ProviderConfig {
        let yaml = format!(
            r#"
family: chat_completions
transport: {{kind: remote_http, base_url: "https://example.invalid"}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
body_template: {{model: "{{model}}", messages: "{{messages}}", stream: "{{stream}}"}}
{top}
profiles:
  - name: special
    match: ["special-*"]
{profile}
"#
        );
        serde_json::from_value(serde_yaml::from_str::<Value>(&yaml).expect("yaml"))
            .expect("provider config")
    }

    const TOP: &str = "malformed_replies: {markers: [\"<|a|>\"], message: top, max_consecutive: 2}";
    const PROFILE: &str =
        "    malformed_replies: {markers: [\"<|b|>\"], message: profile, max_consecutive: 1}";

    #[test]
    fn a_profile_replaces_the_policy_whole() {
        let provider = load(TOP, PROFILE);
        provider.validate("").unwrap();
        let plain = provider
            .resolve_for_model("other")
            .malformed_replies
            .expect("config policy");
        assert_eq!(plain.markers, vec!["<|a|>".to_string()]);
        let special = provider
            .resolve_for_model("special-1")
            .malformed_replies
            .expect("profile policy");
        assert_eq!(special.markers, vec!["<|b|>".to_string()]);
        assert_eq!(special.max_consecutive, 1);
    }

    #[test]
    fn no_policy_is_the_default_and_serialises_nothing() {
        let provider = load("", "    extra: {}");
        assert!(provider.malformed_replies.is_none());
        let value = serde_json::to_value(&provider).unwrap();
        assert!(value.get("malformed_replies").is_none());
    }

    #[test]
    fn an_invalid_policy_fails_validation_in_the_entry_and_in_a_profile() {
        let bad_top = TOP.replace("max_consecutive: 2", "max_consecutive: 0");
        assert!(load(&bad_top, "    extra: {}").validate("").is_err());
        let bad_profile = PROFILE.replace("max_consecutive: 1", "max_consecutive: 9");
        assert!(load(TOP, &bad_profile).validate("").is_err());
    }
}

#[cfg(test)]
mod empty_replies_config_tests {
    use super::*;

    fn load(top: &str, profile: &str) -> ProviderConfig {
        let yaml = format!(
            r#"
family: chat_completions
transport: {{kind: remote_http, base_url: "https://example.invalid"}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
body_template: {{model: "{{model}}", messages: "{{messages}}", stream: "{{stream}}"}}
{top}
profiles:
  - name: special
    match: ["special-*"]
{profile}
"#
        );
        serde_json::from_value(serde_yaml::from_str::<Value>(&yaml).expect("yaml"))
            .expect("provider config")
    }

    const TOP: &str = "empty_replies: {message: top, max_consecutive: 2}";
    const PROFILE: &str = "    empty_replies: {message: profile, max_consecutive: 1}";

    #[test]
    fn a_profile_replaces_the_policy_whole() {
        let provider = load(TOP, PROFILE);
        provider.validate("").unwrap();
        let plain = provider
            .resolve_for_model("other")
            .empty_replies
            .expect("config policy");
        assert_eq!(plain.message, "top");
        let special = provider
            .resolve_for_model("special-1")
            .empty_replies
            .expect("profile policy");
        assert_eq!(special.message, "profile");
        assert_eq!(special.max_consecutive, 1);
    }

    #[test]
    fn no_policy_is_the_default_and_serialises_nothing() {
        let provider = load("", "    extra: {}");
        assert!(provider.empty_replies.is_none());
        let value = serde_json::to_value(&provider).unwrap();
        assert!(value.get("empty_replies").is_none());
    }

    #[test]
    fn an_invalid_policy_fails_validation_in_the_entry_and_in_a_profile() {
        let bad_top = TOP.replace("max_consecutive: 2", "max_consecutive: 0");
        assert!(load(&bad_top, "    extra: {}").validate("").is_err());
        let bad_profile = PROFILE.replace("max_consecutive: 1", "max_consecutive: 9");
        assert!(load(TOP, &bad_profile).validate("").is_err());
    }
}

#[cfg(test)]
mod setup_tiers_config_tests {
    use super::*;

    fn load(setup_tiers: &str) -> ProviderConfig {
        let yaml = format!(
            r#"
family: chat_completions
transport: {{kind: remote_http, base_url: "https://example.invalid"}}
schemas:
  streaming: {{mode: delta_merge}}
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
body_template: {{model: "{{model}}", messages: "{{messages}}", stream: "{{stream}}"}}
profiles:
  - name: priced
    match: ["priced-*"]
    spend_authority:
      billing_principal: p
      credential_authority_generation: g
      pricing_contract_subject: s
      tariff:
        schema_version: 2
        unit: usd
        pricing_generation: t
        input_per_million: "1"
        output_per_million: "5"
        covered_dimensions: [input_tokens, output_tokens]
  - name: zero
    match: ["zero-*"]
    spend_authority:
      billing_principal: p
      credential_authority_generation: g
      pricing_contract_subject: s
      tariff:
        schema_version: 2
        unit: usd
        pricing_generation: t
        input_per_million: "0"
        output_per_million: "0"
        covered_dimensions: [input_tokens, output_tokens]
  - name: plain
    match: ["plain-*"]
    extra: {{}}
{setup_tiers}
extra:
  setup:
    display_name: Fixture
    models:
      - {{name: priced-1, context_window: 100000}}
      - {{name: plain-1, context_window: 100000}}
"#
        );
        serde_json::from_value(serde_yaml::from_str::<Value>(&yaml).expect("yaml"))
            .expect("provider config")
    }

    #[test]
    fn a_setup_tier_on_a_tariffed_profile_validates_and_projects() {
        let provider = load("setup_tiers: {general: priced-1, high: priced-1}");
        provider.validate(" for 'fixture'").unwrap();
        let projection = provider.setup_projection("fixture").unwrap();
        let tiers: Vec<_> = projection
            .tiers
            .iter()
            .map(|tier| (tier.tier.as_str(), tier.model.as_str(), tier.context_window))
            .collect();
        assert_eq!(
            tiers,
            vec![
                ("general", "priced-1", 100_000),
                ("high", "priced-1", 100_000)
            ]
        );
        assert!(projection.tiers[0].spend.supports_finite_spend());
        // A resolved route carries no setup tiers, so it validates alone.
        provider
            .resolve_for_model("priced-1")
            .validate(" for model priced-1")
            .unwrap();
    }

    #[test]
    fn a_setup_tier_without_a_spend_profile_is_refused_at_load() {
        for (tiers, model) in [
            ("setup_tiers: {high: plain-1}", "plain-1"),
            ("setup_tiers: {high: nothing-1}", "nothing-1"),
            ("setup_tiers: {high: zero-1}", "zero-1"),
        ] {
            let error = load(tiers)
                .validate(" for 'fixture'")
                .unwrap_err()
                .to_string();
            assert!(error.contains("'fixture'"), "{error}");
            assert!(error.contains("setup_tiers.high"), "{error}");
            assert!(error.contains(model), "{error}");
        }
    }

    #[test]
    fn a_setup_tier_model_missing_from_the_setup_list_is_refused() {
        let provider = load("setup_tiers: {high: priced-2}");
        provider.validate("").unwrap();
        let error = provider
            .setup_projection("fixture")
            .unwrap_err()
            .to_string();
        assert!(error.contains("setup_tiers.high"), "{error}");
        assert!(error.contains("priced-2"), "{error}");
    }

    #[test]
    fn finite_spend_support_reads_the_matched_profile() {
        let provider = load("");
        assert_eq!(
            provider.finite_spend_support("priced-1"),
            FiniteSpendSupport::Tariff {
                input_per_million: Some(UsdNanos::parse_canonical("1").unwrap()),
                output_per_million: Some(UsdNanos::parse_canonical("5").unwrap()),
            }
        );
        assert_eq!(
            provider.finite_spend_support("plain-1"),
            FiniteSpendSupport::Unsupported
        );
        assert_eq!(
            provider.finite_spend_support("zero-1"),
            FiniteSpendSupport::Unsupported
        );
    }

    #[test]
    fn shipped_provider_setup_tiers_validate_and_project() {
        for (name, source) in [
            (
                "anthropic",
                include_str!(
                    "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/anthropic.yaml"
                ),
            ),
            (
                "deepseek",
                include_str!(
                    "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/deepseek.yaml"
                ),
            ),
            (
                "openrouter",
                include_str!(
                    "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/openrouter.yaml"
                ),
            ),
            (
                "zai",
                include_str!(
                    "../../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers/zai.yaml"
                ),
            ),
        ] {
            let provider: ProviderConfig =
                serde_json::from_value(serde_yaml::from_str::<Value>(source).unwrap())
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(!provider.setup_tiers.is_empty(), "{name} names setup tiers");
            provider
                .validate(&format!(" for '{name}'"))
                .unwrap_or_else(|error| panic!("{error:#}"));
            let projection = provider
                .setup_projection(name)
                .unwrap_or_else(|error| panic!("{error:#}"));
            assert!(
                projection
                    .tiers
                    .iter()
                    .all(|tier| tier.spend.supports_finite_spend()),
                "{name}"
            );
        }
    }
}
