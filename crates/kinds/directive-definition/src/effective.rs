use std::collections::HashMap;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Kind-owned typed view of the directive fields consumed during execution.
///
/// The generic composer preserves other fields owned by launch preparation and
/// the engine. [`parse_effective_header`] projects the composed mapping to this
/// exact surface before strict deserialization, so admission and runtime use
/// one implementation without teaching generic substrate directive semantics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectiveHeader {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    pub effects: DirectiveEffectClass,
    #[serde(default)]
    pub provider_contact: ProviderContact,
    #[serde(default)]
    pub limits: Option<LimitsSpec>,
    #[serde(default)]
    pub outputs: Option<Vec<OutputSpec>>,
    #[serde(default)]
    pub context: Option<HashMap<String, Vec<String>>>,
    #[serde(default)]
    pub hooks: Option<Vec<ryeos_runtime::HookDefinition>>,
    #[serde(default)]
    pub continuation: ContinuationConfig,
    #[serde(default)]
    pub return_nudge: ReturnNudge,
    /// Opt-in plan tool: absent means the directive has none.
    #[serde(default)]
    pub plan: Option<PlanSpec>,
    /// Opt-in delegation tools: absent means the directive can start none.
    #[serde(default)]
    pub delegates: Option<DelegateSpec>,
    /// Whether every provider turn must call a tool: `auto` (the default)
    /// leaves it to the model, `any` requires some call, and any other value
    /// names the one tool the model must call.
    #[serde(default)]
    pub tool_choice: ToolChoice,
    /// Require a tool call on the turn after a finish-check rejection.
    #[serde(default)]
    pub require_tool_after_rejection: bool,
}

/// Longest tool name a directive's `tool_choice` may name.
pub const TOOL_CHOICE_NAME_MAX_BYTES: usize = 128;

/// The signed header field `tool_choice`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ToolChoice {
    #[default]
    Auto,
    Any,
    Named(String),
}

impl ToolChoice {
    fn validate(&self) -> Result<()> {
        if let Self::Named(name) = self
            && (name.trim().is_empty()
                || name.len() > TOOL_CHOICE_NAME_MAX_BYTES
                || name.chars().any(|c| c.is_control() || c.is_whitespace()))
        {
            anyhow::bail!(
                "tool_choice must be `auto`, `any` or a tool name of 1..={TOOL_CHOICE_NAME_MAX_BYTES} bytes without whitespace or control characters"
            );
        }
        Ok(())
    }
}

impl Serialize for ToolChoice {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Auto => "auto",
            Self::Any => "any",
            Self::Named(name) => name,
        })
    }
}

impl<'de> Deserialize<'de> for ToolChoice {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "auto" => Self::Auto,
            "any" => Self::Any,
            _ => Self::Named(value),
        })
    }
}

/// A tool call one provider turn must make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequiredToolCall {
    Any,
    Named(String),
}

impl RequiredToolCall {
    pub fn form(&self) -> crate::ToolChoiceForm {
        match self {
            Self::Any => crate::ToolChoiceForm::Any,
            Self::Named(_) => crate::ToolChoiceForm::Named,
        }
    }
}

/// What a directive's signed header requires of its provider turns' tool calls.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequirement {
    #[serde(default)]
    pub tool_choice: ToolChoice,
    #[serde(default)]
    pub after_rejection: bool,
}

impl ToolRequirement {
    /// The call a provider turn must make. `after_rejection` is true for the
    /// turn that follows a finish-check rejection.
    pub fn required_call(&self, after_rejection: bool) -> Option<RequiredToolCall> {
        match &self.tool_choice {
            ToolChoice::Named(name) => Some(RequiredToolCall::Named(name.clone())),
            ToolChoice::Any => Some(RequiredToolCall::Any),
            ToolChoice::Auto if after_rejection && self.after_rejection => {
                Some(RequiredToolCall::Any)
            }
            ToolChoice::Auto => None,
        }
    }

    /// Every form of required call this requirement can ask for in a run.
    fn forms(&self) -> Vec<crate::ToolChoiceForm> {
        let mut forms = Vec::new();
        for call in [self.required_call(false), self.required_call(true)]
            .into_iter()
            .flatten()
        {
            let form = call.form();
            if !forms.contains(&form) {
                forms.push(form);
            }
        }
        forms
    }
}

impl DirectiveHeader {
    pub fn tool_requirement(&self) -> ToolRequirement {
        ToolRequirement {
            tool_choice: self.tool_choice.clone(),
            after_rejection: self.require_tool_after_rejection,
        }
    }
}

/// Refuse a directive that requires a tool call its provider's protocol
/// cannot express. Nothing falls back to asking for the call in prose.
pub fn validate_tool_choice_support(
    header: &DirectiveHeader,
    provider: &crate::ProviderConfig,
) -> Result<()> {
    let schema = provider
        .schemas
        .as_ref()
        .and_then(|schemas| schemas.tool_choice.as_ref());
    for form in header.tool_requirement().forms() {
        if schema.and_then(|schema| schema.fragment(form)).is_none() {
            anyhow::bail!(
                "the directive requires a tool call of form `{}` and the provider declares no schemas.tool_choice.{} for it",
                form.as_str(),
                form.as_str()
            );
        }
    }
    Ok(())
}

/// Ceilings the runtime puts on a directive's plan tool.
pub const PLAN_MAX_STEPS_CEILING: u32 = 64;
pub const PLAN_MAX_STEP_BYTES_CEILING: u32 = 512;

/// The signed header field `plan`: the bounds of this directive's plan tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanSpec {
    pub max_steps: u32,
    pub max_step_bytes: u32,
}

impl PlanSpec {
    pub fn validate(&self) -> Result<()> {
        if self.max_steps == 0 || self.max_steps > PLAN_MAX_STEPS_CEILING {
            anyhow::bail!(
                "plan.max_steps must be 1..={PLAN_MAX_STEPS_CEILING}, got {}",
                self.max_steps
            );
        }
        if self.max_step_bytes == 0 || self.max_step_bytes > PLAN_MAX_STEP_BYTES_CEILING {
            anyhow::bail!(
                "plan.max_step_bytes must be 1..={PLAN_MAX_STEP_BYTES_CEILING}, got {}",
                self.max_step_bytes
            );
        }
        Ok(())
    }
}

/// Ceilings the runtime puts on a directive's delegation tools.
pub const DELEGATE_MAX_REFS: usize = 16;
pub const DELEGATE_MAX_REF_BYTES: usize = 256;
pub const DELEGATE_MAX_WAIT_SECONDS: u64 = 900;
pub const DELEGATE_DEFAULT_WAIT_SECONDS: u64 = 120;

fn default_delegate_wait_seconds() -> u64 {
    DELEGATE_DEFAULT_WAIT_SECONDS
}

/// The signed header field `delegates`: which directives this directive may
/// start as delegates, whether it may finish while one is still running, and
/// how long it waits for the outstanding ones before it must finish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateSpec {
    /// Canonical `directive:` refs a `delegate` call may name; nothing else.
    pub refs: Vec<String>,
    /// With `true` the run may finish with delegates still running; their
    /// handles are recorded as detached. The default waits for them.
    #[serde(default)]
    pub detach: bool,
    /// The longest the run waits for outstanding delegates before it ends
    /// failed with `delegate_outstanding`.
    #[serde(default = "default_delegate_wait_seconds")]
    pub wait_seconds: u64,
}

impl DelegateSpec {
    pub fn validate(&self) -> Result<()> {
        if self.refs.is_empty() || self.refs.len() > DELEGATE_MAX_REFS {
            anyhow::bail!(
                "delegates.refs must hold 1..={DELEGATE_MAX_REFS} refs, got {}",
                self.refs.len()
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        for reference in &self.refs {
            let valid = reference.len() <= DELEGATE_MAX_REF_BYTES
                && reference
                    .strip_prefix("directive:")
                    .is_some_and(|rest| !rest.is_empty())
                && !reference
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace());
            if !valid {
                anyhow::bail!(
                    "delegates.refs entry `{}` must be a `directive:` ref of at most \
                     {DELEGATE_MAX_REF_BYTES} bytes with no whitespace",
                    reference.escape_debug()
                );
            }
            if !seen.insert(reference.as_str()) {
                anyhow::bail!("delegates.refs lists `{reference}` twice");
            }
        }
        if self.wait_seconds == 0 || self.wait_seconds > DELEGATE_MAX_WAIT_SECONDS {
            anyhow::bail!(
                "delegates.wait_seconds must be 1..={DELEGATE_MAX_WAIT_SECONDS}, got {}",
                self.wait_seconds
            );
        }
        Ok(())
    }
}

impl DirectiveHeader {
    fn validate(&self) -> Result<()> {
        if let Some(plan) = &self.plan {
            plan.validate()?;
        }
        if let Some(delegates) = &self.delegates {
            delegates.validate()?;
        }
        self.tool_choice.validate()?;
        for output in self.outputs.iter().flatten() {
            output.validate()?;
        }
        if let Some(hooks) = &self.hooks {
            for (index, hook) in hooks.iter().enumerate() {
                if hook.event == "continuation" && !self.continuation.enabled() {
                    anyhow::bail!(
                        "directive hooks[{index}] declares `continuation` while continuation is disabled"
                    );
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DirectiveEffectClass {
    #[default]
    Live,
    Recorded,
    Sealed,
}

impl DirectiveEffectClass {
    pub const fn admitted(self) -> Option<ryeos_effect_contract::EffectClass> {
        match self {
            Self::Live => None,
            Self::Recorded => Some(ryeos_effect_contract::EffectClass::Recorded),
            Self::Sealed => Some(ryeos_effect_contract::EffectClass::Sealed),
        }
    }

    pub const fn records_provider_calls(self) -> bool {
        !matches!(self, Self::Live)
    }
}

/// Author declaration about issuing this directive's model calls more than
/// once. `Repeatable` vouches that a second identical call has no effect
/// beyond its charge (no provider-hosted tools, no server-side state). It is
/// independent of [`DirectiveEffectClass`], which describes durable record and
/// replay of the answer.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderContact {
    #[default]
    Once,
    Repeatable,
}

/// Classes of provider failure after which it is unknown whether the provider
/// acted on the request. Closed set: each member is a classification outcome
/// of the runtime's provider stream.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum UnknownOutcomeClass {
    Timeout,
    Send,
    MidStream,
}

/// Signed execution-config policy for retrying after an unknown provider
/// outcome. Absence of the block means such outcomes are never retried.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UnknownOutcomeRetryPolicy {
    /// The first N retries of a turn may follow an unknown outcome.
    pub max_retries: u32,
    pub on: Vec<UnknownOutcomeClass>,
}

impl UnknownOutcomeRetryPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.on.is_empty() {
            anyhow::bail!("execution.unknown_outcome_retry.on must name at least one class");
        }
        let mut seen = Vec::with_capacity(self.on.len());
        for class in &self.on {
            if seen.contains(class) {
                anyhow::bail!("execution.unknown_outcome_retry.on lists a class twice");
            }
            seen.push(*class);
        }
        Ok(())
    }
}

/// Number of leading retries of one turn that may follow an unknown provider
/// outcome. Zero unless the directive declares [`ProviderContact::Repeatable`],
/// the selected provider is a remote transport, and the signed policy admits
/// retries. The launch preparer seals this value and the runtime derives the
/// same value, so both sides share one implementation.
pub fn unknown_outcome_retry_ceiling(
    header: &DirectiveHeader,
    provider: &crate::ProviderConfig,
    policy: Option<&UnknownOutcomeRetryPolicy>,
) -> u32 {
    match (header.provider_contact, &provider.transport, policy) {
        (
            ProviderContact::Repeatable,
            crate::ProviderTransportConfig::RemoteHttp { .. },
            Some(policy),
        ) => policy.max_retries,
        _ => 0,
    }
}

/// Top-level composed fields that form the execution-facing directive header.
pub const DIRECTIVE_EFFECTIVE_HEADER_KEYS: &[&str] = &[
    "name",
    "extends",
    "effects",
    "provider_contact",
    "limits",
    "outputs",
    "context",
    "hooks",
    "continuation",
    "return_nudge",
    "plan",
    "delegates",
    "tool_choice",
    "require_tool_after_rejection",
];

/// Parse the execution-facing header from one already-composed directive.
///
/// This function is intentionally independent of `KindComposedView`: callers
/// pass its `composed` value, keeping the kind definition below engine
/// resolution while ensuring every trust transition invokes the same parser.
pub fn parse_effective_header(composed: &Value) -> Result<DirectiveHeader> {
    let projected = match composed.as_object() {
        Some(map) => {
            let mut out = serde_json::Map::with_capacity(DIRECTIVE_EFFECTIVE_HEADER_KEYS.len());
            for &key in DIRECTIVE_EFFECTIVE_HEADER_KEYS {
                if let Some(value) = map.get(key) {
                    out.insert(key.to_owned(), value.clone());
                }
            }
            Value::Object(out)
        }
        None => composed.clone(),
    };
    let header: DirectiveHeader = serde_json::from_value(projected)
        .map_err(|error| anyhow!("deserialize composed directive header: {error}"))?;
    header.validate()?;
    Ok(header)
}

/// Derive the provider-effect authority from the same parsed directive header
/// consumed by the runtime. Transport ceilings are provider-owned and are
/// checked here before generic launch machinery seals the authority.
pub fn resolve_external_effect_authority(
    header: &DirectiveHeader,
    provider: &crate::ProviderConfig,
    unknown_outcome_policy: Option<&UnknownOutcomeRetryPolicy>,
) -> Result<ryeos_effect_contract::AdmittedExternalEffectAuthority> {
    let admitted_effect_class = header.effects.admitted();
    if admitted_effect_class
        .is_some_and(|requested| !provider.transport.effect_class_ceiling().permits(requested))
    {
        anyhow::bail!(
            "directive effect class exceeds the selected provider transport's admitted boundary"
        );
    }
    let family = serde_json::to_value(provider.family)?;
    let family = family
        .as_str()
        .ok_or_else(|| anyhow!("provider family did not serialize as a string"))?;
    let authority = ryeos_effect_contract::AdmittedExternalEffectAuthority {
        authority_family: family.to_owned(),
        admitted_effect_class,
        unknown_outcome_retry_ceiling: unknown_outcome_retry_ceiling(
            header,
            provider,
            unknown_outcome_policy,
        ),
    };
    authority.validate()?;
    Ok(authority)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum ReturnNudge {
    Flag(bool),
    Message(String),
}

impl Default for ReturnNudge {
    fn default() -> Self {
        Self::Flag(false)
    }
}

impl ReturnNudge {
    pub fn enabled(&self) -> bool {
        match self {
            Self::Flag(enabled) => *enabled,
            Self::Message(_) => true,
        }
    }

    pub fn message(&self, declared_outputs: &[String]) -> String {
        if let Self::Message(text) = self
            && !text.trim().is_empty()
        {
            return text.clone();
        }
        format!(
            "This directive declares structured outputs ({}) that have not been \
             emitted. Call the `directive_return` tool now with every declared \
             output. This is the final turn.",
            declared_outputs.join(", ")
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSpec {
    #[serde(default)]
    pub turns: Option<u32>,
    #[serde(default)]
    pub tool_calls: Option<u32>,
    #[serde(default)]
    pub tokens: Option<u64>,
    #[serde(default)]
    pub provider_request_body_bytes: Option<u64>,
    #[serde(default)]
    pub spend_usd: Option<ryeos_accounting::UsdNanos>,
    #[serde(default)]
    pub spawns: Option<u32>,
    #[serde(default)]
    pub depth: Option<u32>,
    #[serde(default)]
    pub duration_seconds: Option<u64>,
    /// Seconds before the run deadline's hard stop at which the model is told
    /// time is short. `0` omits the wrap-up notice.
    #[serde(default)]
    pub wrap_up_seconds: Option<u64>,
    /// This directive's share of the run deadline.
    #[serde(default)]
    pub deadline: Option<DeadlineSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeadlineSpec {
    /// Seconds this directive keeps for its own settling after its
    /// descendants are due.
    #[serde(default)]
    pub reserve_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum ContinuationConfig {
    Flag(bool),
    Enabled(ContinuationEnabled),
}

impl Default for ContinuationConfig {
    fn default() -> Self {
        Self::Flag(false)
    }
}

impl ContinuationConfig {
    pub fn enabled(&self) -> bool {
        match self {
            Self::Flag(enabled) => *enabled,
            Self::Enabled(_) => true,
        }
    }

    pub fn declared_carry_turns(&self) -> Option<u32> {
        match self {
            Self::Enabled(config) => config.carry_turns,
            Self::Flag(_) => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContinuationEnabled {
    #[serde(default)]
    pub carry_turns: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub r#type: Option<String>,
}

/// The JSON Schema type names an output's `type` may be.
pub const OUTPUT_TYPES: [&str; 7] = [
    "string", "number", "integer", "boolean", "object", "array", "null",
];

impl OutputSpec {
    /// An output's `type`, when it names one, is a JSON Schema type: the
    /// type the `directive_return` call's schema is built from.
    fn validate(&self) -> Result<()> {
        if let Some(kind) = &self.r#type
            && !OUTPUT_TYPES.contains(&kind.as_str())
        {
            anyhow::bail!(
                "output `{}` declares type `{kind}`; a type is one of {}",
                self.name,
                OUTPUT_TYPES.join(", ")
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn delegates_accepts_directive_refs_and_rejects_everything_else() {
        let ok = |value: serde_json::Value| {
            serde_json::from_value::<DelegateSpec>(value)
                .map_err(anyhow::Error::from)
                .and_then(|spec| spec.validate().map(|()| spec))
        };
        let spec = ok(json!({"refs": ["directive:team/reviewer"]})).unwrap();
        assert!(!spec.detach);
        assert_eq!(spec.wait_seconds, DELEGATE_DEFAULT_WAIT_SECONDS);
        assert!(ok(json!({"refs": ["directive:a/b"], "detach": true, "wait_seconds": 30})).is_ok());
        for bad in [
            json!({"refs": []}),
            json!({"refs": ["tool:a/b"]}),
            json!({"refs": ["directive:"]}),
            json!({"refs": ["directive:a b"]}),
            json!({"refs": ["directive:a/b", "directive:a/b"]}),
            json!({"refs": ["directive:a/b"], "wait_seconds": 0}),
            json!({"refs": ["directive:a/b"], "wait_seconds": DELEGATE_MAX_WAIT_SECONDS + 1}),
            json!({"refs": ["directive:a/b"], "unknown": 1}),
        ] {
            assert!(ok(bad.clone()).is_err(), "{bad}");
        }
        let many: Vec<String> = (0..=DELEGATE_MAX_REFS)
            .map(|n| format!("directive:a/{n}"))
            .collect();
        assert!(ok(json!({"refs": many})).is_err());
    }

    #[test]
    fn limits_accept_the_run_deadline_share_and_reject_unknown_deadline_keys() {
        let parsed = parse_effective_header(&json!({
            "limits": {
                "turns": 4,
                "wrap_up_seconds": 45,
                "deadline": {"reserve_seconds": 20},
            },
        }))
        .unwrap();
        let limits = parsed.limits.unwrap();
        assert_eq!(limits.wrap_up_seconds, Some(45));
        assert_eq!(limits.deadline.unwrap().reserve_seconds, Some(20));

        assert!(
            parse_effective_header(&json!({"limits": {"deadline": {"hold_back_ms": 5}}})).is_err(),
            "the hold-back is daemon-derived and not authorable"
        );
    }

    #[test]
    fn parser_projects_engine_owned_fields_and_keeps_strict_owned_shapes() {
        let parsed = parse_effective_header(&json!({
            "body": "engine-owned",
            "required_secrets": ["TOKEN"],
            "return_nudge": true,
            "outputs": [{"name": "answer"}],
        }))
        .unwrap();
        assert!(parsed.return_nudge.enabled());
        assert_eq!(parsed.outputs.unwrap()[0].name, "answer");

        let error = parse_effective_header(&json!({
            "outputs": [{"name": "answer", "unknown": true}],
        }))
        .unwrap_err();
        assert!(error.to_string().contains("unknown field"));

        for kind in OUTPUT_TYPES {
            parse_effective_header(&json!({"outputs": [{"name": "x", "type": kind}]}))
                .unwrap_or_else(|error| panic!("{kind} is an output type: {error:#}"));
        }
        let error = parse_effective_header(&json!({
            "outputs": [{"name": "answer"}, {"name": "x", "type": "list"}],
        }))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("output `x` declares type `list`"),
            "{error:#}"
        );

        let error = parse_effective_header(&json!({"effects": "durable"})).unwrap_err();
        assert!(error.to_string().contains("unknown variant"));
    }

    #[test]
    fn effect_authority_uses_the_parsed_class_and_provider_ceiling() {
        let header = parse_effective_header(&json!({"effects": "recorded"})).unwrap();
        assert!(header.effects.records_provider_calls());
        assert_eq!(
            header.effects.admitted(),
            Some(ryeos_effect_contract::EffectClass::Recorded)
        );

        let provider: crate::ProviderConfig = serde_json::from_value(json!({
            "family": "chat_completions", "capabilities": {"seed": true, "temperature": true}, "reviewed": "unreviewed",
            "transport": {
                "kind": "admitted_local_worker",
                "execute": "worker:fixtures/local-recorded",
                "effect_class_ceiling": "recorded"
            }
        }))
        .unwrap();
        let authority = resolve_external_effect_authority(&header, &provider, None).unwrap();
        assert_eq!(
            authority.admitted_effect_class,
            Some(ryeos_effect_contract::EffectClass::Recorded)
        );

        let sealed = parse_effective_header(&json!({"effects": "sealed"})).unwrap();
        let error = resolve_external_effect_authority(&sealed, &provider, None).unwrap_err();
        assert!(error.to_string().contains("exceeds"));
    }

    #[test]
    fn return_nudge_parses_flag_and_custom_message_forms() {
        let off = parse_effective_header(&json!({"name": "t"})).unwrap();
        assert!(!off.return_nudge.enabled());

        let flag = parse_effective_header(&json!({"return_nudge": true})).unwrap();
        let outputs = vec!["model_body".to_owned(), "notes".to_owned()];
        assert!(
            flag.return_nudge
                .message(&outputs)
                .contains("model_body, notes")
        );

        let custom = parse_effective_header(&json!({
            "return_nudge": "Call directive_return with the model.",
        }))
        .unwrap();
        assert_eq!(
            custom.return_nudge.message(&outputs),
            "Call directive_return with the model."
        );

        let blank = parse_effective_header(&json!({"return_nudge": "  "})).unwrap();
        assert!(blank.return_nudge.enabled());
        assert!(
            blank
                .return_nudge
                .message(&outputs)
                .contains("directive_return")
        );
    }

    #[test]
    fn hooks_use_the_typed_scalar_condition_grammar() {
        let parsed = parse_effective_header(&json!({
            "hooks": [{
                "id": "selected",
                "event": "after_step",
                "result": "control",
                "condition": "turn >= 2",
                "action": {"item_id": "tool:test/hook"},
            }],
        }))
        .unwrap();
        assert_eq!(parsed.hooks.unwrap().len(), 1);

        let error = parse_effective_header(&json!({
            "hooks": [{
                "id": "noncanonical",
                "event": "after_step",
                "result": "control",
                "condition": {"path": "turn", "op": "gte", "value": 2},
                "action": {"item_id": "tool:test/hook"},
            }],
        }))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("structured path/op/value conditions are not supported")
        );

        let disabled = parse_effective_header(&json!({
            "continuation": false,
            "hooks": [{
                "id": "never",
                "event": "continuation",
                "result": "control",
                "action": {"item_id": "tool:test/hook"},
            }],
        }))
        .unwrap_err();
        assert!(disabled.to_string().contains("continuation is disabled"));
    }

    fn provider_with(transport: serde_json::Value) -> crate::ProviderConfig {
        serde_json::from_value(json!({
            "family": "chat_completions", "capabilities": {"seed": true, "temperature": true}, "reviewed": "unreviewed",
            "transport": transport,
        }))
        .unwrap()
    }

    #[test]
    fn provider_contact_parses_and_defaults_to_once() {
        assert_eq!(
            parse_effective_header(&json!({})).unwrap().provider_contact,
            ProviderContact::Once
        );
        assert_eq!(
            parse_effective_header(&json!({"provider_contact": "repeatable"}))
                .unwrap()
                .provider_contact,
            ProviderContact::Repeatable
        );
        let error = parse_effective_header(&json!({"provider_contact": "twice"})).unwrap_err();
        assert!(error.to_string().contains("unknown variant"));
    }

    #[test]
    fn unknown_outcome_ceiling_truth_table() {
        let remote =
            provider_with(json!({"kind": "remote_http", "base_url": "https://example.test"}));
        let local = provider_with(json!({
            "kind": "admitted_local_worker",
            "execute": "worker:fixtures/local",
            "effect_class_ceiling": "recorded"
        }));
        let policy = UnknownOutcomeRetryPolicy {
            max_retries: 2,
            on: vec![UnknownOutcomeClass::MidStream],
        };
        let once = parse_effective_header(&json!({})).unwrap();
        let repeatable =
            parse_effective_header(&json!({"provider_contact": "repeatable"})).unwrap();

        assert_eq!(
            unknown_outcome_retry_ceiling(&once, &remote, Some(&policy)),
            0
        );
        assert_eq!(
            unknown_outcome_retry_ceiling(&repeatable, &remote, Some(&policy)),
            2
        );
        assert_eq!(unknown_outcome_retry_ceiling(&repeatable, &remote, None), 0);
        assert_eq!(
            unknown_outcome_retry_ceiling(&repeatable, &local, Some(&policy)),
            0
        );
        let authority =
            resolve_external_effect_authority(&repeatable, &remote, Some(&policy)).unwrap();
        assert_eq!(authority.unknown_outcome_retry_ceiling, 2);
        let authority = resolve_external_effect_authority(&once, &remote, Some(&policy)).unwrap();
        assert_eq!(authority.unknown_outcome_retry_ceiling, 0);
    }

    #[test]
    fn unknown_outcome_policy_validation() {
        let empty = UnknownOutcomeRetryPolicy {
            max_retries: 1,
            on: vec![],
        };
        assert!(empty.validate().is_err());
        let duplicate = UnknownOutcomeRetryPolicy {
            max_retries: 1,
            on: vec![UnknownOutcomeClass::Send, UnknownOutcomeClass::Send],
        };
        assert!(duplicate.validate().is_err());
        let ok = UnknownOutcomeRetryPolicy {
            max_retries: 1,
            on: vec![UnknownOutcomeClass::Timeout, UnknownOutcomeClass::MidStream],
        };
        ok.validate().unwrap();
        assert!(
            serde_json::from_value::<UnknownOutcomeRetryPolicy>(
                json!({"max_retries": 1, "on": ["nope"]})
            )
            .is_err()
        );
    }

    fn provider_with_tool_choice(tool_choice: serde_json::Value) -> crate::ProviderConfig {
        let mut value = json!({
            "family": "chat_completions", "capabilities": {"seed": true, "temperature": true}, "reviewed": "unreviewed",
            "transport": {"kind": "remote_http", "base_url": "https://example.invalid/v1"}
        });
        if !tool_choice.is_null() {
            value["schemas"] = json!({"tool_choice": tool_choice});
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn tool_choice_reads_auto_any_or_a_tool_name() {
        let header = parse_effective_header(&json!({})).unwrap();
        assert_eq!(header.tool_choice, ToolChoice::Auto);
        assert!(!header.require_tool_after_rejection);
        assert_eq!(header.tool_requirement().required_call(true), None);

        let any = parse_effective_header(&json!({"tool_choice": "any"})).unwrap();
        assert_eq!(
            any.tool_requirement().required_call(false),
            Some(RequiredToolCall::Any)
        );
        let named = parse_effective_header(&json!({"tool_choice": "lookup"})).unwrap();
        assert_eq!(
            named.tool_requirement().required_call(false),
            Some(RequiredToolCall::Named("lookup".into()))
        );
        assert_eq!(
            serde_json::to_value(&named.tool_choice).unwrap(),
            json!("lookup")
        );

        for bad in ["", "two words", "x\u{7}"] {
            assert!(
                parse_effective_header(&json!({"tool_choice": bad})).is_err(),
                "{bad:?} must be refused"
            );
        }
        let long = "t".repeat(TOOL_CHOICE_NAME_MAX_BYTES + 1);
        assert!(parse_effective_header(&json!({"tool_choice": long})).is_err());
    }

    #[test]
    fn a_rejection_requires_a_call_only_on_the_turn_after_it() {
        let header =
            parse_effective_header(&json!({"require_tool_after_rejection": true})).unwrap();
        let requirement = header.tool_requirement();
        assert_eq!(requirement.required_call(false), None);
        assert_eq!(requirement.required_call(true), Some(RequiredToolCall::Any));

        let named = parse_effective_header(
            &json!({"tool_choice": "lookup", "require_tool_after_rejection": true}),
        )
        .unwrap();
        assert_eq!(
            named.tool_requirement().required_call(true),
            Some(RequiredToolCall::Named("lookup".into())),
            "a named requirement stays named after a rejection"
        );
    }

    #[test]
    fn a_required_call_the_provider_cannot_express_is_refused() {
        let auto = parse_effective_header(&json!({})).unwrap();
        let any = parse_effective_header(&json!({"tool_choice": "any"})).unwrap();
        let after = parse_effective_header(&json!({"require_tool_after_rejection": true})).unwrap();
        let named = parse_effective_header(&json!({"tool_choice": "lookup"})).unwrap();

        let none = provider_with_tool_choice(serde_json::Value::Null);
        validate_tool_choice_support(&auto, &none).expect("auto needs nothing");
        for header in [&any, &after, &named] {
            let error = validate_tool_choice_support(header, &none).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("declares no schemas.tool_choice")
            );
        }

        let any_only = provider_with_tool_choice(json!({"any": {"tool_choice": "required"}}));
        validate_tool_choice_support(&any, &any_only).unwrap();
        validate_tool_choice_support(&after, &any_only).unwrap();
        let error = validate_tool_choice_support(&named, &any_only).unwrap_err();
        assert!(error.to_string().contains("schemas.tool_choice.named"));

        let both = provider_with_tool_choice(json!({
            "any": {"tool_choice": "required"},
            "named": {"tool_choice": {"type": "function", "function": {"name": "{name}"}}}
        }));
        validate_tool_choice_support(&named, &both).unwrap();
    }

    #[test]
    fn a_tool_choice_block_must_be_usable() {
        let check = |block: serde_json::Value| {
            serde_json::from_value::<crate::ToolChoiceSchemaConfig>(block)
                .unwrap()
                .validate("")
        };
        assert!(check(json!({})).is_err(), "neither form declared");
        assert!(
            check(json!({"any": "required"})).is_err(),
            "a fragment is a mapping"
        );
        assert!(
            check(json!({"named": {"tool_choice": {"name": "lookup"}}})).is_err(),
            "a named fragment carries the name placeholder"
        );
        assert!(check(json!({"named": {"tool_choice": {"name": "{name}"}}})).is_ok());
    }
}
