//! `models.options` — the model a thread or item runs with and the model
//! choices a continuation may rebind it to. A read: nothing is chosen, written or
//! spent here.
//!
//! For a thread, `current` is read from the facts sealed in its admitted launch
//! capsule, never from configuration as it is now. For an item, `current`
//! resolves the item's own `model` block against the routing a launch would
//! read. Each choice is one signed model binding item; the caller receives an
//! opaque option id for it and never the ref itself. Provider and model names
//! are data copied from the signed routing configuration: nothing here
//! compares or branches on a provider.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_engine::runtime_registry::ContinuationRebind;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_runtime::model_target::{
    EffortCeilingRefusal, EffortSchemaFacts, ModelTargetRefusal, ProviderEffortInputs,
    ReasoningConfig, SamplingConfig, judge_binding_effort, parse_reasoning,
    validate_context_window, validate_model_name, validate_nonempty, validate_provider_id,
};
use ryeos_state::objects::ThreadStatus;

/// The ref binding a model choice replaces.
pub const MODEL_BINDING: &str = "model";
/// Kind and id prefix of the signed model binding items.
const BINDING_KIND: &str = "directive";
const BINDING_PREFIX: &str = "ryeos/models/";
/// The routing config a launch reads its tier table from.
const ROUTING_PATH: &str = "ryeos-runtime/model_routing.yaml";
/// Where a provider's signed config lives, under the config root; the id is
/// appended with `.yaml`.
const PROVIDER_CONFIG_DIR: &str = "ryeos-runtime/model-providers";
/// The runtime fact whose signed `rebind_minimum` floors a rebind.
const MINIMUM_FACT: &str = "context_window";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub item_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Routing {
    #[serde(default)]
    pub tiers: BTreeMap<String, Tier>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Tier {
    pub provider: String,
    pub model: String,
    pub context_window: u64,
}

/// Accepts exactly the keys the launch's `ModelSpec` accepts, with the same
/// types; an unknown key or a malformed sampling block is refused.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelBlock {
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    context_window: Option<u64>,
    #[serde(default)]
    reasoning: Option<Value>,
    /// Validated by the parse only; options do not show sampling.
    #[serde(default)]
    #[allow(dead_code)]
    sampling: Option<SamplingConfig>,
}

/// A model as a launch resolves it.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub tier: Option<String>,
    pub provider: String,
    pub model: String,
    pub context_window: u64,
    pub reasoning: Value,
    /// The block's parsed reasoning policy, with its `max_effort` ceiling. The
    /// `reasoning` form above never carries the ceiling.
    pub policy: Option<ReasoningConfig>,
}

/// Why a choice is not enabled. Each is a fixed code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    NotExecutableByCaller,
    BindingUnresolvable,
    ModelTierNotFound,
    ContextWindowBelowCarryMinimum,
    ContinuationRebindNever,
    /// The thread's sealed contract states the binding with the word read
    /// before `by_capability`; a rebind of it is refused.
    ContinuationRebindOldWord,
    BindingUntrusted,
    /// The block carries a value the launch refuses; the code is the launch's
    /// own (`model_target_invalid` or `model_context_window_invalid`).
    Invalid(&'static str),
    /// The binding sets a `max_effort` ceiling against a provider that declares
    /// no effort `order`. The refusal's facts ride beside the reason.
    EffortOrderAbsent,
    /// The binding's effective effort (its own, else the provider's default) is
    /// above its `max_effort` ceiling.
    EffortAboveCeiling,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::NotExecutableByCaller => "not_executable_by_caller",
            Reason::BindingUnresolvable => "binding_unresolvable",
            Reason::ModelTierNotFound => "model_tier_not_found",
            Reason::ContextWindowBelowCarryMinimum => "context_window_below_carry_minimum",
            Reason::ContinuationRebindNever => "continuation_rebind_never",
            Reason::ContinuationRebindOldWord => {
                ryeos_app::state_store::CONTINUATION_REBIND_OLD_WORD
            }
            Reason::BindingUntrusted => "binding_untrusted",
            Reason::Invalid(code) => code,
            Reason::EffortOrderAbsent => "effort_order_absent",
            Reason::EffortAboveCeiling => "effort_above_ceiling",
        }
    }
}

/// What the runtime's signed contract says about replacing the model binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RebindRule {
    /// The signed `continuation_rebind` value of the model binding, carried
    /// whole so that every judgement over it is an exhaustive match.
    pub rebind: ContinuationRebind,
    pub carry_minimum: Option<u64>,
}

impl RebindRule {
    /// Whether the runtime's contract lets the binding be replaced. Who may
    /// is the service's to judge, never this rule's.
    pub fn rebindable(&self) -> bool {
        match self.rebind {
            ContinuationRebind::Never | ContinuationRebind::SealedOldWord => false,
            ContinuationRebind::ByCapability => true,
        }
    }

    /// Why the binding cannot be replaced, or `None` when it can.
    pub fn sealed_reason(&self) -> Option<Reason> {
        match self.rebind {
            ContinuationRebind::Never => Some(Reason::ContinuationRebindNever),
            ContinuationRebind::SealedOldWord => Some(Reason::ContinuationRebindOldWord),
            ContinuationRebind::ByCapability => None,
        }
    }
}

/// The sealed side of a thread's launch.
#[derive(Debug, Clone)]
pub struct Sealed {
    /// The sealed runtime facts, a mapping name to value.
    pub facts: Value,
    /// The canonical ref sealed at the model binding.
    pub model_ref: Option<String>,
    /// The rule of the runtime descriptor sealed with the launch.
    pub rule: RebindRule,
}

/// Which runtime contract declares the model binding a choice is judged
/// against: the one sealed with a thread, or the one that serves an item kind.
#[derive(Debug, Clone, Copy)]
pub enum BindingScope<'a> {
    Thread(&'a str),
    Kind(&'a str),
}

/// Where the answer's data comes from. The daemon's source reads the engine
/// and the state store; a test supplies fixed data.
pub trait OptionsSource {
    fn routing(&self) -> Result<Routing, HandlerError>;
    /// Canonical refs of the signed model binding items, sorted.
    fn binding_refs(&self) -> Result<Vec<String>, HandlerError>;
    /// The `model` block of an item: `Ok(None)` when it has none and
    /// `Err(NotFound)` when the item does not resolve.
    fn model_block(&self, item_ref: &str) -> Result<Option<Value>, HandlerError>;
    /// Whether a launch under the contract of `scope` admits the item at the
    /// model binding. The daemon's source answers by the launch's own
    /// admission function (`binding_item_admitted`), so this read and the
    /// launch cannot disagree. Listing verifies nothing, so an installed
    /// binding the launch would refuse is listed but must not be offered.
    fn is_trusted(&self, item_ref: &str, scope: BindingScope<'_>) -> Result<bool, HandlerError>;
    /// The rule of the runtime that serves `kind` now.
    fn runtime_rule(&self, kind: &str) -> Result<RebindRule, HandlerError>;
    /// The sealed launch of a thread; `None` when it has no managed launch.
    fn sealed(&self, thread_id: &str) -> Result<Option<Sealed>, HandlerError>;
    /// The effort schema a request for `model` on `provider_id` runs under,
    /// resolved from the provider's signed config the way the launch resolves
    /// it (`ProviderEffortInputs::effective_effort_schema`). `Ok(None)` when
    /// the provider declares none or has no config.
    fn effort_schema(
        &self,
        provider_id: &str,
        model: &str,
    ) -> Result<Option<EffortSchemaFacts>, HandlerError>;
}

fn internal(error: impl std::fmt::Display) -> HandlerError {
    HandlerError::Internal(format!("{error:#}"))
}

/// A stable id for a choice that carries no part of its ref: a digest of the
/// ref under a fixed label.
pub fn option_id(reference: &str) -> String {
    let digest = lillux::sha256_hex(format!("ryeos:models/options:v1:{reference}").as_bytes());
    format!("opt_{}", &digest[..16])
}

impl From<ModelTargetRefusal> for Reason {
    fn from(refusal: ModelTargetRefusal) -> Self {
        Reason::Invalid(refusal.code)
    }
}

/// The `{mode, effort}` normal form of a parsed reasoning policy.
fn reasoning_normal_form(config: &ReasoningConfig) -> Value {
    json!({
        "mode": serde_json::to_value(config.mode).unwrap_or(Value::Null),
        "effort": config.effort,
    })
}

/// `mode` and `effort` of a sealed reasoning fact, or null. Sealed facts were
/// validated by the launch; a block is parsed strictly by `resolve_block`.
fn normalise_reasoning(value: Option<&Value>) -> Value {
    let Some(object) = value.and_then(Value::as_object) else {
        return Value::Null;
    };
    json!({
        "mode": object.get("mode").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
        "effort": object.get("effort").filter(|v| v.is_string()).cloned().unwrap_or(Value::Null),
    })
}

/// Resolve a `model` block against the routing, as a launch does.
pub fn resolve_block(block: &Value, routing: &Routing) -> Result<Target, Reason> {
    // A block the launch's model-spec parse refuses (not a mapping, a field of
    // the wrong type) is `model_target_invalid` there, so it is here.
    let block: ModelBlock = serde_json::from_value(block.clone())
        .map_err(|_| Reason::Invalid("model_target_invalid"))?;
    let explicit = [
        block.provider.is_some(),
        block.name.is_some(),
        block.context_window.is_some(),
    ];
    // The launch parses the whole model spec first, so a malformed reasoning
    // value is refused before any shape check.
    let policy = match block.reasoning.as_ref() {
        Some(value) => Some(parse_reasoning(value)?),
        None => None,
    };
    let reasoning = policy
        .as_ref()
        .map(reasoning_normal_form)
        .unwrap_or(Value::Null);
    match block.tier {
        Some(tier) => {
            if explicit.iter().any(|present| *present) {
                return Err(Reason::BindingUnresolvable);
            }
            let routed = routing.tiers.get(&tier).ok_or(Reason::ModelTierNotFound)?;
            validate_nonempty("tier provider", &routed.provider)?;
            validate_model_name("tier model", &routed.model)?;
            validate_context_window(routed.context_window)?;
            validate_provider_id(&routed.provider)?;
            Ok(Target {
                tier: Some(tier),
                provider: routed.provider.clone(),
                model: routed.model.clone(),
                context_window: routed.context_window,
                reasoning,
                policy,
            })
        }
        None => match (block.provider, block.name, block.context_window) {
            (Some(provider), Some(model), Some(context_window)) => {
                validate_nonempty("model.provider", &provider)?;
                validate_model_name("model.name", &model)?;
                validate_context_window(context_window)?;
                validate_provider_id(&provider)?;
                Ok(Target {
                    tier: None,
                    provider,
                    model,
                    context_window,
                    reasoning,
                    policy,
                })
            }
            _ => Err(Reason::BindingUnresolvable),
        },
    }
}

/// Why a choice is disabled, or `None` when it is enabled: the runtime's
/// word first, then the choice's own reasons. Every caller the service
/// admitted sees the same answer; whether a caller may rebind is judged when
/// a rebind is asked for.
pub fn reason_for(
    executable: bool,
    target: &Result<Target, Reason>,
    rule: RebindRule,
) -> Option<Reason> {
    if let Some(reason) = rule.sealed_reason() {
        return Some(reason);
    }
    let carry_minimum = rule.carry_minimum;
    if !executable {
        return Some(Reason::NotExecutableByCaller);
    }
    match target {
        Err(reason) => Some(*reason),
        Ok(target) if carry_minimum.is_some_and(|minimum| target.context_window < minimum) => {
            Some(Reason::ContextWindowBelowCarryMinimum)
        }
        Ok(_) => None,
    }
}

/// When a rebind takes effect: a thread that has not settled keeps its model
/// until its next continuation.
pub fn applies_for(status: &str) -> &'static str {
    match ThreadStatus::from_str_lossy(status) {
        Some(
            ThreadStatus::Completed
            | ThreadStatus::Failed
            | ThreadStatus::Cancelled
            | ThreadStatus::Killed
            | ThreadStatus::TimedOut
            | ThreadStatus::Continued,
        ) => "now",
        _ => "next_continuation",
    }
}

struct Row {
    reference: String,
    target: Result<Target, Reason>,
    reason: Option<Reason>,
    /// The facts of an effort refusal, when `reason` is one.
    effort: Option<EffortCeilingRefusal>,
}

/// Judge a resolved target's effort ceiling over the provider's effort schema,
/// with the function the launch calls. `Ok(None)` when it is admissible or sets
/// no ceiling (nothing is read then).
pub fn judge_target_effort(
    source: &dyn OptionsSource,
    target: &Target,
) -> Result<Option<EffortCeilingRefusal>, HandlerError> {
    let Some(policy) = target.policy.as_ref() else {
        return Ok(None);
    };
    if policy.max_effort.is_none() {
        return Ok(None);
    }
    let facts = source.effort_schema(&target.provider, &target.model)?;
    Ok(judge_binding_effort(&target.provider, Some(policy), facts.as_ref()).err())
}

/// The reason a refused effort ceiling is listed under: the two typed codes,
/// and the launch's own code for any other refusal the shared judgement gives.
pub fn effort_reason(refusal: &EffortCeilingRefusal) -> Reason {
    match refusal.code {
        "effort_order_absent" => Reason::EffortOrderAbsent,
        "effort_above_ceiling" => Reason::EffortAboveCeiling,
        other => Reason::Invalid(other),
    }
}

/// The structured facts of an effort refusal: the same fields the launch
/// carries as its refusal details.
pub fn effort_refusal_json(refusal: &EffortCeilingRefusal) -> Value {
    json!({
        "provider_id": refusal.provider_id,
        "requested": refusal.requested,
        "ceiling": refusal.ceiling,
        "order": refusal.order,
    })
}

fn row_json(row: &Row) -> Value {
    let mut entry = json!({
        "option_id": option_id(&row.reference),
        "tier": Value::Null,
        "provider": Value::Null,
        "model": Value::Null,
        "context_window": Value::Null,
        "enabled": row.reason.is_none(),
    });
    if let Ok(target) = &row.target {
        entry["tier"] = json!(target.tier);
        entry["provider"] = json!(target.provider);
        entry["model"] = json!(target.model);
        entry["context_window"] = json!(target.context_window);
    }
    if let Some(reason) = row.reason {
        entry["reason"] = json!(reason.code());
        if let Some(refusal) = &row.effort {
            entry["reason_detail"] = effort_refusal_json(refusal);
        }
    }
    entry
}

fn target_json(target: &Target) -> Value {
    json!({
        "tier": target.tier,
        "provider": target.provider,
        "model": target.model,
        "context_window": target.context_window,
        "reasoning": target.reasoning,
    })
}

/// Whether the caller holds the execute capability on `reference`.
fn can_execute(reference: &str, ctx: &HandlerContext, state: &AppState) -> bool {
    let Ok(canonical) = ryeos_engine::canonical_ref::CanonicalRef::parse(reference) else {
        return false;
    };
    let required =
        ryeos_runtime::authorizer::canonical_cap(&canonical.kind, &canonical.bare_id, "execute");
    state
        .authorizer
        .authorize(
            &ctx.scopes,
            &ryeos_runtime::authorizer::AuthorizationPolicy::require(&required),
        )
        .is_ok()
}

fn choice_rows(
    source: &dyn OptionsSource,
    routing: &Routing,
    rule: RebindRule,
    scope: BindingScope<'_>,
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<Vec<Row>, HandlerError> {
    if !rule.rebindable() {
        return Ok(Vec::new());
    }
    let mut rows = Vec::new();
    for reference in source.binding_refs()? {
        let target = match source.model_block(&reference) {
            Ok(Some(block)) => {
                if source.is_trusted(&reference, scope)? {
                    resolve_block(&block, routing)
                } else {
                    Err(Reason::BindingUntrusted)
                }
            }
            Ok(None) | Err(HandlerError::NotFound) => Err(Reason::BindingUnresolvable),
            Err(error) => return Err(error),
        };
        let executable = can_execute(&reference, ctx, state);
        let mut reason = reason_for(executable, &target, rule);
        // An effort the launch would refuse is listed disabled with the
        // launch's code and facts. Only a choice that is otherwise enabled is
        // judged, so a caller shown another reason learns nothing of a provider.
        let mut effort = None;
        if reason.is_none()
            && let Ok(resolved) = &target
            && let Some(refusal) = judge_target_effort(source, resolved)?
        {
            reason = Some(effort_reason(&refusal));
            effort = Some(refusal);
        }
        rows.push(Row {
            reference,
            target,
            reason,
            effort,
        });
    }
    Ok(rows)
}

/// A reference that does not parse is refused with its own stable code.
fn invalid_item_ref(error: impl std::fmt::Display) -> HandlerError {
    typed_refusal(
        "model_options_item_ref_invalid",
        400,
        format!("item_ref is not a canonical reference: {error}"),
    )
}

fn config_refusal(reason: Reason) -> HandlerError {
    typed_refusal(
        reason.code(),
        409,
        "the model could not be resolved from the signed routing",
    )
}

/// The answer for one request over `source`.
pub fn answer(
    req: Request,
    ctx: &HandlerContext,
    state: &AppState,
    source: &dyn OptionsSource,
) -> Result<Value, HandlerError> {
    ctx.require_verified()?;
    let (thread_id, item_ref) = match (req.thread_id.as_deref(), req.item_ref.as_deref()) {
        (Some(thread_id), None) => (Some(thread_id), None),
        (None, Some(item_ref)) => (None, Some(item_ref)),
        _ => {
            return Err(typed_refusal(
                "model_options_target_required",
                400,
                "state exactly one of thread_id or item_ref",
            ));
        }
    };
    if let Some(thread_id) = thread_id {
        // The item's owner block resolves the thread and the gate has judged
        // the caller at its owner: a caller whose scope does not reach it was
        // answered `not_found` before this ran.
        let detail = state
            .state_store
            .get_thread(thread_id)
            .map_err(internal)?
            .ok_or(HandlerError::NotFound)?;
        let no_binding = || {
            typed_refusal(
                "thread_has_no_model_binding",
                409,
                "this thread was not launched with a model binding",
            )
        };
        let sealed = source.sealed(thread_id)?.ok_or_else(no_binding)?;
        let sealed_ref = sealed.model_ref.clone().ok_or_else(no_binding)?;
        let rows = if sealed.rule.rebindable() {
            let routing = source.routing()?;
            choice_rows(
                source,
                &routing,
                sealed.rule,
                BindingScope::Thread(thread_id),
                ctx,
                state,
            )?
        } else {
            Vec::new()
        };
        let matched = rows.iter().find(|row| row.reference == sealed_ref);
        let facts = &sealed.facts;
        let current = json!({
            "tier": matched.and_then(|row| row.target.as_ref().ok()).and_then(|t| t.tier.clone()),
            "provider": facts.get("provider_id"),
            "model": facts.get("model_name"),
            "context_window": facts.get("context_window"),
            "reasoning": normalise_reasoning(facts.get("reasoning")),
        });
        return Ok(json!({
            "target": "thread",
            "rebindable": sealed.rule.rebindable(),
            "applies": applies_for(&detail.status),
            "carry_minimum": sealed.rule.carry_minimum,
            "current": current,
            "current_option_id": matched.map(|row| option_id(&row.reference)),
            "choices": rows.iter().map(row_json).collect::<Vec<_>>(),
        }));
    }

    let item_ref = item_ref.expect("exactly one target");
    let canonical =
        ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref).map_err(invalid_item_ref)?;
    // An item the caller may not execute is not described to it.
    if !can_execute(item_ref, ctx, state) {
        return Err(HandlerError::NotFound);
    }
    let rule = source.runtime_rule(&canonical.kind)?;
    let routing = source.routing()?;
    let block = source.model_block(item_ref)?;
    let (current, unavailable) = match &block {
        Some(block) => (
            Some(resolve_block(block, &routing).map_err(config_refusal)?),
            None,
        ),
        None => (None, Some("model_comes_from_the_binding")),
    };
    let rows = choice_rows(
        source,
        &routing,
        rule,
        BindingScope::Kind(&canonical.kind),
        ctx,
        state,
    )?;
    let mut response = json!({
        "target": "item",
        "rebindable": rule.rebindable(),
        "applies": "now",
        "carry_minimum": rule.carry_minimum,
        "current": current.as_ref().map(target_json),
        "current_option_id": Value::Null,
        "choices": rows.iter().map(row_json).collect::<Vec<_>>(),
    });
    if let Some(reason) = unavailable {
        response["current_unavailable"] = json!(reason);
    }
    Ok(response)
}

/// Whether a rebind of `thread_id` to `new_ref` at the model binding names a
/// choice the options read lists as enabled for that thread. It judges with
/// the same rows and the same reasons the read answers with. A thread with no sealed model binding, or whose
/// runtime does not let the binding be replaced, offers nothing.
///
/// The refusal is `model_choice_not_offered` (409). It names the opaque option
/// id of the refused ref, never the ref, and a `reason` when the ref is listed
/// but disabled.
pub fn model_choice_offered(
    source: &dyn OptionsSource,
    thread_id: &str,
    new_ref: &str,
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<(), HandlerError> {
    let refuse = |reason: &str| {
        let code = "model_choice_not_offered";
        HandlerError::Structured {
            code: code.to_owned(),
            status: 409,
            body: json!({
                "code": code,
                "error": "the model is not one of the choices offered for this thread",
                "retryable": false,
                "option_id": option_id(new_ref),
                "reason": reason,
            }),
        }
    };
    let Some(sealed) = source.sealed(thread_id)? else {
        return Err(refuse("not_listed"));
    };
    if let Some(reason) = sealed.rule.sealed_reason() {
        return Err(refuse(reason.code()));
    }
    let routing = source.routing()?;
    let rows = choice_rows(
        source,
        &routing,
        sealed.rule,
        BindingScope::Thread(thread_id),
        ctx,
        state,
    )?;
    match rows.iter().find(|row| row.reference == new_ref) {
        Some(row) => match row.reason {
            None => Ok(()),
            Some(reason) => Err(refuse(reason.code())),
        },
        None => Err(refuse("not_listed")),
    }
}

/// The daemon's source: the engine for routing, items and runtimes, the state
/// store for a thread's sealed capsule.
pub struct EngineSource<'a> {
    pub state: &'a AppState,
}

fn rule_of(runtime: &ryeos_engine::runtime_registry::RuntimeYaml) -> RebindRule {
    let contract = &runtime.launch_contract;
    RebindRule {
        rebind: contract
            .ref_bindings
            .get(MODEL_BINDING)
            .map(|binding| binding.continuation_rebind)
            .unwrap_or_default(),
        carry_minimum: contract
            .runtime_facts
            .get(MINIMUM_FACT)
            .and_then(|fact| fact.rebind_minimum),
    }
}

impl EngineSource<'_> {
    /// The effective item of a ref, read projectless. An item that does not
    /// resolve is not found.
    fn effective(
        &self,
        item_ref: &str,
    ) -> Result<ryeos_engine::engine::EffectiveItem, HandlerError> {
        let item_ref =
            ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref).map_err(invalid_item_ref)?;
        self.state
            .engine
            .effective_item(ryeos_engine::engine::EffectiveItemRequest {
                logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
                ),
                item_ref,
                expected_kind: None,
                project_root: None,
                subject_resolution_authority:
                    ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            })
            .map_err(|_| HandlerError::NotFound)
    }
}

impl OptionsSource for EngineSource<'_> {
    fn routing(&self) -> Result<Routing, HandlerError> {
        let value = self
            .state
            .engine
            .load_trusted_node_over_bundle_config(ROUTING_PATH)
            .map_err(internal)?
            .ok_or_else(|| {
                typed_refusal(
                    "model_routing_missing",
                    409,
                    "no model routing is configured on this node",
                )
            })?;
        serde_json::from_value(value).map_err(|_| {
            typed_refusal(
                "model_routing_invalid",
                409,
                "the model routing configuration is invalid",
            )
        })
    }

    fn binding_refs(&self) -> Result<Vec<String>, HandlerError> {
        Ok(self
            .state
            .engine
            .installed_item_ids(BINDING_KIND, BINDING_PREFIX)
            .map_err(internal)?
            .into_iter()
            .map(|id| format!("{BINDING_KIND}:{id}"))
            .collect())
    }

    fn model_block(&self, item_ref: &str) -> Result<Option<Value>, HandlerError> {
        let effective = self.effective(item_ref)?;
        Ok(effective
            .composed_value
            .get(MODEL_BINDING)
            .filter(|value| value.is_object())
            .cloned())
    }

    fn is_trusted(&self, item_ref: &str, scope: BindingScope<'_>) -> Result<bool, HandlerError> {
        let declaration = match scope {
            BindingScope::Thread(thread_id) => {
                sealed_launch(self.state, thread_id)?.and_then(|(_, runtime)| {
                    runtime
                        .launch_contract
                        .ref_bindings
                        .get(MODEL_BINDING)
                        .cloned()
                })
            }
            BindingScope::Kind(kind) => {
                self.state
                    .engine
                    .runtimes
                    .lookup_for(kind)
                    .ok()
                    .and_then(|runtime| {
                        runtime
                            .yaml
                            .launch_contract
                            .ref_bindings
                            .get(MODEL_BINDING)
                            .cloned()
                    })
            }
        };
        let Some(declaration) = declaration else {
            return Ok(false);
        };
        let effective = self.effective(item_ref)?;
        Ok(
            ryeos_executor::execution::launch_preparation::binding_item_admitted(
                &self.state.engine.kinds,
                Some(&*self.state.node_policy),
                MODEL_BINDING,
                &effective.canonical_ref,
                effective.provenance.root.source_space,
                effective.trust_class,
                &declaration,
            )
            .is_ok(),
        )
    }

    fn runtime_rule(&self, kind: &str) -> Result<RebindRule, HandlerError> {
        Ok(self
            .state
            .engine
            .runtimes
            .lookup_for(kind)
            .map(|runtime| rule_of(&runtime.yaml))
            .unwrap_or_default())
    }

    fn effort_schema(
        &self,
        provider_id: &str,
        model: &str,
    ) -> Result<Option<EffortSchemaFacts>, HandlerError> {
        // The launch's own rule, shared: an id it refuses names no file. (The
        // options read refuses such an id in `resolve_block` before this point.)
        if validate_provider_id(provider_id).is_err() {
            return Ok(None);
        }
        // The same trusted loader the routing read uses: every layer verified.
        let Some(value) = self
            .state
            .engine
            .load_trusted_node_over_bundle_config(&format!(
                "{PROVIDER_CONFIG_DIR}/{provider_id}.yaml"
            ))
            .map_err(internal)?
        else {
            return Ok(None);
        };
        let inputs: ProviderEffortInputs = serde_json::from_value(value).map_err(|_| {
            typed_refusal(
                "provider_config_invalid",
                409,
                "a provider configuration is invalid",
            )
        })?;
        Ok(inputs.effective_effort_schema(model))
    }

    fn sealed(&self, thread_id: &str) -> Result<Option<Sealed>, HandlerError> {
        let Some((prepared_runtime_launch, runtime)) = sealed_launch(self.state, thread_id)? else {
            return Ok(None);
        };
        Ok(Some(Sealed {
            facts: prepared_runtime_launch
                .get("runtime_facts")
                .cloned()
                .unwrap_or(Value::Null),
            model_ref: prepared_runtime_launch
                .get("binding_records")
                .and_then(|records| records.get(MODEL_BINDING))
                .and_then(|record| record.get("canonical_ref"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            rule: rule_of(&runtime),
        }))
    }
}

/// The sealed prepared launch and the runtime descriptor a thread was admitted
/// with, or `None` when it was not admitted under a managed runtime.
fn sealed_launch(
    state: &AppState,
    thread_id: &str,
) -> Result<Option<(Value, ryeos_engine::runtime_registry::RuntimeYaml)>, HandlerError> {
    let Some(capsule) = state
        .state_store
        .admitted_launch_capsule(thread_id)
        .map_err(internal)?
    else {
        return Ok(None);
    };
    let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
        prepared_runtime_launch,
        runtime_descriptor_document,
        ..
    } = &capsule.execution_closure
    else {
        return Ok(None);
    };
    let runtime: ryeos_engine::runtime_registry::RuntimeYaml = serde_yaml::from_str(
        &lillux::signature::strip_signature_lines(runtime_descriptor_document),
    )
    .map_err(internal)?;
    Ok(Some((prepared_runtime_launch.clone(), runtime)))
}

/// What the runtime contract sealed with a thread declares as
/// `continuation_rebind` for each ref binding name, or `None` when the thread
/// has no sealed managed runtime. A name the contract does not declare is not
/// in the map and is judged `never`.
pub fn declared_continuation_rebinds(
    state: &AppState,
    thread_id: &str,
) -> Result<Option<BTreeMap<String, ContinuationRebind>>, HandlerError> {
    Ok(sealed_launch(state, thread_id)?.map(|(_, runtime)| {
        runtime
            .launch_contract
            .ref_bindings
            .iter()
            .map(|(name, binding)| (name.clone(), binding.continuation_rebind))
            .collect()
    }))
}

/// Judge a requested rebind by what the sealed contract declares for each
/// requested name, before anything about the request's values is read. A name
/// declared `never`, or not declared at all, is refused to everyone
/// (`continuation_rebind_never`); a name the thread's contract states with the
/// old word is refused (`continuation_rebind_old_word`), naming the step; a
/// name declared `by_capability` passes, since the service the rebind arrives
/// through has judged who may. The judgement is of the names alone, so a
/// malformed ref, the current binding and an offered choice all get the same
/// answer.
pub fn judge_requested_rebind<'a>(
    declared: Option<&BTreeMap<String, ContinuationRebind>>,
    requested_names: impl IntoIterator<Item = &'a str>,
) -> Result<(), HandlerError> {
    for name in requested_names {
        let value = declared
            .and_then(|declared| declared.get(name))
            .copied()
            .unwrap_or_default();
        match value {
            ContinuationRebind::Never => {
                return Err(typed_refusal(
                    Reason::ContinuationRebindNever.code(),
                    403,
                    "this binding cannot be replaced on a continuation",
                ));
            }
            ContinuationRebind::SealedOldWord => {
                return Err(typed_refusal(
                    Reason::ContinuationRebindOldWord.code(),
                    409,
                    "this thread was admitted under a runtime contract whose rebind word is no \
                     longer read: continue it without a rebind, or launch it afresh",
                ));
            }
            ContinuationRebind::ByCapability => {}
        }
    }
    Ok(())
}

pub async fn handle(
    req: Request,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    answer(req, &ctx, &state, &EngineSource { state: &state })
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:models/options",
    endpoint: "models.options",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};

#[cfg(test)]
mod tests {
    use super::*;

    fn routing() -> Routing {
        serde_json::from_value(json!({"tiers": {
            "big": {"provider": "p1", "model": "m-big", "context_window": 200000},
            "small": {"provider": "p2", "model": "m-small", "context_window": 8000},
        }}))
        .unwrap()
    }

    #[test]
    fn option_ids_are_stable_opaque_and_distinct() {
        let a = option_id("directive:ryeos/models/big");
        assert_eq!(a, option_id("directive:ryeos/models/big"));
        assert_ne!(a, option_id("directive:ryeos/models/small"));
        assert!(a.starts_with("opt_") && a.len() == 20);
        assert!(!a.contains("models") && !a.contains("big"));
    }

    #[test]
    fn the_model_block_parse_is_strict_like_the_launch() {
        for block in [
            json!({"tier": "big", "extra": 1}),
            json!({"tier": "big", "sampling": {"temp": 1}}),
            json!({"tier": "big", "sampling": {"temperature": "hot"}}),
        ] {
            assert_eq!(
                resolve_block(&block, &routing()),
                Err(Reason::Invalid("model_target_invalid")),
                "{block}"
            );
        }
        let ok = resolve_block(
            &json!({"tier": "big", "sampling": {"temperature": 0.2, "seed": 3}}),
            &routing(),
        )
        .unwrap();
        assert_eq!(ok.model, "m-big");
    }

    #[test]
    fn a_tier_block_resolves_against_the_routing() {
        let target = resolve_block(&json!({"tier": "big"}), &routing()).unwrap();
        assert_eq!(target.tier.as_deref(), Some("big"));
        assert_eq!(target.model, "m-big");
        assert_eq!(target.context_window, 200000);
        assert_eq!(
            resolve_block(&json!({"tier": "nope"}), &routing()),
            Err(Reason::ModelTierNotFound)
        );
    }

    #[test]
    fn an_explicit_block_needs_all_three_and_excludes_a_tier() {
        let full = json!({"provider": "p", "name": "m", "context_window": 32000});
        assert_eq!(resolve_block(&full, &routing()).unwrap().tier, None);
        assert_eq!(
            resolve_block(&json!({"provider": "p", "name": "m"}), &routing()),
            Err(Reason::BindingUnresolvable)
        );
        assert_eq!(
            resolve_block(&json!({"tier": "big", "name": "m"}), &routing()),
            Err(Reason::BindingUnresolvable)
        );
        assert_eq!(
            resolve_block(&json!("text"), &routing()),
            Err(Reason::Invalid("model_target_invalid"))
        );
    }

    #[test]
    fn reasoning_with_an_unknown_key_is_refused_and_a_known_block_normalises() {
        assert_eq!(
            resolve_block(
                &json!({"tier": "big", "reasoning": {"mode": "enabled", "effort": "high", "x": 1}}),
                &routing(),
            ),
            Err(Reason::Invalid("model_target_invalid"))
        );
        let target = resolve_block(
            &json!({"tier": "big", "reasoning": {"mode": "enabled", "effort": "high"}}),
            &routing(),
        )
        .unwrap();
        assert_eq!(
            target.reasoning,
            json!({"mode": "enabled", "effort": "high"})
        );
        let bare = resolve_block(
            &json!({"tier": "big", "reasoning": {"mode": "provider_default"}}),
            &routing(),
        )
        .unwrap();
        assert_eq!(
            bare.reasoning,
            json!({"mode": "provider_default", "effort": null})
        );
    }

    #[test]
    fn reasons_follow_who_asks_then_what_the_choice_is() {
        let big = resolve_block(&json!({"tier": "big"}), &routing());
        let small = resolve_block(&json!({"tier": "small"}), &routing());
        let missing = resolve_block(&json!({"tier": "nope"}), &routing());
        let rule = |minimum: Option<u64>| RebindRule {
            rebind: ContinuationRebind::ByCapability,
            carry_minimum: minimum,
        };
        let min = rule(Some(16000));
        assert_eq!(reason_for(true, &big, min), None);
        assert_eq!(
            reason_for(true, &small, min),
            Some(Reason::ContextWindowBelowCarryMinimum)
        );
        assert_eq!(reason_for(true, &small, rule(None)), None);
        assert_eq!(
            reason_for(true, &missing, min),
            Some(Reason::ModelTierNotFound)
        );
        assert_eq!(
            reason_for(false, &big, min),
            Some(Reason::NotExecutableByCaller)
        );
        // A binding the runtime signs `never`, or a thread's contract sealed
        // with the old word, is rebindable by no one: no choice is enabled.
        for (rebind, reason) in [
            (ContinuationRebind::Never, Reason::ContinuationRebindNever),
            (
                ContinuationRebind::SealedOldWord,
                Reason::ContinuationRebindOldWord,
            ),
        ] {
            let sealed = RebindRule {
                rebind,
                carry_minimum: None,
            };
            for target in [&big, &small, &missing] {
                for executable in [true, false] {
                    assert_eq!(reason_for(executable, target, sealed), Some(reason));
                }
            }
        }
        // At the minimum exactly, the choice is enabled.
        let exact = resolve_block(
            &json!({"provider": "p", "name": "m", "context_window": 16000}),
            &routing(),
        );
        assert_eq!(reason_for(true, &exact, min), None);
    }

    #[test]
    fn a_thread_that_has_not_settled_applies_on_the_next_continuation() {
        for status in ["created", "running"] {
            assert_eq!(applies_for(status), "next_continuation");
        }
        for status in ["completed", "failed", "cancelled", "killed", "timed_out"] {
            assert_eq!(applies_for(status), "now");
        }
    }
}
