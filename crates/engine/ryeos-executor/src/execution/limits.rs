use std::collections::{BTreeMap, BTreeSet};

use ryeos_accounting::AmountSet;
use ryeos_engine::execution_policy::{PolicySourceKind, ResolvedExecutionPolicy, Sourced};
use ryeos_engine::runtime_registry::RuntimeLimitsDecl;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::launch_envelope::{AggregateExecutionLimits, DeadlineLimits, HardLimits};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AggregateLimitValues {
    #[serde(default)]
    pub duration_seconds: u64,
    #[serde(default)]
    pub worker_executions: u32,
    #[serde(default)]
    pub provider_contacts: u32,
}

/// Authored share of the tree-wide run deadline. Only the reserve is authored;
/// the hold-back and the absolute end are daemon-derived.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DeadlineLimitValues {
    #[serde(default)]
    pub reserve_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DeadlineLimitCaps {
    #[serde(default, deserialize_with = "present_cap")]
    pub reserve_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AggregateLimitCaps {
    #[serde(default, deserialize_with = "present_cap")]
    pub duration_seconds: Option<u64>,
    #[serde(default, deserialize_with = "present_cap")]
    pub worker_executions: Option<u32>,
    #[serde(default, deserialize_with = "present_cap")]
    pub provider_contacts: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(Default)]
pub struct LimitsConfig {
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub defaults: LimitValues,
    #[serde(default)]
    pub caps: LimitCaps,
}

impl LimitsConfig {
    /// Hold this merged config's caps under the caps of the layers below the
    /// project. A cap set by a bundle or the node config is a ceiling: the
    /// project layer may lower it, but a higher value, `0` (unlimited) or an
    /// absent value never lifts it. Defaults keep their overlay; they are
    /// clamped by the caps at launch.
    fn within_ceiling(mut self, below_project: Option<&LimitsConfig>) -> Self {
        if let Some(ceiling) = below_project {
            self.caps = self.caps.within(&ceiling.caps);
        }
        self
    }

    fn validate(&self, declaration: &RuntimeLimitsDecl) -> anyhow::Result<()> {
        self.defaults.validate("limits.defaults", declaration)?;
        self.caps.validate("limits.caps", declaration)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitValues {
    #[serde(default = "default_turns")]
    pub turns: u32,
    #[serde(default = "default_tokens")]
    pub tokens: u64,
    /// Per-unit spend caps, a unit-keyed map of canonical decimal strings
    /// (`{usd: "4"}`). A unit that is absent has no cap; `"0"` present is an
    /// explicit unlimited cap in that unit.
    #[serde(default, skip_serializing_if = "AmountSet::is_empty")]
    pub spend: AmountSet,
    #[serde(default = "default_spawns")]
    pub spawns: u32,
    #[serde(default = "default_depth")]
    pub depth: u32,
    #[serde(default = "default_duration")]
    pub duration_seconds: u64,
    #[serde(default)]
    pub aggregate: AggregateLimitValues,
    #[serde(default)]
    pub deadline: DeadlineLimitValues,
    /// Runtime-declared dimensions remain flat in authored/config YAML for
    /// compatibility, but are captured generically and validated against the
    /// selected runtime's signed declaration before use.
    #[serde(flatten)]
    pub runtime: BTreeMap<String, u64>,
}

impl Default for LimitValues {
    fn default() -> Self {
        Self {
            turns: default_turns(),
            tokens: default_tokens(),
            spend: AmountSet::new(),
            spawns: default_spawns(),
            depth: default_depth(),
            duration_seconds: default_duration(),
            aggregate: AggregateLimitValues::default(),
            deadline: DeadlineLimitValues::default(),
            runtime: BTreeMap::new(),
        }
    }
}

impl LimitValues {
    fn validate(&self, source: &str, declaration: &RuntimeLimitsDecl) -> anyhow::Result<()> {
        // `UsdNanos` is non-negative fixed point by construction; the old
        // finite/non-negative float validation is enforced by the type.
        refuse_spend_usd_key(source, &self.runtime)?;
        validate_runtime_dimensions(source, &self.runtime, declaration)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LimitCaps {
    #[serde(default, deserialize_with = "present_cap")]
    pub turns: Option<u32>,
    #[serde(default, deserialize_with = "present_cap")]
    pub tokens: Option<u64>,
    /// Per-unit spend ceilings. A unit that is absent has no ceiling; `"0"`
    /// present is an explicit unlimited ceiling in that unit. `spend: null`
    /// is refused like every other null cap.
    #[serde(
        default,
        deserialize_with = "present_spend_cap",
        skip_serializing_if = "AmountSet::is_empty"
    )]
    pub spend: AmountSet,
    #[serde(default, deserialize_with = "present_cap")]
    pub spawns: Option<u32>,
    #[serde(default, deserialize_with = "present_cap")]
    pub depth: Option<u32>,
    #[serde(default, deserialize_with = "present_cap")]
    pub duration_seconds: Option<u64>,
    #[serde(default)]
    pub aggregate: AggregateLimitCaps,
    #[serde(default)]
    pub deadline: DeadlineLimitCaps,
    #[serde(flatten)]
    pub runtime: BTreeMap<String, u64>,
}

impl LimitCaps {
    /// Each cap of `self` clamped by the same cap of `ceiling`, with `0` or
    /// absence meaning unlimited on both sides (so an unlimited value takes the
    /// ceiling, and an unlimited ceiling leaves the value alone).
    fn within(&self, ceiling: &LimitCaps) -> LimitCaps {
        LimitCaps {
            turns: clamp_cap(self.turns, ceiling.turns),
            tokens: clamp_cap(self.tokens, ceiling.tokens),
            spend: self.spend.min_per_unit(&ceiling.spend),
            spawns: clamp_cap(self.spawns, ceiling.spawns),
            depth: clamp_cap(self.depth, ceiling.depth),
            duration_seconds: clamp_cap(self.duration_seconds, ceiling.duration_seconds),
            aggregate: AggregateLimitCaps {
                duration_seconds: clamp_cap(
                    self.aggregate.duration_seconds,
                    ceiling.aggregate.duration_seconds,
                ),
                worker_executions: clamp_cap(
                    self.aggregate.worker_executions,
                    ceiling.aggregate.worker_executions,
                ),
                provider_contacts: clamp_cap(
                    self.aggregate.provider_contacts,
                    ceiling.aggregate.provider_contacts,
                ),
            },
            deadline: DeadlineLimitCaps {
                reserve_seconds: clamp_cap(
                    self.deadline.reserve_seconds,
                    ceiling.deadline.reserve_seconds,
                ),
            },
            runtime: self
                .runtime
                .keys()
                .chain(ceiling.runtime.keys())
                .cloned()
                .collect::<BTreeSet<String>>()
                .into_iter()
                .filter_map(|name| {
                    let capped = clamp_cap(
                        self.runtime.get(&name).copied(),
                        ceiling.runtime.get(&name).copied(),
                    )?;
                    Some((name, capped))
                })
                .collect(),
        }
    }

    fn validate(&self, source: &str, declaration: &RuntimeLimitsDecl) -> anyhow::Result<()> {
        refuse_spend_usd_key(source, &self.runtime)?;
        validate_runtime_dimensions(source, &self.runtime, declaration)?;
        Ok(())
    }
}

/// The retired `spend_usd` key names no runtime dimension: refuse it naming
/// the replacement instead of the generic undeclared-dimension message.
fn refuse_spend_usd_key(source: &str, values: &BTreeMap<String, u64>) -> anyhow::Result<()> {
    if values.contains_key("spend_usd") {
        anyhow::bail!(
            "{source}.spend_usd is no longer a limit; state {source}.spend as a per-unit map, \
             for example `spend: {{usd: \"4\"}}`"
        );
    }
    Ok(())
}

fn validate_runtime_dimensions(
    source: &str,
    values: &BTreeMap<String, u64>,
    declaration: &RuntimeLimitsDecl,
) -> anyhow::Result<()> {
    for (name, value) in values {
        let maximum = declaration.dimensions.get(name).ok_or_else(|| {
            anyhow::anyhow!(
                "{source}.{name} is not declared by the selected runtime's signed limits contract"
            )
        })?;
        if value > maximum {
            anyhow::bail!(
                "{source}.{name} value {value} exceeds the runtime-declared maximum {maximum}"
            );
        }
    }
    Ok(())
}

fn default_turns() -> u32 {
    0
}
fn default_tokens() -> u64 {
    0
}
fn default_spawns() -> u32 {
    0
}
fn default_depth() -> u32 {
    0
}
fn default_duration() -> u64 {
    0
}

pub fn compute_effective_limits(
    item_requested: Option<&LimitValues>,
    defaults: &LimitValues,
    caps: &LimitCaps,
    parent_limits: Option<&HardLimits>,
    declaration: &RuntimeLimitsDecl,
) -> HardLimits {
    let requested = item_requested.unwrap_or(defaults);

    // Ops caps clamp. A cap is an upper bound; "no cap" (`None`) is the 0
    // sentinel = unbounded. `sentinel_clamp` also makes a present cap win over a
    // 0 (= unlimited) request, so a request can never bypass a configured cap.
    // `depth` here is the depth LIMIT (from requested.depth), NOT the current
    // launch depth — current depth travels separately in EnvelopeRequest.depth.
    let mut hard = HardLimits {
        turns: sentinel_clamp(requested.turns, caps.turns.unwrap_or(0)),
        tokens: sentinel_clamp(requested.tokens, caps.tokens.unwrap_or(0)),
        spend: requested.spend.min_per_unit(&caps.spend),
        spawns: sentinel_clamp(requested.spawns, caps.spawns.unwrap_or(0)),
        depth: sentinel_clamp(requested.depth, caps.depth.unwrap_or(0)),
        duration_seconds: sentinel_clamp(
            requested.duration_seconds,
            caps.duration_seconds.unwrap_or(0),
        ),
        aggregate: AggregateExecutionLimits {
            duration_seconds: sentinel_clamp(
                requested.aggregate.duration_seconds,
                caps.aggregate.duration_seconds.unwrap_or(0),
            ),
            worker_executions: sentinel_clamp(
                requested.aggregate.worker_executions,
                caps.aggregate.worker_executions.unwrap_or(0),
            ),
            provider_contacts: sentinel_clamp(
                requested.aggregate.provider_contacts,
                caps.aggregate.provider_contacts.unwrap_or(0),
            ),
        },
        // Only the authored reserve is set here. The hold-back and the absolute
        // end depend on the launch time and the tree deadline, which the
        // launcher stamps once it has both.
        deadline: DeadlineLimits {
            reserve_seconds: sentinel_clamp(
                requested.deadline.reserve_seconds,
                caps.deadline.reserve_seconds.unwrap_or(0),
            ),
            hold_back_ms: 0,
            at_ms: None,
        },
        runtime: clamp_runtime_dimensions(
            &requested.runtime,
            &caps.runtime,
            None,
            declaration.dimensions.keys(),
        ),
        runtime_contract: (!declaration.dimensions.is_empty())
            .then(|| declaration.contract.clone())
            .flatten(),
    };

    if let Some(parent) = parent_limits {
        // A child can never exceed the parent that spawned it.
        hard.turns = sentinel_clamp(hard.turns, parent.turns);
        hard.tokens = sentinel_clamp(hard.tokens, parent.tokens);
        hard.spend = hard.spend.min_per_unit(&parent.spend);
        hard.spawns = sentinel_clamp(hard.spawns, parent.spawns);
        hard.depth = sentinel_clamp(hard.depth, parent.depth);
        hard.duration_seconds = sentinel_clamp(hard.duration_seconds, parent.duration_seconds);
        // One root owns the execution-tree ledger. A child neither resets nor
        // narrows that shared authority with its own authored defaults.
        hard.aggregate = parent.aggregate.clone();
        if hard.runtime_contract.is_some() && hard.runtime_contract == parent.runtime_contract {
            hard.runtime = clamp_runtime_dimensions(
                &hard.runtime,
                &BTreeMap::new(),
                Some(&parent.runtime),
                declaration.dimensions.keys(),
            );
        }
    }

    hard
}

/// Clamp a fire's hard limits under its schedule owner's per-fire ceiling.
///
/// This is one more cap layer after item, node caps and parent: a present
/// ceiling field bounds that dimension, an absent one leaves it alone. The
/// aggregate execution-tree ceilings and runtime-declared dimensions are not
/// part of a schedule ceiling.
pub fn clamp_to_schedule_ceiling(
    mut hard: HardLimits,
    ceiling: &ryeos_engine::scheduled_fire_context::ScheduleFireLimits,
) -> HardLimits {
    hard.turns = sentinel_clamp(hard.turns, ceiling.turns.unwrap_or(0));
    hard.tokens = sentinel_clamp(hard.tokens, ceiling.tokens.unwrap_or(0));
    if let Some(spend) = &ceiling.spend {
        hard.spend = hard.spend.min_per_unit(spend);
    }
    hard.spawns = sentinel_clamp(hard.spawns, ceiling.spawns.unwrap_or(0));
    hard.depth = sentinel_clamp(hard.depth, ceiling.depth.unwrap_or(0));
    hard.duration_seconds =
        sentinel_clamp(hard.duration_seconds, ceiling.duration_seconds.unwrap_or(0));
    hard
}

fn clamp_runtime_dimensions<'a>(
    requested: &BTreeMap<String, u64>,
    caps: &BTreeMap<String, u64>,
    parent: Option<&BTreeMap<String, u64>>,
    declared: impl Iterator<Item = &'a String>,
) -> BTreeMap<String, u64> {
    declared
        .cloned()
        .chain(requested.keys().cloned())
        .chain(caps.keys().cloned())
        .collect::<BTreeSet<String>>()
        .into_iter()
        .map(|name| {
            let requested = requested.get(&name).copied().unwrap_or(0);
            let capped = sentinel_clamp(requested, caps.get(&name).copied().unwrap_or(0));
            let effective = sentinel_clamp(
                capped,
                parent
                    .and_then(|limits| limits.get(&name))
                    .copied()
                    .unwrap_or(0),
            );
            (name, effective)
        })
        .collect()
}

/// A cap is a number or absent. An explicit null is refused: it would read as
/// "no cap", and a key that is present must say what the cap is. Omit the key
/// for no cap.
fn present_cap<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    match Option::<T>::deserialize(deserializer)? {
        Some(value) => Ok(Some(value)),
        None => Err(serde::de::Error::custom(
            "a cap may not be null; omit the key for no cap",
        )),
    }
}

/// A spend cap set is a map or absent; an explicit null is refused for the
/// same reason as any other null cap.
fn present_spend_cap<'de, D>(deserializer: D) -> Result<AmountSet, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<AmountSet>::deserialize(deserializer)? {
        Some(value) => Ok(value),
        None => Err(serde::de::Error::custom(
            "a cap may not be null; omit the key for no cap",
        )),
    }
}

/// A cap clamped by a ceiling cap; `None` and the zero value both mean
/// unlimited, and an unlimited result is `None`.
fn clamp_cap<T: Copy + PartialOrd + Default>(value: Option<T>, ceiling: Option<T>) -> Option<T> {
    let unlimited = T::default();
    let clamped = sentinel_clamp(value.unwrap_or(unlimited), ceiling.unwrap_or(unlimited));
    (clamped != unlimited).then_some(clamped)
}

/// Clamp a `value` to an upper `bound`, honouring the "0 means unlimited"
/// sentinel used at enforcement time — on BOTH sides. Used for ops caps (no cap
/// => bound 0) and parent clamps alike. A plain `min` would let a zero bound
/// erase a bounded value into unlimited, or let a zero (unlimited) value ignore
/// a real bound.
fn sentinel_clamp<T: Copy + PartialOrd + Default>(value: T, bound: T) -> T {
    let unlimited = T::default();
    if bound == unlimited {
        value // no bound
    } else if value == unlimited {
        bound // value unbounded → take the bound
    } else if value < bound {
        value
    } else {
        bound
    }
}

/// Overlay a partial header `limits:` JSON object onto base defaults, returning
/// the merged [`LimitValues`]. Present header keys win; omitted keys inherit
/// `base` (the project's directive-runtime `limits.yaml` defaults, not built-in
/// constants).
/// Merges at the JSON level so no limit field is named here — the field set
/// lives only in `LimitValues`.
pub fn merge_header_limits(
    base: &LimitValues,
    header: &Value,
    declaration: &RuntimeLimitsDecl,
) -> anyhow::Result<LimitValues> {
    let overlay = header
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("`limits` must be an object, got {header}"))?;
    let mut merged = serde_json::to_value(base)?;
    let m = merged
        .as_object_mut()
        .expect("LimitValues always serializes to a JSON object");
    if overlay.contains_key("spend_usd") {
        anyhow::bail!(
            "`limits.spend_usd` is no longer a limit; state `limits.spend` as a per-unit map, \
             for example `spend: {{usd: \"4\"}}`"
        );
    }
    for (k, v) in overlay {
        if k == "aggregate" || k == "deadline" {
            let nested = v
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("`limits.{k}` must be an object"))?;
            let target = m
                .get_mut(k)
                .and_then(Value::as_object_mut)
                .expect("LimitValues nested groups always serialize to objects");
            for (name, value) in nested {
                target.insert(name.clone(), value.clone());
            }
        } else {
            m.insert(k.clone(), v.clone());
        }
    }
    let result: LimitValues = serde_json::from_value(merged)?;
    result.validate("limits", declaration)?;
    Ok(result)
}

/// Load limits config from project/bundle config roots.
///
/// Returns `Ok(None)` if the file doesn't exist (limits config is optional).
/// Returns `Err` if the file exists but is malformed — no silent fallback.
pub fn load_limits_config_from_loader(
    loader: &ryeos_runtime::verified_loader::VerifiedLoader,
    declaration: &RuntimeLimitsDecl,
) -> anyhow::Result<Option<LimitsConfig>> {
    let Some(config_identity) = declaration.config_identity.as_deref() else {
        return Ok(None);
    };
    let snapshot = loader
        .load_optional_config_strict_signed_with_proof::<LimitsConfig>(config_identity)
        .map_err(|e| anyhow::anyhow!("limits config: {e}"))?;
    let Some(config) = snapshot.value else {
        return Ok(None);
    };
    let config = config.within_ceiling(snapshot.below_project.as_ref());
    config.validate(declaration)?;
    Ok(Some(config))
}

#[derive(Debug, Clone)]
pub struct LimitsConfigSnapshot {
    pub config: LimitsConfig,
    pub dependency_proof: Option<ryeos_runtime::verified_loader::ConfigDependencyProof>,
}

pub fn load_limits_config_snapshot(
    loader: &ryeos_runtime::verified_loader::VerifiedLoader,
    declaration: &RuntimeLimitsDecl,
) -> anyhow::Result<LimitsConfigSnapshot> {
    let Some(config_identity) = declaration.config_identity.as_deref() else {
        return Ok(LimitsConfigSnapshot {
            config: LimitsConfig::default(),
            dependency_proof: None,
        });
    };
    let snapshot = loader
        .load_optional_config_strict_signed_with_proof::<LimitsConfig>(config_identity)
        .map_err(|error| anyhow::anyhow!("limits config: {error}"))?;
    let config = snapshot
        .value
        .map(|config| config.within_ceiling(snapshot.below_project.as_ref()))
        .unwrap_or_default();
    config.validate(declaration)?;
    Ok(LimitsConfigSnapshot {
        config,
        dependency_proof: Some(snapshot.dependency_proof),
    })
}

pub fn load_limits_config_snapshot_under_project_authority(
    loader: &ryeos_runtime::verified_loader::VerifiedLoader,
    project_content: &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
    declaration: &RuntimeLimitsDecl,
) -> anyhow::Result<LimitsConfigSnapshot> {
    let Some(config_identity) = declaration.config_identity.as_deref() else {
        return Ok(LimitsConfigSnapshot {
            config: LimitsConfig::default(),
            dependency_proof: None,
        });
    };
    let snapshot = loader
        .load_optional_config_strict_signed_with_proof_under_project_authority::<LimitsConfig>(
            config_identity,
            project_content,
        )
        .map_err(|error| anyhow::anyhow!("limits config: {error}"))?;
    let config = snapshot
        .value
        .map(|config| config.within_ceiling(snapshot.below_project.as_ref()))
        .unwrap_or_default();
    config.validate(declaration)?;
    Ok(LimitsConfigSnapshot {
        config,
        dependency_proof: Some(snapshot.dependency_proof),
    })
}

fn apply_execution_policy_source(
    base: &LimitValues,
    policy: &ResolvedExecutionPolicy,
    source_kind: PolicySourceKind,
) -> LimitValues {
    let mut requested = base.clone();
    if policy
        .timeout
        .as_ref()
        .is_some_and(|timeout| timeout.source.kind == source_kind)
    {
        let timeout = policy.timeout.as_ref().expect("checked above");
        requested.duration_seconds = timeout.value;
    }
    if policy
        .max_steps
        .as_ref()
        .is_some_and(|max_steps| max_steps.source.kind == source_kind)
    {
        let max_steps = policy.max_steps.as_ref().expect("checked above");
        requested.turns = max_steps.value;
    }
    requested
}

/// Apply execution-policy defaults before item-authored `limits`.
///
/// `execution.yaml.defaults` supplies launcher fallbacks. It must not overwrite
/// an item's own runtime limits merely because both ultimately map into
/// [`HardLimits`].
pub fn apply_execution_policy_defaults(
    defaults: &LimitValues,
    policy: &ResolvedExecutionPolicy,
) -> LimitValues {
    apply_execution_policy_source(defaults, policy, PolicySourceKind::ExecutionYamlDefault)
}

/// Apply an explicit kind/item execution-policy override after authored limits.
pub fn apply_execution_policy_item_overrides(
    requested: &LimitValues,
    policy: &ResolvedExecutionPolicy,
) -> LimitValues {
    apply_execution_policy_source(
        requested,
        policy,
        PolicySourceKind::ExecutionYamlItemOverride,
    )
}

pub fn policy_item_override<T>(value: Option<&Sourced<T>>) -> bool {
    value.is_some_and(|value| value.source.kind == PolicySourceKind::ExecutionYamlItemOverride)
}

pub use ryeos_runtime::callback::PARAM_RUN_TIMEOUT;

pub fn apply_caller_limit_overrides(
    mut requested: LimitValues,
    parameters: &Value,
) -> anyhow::Result<LimitValues> {
    if let Some(raw) = parameters.get(PARAM_RUN_TIMEOUT) {
        requested.aggregate.duration_seconds = raw.as_u64().ok_or_else(|| {
            anyhow::anyhow!(
                "invalid caller {PARAM_RUN_TIMEOUT}: expected unsigned integer seconds, got {raw}"
            )
        })?;
    }
    if let Some(raw) = parameters.get("timeout") {
        requested.duration_seconds = raw.as_u64().ok_or_else(|| {
            anyhow::anyhow!("invalid caller timeout: expected unsigned integer seconds, got {raw}")
        })?;
    }
    if let Some(raw) = parameters.get("max_steps") {
        let value = raw.as_u64().ok_or_else(|| {
            anyhow::anyhow!("invalid caller max_steps: expected unsigned integer, got {raw}")
        })?;
        requested.turns = u32::try_from(value)
            .map_err(|_| anyhow::anyhow!("invalid caller max_steps: exceeds u32"))?;
    }
    Ok(requested)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_accounting::UsdNanos;

    fn usd_cap(value: &str) -> AmountSet {
        AmountSet::single("usd", UsdNanos::parse_canonical(value).unwrap()).unwrap()
    }

    fn cap_set(json: &str) -> AmountSet {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn limits_spend_inherits_min_per_unit() {
        let caps = LimitCaps {
            spend: cap_set(r#"{"usd":"2"}"#),
            ..Default::default()
        };
        // A node cap clamps a larger request; a unit only in the request
        // survives; a present cap beats a "0" (unlimited) request.
        let requested = LimitValues {
            spend: cap_set(r#"{"usd":"5","eur":"3"}"#),
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &caps,
            None,
            &runtime_declaration(),
        );
        assert_eq!(hard.spend, cap_set(r#"{"eur":"3","usd":"2"}"#));
        let unlimited = LimitValues {
            spend: cap_set(r#"{"usd":"0"}"#),
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&unlimited),
            &LimitValues::default(),
            &caps,
            None,
            &runtime_declaration(),
        );
        assert_eq!(hard.spend, usd_cap("2"));
        // The parent clamps the child, per unit.
        let parent = HardLimits {
            spend: cap_set(r#"{"usd":"1"}"#),
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps::default(),
            Some(&parent),
            &runtime_declaration(),
        );
        assert_eq!(hard.spend, cap_set(r#"{"eur":"3","usd":"1"}"#));
        // No cap anywhere: no unit on the wire.
        let hard = compute_effective_limits(
            None,
            &LimitValues::default(),
            &LimitCaps::default(),
            None,
            &runtime_declaration(),
        );
        assert!(hard.spend.is_empty());
    }

    #[test]
    fn authored_spend_usd_is_refused_naming_the_key() {
        let base = LimitValues::default();
        for header in [
            serde_json::json!({"spend_usd": "4"}),
            serde_json::json!({"spend_usd": 4}),
        ] {
            let error = merge_header_limits(&base, &header, &runtime_declaration()).unwrap_err();
            let message = error.to_string();
            assert!(
                message.contains("limits.spend_usd") && message.contains("limits.spend"),
                "{message}"
            );
        }
        // The node config spelling is refused too (the number spelling falls
        // into the runtime-dimension check and is named; the string spelling
        // fails the typed parse).
        let numeric: LimitValues =
            serde_json::from_value(serde_json::json!({"spend_usd": 4})).unwrap();
        let error = numeric
            .validate("limits.defaults", &runtime_declaration())
            .unwrap_err();
        assert!(
            error.to_string().contains("limits.defaults.spend"),
            "{error}"
        );
        assert!(
            serde_json::from_value::<LimitValues>(serde_json::json!({"spend_usd": "4"})).is_err()
        );
    }

    #[test]
    fn a_header_spend_map_replaces_the_base_map_whole() {
        let base = LimitValues {
            spend: cap_set(r#"{"usd":"1","eur":"2"}"#),
            ..Default::default()
        };
        let merged = merge_header_limits(
            &base,
            &serde_json::json!({"spend": {"usd": "4"}}),
            &runtime_declaration(),
        )
        .unwrap();
        assert_eq!(merged.spend, usd_cap("4"));
    }

    #[test]
    fn a_null_spend_cap_is_refused() {
        assert!(serde_json::from_value::<LimitCaps>(serde_json::json!({"spend": null})).is_err());
        let caps: LimitCaps =
            serde_json::from_value(serde_json::json!({"spend": {"usd": "0"}})).unwrap();
        assert_eq!(caps.spend, usd_cap("0"));
    }

    fn runtime_values(entries: &[(&str, u64)]) -> BTreeMap<String, u64> {
        entries
            .iter()
            .map(|(name, value)| ((*name).to_string(), *value))
            .collect()
    }

    fn runtime_declaration() -> RuntimeLimitsDecl {
        RuntimeLimitsDecl {
            config_identity: Some("example-runtime/limits".to_string()),
            contract: Some("example-runtime/v1".to_string()),
            dimensions: runtime_values(&[
                ("actions", u32::MAX.into()),
                ("payload_bytes", 1_073_741_824),
            ]),
        }
    }

    #[test]
    fn header_overlay_preserves_project_defaults_for_omitted() {
        // A partial header overrides only the fields it names; omitted fields
        // inherit the PROJECT defaults (limits.yaml), not built-in constants.
        let base = LimitValues {
            turns: 40,
            tokens: 111_111,
            runtime: runtime_values(&[("actions", 9), ("payload_bytes", 32_768)]),
            ..LimitValues::default()
        };
        let header = serde_json::json!({
            "tokens": 250_000,
            "payload_bytes": 65_536
        });
        let merged = merge_header_limits(&base, &header, &runtime_declaration()).unwrap();
        assert_eq!(merged.tokens, 250_000); // present header field wins
        assert_eq!(merged.runtime["payload_bytes"], 65_536);
        assert_eq!(merged.turns, 40); // omitted inherits project default
        assert_eq!(merged.runtime["actions"], 9);
    }

    #[test]
    fn header_overlay_empty_is_identity() {
        let base = LimitValues::default();
        let merged =
            merge_header_limits(&base, &serde_json::json!({}), &runtime_declaration()).unwrap();
        assert_eq!(merged.turns, base.turns);
        assert_eq!(merged.tokens, base.tokens);
        assert_eq!(merged.runtime, base.runtime);
    }

    #[test]
    fn limits_config_without_runtime_dimensions_defaults_them_to_unlimited() {
        let config: LimitsConfig =
            serde_yaml::from_str("defaults:\n  turns: 6\n  tokens: 65536\ncaps:\n  turns: 12\n")
                .unwrap();

        assert_eq!(config.defaults.turns, 6);
        assert!(config.defaults.runtime.is_empty());
        assert_eq!(config.caps.turns, Some(12));
        assert!(config.caps.runtime.is_empty());
    }

    #[test]
    fn merge_header_limits_rejects_non_object() {
        let base = LimitValues::default();
        let err = merge_header_limits(&base, &serde_json::json!("nope"), &runtime_declaration())
            .unwrap_err();
        assert!(err.to_string().contains("must be an object"), "got {err}");
    }

    #[test]
    fn merge_header_limits_rejects_negative_spend() {
        let base = LimitValues::default();
        // Authoritative money never passes through JSON numbers at all.
        let err = merge_header_limits(
            &base,
            &serde_json::json!({ "spend": {"usd": -1.0} }),
            &runtime_declaration(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("canonical decimal string"),
            "got {err}"
        );
        // A signed decimal string is rejected by the canonical parser.
        let err = merge_header_limits(
            &base,
            &serde_json::json!({ "spend": {"usd": "-1"} }),
            &runtime_declaration(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("not canonical"), "got {err}");
    }

    #[test]
    fn caps_apply_across_all_dimensions() {
        // Zero (= unlimited) requests on every dimension must all be bounded by
        // their caps, not just turns/duration.
        let requested = LimitValues {
            tokens: 0,
            spend: usd_cap("0"),
            spawns: 0,
            runtime: runtime_values(&[("actions", 0), ("payload_bytes", 0)]),
            ..Default::default()
        };
        let caps = LimitCaps {
            tokens: Some(1000),
            spend: usd_cap("1.5"),
            spawns: Some(3),
            runtime: runtime_values(&[("actions", 8), ("payload_bytes", 32_768)]),
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &caps,
            None,
            &runtime_declaration(),
        );
        assert_eq!(hard.runtime_limit("actions"), 8);
        assert_eq!(hard.tokens, 1000);
        assert_eq!(hard.runtime_limit("payload_bytes"), 32_768);
        assert_eq!(hard.spend, usd_cap("1.5"));
        assert_eq!(hard.spawns, 3);
    }

    #[test]
    fn sentinel_clamp_zero_is_unlimited_on_both_sides() {
        // Bound 0 (= no limit) must NOT erase a bounded value to 0.
        assert_eq!(sentinel_clamp(100u32, 0u32), 100);
        // Value 0 (= unlimited) takes a bounded cap/parent.
        assert_eq!(sentinel_clamp(0u32, 50u32), 50);
        // Both bounded → the smaller wins.
        assert_eq!(sentinel_clamp(100u32, 50u32), 50);
        assert_eq!(sentinel_clamp(30u32, 50u32), 30);
        // Both unlimited → unlimited.
        assert_eq!(sentinel_clamp(0u64, 0u64), 0);
    }

    #[test]
    fn zero_request_cannot_bypass_a_configured_cap() {
        // A "0 means unlimited" request must not slip past an explicit cap.
        let requested = LimitValues {
            turns: 0,
            ..Default::default()
        };
        let caps = LimitCaps {
            turns: Some(30),
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &caps,
            None,
            &runtime_declaration(),
        );
        assert_eq!(hard.turns, 30, "cap must win over an unlimited request");
    }

    #[test]
    fn compute_effective_uses_defaults_when_no_request() {
        let defaults = LimitValues {
            turns: 20,
            ..Default::default()
        };
        let caps = LimitCaps {
            turns: Some(50),
            ..Default::default()
        };
        let hard = compute_effective_limits(None, &defaults, &caps, None, &runtime_declaration());
        assert_eq!(hard.turns, 20);
    }

    #[test]
    fn compute_effective_clamps_against_caps() {
        let requested = LimitValues {
            turns: 100,
            ..Default::default()
        };
        let caps = LimitCaps {
            turns: Some(30),
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &caps,
            None,
            &runtime_declaration(),
        );
        assert_eq!(hard.turns, 30);
    }

    #[test]
    fn schedule_limits_clamp_below_item_and_node_caps() {
        let requested = LimitValues {
            turns: 100,
            tokens: 50_000,
            duration_seconds: 0,
            spend: usd_cap("5"),
            ..Default::default()
        };
        let caps = LimitCaps {
            turns: Some(30),
            duration_seconds: Some(600),
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &caps,
            None,
            &runtime_declaration(),
        );
        assert_eq!((hard.turns, hard.duration_seconds), (30, 600));

        let ceiling = ryeos_engine::scheduled_fire_context::ScheduleFireLimits {
            // Tighter than the node cap and the item request.
            turns: Some(5),
            // Tighter than the node cap on an item that asked for unlimited.
            duration_seconds: Some(120),
            // Looser than the item request: the request stays.
            tokens: Some(1_000_000),
            spend: Some(usd_cap("0.5")),
            ..Default::default()
        };
        let clamped = clamp_to_schedule_ceiling(hard, &ceiling);
        assert_eq!(clamped.turns, 5);
        assert_eq!(clamped.duration_seconds, 120);
        assert_eq!(clamped.tokens, 50_000);
        assert_eq!(clamped.spend, usd_cap("0.5"));
        // Dimensions the ceiling leaves out keep their computed value.
        assert_eq!(clamped.spawns, 0);
    }

    #[test]
    fn missing_caps_do_not_silently_clamp_duration_to_default() {
        let requested = LimitValues {
            duration_seconds: 7200,
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps::default(),
            None,
            &runtime_declaration(),
        );
        assert_eq!(hard.duration_seconds, 7200);
    }

    #[test]
    fn explicit_duration_cap_still_clamps() {
        let requested = LimitValues {
            duration_seconds: 7200,
            ..Default::default()
        };
        let caps = LimitCaps {
            duration_seconds: Some(600),
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &caps,
            None,
            &runtime_declaration(),
        );
        assert_eq!(hard.duration_seconds, 600);
    }

    #[test]
    fn compute_effective_parent_reduces() {
        let parent = HardLimits {
            turns: 10,
            runtime: runtime_values(&[("actions", 3)]),
            runtime_contract: Some("example-runtime/v1".to_string()),
            ..HardLimits::default()
        };
        let requested = LimitValues {
            turns: 20,
            runtime: runtime_values(&[("actions", 7)]),
            ..LimitValues::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps::default(),
            Some(&parent),
            &runtime_declaration(),
        );
        assert_eq!(hard.turns, 10);
        assert_eq!(hard.runtime_limit("actions"), 3);
    }

    #[test]
    fn parent_runtime_dimensions_do_not_cross_contracts() {
        let parent = HardLimits {
            runtime: runtime_values(&[("actions", 2)]),
            runtime_contract: Some("other-runtime/v1".to_string()),
            ..HardLimits::default()
        };
        let requested = LimitValues {
            runtime: runtime_values(&[("actions", 7)]),
            ..LimitValues::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps::default(),
            Some(&parent),
            &runtime_declaration(),
        );

        assert_eq!(hard.runtime_limit("actions"), 7);
        assert_eq!(hard.runtime_contract.as_deref(), Some("example-runtime/v1"));
    }

    #[test]
    fn parent_zero_field_does_not_unlimit_child() {
        // A parent with a zero (unlimited) field must not erase the child's
        // bounded limit — regression for the zero-erase hazard.
        let parent = HardLimits {
            turns: 0,
            ..HardLimits::default()
        };
        let requested = LimitValues {
            turns: 15,
            ..Default::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps::default(),
            Some(&parent),
            &runtime_declaration(),
        );
        assert_eq!(hard.turns, 15, "zero parent field must not unlimit child");
    }

    #[test]
    fn depth_limit_comes_from_requested_not_current_depth() {
        // HardLimits.depth is the depth LIMIT (from requested.depth, default 5),
        // NOT the current launch depth — current depth now travels separately in
        // EnvelopeRequest.depth.
        let hard = compute_effective_limits(
            None,
            &LimitValues::default(),
            &LimitCaps::default(),
            None,
            &runtime_declaration(),
        );
        assert_eq!(hard.depth, default_depth());
    }

    fn limits_test_key() -> lillux::crypto::SigningKey {
        lillux::crypto::SigningKey::from_bytes(&[91u8; 32])
    }

    fn trusted_signers_for(
        key: &lillux::crypto::SigningKey,
    ) -> Vec<ryeos_engine::trust::TrustedSignerEntry> {
        use base64::Engine as _;
        let verifying_key = key.verifying_key();
        vec![ryeos_engine::trust::TrustedSignerEntry {
            fingerprint: lillux::signature::compute_fingerprint(&verifying_key),
            public_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(verifying_key.to_bytes())
            ),
            label: "limits-test".to_string(),
            scope: ryeos_engine::trust::SignerScope::everywhere(),
            endorsements: None,
            retired: None,
        }]
    }

    fn write_limits_config(project: &std::path::Path, document: &str) {
        let config_dir = ryeos_engine::roots::RuntimeRoot::new(project.to_path_buf())
            .config()
            .join("example-runtime");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(config_dir.join("limits.yaml"), document).unwrap();
    }

    #[test]
    fn load_limits_config_missing_file_returns_none() {
        let tmp = tempfile::tempdir().unwrap();
        let loader = ryeos_runtime::verified_loader::VerifiedLoader::new(
            tmp.path().join("project"),
            vec![],
            &[],
        )
        .unwrap();
        let config = load_limits_config_from_loader(&loader, &runtime_declaration()).unwrap();
        assert!(config.is_none(), "missing file should return Ok(None)");
    }

    /// Execution limits are config the daemon loads under the request's trust.
    /// An authoring-signed limits file is honoured only while an endorsement
    /// covers it, and the signer list that carries the endorsements is what
    /// the config's dependency proof and cache key record.
    #[test]
    fn an_endorsed_authoring_signed_limits_file_is_honoured_until_revoked() {
        use lillux::crypto::SigningKey;
        use ryeos_engine::trust::{
            EndorsedItem, EndorsementBody, EndorsementIndex, EndorsementLedger, SignedEndorsement,
            SignerRecord, SignerRole, SignerScope, SignerStatus, TrustStore, record_endorsement,
            revoke_endorsement, trusted_signers_digest,
        };

        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let app_root = tmp.path().join("node");
        let node = SigningKey::from_bytes(&[1u8; 32]);
        let operator = SigningKey::from_bytes(&[2u8; 32]);
        let authoring = SigningKey::from_bytes(&[3u8; 32]);
        let trust = TrustStore::from_registry(
            node.verifying_key(),
            vec![
                SignerRecord::new(
                    &operator.verifying_key(),
                    "operator",
                    SignerRole::Operator,
                    SignerScope::operator_default(),
                    SignerStatus::Active,
                ),
                SignerRecord::new(
                    &authoring.verifying_key(),
                    "authoring",
                    SignerRole::Authoring,
                    SignerScope::authoring_default(),
                    SignerStatus::Active,
                ),
            ],
        )
        .unwrap()
        .with_succession_chain(&[]);
        let config_dir = ryeos_engine::roots::RuntimeRoot::new(project.clone())
            .config()
            .join("example-runtime");
        std::fs::create_dir_all(&config_dir).unwrap();
        let signed = lillux::signature::sign_content("defaults: {}\n", &authoring, "#", None);
        std::fs::write(config_dir.join("limits.yaml"), &signed).unwrap();
        let digest = ryeos_engine::item_resolution::parse_signature_header(
            &signed,
            &ryeos_engine::contracts::SignatureEnvelope {
                prefix: "#".to_string(),
                suffix: None,
                after_shebang: false,
            },
        )
        .unwrap()
        .content_hash;

        // The operator's project: an endorser endorses only projects it owns.
        let operator_fingerprint =
            lillux::signature::compute_fingerprint(&operator.verifying_key());
        let operator_owner = ryeos_engine::trust::SuccessionGraph::default()
            .ownership_of(&operator_fingerprint)
            .unwrap()
            .principal;
        let identity: ryeos_state::project_identity::ProjectIdentity =
            format!("{operator_owner}/demo").parse().unwrap();
        let logical = ryeos_state::project_identity::LogicalProject::Stated(identity.clone());

        // The signer list a launch of this project carries right now.
        let launch_entries = || {
            let ledger = EndorsementLedger::load(&app_root, &node.verifying_key()).unwrap();
            let frozen = trust
                .clone()
                .with_endorsement_index(EndorsementIndex::build(&ledger, &trust).unwrap());
            trust.launch_signer_entries(&frozen, &logical)
        };
        let loads = |entries: &[ryeos_engine::trust::TrustedSignerEntry]| {
            let loader = ryeos_runtime::verified_loader::VerifiedLoader::new(
                project.clone(),
                vec![],
                entries,
            )
            .unwrap();
            load_limits_config_from_loader(&loader, &runtime_declaration())
                .is_ok_and(|config| config.is_some())
        };

        let before = launch_entries();
        assert!(
            !loads(&before),
            "unendorsed: a machine draft sets no limits"
        );

        let ledger = EndorsementLedger::load(&app_root, &node.verifying_key()).unwrap();
        let body = EndorsementBody::for_items(
            &identity,
            &format!(
                "fp:{}",
                lillux::signature::compute_fingerprint(&operator.verifying_key())
            ),
            vec![EndorsedItem {
                item_ref: "config:example-runtime/limits".to_string(),
                kind: "config".to_string(),
                digest,
            }],
            &lillux::time::iso8601_now(),
            &"a".repeat(32),
            &ledger.head(&node.verifying_key()),
        );
        let recorded = record_endorsement(
            &app_root,
            &node,
            &trust,
            SignedEndorsement::sign(body, &operator).unwrap(),
            lillux::time::unix_secs_now(),
        )
        .unwrap();

        let endorsed = launch_entries();
        assert!(loads(&endorsed), "endorsed: the limits file is honoured");
        assert_ne!(
            trusted_signers_digest(&before),
            trusted_signers_digest(&endorsed),
            "the digest every proof and cache key records covers the endorsements"
        );

        revoke_endorsement(
            &app_root,
            &node,
            &trust,
            &recorded.digest,
            &lillux::signature::compute_fingerprint(&operator.verifying_key()),
            "withdrawn",
            lillux::time::unix_secs_now(),
        )
        .unwrap();
        let revoked = launch_entries();
        assert!(!loads(&revoked), "revoked: refused again");
        assert_eq!(
            trusted_signers_digest(&before),
            trusted_signers_digest(&revoked),
            "back to the unendorsed trust identity"
        );
        // The launch that froze the endorsed list keeps honouring it, and a
        // proof it made no longer matches the next launch's trust identity.
        assert!(loads(&endorsed));
    }

    /// A cap set in the node config is a ceiling over every project. The
    /// project's own signed limits file may lower it; a higher value, `0`
    /// (unlimited) or a missing key never lifts it, and a null or a value of
    /// the wrong type is refused rather than read as unlimited.
    #[test]
    fn a_project_limits_file_cannot_raise_a_node_cap() {
        let key = limits_test_key();
        let node_caps = "defaults: {}\ncaps:\n  turns: 10\n  spend: {usd: \"2\"}\n  actions: 6\n";
        let resolve = |project_caps: &str| {
            let tmp = tempfile::tempdir().unwrap();
            let project = tmp.path().join("project");
            let node = tmp.path().join("node");
            write_limits_config(
                &node,
                &lillux::signature::sign_content(node_caps, &key, "#", None),
            );
            write_limits_config(
                &project,
                &lillux::signature::sign_content(
                    &format!("defaults: {{}}\ncaps:\n{project_caps}"),
                    &key,
                    "#",
                    None,
                ),
            );
            let loader = ryeos_runtime::verified_loader::VerifiedLoader::new_with_node_config(
                project,
                Some(node),
                vec![],
                &trusted_signers_for(&key),
            )
            .unwrap();
            load_limits_config_from_loader(&loader, &runtime_declaration())
                .map(|config| config.expect("both layers are present").caps)
        };
        let two_dollars = usd_cap("2");

        let higher = resolve("  turns: 11\n  spend: {usd: \"3\"}\n  actions: 7\n").unwrap();
        assert_eq!(
            higher.turns,
            Some(10),
            "a higher project cap is held to the node's"
        );
        assert_eq!(higher.spend, two_dollars);
        assert_eq!(higher.runtime.get("actions"), Some(&6));

        let unlimited = resolve("  turns: 0\n  spend: {usd: \"0\"}\n  actions: 0\n").unwrap();
        assert_eq!(
            unlimited.turns,
            Some(10),
            "a project 0 never makes a node cap unlimited"
        );
        assert_eq!(unlimited.spend, two_dollars);
        assert_eq!(unlimited.runtime.get("actions"), Some(&6));

        let missing = resolve("  spawns: 3\n").unwrap();
        assert_eq!(
            missing.turns,
            Some(10),
            "a missing project key falls back to the node cap"
        );
        assert_eq!(missing.spend, two_dollars);

        let lower = resolve("  turns: 4\n  spend: {usd: \"1\"}\n  actions: 2\n").unwrap();
        assert_eq!(lower.turns, Some(4), "a lower project cap takes effect");
        assert_eq!(lower.spend, usd_cap("1"));
        assert_eq!(lower.runtime.get("actions"), Some(&2));

        for (shape, project_caps) in [("null", "  turns: ~\n"), ("wrong type", "  turns: many\n")] {
            let refused = resolve(project_caps)
                .expect_err("a null or wrong-typed project cap is refused, never read as unlimited")
                .to_string();
            assert!(
                refused.contains("typed-parse") && refused.contains("project"),
                "the {shape} refusal names the project file: {refused}"
            );
        }
    }

    #[test]
    fn load_limits_config_rejects_invalid_spend_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let key = limits_test_key();
        write_limits_config(
            &project,
            &lillux::signature::sign_content(
                "defaults: {}\ncaps:\n  spend: {usd: -1.0}\n",
                &key,
                "#",
                None,
            ),
        );

        let loader = ryeos_runtime::verified_loader::VerifiedLoader::new(
            project,
            vec![],
            &trusted_signers_for(&key),
        )
        .unwrap();
        let err = load_limits_config_from_loader(&loader, &runtime_declaration()).unwrap_err();
        assert!(
            err.to_string().contains("canonical decimal string"),
            "got {err}"
        );
    }

    #[test]
    fn load_limits_config_accepts_trusted_signed_file() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let key = limits_test_key();
        write_limits_config(
            &project,
            &lillux::signature::sign_content("defaults: {}\ncaps: {}\n", &key, "#", None),
        );
        let loader = ryeos_runtime::verified_loader::VerifiedLoader::new(
            project,
            vec![],
            &trusted_signers_for(&key),
        )
        .unwrap();
        let config = load_limits_config_from_loader(&loader, &runtime_declaration()).unwrap();
        assert!(config.is_some());
    }

    #[test]
    fn load_limits_config_refuses_unsigned_and_untrusted_files() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let key = limits_test_key();
        let stranger = lillux::crypto::SigningKey::from_bytes(&[92u8; 32]);
        let loader = ryeos_runtime::verified_loader::VerifiedLoader::new(
            project.clone(),
            vec![],
            &trusted_signers_for(&key),
        )
        .unwrap();

        write_limits_config(&project, "defaults: {}\ncaps: {}\n");
        let err = load_limits_config_from_loader(&loader, &runtime_declaration()).unwrap_err();
        assert!(err.to_string().contains("is unsigned"), "got {err}");

        write_limits_config(
            &project,
            &lillux::signature::sign_content("defaults: {}\ncaps: {}\n", &stranger, "#", None),
        );
        let err = load_limits_config_from_loader(&loader, &runtime_declaration()).unwrap_err();
        assert!(err.to_string().contains("not trusted"), "got {err}");
    }

    #[test]
    fn execution_policy_kind_override_maps_to_duration_and_turns() {
        let item_ref =
            ryeos_engine::canonical_ref::CanonicalRef::parse("pipeline:snap-track/show_rescrape")
                .unwrap();
        let value = serde_json::json!({
            "defaults": { "timeout": 300, "max_steps": 5 },
            "items": {
                "pipeline": {
                    "snap-track/show_rescrape": { "timeout": 7200, "max_steps": 20 }
                }
            }
        });
        let policy =
            ryeos_engine::execution_policy::ExecutionPolicyResolver::resolve_from_value_for_item(
                &value, &item_ref, None, None,
            )
            .unwrap();
        let limits = apply_execution_policy_item_overrides(&LimitValues::default(), &policy);
        assert_eq!(limits.duration_seconds, 7200);
        assert_eq!(limits.turns, 20);
    }

    #[test]
    fn execution_policy_item_overrides_preserve_unrelated_limit_defaults() {
        let defaults = LimitValues {
            tokens: 123_456,
            spawns: 42,
            spend: usd_cap("9"),
            ..Default::default()
        };
        let requested = apply_execution_policy_item_overrides(
            &defaults,
            &ryeos_engine::execution_policy::ExecutionPolicyResolver::resolve_from_value_for_item(
                &serde_json::json!({"items": {"widget": {"x": {"timeout": 7200}}}}),
                &ryeos_engine::canonical_ref::CanonicalRef::parse("widget:x").unwrap(),
                None,
                None,
            )
            .unwrap(),
        );

        assert_eq!(requested.duration_seconds, 7200);
        assert_eq!(requested.tokens, 123_456);
        assert_eq!(requested.spawns, 42);
        assert_eq!(requested.spend, usd_cap("9"));
    }

    #[test]
    fn authored_limits_override_execution_defaults_but_not_item_policy() {
        let item_ref =
            ryeos_engine::canonical_ref::CanonicalRef::parse("recipe:arc/hypothesize").unwrap();
        let defaults_policy =
            ryeos_engine::execution_policy::ExecutionPolicyResolver::resolve_from_value_for_item(
                &serde_json::json!({
                    "defaults": {"timeout": 86_400, "max_steps": 100}
                }),
                &item_ref,
                None,
                None,
            )
            .unwrap();
        let with_execution_defaults =
            apply_execution_policy_defaults(&LimitValues::default(), &defaults_policy);
        let authored = merge_header_limits(
            &with_execution_defaults,
            &serde_json::json!({"turns": 6, "duration_seconds": 1_200}),
            &runtime_declaration(),
        )
        .unwrap();
        let effective = apply_execution_policy_item_overrides(&authored, &defaults_policy);
        assert_eq!(effective.turns, 6);
        assert_eq!(effective.duration_seconds, 1_200);

        let item_policy =
            ryeos_engine::execution_policy::ExecutionPolicyResolver::resolve_from_value_for_item(
                &serde_json::json!({
                    "defaults": {"timeout": 86_400, "max_steps": 100},
                    "items": {
                        "recipe": {
                            "arc/hypothesize": {"timeout": 1_800, "max_steps": 8}
                        }
                    }
                }),
                &item_ref,
                None,
                None,
            )
            .unwrap();
        let effective = apply_execution_policy_item_overrides(&authored, &item_policy);
        assert_eq!(effective.turns, 8);
        assert_eq!(effective.duration_seconds, 1_800);
    }

    #[test]
    fn caller_limit_overrides_beat_execution_policy_before_caps() {
        let policy =
            ryeos_engine::execution_policy::ExecutionPolicyResolver::resolve_from_value_for_item(
                &serde_json::json!({"defaults": {"timeout": 300, "max_steps": 5}}),
                &ryeos_engine::canonical_ref::CanonicalRef::parse("widget:x").unwrap(),
                None,
                None,
            )
            .unwrap();
        let requested = apply_execution_policy_defaults(&LimitValues::default(), &policy);
        let requested = apply_caller_limit_overrides(
            requested,
            &serde_json::json!({"timeout": 7200, "max_steps": 20}),
        )
        .unwrap();
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps {
                duration_seconds: Some(600),
                ..Default::default()
            },
            None,
            &runtime_declaration(),
        );

        assert_eq!(requested.duration_seconds, 7200);
        assert_eq!(requested.turns, 20);
        assert_eq!(hard.duration_seconds, 600);
    }

    #[test]
    fn caller_max_steps_must_fit_turns_type() {
        let err = apply_caller_limit_overrides(
            LimitValues::default(),
            &serde_json::json!({"max_steps": u64::from(u32::MAX) + 1}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds u32"), "got {err}");
    }

    #[test]
    fn run_timeout_sets_the_tree_deadline_and_is_clamped_by_the_node_cap() {
        let requested = apply_caller_limit_overrides(
            LimitValues::default(),
            &serde_json::json!({"run_timeout": 7200}),
        )
        .unwrap();
        assert_eq!(requested.aggregate.duration_seconds, 7200);
        assert_eq!(requested.duration_seconds, 0, "segment timeout untouched");
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps {
                aggregate: AggregateLimitCaps {
                    duration_seconds: Some(3600),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
            &runtime_declaration(),
        );
        assert_eq!(hard.aggregate.duration_seconds, 3600);
    }

    #[test]
    fn run_timeout_must_be_unsigned_seconds() {
        let err = apply_caller_limit_overrides(
            LimitValues::default(),
            &serde_json::json!({"run_timeout": -5}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("run_timeout"), "got {err}");
    }

    #[test]
    fn a_child_keeps_the_parent_tree_deadline_whatever_it_requests() {
        let parent = HardLimits {
            aggregate: AggregateExecutionLimits {
                duration_seconds: 600,
                ..Default::default()
            },
            ..HardLimits::default()
        };
        let requested = LimitValues {
            aggregate: AggregateLimitValues {
                duration_seconds: 9000,
                ..Default::default()
            },
            ..LimitValues::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps::default(),
            Some(&parent),
            &runtime_declaration(),
        );
        assert_eq!(hard.aggregate.duration_seconds, 600);
    }

    #[test]
    fn header_deadline_overlay_sets_the_reserve_and_keeps_other_fields() {
        let base = LimitValues {
            turns: 12,
            deadline: DeadlineLimitValues {
                reserve_seconds: 30,
            },
            ..LimitValues::default()
        };
        let merged = merge_header_limits(
            &base,
            &serde_json::json!({"deadline": {"reserve_seconds": 45}}),
            &runtime_declaration(),
        )
        .unwrap();
        assert_eq!(merged.deadline.reserve_seconds, 45);
        assert_eq!(merged.turns, 12);
        let untouched = merge_header_limits(
            &base,
            &serde_json::json!({"turns": 3}),
            &runtime_declaration(),
        )
        .unwrap();
        assert_eq!(untouched.deadline.reserve_seconds, 30);
        let err = merge_header_limits(
            &base,
            &serde_json::json!({"deadline": 5}),
            &runtime_declaration(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("limits.deadline"), "got {err}");
    }

    #[test]
    fn reserve_is_authored_per_execution_and_clamped_by_the_node_cap() {
        let parent = HardLimits {
            deadline: DeadlineLimits {
                reserve_seconds: 90,
                hold_back_ms: 5_000,
                at_ms: None,
            },
            ..HardLimits::default()
        };
        let requested = LimitValues {
            deadline: DeadlineLimitValues {
                reserve_seconds: 120,
            },
            ..LimitValues::default()
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps {
                deadline: DeadlineLimitCaps {
                    reserve_seconds: Some(60),
                },
                ..Default::default()
            },
            Some(&parent),
            &runtime_declaration(),
        );
        assert_eq!(hard.deadline.reserve_seconds, 60, "own reserve, capped");
        assert_eq!(
            hard.deadline.hold_back_ms, 0,
            "hold-back is stamped at launch"
        );
    }
}
