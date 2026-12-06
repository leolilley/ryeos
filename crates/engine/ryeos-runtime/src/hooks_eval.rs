use serde_json::Value;
use std::future::Future;
use std::pin::Pin;

use crate::callback::{CallbackError, HookDispatchIdentity, HookDispatchOccurrence};
use crate::envelope::{
    COST_BASIS_ROLLUP, HOOK_INTEGRITY_FAILURE_CODE, HookDispatchFailureKind, HookDispatchOutput,
    RuntimeCost, normalize_hook_observation, validate_hook_observation_action,
};
use crate::expression::{EvaluationLimits, EvaluationSession};
use crate::hooks_loader::{CompiledHook, HookResultMode, HookSteer};

pub type HookDispatcher = Box<
    dyn Fn(
            Value,
            String,
            HookDispatchIdentity,
        )
            -> Pin<Box<dyn Future<Output = Result<HookDispatchOutput, CallbackError>> + Send>>
        + Send
        + Sync,
>;

#[derive(Debug)]
pub struct HookRunResult {
    pub control: Option<Value>,
    /// What each `verdict` or `notice` hook that ran said, in hook order.
    pub steers: Vec<SteerResult>,
    pub cost: Option<RuntimeCost>,
}

/// One `verdict` or `notice` hook's answer, already checked against the
/// signed words of the hook that gave it. The text a model is shown is
/// `steer.render(key, ..)`; nothing a hook's action returned is ever text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteerResult {
    pub hook_id: String,
    pub mode: HookResultMode,
    /// A `verdict` hook's answer: whether it rejects the finish. Always false
    /// for a `notice`.
    pub reject: bool,
    /// The key of the signed text a rejection or a notice names.
    pub key: Option<String>,
    pub steer: HookSteer,
}

/// Read the value a `verdict` or `notice` hook's action returned. The value
/// has exactly one shape: `{verdict: "accept"}`, `{verdict: "reject", reason:
/// <key>}` or `{notice: <key>}`, every key naming a signed text of the hook;
/// any other field, value or key is refused.
pub fn read_steer_result(
    mode: HookResultMode,
    value: &Value,
    steer: &HookSteer,
) -> Result<(bool, Option<String>), String> {
    let object = value
        .as_object()
        .ok_or_else(|| "result must be an object".to_string())?;
    let string_of = |field: &str| -> Result<String, String> {
        object
            .get(field)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("result `{field}` must be a string"))
    };
    let key_checked = |key: String| -> Result<String, String> {
        if steer.texts.contains_key(&key) {
            Ok(key)
        } else {
            Err(format!(
                "result names `{key}`, which is not a signed text of the hook"
            ))
        }
    };
    match mode {
        HookResultMode::Verdict => match string_of("verdict")?.as_str() {
            "accept" if object.len() == 1 => Ok((false, None)),
            "reject" if object.len() == 2 => Ok((true, Some(key_checked(string_of("reason")?)?))),
            "accept" | "reject" => {
                Err("a verdict holds `verdict` and, for a rejection only, `reason`".to_string())
            }
            other => Err(format!(
                "verdict `{other}` is neither `accept` nor `reject`"
            )),
        },
        HookResultMode::Notice if object.len() == 1 => {
            Ok((false, Some(key_checked(string_of("notice")?)?)))
        }
        HookResultMode::Notice => Err("a notice holds `notice` and nothing else".to_string()),
        _ => Err(format!("result mode `{}` carries no steer", mode.as_str())),
    }
}

/// A hook run failed after zero or more hook children had already executed.
/// Parsed child cost stays attached so a later hook failure cannot erase spend
/// that has already occurred.
#[derive(Debug)]
pub struct HookRunError {
    pub message: String,
    pub cost: Option<RuntimeCost>,
    pub kind: HookRunErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookRunErrorKind {
    Evaluation,
    Dispatch,
    Accounting,
    Integrity,
    /// A `verdict` or `notice` hook's action returned something other than
    /// one of the hook's signed keys in the one allowed shape.
    Steer,
}

impl HookRunError {
    fn new(kind: HookRunErrorKind, message: String, cost: &Option<RuntimeCost>) -> Self {
        Self {
            message,
            cost: cost.clone(),
            kind,
        }
    }

    pub fn contains(&self, needle: &str) -> bool {
        self.message.contains(needle)
    }
}

impl std::fmt::Display for HookRunError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for HookRunError {}

pub async fn run_hooks(
    occurrence: HookDispatchOccurrence,
    context: &Value,
    hooks: &[CompiledHook],
    project_path: &str,
    dispatcher: &HookDispatcher,
) -> Result<HookRunResult, HookRunError> {
    let event = occurrence.event();
    let mut aggregate_cost: Option<RuntimeCost> = None;
    let canonical_context = lillux::canonical_json(context).map_err(|error| {
        HookRunError::new(
            HookRunErrorKind::Integrity,
            format!("hook context cannot be represented as canonical JSON: {error}"),
            &aggregate_cost,
        )
    })?;
    let context_hash = lillux::sha256_hex(canonical_context.as_bytes());
    let mut control_result: Option<Value> = None;
    let mut steers: Vec<SteerResult> = Vec::new();
    let evaluation_limits = EvaluationLimits::default();

    for (idx, hook) in hooks.iter().enumerate() {
        if hook.event() != event {
            continue;
        }

        hook.context_schema()
            .validate_context(context)
            .map_err(|error| {
                HookRunError::new(
                    HookRunErrorKind::Evaluation,
                    format!(
                        "hook[{idx}] (id={}): context validation failed: {error}",
                        hook.id()
                    ),
                    &aggregate_cost,
                )
            })?;
        let mut session = EvaluationSession::new(context, &evaluation_limits);
        let condition_passes = hook.condition().evaluate(&mut session).map_err(|error| {
            HookRunError::new(
                HookRunErrorKind::Evaluation,
                format!(
                    "hook[{idx}] (id={}): condition evaluation failed: {error}; expression {:?}",
                    hook.id(),
                    error.source()
                ),
                &aggregate_cost,
            )
        })?;
        if !condition_passes {
            continue;
        }

        let rendered = hook.action().render(&mut session).map_err(|error| {
            HookRunError::new(
                HookRunErrorKind::Evaluation,
                format!(
                    "hook[{idx}] (id={}): action evaluation failed: {error}; expression {:?}",
                    hook.id(),
                    error.source()
                ),
                &aggregate_cost,
            )
        })?;
        if hook.result_mode() == HookResultMode::Observation {
            validate_hook_observation_action(&rendered).map_err(|error| {
                HookRunError::new(
                    HookRunErrorKind::Evaluation,
                    format!(
                        "hook[{idx}] (id={}): observation action rejected: {error}",
                        hook.id()
                    ),
                    &aggregate_cost,
                )
            })?;
        }

        let identity = HookDispatchIdentity {
            occurrence: occurrence.clone(),
            hook_id: hook.id().to_string(),
            layer: hook.layer(),
            result_mode: hook.result_mode(),
            context_contract: ryeos_engine::hooks::HookContextContract {
                schema: ryeos_engine::hooks::HOOK_CONTEXT_SCHEMA.to_string(),
                allowed_roots: hook.context_schema().roots().map(str::to_owned).collect(),
            },
            context_hash: context_hash.clone(),
        };
        let dispatched = match dispatcher(rendered, project_path.to_string(), identity).await {
            Ok(val) => val,
            Err(e) => {
                let kind = match &e {
                    CallbackError::ActionFailed { code, .. }
                        if code == HOOK_INTEGRITY_FAILURE_CODE =>
                    {
                        HookRunErrorKind::Integrity
                    }
                    CallbackError::Transport(_) => HookRunErrorKind::Integrity,
                    _ => HookRunErrorKind::Dispatch,
                };
                return Err(HookRunError::new(
                    kind,
                    format!("hook[{idx}] (id={}): dispatch failed: {e:#}", hook.id()),
                    &aggregate_cost,
                ));
            }
        };

        if let Some(cost) = dispatched.cost {
            let aggregate = aggregate_cost.get_or_insert_with(|| RuntimeCost {
                input_tokens: 0,
                output_tokens: 0,
                spend: ryeos_accounting::AmountSet::new(),
                basis: Some(COST_BASIS_ROLLUP.to_string()),
                usage_status: Default::default(),
            });
            if let Err(error) = aggregate.checked_accumulate(&cost) {
                return Err(HookRunError::new(
                    HookRunErrorKind::Accounting,
                    format!(
                        "hook[{idx}] (id={}): cost accumulation failed: {error}",
                        hook.id()
                    ),
                    &aggregate_cost,
                ));
            }
        }
        if let Some(failure) = dispatched.failure {
            let kind = match failure.kind {
                HookDispatchFailureKind::Child => HookRunErrorKind::Dispatch,
                HookDispatchFailureKind::Integrity => HookRunErrorKind::Integrity,
            };
            return Err(HookRunError::new(
                kind,
                format!("hook[{idx}] (id={}): dispatch failed: {failure}", hook.id()),
                &aggregate_cost,
            ));
        }

        match hook.result_mode() {
            HookResultMode::Discard => {}
            HookResultMode::Control => {
                if control_result.is_none() && dispatched.value.get("action").is_some() {
                    control_result = Some(dispatched.value);
                }
            }
            HookResultMode::Verdict | HookResultMode::Notice => {
                let steer = hook
                    .steer()
                    .expect("a verdict or notice hook is compiled with its steer");
                let (reject, key) = read_steer_result(hook.result_mode(), &dispatched.value, steer)
                    .map_err(|error| {
                        HookRunError::new(
                            HookRunErrorKind::Steer,
                            format!(
                                "hook[{idx}] (id={}): {} result rejected: {error}",
                                hook.id(),
                                hook.result_mode().as_str()
                            ),
                            &aggregate_cost,
                        )
                    })?;
                steers.push(SteerResult {
                    hook_id: hook.id().to_string(),
                    mode: hook.result_mode(),
                    reject,
                    key,
                    steer: steer.clone(),
                });
            }
            HookResultMode::Observation => {
                normalize_hook_observation(dispatched.value).map_err(|error| {
                    HookRunError::new(
                        HookRunErrorKind::Integrity,
                        format!(
                            "hook[{idx}] (id={}): observation result rejected: {error}",
                            hook.id()
                        ),
                        &aggregate_cost,
                    )
                })?;
            }
        }
    }

    Ok(HookRunResult {
        control: control_result,
        steers,
        cost: aggregate_cost,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CompilationLimits;
    use crate::envelope::HookDispatchOutput;
    use crate::hooks_loader::{
        CompiledHook, HookContextSchema, HookDefinition, HookLayer, HookResultMode, HookSources,
        compile_hooks,
    };
    use ryeos_engine::hooks::ExpressionCondition;
    use serde_json::json;

    fn make_hook(id: &str, event: &str) -> HookDefinition {
        HookDefinition {
            id: id.to_string(),
            event: event.to_string(),
            result: HookResultMode::Control,
            condition: ExpressionCondition::Absent,
            steer: None,
            action: json!({
                "primary": "execute",
                "item_id": "tool:test/noop",
                "ref_bindings": {},
                "params": {}
            }),
        }
    }

    fn schemas() -> Vec<HookContextSchema> {
        vec![
            HookContextSchema::new("graph_step_completed", ["state"]),
            HookContextSchema::new("graph_completed", ["state"]),
            HookContextSchema::new("after_step", ["turn"]),
            HookContextSchema::new("continuation", ["event"]),
        ]
    }

    fn occurrence(event: &str) -> HookDispatchOccurrence {
        match event {
            "graph_step_completed" => HookDispatchOccurrence::new(
                "graph",
                event,
                "graph:test/workflow",
                "a".repeat(64),
                "b".repeat(64),
            )
            .with_text_coordinate("graph_run_id", "graph-run-test")
            .with_counter_coordinate("step", 3)
            .with_text_coordinate("node", "work"),
            "graph_completed" => HookDispatchOccurrence::new(
                "graph",
                event,
                "graph:test/workflow",
                "a".repeat(64),
                "b".repeat(64),
            )
            .with_text_coordinate("graph_run_id", "graph-run-test")
            .with_counter_coordinate("steps", 4),
            "after_step" | "continuation" => HookDispatchOccurrence::new(
                "directive",
                event,
                "directive:test/runner",
                "a".repeat(64),
                "b".repeat(64),
            )
            .with_counter_coordinate("turn", 2),
            other => panic!("unsupported test hook occurrence: {other}"),
        }
    }

    fn compile(hooks: Vec<HookDefinition>) -> Vec<CompiledHook> {
        compile_hooks(
            HookSources {
                authored: hooks,
                ..HookSources::default()
            },
            &schemas(),
            &CompilationLimits::default(),
        )
        .unwrap()
    }

    #[test]
    fn compile_hooks_uses_fixed_source_precedence() {
        let compiled = compile_hooks(
            HookSources {
                authored: vec![make_hook("authored", "graph_step_completed")],
                builtin: vec![make_hook("builtin", "graph_step_completed")],
                // Infrastructure hooks may observe but never steer, so the
                // precedence fixture gives this layer a non-control result.
                infrastructure: vec![HookDefinition {
                    result: HookResultMode::Observation,
                    ..make_hook("infra", "graph_step_completed")
                }],
                context: vec![make_hook("context", "graph_step_completed")],
                operator: vec![make_hook("operator", "graph_step_completed")],
                project: vec![make_hook("project", "graph_step_completed")],
            },
            &schemas(),
            &CompilationLimits::default(),
        )
        .unwrap();
        assert_eq!(
            compiled.iter().map(CompiledHook::layer).collect::<Vec<_>>(),
            vec![
                HookLayer::Authored,
                HookLayer::Builtin,
                HookLayer::Infrastructure,
                HookLayer::Context,
                HookLayer::Operator,
                HookLayer::Project,
            ]
        );
    }

    #[test]
    fn compile_hooks_rejects_duplicate_ids_across_layers() {
        let error = compile_hooks(
            HookSources {
                authored: vec![make_hook("duplicate", "graph_step_completed")],
                project: vec![make_hook("duplicate", "graph_step_completed")],
                ..HookSources::default()
            },
            &schemas(),
            &CompilationLimits::default(),
        )
        .unwrap_err();

        assert!(error.to_string().contains("duplicate hook id `duplicate`"));
        assert!(error.to_string().contains("authored and project"));
    }

    #[tokio::test]
    async fn run_hooks_filters_by_event() {
        let hooks = compile(vec![
            make_hook("h1", "graph_step_completed"),
            make_hook("h2", "graph_completed"),
        ]);
        let dispatcher: HookDispatcher = Box::new(|_action, _project, _identity| {
            Box::pin(async { Ok(HookDispatchOutput::bare(json!({"dispatched": true}))) })
        });
        let ctx = json!({"state": {}});
        let result = run_hooks(
            occurrence("graph_completed"),
            &ctx,
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap();
        assert!(result.control.is_none());
    }

    #[tokio::test]
    async fn run_hooks_attaches_compiled_identity_and_exact_context_hash() {
        let mut audit = make_hook("audit", "graph_step_completed");
        audit.result = HookResultMode::Discard;
        let hooks = compile_hooks(
            HookSources {
                infrastructure: vec![audit],
                ..HookSources::default()
            },
            &schemas(),
            &CompilationLimits::default(),
        )
        .unwrap();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
        let captured_for_dispatch = captured.clone();
        let dispatcher: HookDispatcher = Box::new(move |_action, _project, identity| {
            let captured = captured_for_dispatch.clone();
            Box::pin(async move {
                *captured.lock().unwrap() = Some(identity);
                Ok(HookDispatchOutput::bare(json!({})))
            })
        });
        let occurrence = occurrence("graph_step_completed");
        let context = json!({"state": {"answer": 42}});

        run_hooks(occurrence.clone(), &context, &hooks, "/tmp", &dispatcher)
            .await
            .unwrap();

        let identity = captured.lock().unwrap().clone().unwrap();
        assert_eq!(identity.occurrence, occurrence);
        assert_eq!(identity.hook_id, "audit");
        assert_eq!(identity.layer, HookLayer::Infrastructure);
        assert_eq!(identity.result_mode, HookResultMode::Discard);
        assert_eq!(
            identity.context_hash,
            lillux::sha256_hex(lillux::canonical_json(&context).unwrap().as_bytes())
        );
    }

    #[tokio::test]
    async fn infrastructure_hooks_are_observer_only() {
        let mut infra = make_hook("infra", "graph_step_completed");
        infra.result = HookResultMode::Discard;
        let hooks = compile_hooks(
            HookSources {
                infrastructure: vec![infra],
                ..HookSources::default()
            },
            &schemas(),
            &CompilationLimits::default(),
        )
        .unwrap();
        let dispatcher: HookDispatcher = Box::new(|_action, _project, _identity| {
            Box::pin(async { Ok(HookDispatchOutput::bare(json!({"should_be_ignored": true}))) })
        });
        let ctx = json!({"state": {}});
        let result = run_hooks(
            occurrence("graph_step_completed"),
            &ctx,
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap();
        assert!(result.control.is_none());
    }

    #[tokio::test]
    async fn hook_observation_is_validated_and_never_becomes_control() {
        let mut hook = make_hook("evidence", "graph_step_completed");
        hook.result = HookResultMode::Observation;
        let hooks = compile(vec![hook]);
        let dispatcher: HookDispatcher = Box::new(|_action, _project, identity| {
            Box::pin(async move {
                assert_eq!(identity.result_mode, HookResultMode::Observation);
                Ok(HookDispatchOutput::bare(json!({
                    "kind": "build.step_completed",
                    "payload": {"node": "compile"}
                })))
            })
        });
        let result = run_hooks(
            occurrence("graph_step_completed"),
            &json!({"state": {}}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap();
        assert!(result.control.is_none());
    }

    #[tokio::test]
    async fn malformed_hook_observation_is_an_integrity_error() {
        let mut hook = make_hook("evidence", "graph_step_completed");
        hook.result = HookResultMode::Observation;
        let hooks = compile(vec![hook]);
        let dispatcher: HookDispatcher = Box::new(|_action, _project, _identity| {
            Box::pin(async { Ok(HookDispatchOutput::bare(json!({"action": "continue"}))) })
        });
        let error = run_hooks(
            occurrence("graph_step_completed"),
            &json!({"state": {}}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind, HookRunErrorKind::Integrity);
        assert!(error.contains("observation result rejected"));
    }

    #[tokio::test]
    async fn oversized_hook_observation_action_fails_before_dispatch() {
        let hooks = compile(vec![HookDefinition {
            id: "evidence".to_string(),
            event: "continuation".to_string(),
            result: HookResultMode::Observation,
            condition: ExpressionCondition::Absent,
            steer: None,
            action: json!({
                "item_id": "tool:test/evidence",
                "params": {"payload": "${event.payload}"}
            }),
        }]);
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_for_dispatch = calls.clone();
        let dispatcher: HookDispatcher = Box::new(move |_action, _project, _identity| {
            calls_for_dispatch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(HookDispatchOutput::bare(
                    json!({"kind": "build.evidence", "payload": {}}),
                ))
            })
        });
        let error = run_hooks(
            occurrence("continuation"),
            &json!({"event": {
                "payload": "x".repeat(crate::envelope::MAX_HOOK_OBSERVATION_ACTION_BYTES)
            }}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind, HookRunErrorKind::Evaluation);
        assert!(error.contains("observation action rejected"));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn run_hooks_checked_accumulates_child_cost() {
        let hooks = compile(vec![
            make_hook("h1", "graph_step_completed"),
            make_hook("h2", "graph_step_completed"),
        ]);
        let dispatcher: HookDispatcher = Box::new(|_action, _project, _identity| {
            Box::pin(async {
                Ok(HookDispatchOutput {
                    value: json!({}),
                    cost: Some(RuntimeCost {
                        input_tokens: 2,
                        output_tokens: 3,
                        spend: ryeos_accounting::AmountSet::single(
                            "usd",
                            crate::envelope::UsdNanos::parse_canonical("0.25").unwrap(),
                        )
                        .unwrap(),
                        basis: None,
                        usage_status: Default::default(),
                    }),
                    failure: None,
                })
            })
        });
        let result = run_hooks(
            occurrence("graph_step_completed"),
            &json!({"state": {}}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap();
        let cost = result.cost.unwrap();
        assert_eq!(cost.input_tokens, 4);
        assert_eq!(cost.output_tokens, 6);
        assert_eq!(
            cost.spend,
            ryeos_accounting::AmountSet::single(
                "usd",
                crate::envelope::UsdNanos::parse_canonical("0.5").unwrap()
            )
            .unwrap()
        );
    }

    #[tokio::test]
    async fn run_hooks_propagates_dispatch_error() {
        let hooks = compile(vec![make_hook("h1", "graph_step_completed")]);
        let dispatcher: HookDispatcher = Box::new(|_action, _project, _identity| {
            Box::pin(async {
                Err(CallbackError::ActionFailed {
                    code: "timeout".to_string(),
                    message: "simulated timeout".to_string(),
                    retryable: false,
                })
            })
        });
        let ctx = json!({"state": {}});
        let result = run_hooks(
            occurrence("graph_step_completed"),
            &ctx,
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await;
        assert!(
            result.is_err(),
            "dispatch failure should propagate as Err: {result:?}"
        );
        assert!(result.unwrap_err().contains("dispatch failed"));
    }

    #[tokio::test]
    async fn run_hooks_propagates_action_evaluation_error() {
        let hooks = compile(vec![HookDefinition {
            id: "needs-missing".to_string(),
            event: "continuation".to_string(),
            result: HookResultMode::Control,
            condition: ExpressionCondition::Absent,
            steer: None,
            action: json!({
                "primary": "execute",
                "item_id": "directive:test/hook",
                "ref_bindings": {},
                "params": {"reason": "${event.missing}"}
            }),
        }]);
        let dispatcher: HookDispatcher = Box::new(|_action, _project, _identity| {
            Box::pin(async { Ok(HookDispatchOutput::bare(json!({"action": "continue"}))) })
        });

        let result = run_hooks(
            occurrence("continuation"),
            &json!({"event": {"reason": "context_window"}}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await;

        let err = result.unwrap_err();
        assert!(err.contains("needs-missing"));
        assert!(err.contains("action evaluation failed"));
    }

    #[tokio::test]
    async fn run_hooks_evaluates_event_payload_preserving_types() {
        let hooks = compile(vec![HookDefinition {
            id: "typed-event".to_string(),
            event: "continuation".to_string(),
            result: HookResultMode::Control,
            condition: ExpressionCondition::Absent,
            steer: None,
            action: json!({
                "primary": "execute",
                "item_id": "directive:test/hook",
                "ref_bindings": {},
                "params": {
                    "messages": "${event.messages}",
                    "usage": "${event.usage}"
                }
            }),
        }]);
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
        let captured_for_dispatch = captured.clone();
        let dispatcher: HookDispatcher = Box::new(move |action, _project, _identity| {
            let captured = captured_for_dispatch.clone();
            Box::pin(async move {
                *captured.lock().unwrap() = Some(action);
                Ok(HookDispatchOutput::bare(json!({"action": "continue"})))
            })
        });

        run_hooks(
            occurrence("continuation"),
            &json!({
                "event": {
                    "messages": [{"role": "assistant", "content": "hi"}],
                    "usage": {"input_tokens": 1, "output_tokens": 2, "spend": {}}
                }
            }),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap();

        let action = captured.lock().unwrap().clone().unwrap();
        assert!(action["params"]["messages"].is_array());
        assert!(action["params"]["usage"].is_object());
    }

    #[tokio::test]
    async fn run_hooks_non_control_result_does_not_mask_later_control() {
        let hooks = compile(vec![
            make_hook("summary", "continuation"),
            make_hook("abort", "continuation"),
        ]);
        let calls = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let calls_for_dispatch = calls.clone();
        let dispatcher: HookDispatcher = Box::new(move |_action, _project, _identity| {
            let calls = calls_for_dispatch.clone();
            Box::pin(async move {
                let mut count = calls.lock().unwrap();
                *count += 1;
                if *count == 1 {
                    Ok(HookDispatchOutput::bare(json!(
                        "CONTINUATION_HOOK_SUMMARY: ok"
                    )))
                } else {
                    Ok(HookDispatchOutput::bare(json!({"action": "abort"})))
                }
            })
        });

        let result = run_hooks(
            occurrence("continuation"),
            &json!({}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap();

        assert_eq!(result.control, Some(json!({"action": "abort"})));
    }

    #[tokio::test]
    async fn boolean_and_scalar_conditions_are_strict() {
        let mut constant_false = make_hook("constant-false", "continuation");
        constant_false.condition = ExpressionCondition::Boolean(false);
        let mut expression_false = make_hook("expression-false", "continuation");
        expression_false.condition =
            ExpressionCondition::Expression("event.ready == false".to_string());
        let mut selected = make_hook("select", "continuation");
        selected.condition = ExpressionCondition::Expression("${event.ready == true}".to_string());
        let hooks = compile(vec![constant_false, expression_false, selected]);
        let calls = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let calls_for_dispatch = calls.clone();
        let dispatcher: HookDispatcher = Box::new(move |_action, _project, _identity| {
            let calls = calls_for_dispatch.clone();
            Box::pin(async move {
                *calls.lock().unwrap() += 1;
                Ok(HookDispatchOutput::bare(json!({"action": "continue"})))
            })
        });

        let result = run_hooks(
            occurrence("continuation"),
            &json!({"event": {"ready": true}}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap();

        assert_eq!(*calls.lock().unwrap(), 1);
        assert_eq!(result.control, Some(json!({"action": "continue"})));
    }

    #[tokio::test]
    async fn non_boolean_condition_is_an_evaluation_error() {
        let mut source = make_hook("bad-condition", "continuation");
        source.condition = ExpressionCondition::Expression("event.reason".to_string());
        let hooks = compile(vec![source]);
        let dispatcher: HookDispatcher = Box::new(|_action, _project, _identity| {
            Box::pin(async { Ok(HookDispatchOutput::bare(json!({}))) })
        });

        let error = run_hooks(
            occurrence("continuation"),
            &json!({"event": {"reason": "limit"}}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap_err();

        assert!(error.contains("condition evaluation failed"));
        assert!(error.contains("must produce bool"));
    }

    #[test]
    fn compile_hooks_rejects_condition_root_outside_event_schema() {
        let mut source = make_hook("wrong-root", "continuation");
        source.condition = ExpressionCondition::Expression("state.ready".to_string());

        let error = compile_hooks(
            HookSources {
                authored: vec![source],
                ..HookSources::default()
            },
            &schemas(),
            &CompilationLimits::default(),
        )
        .unwrap_err();

        assert!(error.to_string().contains("undeclared root `state`"));
    }

    #[test]
    fn compile_hooks_rejects_action_root_outside_event_schema() {
        let mut source = make_hook("wrong-action-root", "continuation");
        source.action["params"] = json!({"value": "${state.value}"});

        let error = compile_hooks(
            HookSources {
                authored: vec![source],
                ..HookSources::default()
            },
            &schemas(),
            &CompilationLimits::default(),
        )
        .unwrap_err();

        assert!(error.to_string().contains("undeclared root `state`"));
    }

    #[test]
    fn compile_hooks_rejects_event_without_context_schema() {
        let error = compile_hooks(
            HookSources {
                authored: vec![make_hook("unknown-event", "unregistered")],
                ..HookSources::default()
            },
            &schemas(),
            &CompilationLimits::default(),
        )
        .unwrap_err();

        assert!(error.to_string().contains("has no HookContextSchema"));
    }

    #[tokio::test]
    async fn run_hooks_rejects_undeclared_context_roots() {
        let hooks = compile(vec![make_hook("strict-context", "continuation")]);
        let dispatcher: HookDispatcher = Box::new(|_action, _project, _identity| {
            Box::pin(async { Ok(HookDispatchOutput::bare(json!({}))) })
        });

        let error = run_hooks(
            occurrence("continuation"),
            &json!({"event": {}, "ambient_secret": "not visible"}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap_err();

        assert!(error.contains("undeclared root `ambient_secret`"));
    }

    #[tokio::test]
    async fn aggregate_cost_overflow_is_typed_and_retains_the_valid_prefix() {
        let hooks = compile(vec![
            make_hook("first", "continuation"),
            make_hook("overflow", "continuation"),
        ]);
        let calls = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let calls_for_dispatch = calls.clone();
        let dispatcher: HookDispatcher = Box::new(move |_action, _project, _identity| {
            let calls = calls_for_dispatch.clone();
            Box::pin(async move {
                let mut calls = calls.lock().unwrap();
                *calls += 1;
                let input_tokens = if *calls == 1 { i64::MAX as u64 } else { 1 };
                Ok(HookDispatchOutput {
                    value: json!({}),
                    cost: Some(RuntimeCost {
                        input_tokens,
                        output_tokens: 0,
                        spend: ryeos_accounting::AmountSet::new(),
                        basis: None,
                        usage_status: Default::default(),
                    }),
                    failure: None,
                })
            })
        });

        let error = run_hooks(
            occurrence("continuation"),
            &json!({}),
            &hooks,
            "/tmp",
            &dispatcher,
        )
        .await
        .unwrap_err();

        assert_eq!(error.kind, HookRunErrorKind::Accounting);
        assert_eq!(error.cost.as_ref().unwrap().input_tokens, i64::MAX as u64);
        assert!(error.contains("cost accumulation failed"));
    }

    fn steer_with(keys: &[&str]) -> HookSteer {
        HookSteer {
            limit: 3,
            texts: keys
                .iter()
                .map(|key| ((*key).to_string(), format!("text for {key}")))
                .collect(),
        }
    }

    #[test]
    fn a_steer_result_has_one_shape_and_names_only_signed_keys() {
        let steer = steer_with(&["unread", "empty"]);
        let verdict = HookResultMode::Verdict;
        assert_eq!(
            read_steer_result(verdict, &json!({"verdict": "accept"}), &steer),
            Ok((false, None))
        );
        assert_eq!(
            read_steer_result(
                verdict,
                &json!({"verdict": "reject", "reason": "unread"}),
                &steer
            ),
            Ok((true, Some("unread".to_string())))
        );
        for bad in [
            json!({"verdict": "reject"}),
            json!({"verdict": "reject", "reason": "invented"}),
            json!({"verdict": "reject", "reason": "unread", "text": "free"}),
            json!({"verdict": "accept", "reason": "unread"}),
            json!({"verdict": "maybe"}),
            json!({"verdict": true}),
            json!("accept"),
            json!({}),
        ] {
            assert!(read_steer_result(verdict, &bad, &steer).is_err(), "{bad}");
        }
        let notice = HookResultMode::Notice;
        assert_eq!(
            read_steer_result(notice, &json!({"notice": "empty"}), &steer),
            Ok((false, Some("empty".to_string())))
        );
        for bad in [
            json!({"notice": "invented"}),
            json!({"notice": "empty", "text": "free"}),
            json!({"text": "free"}),
        ] {
            assert!(read_steer_result(notice, &bad, &steer).is_err(), "{bad}");
        }
    }
}
