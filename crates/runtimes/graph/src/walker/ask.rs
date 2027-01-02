//! The `ask` node body: put a question to a person through the daemon and,
//! once it is answered, carry on with the option they chose.
//!
//! The daemon keys the question to this node's occurrence (run, node and
//! step), so the successor that re-enters the node after a park gets the
//! recorded answer back without the question being raised again.

use std::time::Instant;

use serde_json::{Value, json};

use crate::evaluation::{ExpressionScope, GraphRunExpressionContext, validate_runtime_value};
use crate::{dispatch, edges};

use super::outcome::{
    ActionOkOutcome, DispatchHardErrorOutcome, ExpressionFailedOutcome, ExpressionFailureEffects,
    IntegrityFailedOutcome, RunNodeBodyContext, StepOutcome,
};
use super::transitions::resolve_next_on_error;
use super::{Walker, merge_into};

/// The item id an ask node's records carry in place of an action's.
const ASK_ITEM_ID: &str = "ask";

impl Walker {
    pub(super) async fn run_ask_body(
        &self,
        ctx: RunNodeBodyContext<'_>,
        start: Instant,
    ) -> StepOutcome {
        let RunNodeBodyContext {
            current,
            node,
            cfg,
            step,
            state,
            inputs,
            exec_ctx,
            graph_run_id,
            ..
        } = ctx;
        let execution = exec_ctx.as_context_value();
        let compiled = self.graph.compiled.node(current);
        let ask = node
            .ask
            .as_ref()
            .expect("validated ask node declares its question");
        let prompt_template = compiled
            .ask_prompt
            .as_ref()
            .expect("validated ask node has a compiled prompt");
        let run_context = || {
            GraphRunExpressionContext::new(
                graph_run_id,
                step,
                &self.graph.definition_ref,
                &self.graph.effective_definition_digest,
            )
        };
        let expression_failed = |field: &str, error: String| {
            StepOutcome::ExpressionFailed(ExpressionFailedOutcome {
                item_id: Some(ASK_ITEM_ID.to_owned()),
                error: format!(
                    "expression evaluation failed in `{field}` for node `{current}`: {error}"
                ),
                next_on_error: resolve_next_on_error(node, cfg),
                elapsed_ms: start.elapsed().as_millis() as u64,
                cost: None,
                effects: ExpressionFailureEffects::default(),
            })
        };

        let prompt = match ExpressionScope::new(state, inputs, Some(&execution), run_context())
            .render_template(prompt_template)
        {
            Ok(Value::String(prompt)) => prompt,
            Ok(other) => {
                return expression_failed(
                    "ask.prompt",
                    format!("the prompt rendered as {other}, not text"),
                );
            }
            Err(error) => return expression_failed("ask.prompt", error.to_string()),
        };
        let call_id = dispatch::graph_action_operation_id(graph_run_id, current, step, None, None);
        let request = json!({
            "call_id": call_id,
            "source": "graph_step",
            "prompt": prompt,
            "options": ask
                .options
                .iter()
                .map(|option| json!({"option_id": option.id, "label": option.label}))
                .collect::<Vec<_>>(),
        });
        let hard_error = |error: String| {
            StepOutcome::DispatchHardError(DispatchHardErrorOutcome {
                item_id: Some(ASK_ITEM_ID.to_owned()),
                error,
                next_on_error: resolve_next_on_error(node, cfg),
                elapsed_ms: start.elapsed().as_millis() as u64,
                cost: None,
            })
        };
        let response = match self.client.request_input(request).await {
            Ok(response) => response,
            Err(error) if error.runtime_action_outcome_unknown() => {
                return StepOutcome::RecoveryRequired {
                    error: error.to_string(),
                };
            }
            Err(error) => return hard_error(format!("ask node `{current}`: {error}")),
        };
        let option_id = match response.get("state").and_then(Value::as_str) {
            Some("parked") => {
                return StepOutcome::AuthorityWait {
                    error: "the run waits for an answer".to_owned(),
                };
            }
            Some("answered") => match response.get("option_id").and_then(Value::as_str) {
                Some(option_id) => option_id.to_owned(),
                None => {
                    return hard_error(format!(
                        "ask node `{current}`: the daemon's answer names no option"
                    ));
                }
            },
            _ => {
                return hard_error(format!(
                    "ask node `{current}`: the daemon's reply to the question is not recognised"
                ));
            }
        };
        let Some(label) = ask
            .options
            .iter()
            .find(|option| option.id == option_id)
            .map(|option| option.label.clone())
        else {
            return hard_error(format!(
                "ask node `{current}`: the answer `{option_id}` is not one of its options"
            ));
        };
        let ask_id = response
            .get("ask_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let answer = json!({"ask_id": ask_id, "option_id": option_id, "label": label});

        let assign = match &compiled.assign {
            Some(template) => {
                match ExpressionScope::new(state, inputs, Some(&execution), run_context())
                    .with_result(&answer)
                    .render_json(template)
                {
                    Ok(value) => Some(value),
                    Err(error) => return expression_failed("assign", error.to_string()),
                }
            }
            None => None,
        };
        let mut candidate_state = state.clone();
        if let Some(assign) = assign.as_ref() {
            merge_into(&mut candidate_state, assign);
        }
        if let Err(error) = validate_runtime_value(&candidate_state, "ask candidate state") {
            return StepOutcome::IntegrityFailed(IntegrityFailedOutcome {
                item_id: Some(ASK_ITEM_ID.to_owned()),
                error: format!(
                    "candidate state for node `{current}` exceeded rye-expr/1 bounds: {error}"
                ),
                elapsed_ms: start.elapsed().as_millis() as u64,
                cost: None,
                effects: ExpressionFailureEffects::default(),
            });
        }
        let next = match edges::evaluate_next_with_action_result(
            compiled,
            &candidate_state,
            inputs,
            &answer,
            Some(&execution),
            run_context(),
            None,
            None,
            None,
        ) {
            Ok(next) => next,
            Err(error) => return expression_failed("next", error.to_string()),
        };
        StepOutcome::ActionOk(Box::new(ActionOkOutcome {
            item_id: ASK_ITEM_ID.to_owned(),
            result: answer,
            assign,
            project_observations: Vec::new(),
            next,
            child_thread_id: None,
            cache_hit: false,
            replayed_from: None,
            dispatch: None,
            cache_write_key: None,
            elapsed_ms: start.elapsed().as_millis() as u64,
            cost: None,
        }))
    }
}
