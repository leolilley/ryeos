use super::*;
use crate::walker::checkpointing::FollowCheckpointChildren;
use crate::walker::continued_terminal_completion;
use ryeos_runtime::graph_result::{GraphFailure, GraphResult, GraphRunStatus};

impl Walker {
    pub(super) async fn commit_follow_suspend(
        &self,
        input: CommitStepContext<'_>,
        outcome: FollowSuspendOutcome,
    ) -> CommitResult {
        let CommitStepContext {
            graph_run_id,
            step,
            current,
            state,
            suppressed_errors,
            guard,
            inputs,
            execution,
            cache,
        } = input;
        let FollowSuspendOutcome {
            item_id,
            next_on_error,
            elapsed_ms,
            ref_bindings,
            product_selections,
            params,
        } = outcome;
        let item_ref = item_id;
        let item_id = item_ref.as_str();
        let params = &params;
        // Suspend lifecycle: started + a DISTINCT suspended event + the
        // pending-follow checkpoint, THEN the handoff. Deliberately NO node
        // receipt and NO graph_step_completed — the child result does not
        // exist yet; those are emitted on resume.
        self.emit_graph_step_started(graph_run_id, step, current)
            .await;
        self.emit_graph_follow_suspended(graph_run_id, step, current, item_id, None)
            .await;

        // Checkpoint at the follow node so a re-entry re-drives the suspend
        // idempotently (by follow_key). A checkpoint failure is a hard error
        // like any other resume-correctness failure.
        if let Err(e) = self
            .write_follow_checkpoint(
                graph_run_id,
                current,
                step,
                state,
                suppressed_errors,
                FollowCheckpointChildren::single(std::slice::from_ref(&item_ref)),
            )
            .await
        {
            let msg = format!("follow checkpoint write failed: {e}");
            return self
                .commit_terminal(CommitTerminalInput {
                    graph_run_id,
                    steps: step,
                    state,
                    suppressed_errors,
                    base_status: GraphRunStatus::Error,
                    error: Some(&msg),
                    output: None,
                    guard,
                    inputs,
                    failure: None,
                })
                .await;
        }

        let (agg_cost, node_costs, hook_costs) = {
            let acc = self.accounting.lock().unwrap();
            (acc.total.clone(), acc.nodes.clone(), acc.hooks.clone())
        };
        let continued_result = GraphResult {
            success: false,
            graph_id: self.graph.graph_id.clone(),
            definition_ref: self.graph.definition_ref.clone(),
            effective_definition_digest: self.graph.effective_definition_digest.clone(),
            graph_run_id: graph_run_id.to_string(),
            status: GraphRunStatus::Continued,
            steps: step,
            state: state.clone(),
            result: None,
            errors_suppressed: if suppressed_errors.is_empty() {
                None
            } else {
                Some(suppressed_errors.len())
            },
            errors: if suppressed_errors.is_empty() {
                None
            } else {
                Some(suppressed_errors.clone())
            },
            error: None,
            cost: agg_cost,
            failure: None,
            node_costs,
            hook_costs,
        };
        let completion = continued_terminal_completion(
            &continued_result,
            self.warnings.lock().unwrap().snapshot(),
        );

        // Hand off: launch the detached child and suspend this graph. A
        // failed handoff settles a terminal error, never `continued` with no
        // child behind it.
        match self
            .client
            .spawn_follow_child(
                graph_run_id,
                current,
                step as i64,
                item_id,
                ref_bindings,
                product_selections,
                params.clone(),
                None,
                completion,
            )
            .await
        {
            Ok(_) => {
                // The daemon settled this thread `continued` inside the
                // handoff (it created the follow-resume successor), so do NOT
                // finalize. The pending-follow checkpoint is the resume point.
                guard.finalized = true;
                CommitResult::Terminate(Box::new(continued_result))
            }
            Err(e) => {
                let msg = format!("follow handoff failed: {e:#}");
                // The daemon answered the handoff with a refusal before it
                // suspended this graph (the child's admission, such as the
                // capabilities the parent does not hold): the refusal is
                // this follow step's failure, so the node's `on_error` runs
                // with the code in `state._outcome`, as for any failed step.
                if let Some(outcome) = refused_follow_outcome(&e) {
                    return self
                        .commit_leaf_soft_error_after_start(
                            CommitStepContext {
                                graph_run_id,
                                step,
                                current,
                                state,
                                suppressed_errors,
                                guard,
                                inputs,
                                execution,
                                cache,
                            },
                            LeafSoftErrorOutcome {
                                item_id: item_ref.clone(),
                                error: msg,
                                next_on_error,
                                elapsed_ms,
                                cost: None,
                                observation: None,
                                outcome: Some(outcome),
                            },
                        )
                        .await;
                }
                let failure = handoff_failure(&e);
                self.commit_terminal(CommitTerminalInput {
                    graph_run_id,
                    steps: step,
                    state,
                    suppressed_errors,
                    base_status: GraphRunStatus::Error,
                    error: Some(&msg),
                    output: None,
                    guard,
                    inputs,
                    failure: Some(failure),
                })
                .await
            }
        }
    }

    pub(super) async fn commit_follow_fanout_suspend(
        &self,
        input: CommitStepContext<'_>,
        outcome: Box<FollowFanoutSuspendOutcome>,
    ) -> CommitResult {
        let CommitStepContext {
            graph_run_id,
            step,
            current,
            state,
            suppressed_errors,
            guard,
            inputs,
            execution: _,
            cache: _,
        } = input;
        let FollowFanoutSuspendOutcome {
            children,
            width,
            iteration_snapshot,
        } = *outcome;
        let item_refs = children
            .iter()
            .map(|child| child.item_ref.clone())
            .collect::<Vec<_>>();
        self.emit_graph_step_started(graph_run_id, step, current)
            .await;
        self.emit_graph_follow_suspended(
            graph_run_id,
            step,
            current,
            "cohort",
            Some(children.len()),
        )
        .await;
        if let Err(e) = self
            .write_follow_checkpoint(
                graph_run_id,
                current,
                step,
                state,
                suppressed_errors,
                FollowCheckpointChildren::fanout(&item_refs, &iteration_snapshot),
            )
            .await
        {
            let msg = format!("follow checkpoint write failed: {e}");
            return self
                .commit_terminal(CommitTerminalInput {
                    graph_run_id,
                    steps: step,
                    state,
                    suppressed_errors,
                    base_status: GraphRunStatus::Error,
                    error: Some(&msg),
                    output: None,
                    guard,
                    inputs,
                    failure: None,
                })
                .await;
        }
        let (agg_cost, node_costs, hook_costs) = {
            let acc = self.accounting.lock().unwrap();
            (acc.total.clone(), acc.nodes.clone(), acc.hooks.clone())
        };
        let continued_result = GraphResult {
            success: false,
            graph_id: self.graph.graph_id.clone(),
            definition_ref: self.graph.definition_ref.clone(),
            effective_definition_digest: self.graph.effective_definition_digest.clone(),
            graph_run_id: graph_run_id.to_string(),
            status: GraphRunStatus::Continued,
            steps: step,
            state: state.clone(),
            result: None,
            errors_suppressed: (!suppressed_errors.is_empty()).then_some(suppressed_errors.len()),
            errors: (!suppressed_errors.is_empty()).then_some(suppressed_errors.clone()),
            error: None,
            cost: agg_cost,
            failure: None,
            node_costs,
            hook_costs,
        };
        let completion = continued_terminal_completion(
            &continued_result,
            self.warnings.lock().unwrap().snapshot(),
        );
        match self
            .client
            .spawn_follow_children(
                graph_run_id,
                current,
                step as i64,
                children,
                width,
                None,
                completion,
            )
            .await
        {
            Ok(_) => {
                guard.finalized = true;
                CommitResult::Terminate(Box::new(continued_result))
            }
            Err(e) => {
                let msg = format!("follow cohort handoff failed: {e:#}");
                let failure = handoff_failure(&e);
                self.commit_terminal(CommitTerminalInput {
                    graph_run_id,
                    steps: step,
                    state,
                    suppressed_errors,
                    base_status: GraphRunStatus::Error,
                    error: Some(&msg),
                    output: None,
                    guard,
                    inputs,
                    failure: Some(failure),
                })
                .await
            }
        }
    }

    pub(super) async fn commit_follow_fanout_done(
        &self,
        input: CommitStepContext<'_>,
        outcome: Box<FollowFanoutDoneOutcome>,
    ) -> CommitResult {
        let CommitStepContext {
            graph_run_id,
            step,
            current,
            state,
            suppressed_errors,
            guard,
            inputs,
            execution: _,
            cache: _,
        } = input;
        let FollowFanoutDoneOutcome {
            results,
            child_thread_ids,
            statuses,
            errors,
            budget_exhausted,
            failed_member,
            collect_key,
            collect_threads_key,
            item_id,
            next,
            next_on_error,
            cost,
            elapsed_ms,
        } = *outcome;
        self.emit_graph_step_started(graph_run_id, step, current)
            .await;
        if let Some(c) = &cost {
            // Match classic follow resume: the detached children's
            // aggregate cost is attributed once to the parent node.
            self.record_node_cost(current, step, &item_id, c.clone());
        }
        let diagnostic = (!errors.is_empty()).then(|| {
            errors
                .iter()
                .map(|e| e.error.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        });

        // Execution already evaluated the normal branch against the collected
        // candidate. A fail/redirect discards it; per-item continue commits the
        // collection and keeps the preselected edge.
        let (target, commit_candidate, fail_graph) = if errors.is_empty() {
            (next, true, false)
        } else {
            match next_on_error {
                NextOnError::Redirect(target) => {
                    // The same outcome object a single failed follow leaves, so
                    // a recovery node branches on `state._outcome.failure_code`
                    // for one child or many.
                    if let Some(member) = &failed_member {
                        if !state.is_object() {
                            *state = Value::Object(serde_json::Map::new());
                        }
                        state
                            .as_object_mut()
                            .expect("state was just made an object")
                            .insert(FAILED_NODE_OUTCOME_KEY.to_owned(), member.clone());
                    }
                    (Some(target), false, false)
                }
                NextOnError::PolicyContinue => {
                    self.extend_suppressed_errors(suppressed_errors, errors.iter().cloned());
                    (next, true, false)
                }
                NextOnError::PolicyFail => (None, false, true),
            }
        };
        if commit_candidate && let Some(key) = collect_key {
            if !state.is_object() {
                *state = Value::Object(serde_json::Map::new());
            }
            state
                .as_object_mut()
                .unwrap()
                .insert(key, Value::Array(results.clone()));
        }
        if commit_candidate && let Some(key) = collect_threads_key {
            if !state.is_object() {
                *state = Value::Object(serde_json::Map::new());
            }
            state.as_object_mut().unwrap().insert(
                key,
                Value::Array(
                    child_thread_ids
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        // The fanout variable is lexical, not a temporary state key.
        let result_hash = match hash_json_value(&json!({
            "results": &results,
            "child_thread_ids": &child_thread_ids,
            "statuses": &statuses,
        })) {
            Ok(hash) => hash,
            Err(error) => {
                let message = format!("failed to canonicalize follow result: {error}");
                return self
                    .commit_terminal(CommitTerminalInput {
                        graph_run_id,
                        steps: step,
                        state,
                        suppressed_errors,
                        base_status: GraphRunStatus::Error,
                        error: Some(&message),
                        output: None,
                        guard,
                        inputs,
                        failure: None,
                    })
                    .await;
            }
        };
        let receipt = NodeReceipt {
            node: current.to_string(),
            step,
            definition_ref: self.graph.definition_ref.clone(),
            effective_definition_digest: self.graph.effective_definition_digest.clone(),
            result_hash: Some(result_hash),
            cache_hit: false,
            replayed_from: None,
            dispatch: None,
            elapsed_ms,
            error: diagnostic.clone(),
            cost: cost.clone(),
            fanout: Some(crate::model::FanoutReceiptSummary {
                statuses: statuses.clone(),
                failed: statuses
                    .iter()
                    .filter(|status| **status == FanoutItemStatus::Failed)
                    .count(),
                budget_exhausted,
                expected: statuses.len(),
                // Results remain represented by result_hash; receipts do not have
                // an explicit local-content policy permitting raw result persistence.
                results: None,
                dispatches: Vec::new(),
            }),
        };
        self.write_node_receipt_or_warn(graph_run_id, receipt).await;
        let status = if errors.is_empty() {
            GraphStepStatus::Ok
        } else {
            GraphStepStatus::Error
        };
        self.emit_graph_step_completed(graph_run_id, step, current, status, diagnostic.as_deref())
            .await;
        self.fire_graph_hooks(
            self.graph_step_completed_hook_occurrence(graph_run_id, step, current),
            self.step_hook_context(
                graph_run_id,
                current,
                step,
                status,
                diagnostic.as_deref(),
                state,
            ),
        )
        .await;

        if fail_graph {
            return self
                .commit_terminal(CommitTerminalInput {
                    graph_run_id,
                    steps: step,
                    state,
                    suppressed_errors,
                    base_status: GraphRunStatus::Error,
                    error: diagnostic.as_deref(),
                    output: None,
                    guard,
                    inputs,
                    failure: failed_member
                        .as_ref()
                        .and_then(|member| member_failure(member, diagnostic.as_deref())),
                })
                .await;
        }
        self.emit_graph_branch_taken(graph_run_id, step, current, target.as_deref())
            .await;
        match target {
            Some(target) => {
                self.write_checkpoint_or_error(
                    graph_run_id,
                    &target,
                    step + 1,
                    state,
                    suppressed_errors,
                    guard,
                    0,
                    inputs,
                )
                .await
            }
            None => {
                self.commit_terminal(CommitTerminalInput {
                    graph_run_id,
                    steps: step + 1,
                    state,
                    suppressed_errors,
                    base_status: GraphRunStatus::Completed,
                    error: None,
                    output: None,
                    guard,
                    inputs,
                    failure: None,
                })
                .await
            }
        }
    }
}

/// The failure a graph carries when a cohort member's typed failure ends it:
/// the member's code and origin, from the same outcome object `state._outcome`
/// holds, so the two cannot disagree.
pub(super) fn member_failure(member: &Value, diagnostic: Option<&str>) -> Option<GraphFailure> {
    let code = member.get("failure_code")?.as_str()?;
    let origin = match member.get("failure_origin").and_then(Value::as_str) {
        Some("author") => ryeos_runtime::FailureOrigin::Author,
        _ => ryeos_runtime::FailureOrigin::Platform,
    };
    Some(GraphFailure {
        code: code.to_owned(),
        message: diagnostic.unwrap_or_default().to_owned(),
        origin,
        retryable: false,
    })
}

/// The structured outcome of a follow the daemon refused before the parent
/// suspended: its own code, as the outcome of a failed child carries it. The
/// daemon never answers the handoff with an error once the parent's successor
/// exists, so a classified answer is a refusal before the suspend. A failure
/// that is not classified (a transport fault, the daemon's unclassified
/// `request_failed`, a code that does not fit) ends the graph as before, and
/// so does a refusal the daemon marks retryable: that is a stop of the
/// daemon (a planned shutdown, a busy store), not a verdict on the child, so
/// it stays on the handoff failure path with its retry flag.
fn refused_follow_outcome(error: &anyhow::Error) -> Option<Value> {
    use ryeos_runtime::envelope::{RuntimeResultStatus, status_outcome_kind};
    let Some(ryeos_runtime::callback::CallbackError::ActionFailed {
        code,
        message,
        retryable,
    }) = error.downcast_ref::<ryeos_runtime::callback::CallbackError>()
    else {
        return None;
    };
    if *retryable {
        return None;
    }
    // `request_failed` is the daemon's answer to an error it did not classify:
    // a fault, not a refusal, so it ends the graph as it always has.
    if code == ryeos_runtime::callback::UNCLASSIFIED_CALLBACK_CODE
        || !ryeos_runtime::RuntimeFailure::code_fits(code)
    {
        return None;
    }
    Some(serde_json::json!({
        "outcome_kind": status_outcome_kind(RuntimeResultStatus::Failed),
        "failure_code": code,
        "failure_origin": "platform",
        "child_thread_id": Value::Null,
        "status": RuntimeResultStatus::Failed.as_str(),
        "result": { "code": code, "message": message },
    }))
}

/// The typed failure for a refused follow handoff: the daemon's own code,
/// message and retry flag when it refused, a fixed platform code when the
/// handoff never reached it.
pub(in crate::walker) fn handoff_failure(error: &anyhow::Error) -> GraphFailure {
    match error.downcast_ref::<ryeos_runtime::callback::CallbackError>() {
        Some(ryeos_runtime::callback::CallbackError::ActionFailed {
            code,
            message,
            retryable,
        }) => {
            let fits = ryeos_runtime::RuntimeFailure::code_fits(code);
            if fits {
                GraphFailure::platform(code.clone(), message.clone(), *retryable)
            } else {
                GraphFailure::platform(
                    "follow_handoff_refused".to_string(),
                    format!("{code}: {message}"),
                    *retryable,
                )
            }
        }
        _ => GraphFailure::platform(
            "follow_handoff_transport_failed".to_string(),
            format!("{error:#}"),
            false,
        ),
    }
}

#[cfg(test)]
#[path = "follow_tests.rs"]
mod tests;
