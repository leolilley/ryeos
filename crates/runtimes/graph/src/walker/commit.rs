use anyhow::Context as _;
use ryeos_runtime::graph_result::{ErrorRecord, GraphResult, GraphRunStatus};
use serde_json::{Value, json};

use crate::edges;
use crate::model::*;
use ryeos_runtime::events::RuntimeEventType;
use ryeos_runtime::{TerminalCompletion, ThreadTerminalStatus};

use super::events::node_ref;
use super::outcome::*;
use super::transitions::foreach_failure_summary;
use super::{Walker, hash_json_value, merge_into};

mod action;
mod errors;
mod flow;
pub(in crate::walker) mod follow;
mod foreach_done;
mod foreach_failed;
mod retry;

impl Walker {
    /// D13: The ONLY function allowed to commit a completed step outcome:
    ///   - emit transition-commit lifecycle events
    ///   - write a node receipt
    ///   - write a checkpoint
    ///   - emit `GraphCompleted` on terminal
    ///   - finalize the thread on terminal
    ///
    /// Execution may publish live foreach/retry progress observations, but it
    /// must not perform any of the state, receipt, checkpoint, or transition
    /// commit effects above before it has produced a complete `StepOutcome`.
    ///
    /// `commit_step` MUST be called exactly once per loop iteration.
    pub(super) async fn commit_step(&self, input: CommitStepInput<'_>) -> CommitResult {
        let CommitStepInput {
            graph_run_id,
            step,
            current,
            state,
            suppressed_errors,
            outcome,
            guard,
            inputs,
            execution,
            cache,
        } = input;
        let context = CommitStepContext {
            graph_run_id,
            step,
            current,
            state,
            suppressed_errors,
            guard,
            inputs,
            execution,
            cache,
        };

        match outcome {
            StepOutcome::RecoveryRequired { .. } | StepOutcome::AuthorityWait { .. } => {
                unreachable!(
                    "recovery-required and authority-wait outcomes are intercepted before commit"
                )
            }
            StepOutcome::FollowSuspend(outcome) => {
                self.commit_follow_suspend(context, outcome).await
            }
            StepOutcome::FollowFanoutSuspend(outcome) => {
                self.commit_follow_fanout_suspend(context, outcome).await
            }
            StepOutcome::RetryScheduled(outcome) => {
                self.commit_retry_scheduled(context, outcome).await
            }
            StepOutcome::Terminal(outcome) => self.commit_terminal_outcome(context, outcome).await,
            StepOutcome::GateTaken(outcome) => self.commit_gate_taken(context, outcome).await,
            StepOutcome::ForeachDone(outcome) => self.commit_foreach_done(context, outcome).await,
            StepOutcome::ForeachFailed(outcome) => {
                self.commit_foreach_failed(context, outcome).await
            }
            StepOutcome::FollowFanoutDone(outcome) => {
                self.commit_follow_fanout_done(context, outcome).await
            }
            StepOutcome::ActionOk(outcome) => self.commit_action_ok(context, outcome).await,
            StepOutcome::ExpressionFailed(outcome) => {
                self.commit_expression_failed(context, outcome).await
            }
            StepOutcome::IntegrityFailed(outcome) => {
                self.commit_integrity_failed(context, outcome).await
            }
            StepOutcome::LeafSoftError(outcome) => {
                self.commit_leaf_soft_error(context, outcome).await
            }
            StepOutcome::DispatchHardError(outcome) => {
                self.commit_dispatch_hard_error(context, outcome).await
            }
        }
    }

    async fn emit_dispatch_observation(
        &self,
        graph_run_id: &str,
        node: &str,
        step: u32,
        observation: &DispatchObservation,
    ) -> anyhow::Result<()> {
        if !observation.project_observations_well_formed {
            anyhow::bail!("action project_observations must be an array");
        }
        if observation.project_observations.len()
            > ryeos_runtime::MAX_PROJECT_OBSERVATIONS_PER_ACTION
        {
            anyhow::bail!(
                "action proposed {} project observations; maximum is {}",
                observation.project_observations.len(),
                ryeos_runtime::MAX_PROJECT_OBSERVATIONS_PER_ACTION
            );
        }
        // Normalize the complete authored list before the first authoritative
        // append. A malformed later entry must not turn an earlier entry into
        // an accidental partial result of input validation.
        let requests = observation
            .project_observations
            .iter()
            .cloned()
            .map(ryeos_runtime::ProjectObservationRequest::from_value)
            .collect::<anyhow::Result<Vec<_>>>()
            .context("normalize project observation requests")?;
        for request in requests {
            self.client
                .publish_project_observation(graph_run_id, node, step, request)
                .await
                .context("publish authoritative project observation")?;
        }
        for request in &observation.state_anchors {
            let mut request = request.clone();
            let object = request
                .as_object_mut()
                .ok_or_else(|| anyhow::anyhow!("state_anchors entries must be objects"))?;
            object.insert(
                "subject".to_string(),
                json!({
                    "kind": "graph",
                    "graph_run_id": graph_run_id,
                    "definition_ref": &self.graph.definition_ref,
                    "effective_definition_digest": &self.graph.effective_definition_digest,
                    "node": node,
                    "step": step,
                }),
            );
            self.client
                .publish_state_anchor(request)
                .await
                .context("publish authoritative state anchor")?;
        }
        for entry in &observation.milestones {
            let Some(kind) = entry.get("kind").and_then(Value::as_str) else {
                continue;
            };
            let result = self
                .client
                .append_runtime_event(
                    RuntimeEventType::Milestone,
                    json!({
                        "kind": kind,
                        "payload": entry.get("payload").cloned().unwrap_or(Value::Null),
                        "node": node,
                        "step": step,
                    }),
                )
                .await;
            self.record_callback_warning("milestone", result);
        }
        Ok(())
    }

    async fn commit_observation_failure(
        &self,
        graph_run_id: &str,
        step: u32,
        state: &mut Value,
        suppressed_errors: &mut Vec<ErrorRecord>,
        guard: &mut RunGuard,
        inputs: &Value,
        error: anyhow::Error,
    ) -> CommitResult {
        let message = format!("authoritative dispatch observation failed: {error:#}");
        self.commit_terminal(CommitTerminalInput {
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
        .await
    }

    async fn emit_foreach_iteration_statuses(
        &self,
        graph_run_id: &str,
        node: &str,
        step: u32,
        statuses: &[GraphToolCallStatus],
        total_items: usize,
    ) {
        for (iteration, status) in statuses.iter().enumerate() {
            let result = self
                .client
                .append_runtime_event(
                    RuntimeEventType::GraphForeachIteration,
                    json!({
                        "graph_run_id": graph_run_id,
                        "definition_ref": &self.graph.definition_ref,
                        "effective_definition_digest": &self.graph.effective_definition_digest,
                        "node": node,
                        "node_ref": node_ref(&self.graph.definition_ref, node),
                        "step": step,
                        "iteration": iteration,
                        "total": total_items,
                        "status": status.as_str(),
                    }),
                )
                .await;
            self.record_callback_warning("graph_foreach_iteration", result);
        }
    }

    /// Commit a terminal outcome: emit GraphCompleted, write
    /// transcript, publish artifact, finalize thread. Called from
    /// `commit_step` for all terminal variants.
    pub(super) async fn commit_terminal(&self, input: CommitTerminalInput<'_>) -> CommitResult {
        let CommitTerminalInput {
            graph_run_id,
            steps,
            state,
            suppressed_errors,
            base_status,
            error,
            output,
            failure,
            guard,
            inputs,
        } = input;
        let resolve_status = |history_failed: bool| {
            let effective_status = if history_failed {
                GraphRunStatus::Error
            } else {
                base_status
            };
            match effective_status {
                GraphRunStatus::Completed => {
                    let status = if suppressed_errors.is_empty() {
                        GraphRunStatus::Completed
                    } else {
                        GraphRunStatus::CompletedWithErrors
                    };
                    (true, status)
                }
                GraphRunStatus::CompletedWithErrors => (true, GraphRunStatus::CompletedWithErrors),
                GraphRunStatus::MaxStepsExceeded => (false, GraphRunStatus::MaxStepsExceeded),
                GraphRunStatus::Cancelled => (false, GraphRunStatus::Cancelled),
                GraphRunStatus::Killed => (false, GraphRunStatus::Killed),
                GraphRunStatus::Valid
                | GraphRunStatus::Invalid
                | GraphRunStatus::Continued
                | GraphRunStatus::Error => (false, GraphRunStatus::Error),
            }
        };

        // Fire terminal observers before the accounting snapshot and durable
        // finalization. Their child cost is part of this run; a cost-history
        // rejection must still be able to fail the terminal cleanly.
        let initial_history_failure = self.run_history_failure();
        let (observed_success, observed_status) = resolve_status(initial_history_failure.is_some());
        if initial_history_failure.is_none() {
            self.fire_graph_hooks(
                self.graph_completed_hook_occurrence(graph_run_id, steps),
                json!({
                    "event": RuntimeEventType::GraphCompleted.as_str(),
                    "graph_id": &self.graph.graph_id,
                    "graph_run_id": graph_run_id,
                    "status": observed_status.as_str(),
                    "settled": false,
                    "steps": steps,
                    "success": observed_success,
                    "state": &state,
                    "inputs": inputs,
                }),
            )
            .await;
        }

        // A history rejection means accounting/error/receipt provenance is no
        // longer complete. Even when the authored node would otherwise finish
        // successfully without another checkpoint, settle the run as failed.
        let history_failure = self.run_history_failure();
        let history_failed = history_failure.is_some();
        let (success, status) = resolve_status(history_failed);

        // Return-node output is evaluated before the terminal StepOutcome is
        // committed, so an expression error cannot publish a successful step
        // or graph terminal. Other terminal paths deliberately carry no output.
        let error_owned = history_failure.or_else(|| error.map(String::from));

        // Snapshot accounting accumulated across the run. Even a failed
        // graph reports the cost spent before it failed — the accumulator
        // holds every cost-bearing node that committed prior to terminal.
        let (agg_cost, node_costs, hook_costs) = {
            let acc = self.accounting.lock().unwrap();
            (acc.total.clone(), acc.nodes.clone(), acc.hooks.clone())
        };

        let graph_result = GraphResult {
            success,
            graph_id: self.graph.graph_id.clone(),
            definition_ref: self.graph.definition_ref.clone(),
            effective_definition_digest: self.graph.effective_definition_digest.clone(),
            graph_run_id: graph_run_id.to_string(),
            status,
            steps,
            state: state.clone(),
            result: if history_failed { None } else { output },
            failure: if history_failed { None } else { failure },
            errors_suppressed: if suppressed_errors.is_empty() {
                None
            } else {
                Some(suppressed_errors.len())
            },
            errors: if suppressed_errors.is_empty() {
                None
            } else {
                Some(std::mem::take(suppressed_errors))
            },
            error: error_owned,
            cost: agg_cost,
            node_costs,
            hook_costs,
        };

        // Emit GraphCompleted event.
        {
            let r = self
                .client
                .append_runtime_event(
                    RuntimeEventType::GraphCompleted,
                    json!({
                        "graph_id": &self.graph.graph_id,
                        "definition_ref": &self.graph.definition_ref,
                        "effective_definition_digest": &self.graph.effective_definition_digest,
                        "graph_run_id": graph_run_id,
                        "status": status.as_str(),
                        "steps": steps,
                    }),
                )
                .await;
            self.record_callback_warning(RuntimeEventType::GraphCompleted.as_str(), r);
        }

        // Finalize thread. A cooperative cancel/kill settles the THREAD as
        // cancelled/killed (a distinct terminal an operator can tell apart from a
        // failure), not the coarse completed/failed split every other terminal
        // collapses to. `TerminalCompletion.cost` is raw JSON on the callback
        // wire — serialize the typed aggregate.
        let thread_status = match status {
            GraphRunStatus::Completed | GraphRunStatus::CompletedWithErrors => {
                ThreadTerminalStatus::Completed
            }
            GraphRunStatus::Cancelled => ThreadTerminalStatus::Cancelled,
            GraphRunStatus::Killed => ThreadTerminalStatus::Killed,
            GraphRunStatus::Valid
            | GraphRunStatus::Invalid
            | GraphRunStatus::Continued
            | GraphRunStatus::Error
            | GraphRunStatus::MaxStepsExceeded => ThreadTerminalStatus::Failed,
        };
        // A run that ended at a `fail` return node settles as the author's typed
        // runtime failure, the way a directive's failure does: the typed value is
        // the terminal's error and the stdout result, so the thread's terminal
        // event and a following graph both read its code and origin.
        let typed_failure = graph_result.failure.as_ref().and_then(|failure| {
            let record = failure.runtime_failure(&self.thread_id);
            match record.validate() {
                Ok(()) => Some(serde_json::to_value(record).expect("runtime failure serializes")),
                Err(reason) => {
                    // The run still fails with its message; only the typed
                    // record is withheld, never a settlement.
                    tracing::warn!(
                        thread_id = %self.thread_id,
                        reason,
                        "a fail node's failure does not satisfy the runtime failure contract"
                    );
                    None
                }
            }
        });
        let completion = TerminalCompletion {
            status: thread_status,
            outcome_code: Some(
                match thread_status {
                    ThreadTerminalStatus::Completed => "success",
                    other => other.as_str(),
                }
                .to_string(),
            ),
            // Callback settlement and stdout carry the identical typed graph
            // result. The executor can therefore reject any post-finalization
            // payload contradiction without a graph-specific normalizer.
            result: if typed_failure.is_some() {
                None
            } else {
                Some(
                    serde_json::to_value(&graph_result)
                        .expect("GraphResult is an infallibly serializable runtime DTO"),
                )
            },
            error: typed_failure
                .clone()
                .or_else(|| graph_result.error.as_ref().map(|e| json!(e))),
            cost: graph_result.cost.as_ref().map(|cost| {
                serde_json::to_value(cost)
                    .expect("validated graph cost must serialize for terminal settlement")
            }),
            // A graph's return value is its `result`; it has no separate structured
            // outputs. Send a snapshot of accumulated callback-drift warnings so a
            // follow parent (which consumes THIS envelope, not the later stdout
            // RuntimeResult) sees the same warnings a live dispatch would.
            outputs: Value::Null,
            warnings: self.warnings.lock().unwrap().snapshot(),
        };
        let r = self.client.finalize_thread(completion).await;
        match r {
            Ok(_) => guard.finalized = true,
            Err(error) => {
                self.record_callback_warning("finalize_thread", Err(anyhow::anyhow!(error)))
            }
        }

        CommitResult::Terminate(Box::new(graph_result))
    }
}

/// A runtime never appends an event type the daemon authors: the daemon writes
/// lineage, continuation and terminal events itself, and refuses a runtime
/// append of one. This scans this crate's sources for any runtime event
/// variant of that set.
#[cfg(test)]
mod daemon_authored_event_scan {
    const DAEMON_AUTHORED_VARIANTS: &[&str] = &[
        "ThreadCompleted",
        "ThreadFailed",
        "ThreadKilled",
        "ThreadCancelled",
        "ThreadTimedOut",
        "ThreadContinued",
        "ChildThreadSpawned",
        "ChildThreadSettled",
        "WorkerContinuationAdmitted",
        "EdgeRecorded",
        "AsLaunchedResolution",
        "AsLaunchedRefBindings",
        "RuntimeLaunchFacts",
        "LaunchAugmentationCacheHit",
        "ProcessInputRootSelected",
        "LaunchToolReads",
        "ContinuationRequested",
        "ContinuationAccepted",
        "CommandSubmitted",
        "CommandClaimed",
        "CommandCompleted",
    ];

    fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read source dir") {
            let path = entry.expect("source dir entry").path();
            if path.is_dir() {
                rust_sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn no_source_names_a_daemon_authored_event_variant() {
        let mut sources = Vec::new();
        rust_sources(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut sources,
        );
        assert!(!sources.is_empty());
        for path in sources {
            let body = std::fs::read_to_string(&path).expect("read source");
            for variant in DAEMON_AUTHORED_VARIANTS {
                let needle = format!("RuntimeEventType::{variant}");
                assert!(
                    !body.contains(&needle),
                    "{} names `{needle}`, an event type the daemon authors",
                    path.display()
                );
            }
        }
    }
}
