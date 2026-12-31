use serde_json::{Value, json};

use crate::evaluation::validate_runtime_shape;
use ryeos_runtime::checkpoint::CheckpointWriter;
use ryeos_runtime::graph_result::ErrorRecord;

use super::{EXPRESSION_LANGUAGE, GRAPH_CHECKPOINT_SCHEMA_VERSION, Walker, follow_keys};

struct CheckpointCursor<'a> {
    definition_ref: &'a str,
    effective_definition_digest: &'a str,
    graph_run_id: &'a str,
    next_node: &'a str,
    next_step: u32,
    state: &'a Value,
    accounting: Value,
    suppressed_errors: &'a [ErrorRecord],
    retry_attempt: u32,
    written_at: &'a str,
}

/// Build the versioned cursor payload persisted after an advancing step.
fn checkpoint_payload(cursor: CheckpointCursor<'_>) -> Value {
    let CheckpointCursor {
        definition_ref,
        effective_definition_digest,
        graph_run_id,
        next_node,
        next_step,
        state,
        accounting,
        suppressed_errors,
        retry_attempt,
        written_at,
    } = cursor;
    json!({
        "schema_version": GRAPH_CHECKPOINT_SCHEMA_VERSION,
        "definition_ref": definition_ref,
        "effective_definition_digest": effective_definition_digest,
        "expression_language": EXPRESSION_LANGUAGE,
        "graph_run_id": graph_run_id,
        "current_node": next_node,
        "step_count": next_step,
        "state": state,
        "accounting": accounting,
        "suppressed_errors": suppressed_errors,
        // Non-zero only when re-entering this same node after a failed attempt.
        "retry_attempt": retry_attempt,
        "written_at": written_at,
    })
}

/// Add the local pending-follow marker to a regular cursor payload. The marker
/// deliberately contains no child identity: daemon handoff owns that mapping.
fn follow_checkpoint_payload(
    cursor: CheckpointCursor<'_>,
    item_refs: &[String],
    iteration_snapshot: Option<&[Value]>,
) -> Value {
    let graph_run_id = cursor.graph_run_id;
    let follow_node = cursor.next_node;
    let step = cursor.next_step;
    let mut payload = checkpoint_payload(cursor);
    let mut pending = serde_json::Map::new();
    pending.insert(follow_keys::FOLLOW_NODE.to_string(), json!(follow_node));
    pending.insert("step_count".to_string(), json!(step));
    pending.insert("graph_run_id".to_string(), json!(graph_run_id));
    pending.insert("item_refs".to_string(), json!(item_refs));
    if let Some(items) = iteration_snapshot {
        pending.insert("iteration_snapshot".to_string(), json!(items));
    }
    payload[follow_keys::PENDING_FOLLOW] = Value::Object(pending);
    payload
}

/// Enforce one aggregate rye-expr/1 envelope limit across state, accounting,
/// suppressed errors, and any pending-follow snapshot before persistence. Each
/// constituent is bounded as it is produced; this final borrowed pass catches
/// a checkpoint whose individually valid parts are too large in combination.
fn validate_checkpoint_payload(payload: &Value) -> anyhow::Result<()> {
    validate_runtime_shape(payload, "graph checkpoint payload").map_err(|error| {
        anyhow::anyhow!("graph checkpoint payload exceeded rye-expr/1 bounds: {error}")
    })
}

fn validate_follow_item_refs(
    item_refs: &[String],
    iteration_snapshot: Option<&[Value]>,
) -> anyhow::Result<()> {
    let expected = iteration_snapshot.map_or(1, <[Value]>::len);
    if item_refs.len() != expected || expected == 0 {
        anyhow::bail!(
            "pending follow item_refs cardinality {} does not match required {expected}",
            item_refs.len()
        );
    }
    for (index, item_ref) in item_refs.iter().enumerate() {
        ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref).map_err(|error| {
            anyhow::anyhow!("pending follow item_refs[{index}] is not canonical: {error}")
        })?;
    }
    Ok(())
}

/// Ordered child identity plus the optional fanout snapshot written into one
/// pending-follow checkpoint. Keeping these coupled prevents call sites from
/// supplying a cohort snapshot without the matching rendered refs (or vice
/// versa), while keeping the checkpoint writer below Clippy's argument limit.
pub(super) struct FollowCheckpointChildren<'a> {
    item_refs: &'a [String],
    iteration_snapshot: Option<&'a [Value]>,
}

impl<'a> FollowCheckpointChildren<'a> {
    pub(super) fn single(item_refs: &'a [String]) -> Self {
        Self {
            item_refs,
            iteration_snapshot: None,
        }
    }

    pub(super) fn fanout(item_refs: &'a [String], iteration_snapshot: &'a [Value]) -> Self {
        Self {
            item_refs,
            iteration_snapshot: Some(iteration_snapshot),
        }
    }
}

impl Walker {
    /// Fail checkpoint persistence deterministically after `successful_writes`
    /// writes. The seam exists only in graph-runtime unit-test builds and is
    /// deliberately below every checkpoint payload constructor so ordinary and
    /// pending-follow writes exercise the same failure boundary.
    #[cfg(test)]
    pub(super) fn fail_checkpoint_writes_after(&self, successful_writes: usize) {
        *self.checkpoint_writes_before_failure.lock().unwrap() = Some(successful_writes);
    }

    /// Crash deterministically after `successful_writes` additional atomic
    /// checkpoint replacements and before the completed commit can advance.
    /// A panic is intentional here: unlike a rejected write, this models an
    /// abrupt process loss after durable authority has already moved.
    #[cfg(test)]
    pub(super) fn crash_after_checkpoint_writes(&self, successful_writes: usize) {
        *self.checkpoint_writes_before_crash.lock().unwrap() = Some(successful_writes);
    }

    #[cfg(test)]
    fn inject_checkpoint_write_failure(&self) -> anyhow::Result<()> {
        let mut writes_before_failure = self.checkpoint_writes_before_failure.lock().unwrap();
        let Some(remaining) = writes_before_failure.as_mut() else {
            return Ok(());
        };
        if *remaining == 0 {
            anyhow::bail!("injected checkpoint persistence failure");
        }
        *remaining -= 1;
        Ok(())
    }

    #[cfg(test)]
    fn inject_post_checkpoint_crash(&self) {
        let should_crash = {
            let mut writes_before_crash = self.checkpoint_writes_before_crash.lock().unwrap();
            let Some(remaining) = writes_before_crash.as_mut() else {
                return;
            };
            if *remaining == 0 {
                *writes_before_crash = None;
                true
            } else {
                *remaining -= 1;
                false
            }
        };
        assert!(!should_crash, "injected crash after checkpoint persistence");
    }

    /// Record the state a durable checkpoint holds, as one event, after the
    /// checkpoint is written, so a recorded state is one the run could resume
    /// from. A state over the signed bound is not recorded: the event says
    /// it existed and how large it was. The size is judged before the
    /// append; a failed append is a callback warning and leaves the step
    /// without a recorded state. `step` is the last step the state follows.
    async fn record_graph_state(
        &self,
        graph_run_id: &str,
        next_node: &str,
        next_step: u32,
        retry_attempt: u32,
        state: &Value,
    ) {
        let Some(bound) = self.step_state_max_bytes else {
            return;
        };
        let mut payload = serde_json::json!({
            "graph_run_id": graph_run_id,
            "step": next_step.saturating_sub(1),
            "next_node": next_node,
            "retry_attempt": retry_attempt,
        });
        match serde_json::to_vec(state) {
            Ok(bytes) if bytes.len() as u64 <= bound => payload["state"] = state.clone(),
            Ok(bytes) => payload["state_omitted"] = serde_json::json!({"bytes": bytes.len()}),
            Err(error) => {
                self.record_callback_warning(
                    "graph_state_recorded",
                    Err(anyhow::anyhow!("serialize graph state: {error}")),
                );
                return;
            }
        }
        let result = self
            .client
            .append_runtime_event(
                ryeos_runtime::events::RuntimeEventType::GraphStateRecorded,
                payload,
            )
            .await;
        self.record_callback_warning("graph_state_recorded", result);
    }

    /// Write a checkpoint marking a follow suspend. The cursor points at the
    /// follow node itself so re-entry can idempotently re-drive the handoff.
    pub(super) async fn write_follow_checkpoint(
        &self,
        graph_run_id: &str,
        follow_node: &str,
        step: u32,
        state: &Value,
        suppressed_errors: &[ErrorRecord],
        children: FollowCheckpointChildren<'_>,
    ) -> anyhow::Result<()> {
        let FollowCheckpointChildren {
            item_refs,
            iteration_snapshot,
        } = children;
        self.ensure_run_history_bounded()?;
        validate_follow_item_refs(item_refs, iteration_snapshot)?;
        let Some(writer) = &self.checkpoint else {
            return Ok(());
        };
        let accounting = {
            let acc = self.accounting.lock().unwrap();
            serde_json::to_value(&*acc)
                .map_err(|error| anyhow::anyhow!("serialize graph accounting: {error}"))?
        };
        let payload = follow_checkpoint_payload(
            CheckpointCursor {
                definition_ref: &self.graph.definition_ref,
                effective_definition_digest: &self.graph.effective_definition_digest,
                graph_run_id,
                next_node: follow_node,
                next_step: step,
                state,
                accounting,
                suppressed_errors,
                retry_attempt: 0,
                written_at: &lillux::time::iso8601_now(),
            },
            item_refs,
            iteration_snapshot,
        );
        validate_checkpoint_payload(&payload)?;
        #[cfg(test)]
        self.inject_checkpoint_write_failure()?;
        writer.write(&payload)?;
        #[cfg(test)]
        self.inject_post_checkpoint_crash();
        self.record_graph_state(graph_run_id, follow_node, step, 0, state)
            .await;
        Ok(())
    }

    /// Persist the versioned next-node cursor and the accounting/error history
    /// needed to reconstruct a resumed run without under-counting prior work.
    pub(super) async fn write_checkpoint(
        &self,
        graph_run_id: &str,
        next_node: &str,
        next_step: u32,
        state: &Value,
        suppressed_errors: &[ErrorRecord],
        retry_attempt: u32,
    ) -> anyhow::Result<()> {
        self.ensure_run_history_bounded()?;
        let Some(writer) = &self.checkpoint else {
            return Ok(());
        };
        let accounting = {
            let acc = self.accounting.lock().unwrap();
            serde_json::to_value(&*acc)
                .map_err(|error| anyhow::anyhow!("serialize graph accounting: {error}"))?
        };
        let payload = checkpoint_payload(CheckpointCursor {
            definition_ref: &self.graph.definition_ref,
            effective_definition_digest: &self.graph.effective_definition_digest,
            graph_run_id,
            next_node,
            next_step,
            state,
            accounting,
            suppressed_errors,
            retry_attempt,
            written_at: &lillux::time::iso8601_now(),
        });
        validate_checkpoint_payload(&payload)?;
        #[cfg(test)]
        self.inject_checkpoint_write_failure()?;
        writer.write(&payload)?;
        #[cfg(test)]
        self.inject_post_checkpoint_crash();
        self.record_graph_state(graph_run_id, next_node, next_step, retry_attempt, state)
            .await;

        // Production-inert crash injection used by the graph recovery e2e.
        if !CheckpointWriter::is_resume()
            && std::env::var("RYEOS_GRAPH_TEST_BLOCK_AFTER_CHECKPOINT")
                .ok()
                .as_deref()
                == Some(next_node)
        {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_payload_preserves_resume_state() {
        let errors = vec![ErrorRecord {
            step: 3,
            node: "previous".to_string(),
            error: "suppressed".to_string(),
            code: None,
        }];

        let state = json!({"answer": 42});
        let payload = checkpoint_payload(CheckpointCursor {
            definition_ref: "graph:test/example",
            effective_definition_digest: "sha256:test-definition",
            graph_run_id: "run-1",
            next_node: "retrying",
            next_step: 4,
            state: &state,
            accounting: json!({"total": null, "nodes": [], "hooks": []}),
            suppressed_errors: &errors,
            retry_attempt: 2,
            written_at: "2026-01-02T03:04:05Z",
        });

        assert_eq!(payload["schema_version"], GRAPH_CHECKPOINT_SCHEMA_VERSION);
        assert_eq!(payload["definition_ref"], "graph:test/example");
        assert_eq!(
            payload["effective_definition_digest"],
            "sha256:test-definition"
        );
        assert_eq!(payload["expression_language"], EXPRESSION_LANGUAGE);
        assert_eq!(payload["current_node"], "retrying");
        assert_eq!(payload["step_count"], 4);
        assert_eq!(payload["retry_attempt"], 2);
        assert_eq!(payload["state"], json!({"answer": 42}));
        assert_eq!(payload["suppressed_errors"][0]["error"], "suppressed");
    }

    #[test]
    fn follow_payload_repoints_cursor_without_child_identity() {
        let state = json!({});
        let item_refs = vec!["directive:test/child".to_string()];
        let payload = follow_checkpoint_payload(
            CheckpointCursor {
                definition_ref: "graph:test/example",
                effective_definition_digest: "sha256:test-definition",
                graph_run_id: "run-2",
                next_node: "wait-for-child",
                next_step: 7,
                state: &state,
                accounting: json!({"total": null, "nodes": [], "hooks": []}),
                suppressed_errors: &[],
                retry_attempt: 0,
                written_at: "2026-01-02T03:04:05Z",
            },
            &item_refs,
            None,
        );

        assert_eq!(payload["current_node"], "wait-for-child");
        assert_eq!(payload["retry_attempt"], 0);
        assert_eq!(
            payload[follow_keys::PENDING_FOLLOW],
            json!({
                "follow_node": "wait-for-child",
                "step_count": 7,
                "graph_run_id": "run-2",
                "item_refs": ["directive:test/child"],
            })
        );
        assert!(
            payload[follow_keys::PENDING_FOLLOW]
                .get("child_thread_id")
                .is_none()
        );
    }

    #[test]
    fn checkpoint_rejects_parts_that_exceed_the_combined_payload_budget() {
        let chunk = "x".repeat(700 * 1024);
        let state = json!({
            "parts": [chunk.clone(), chunk.clone(), chunk.clone()],
        });
        let errors = (0..3)
            .map(|step| ErrorRecord {
                step,
                node: "previous".to_string(),
                error: chunk.clone(),
                code: None,
            })
            .collect::<Vec<_>>();
        let error_value = serde_json::to_value(&errors).unwrap();
        assert!(validate_runtime_shape(&state, "test state").is_ok());
        assert!(validate_runtime_shape(&error_value, "test errors").is_ok());

        let payload = checkpoint_payload(CheckpointCursor {
            definition_ref: "graph:test/example",
            effective_definition_digest: "sha256:test-definition",
            graph_run_id: "run-large",
            next_node: "next",
            next_step: 2,
            state: &state,
            accounting: json!({"total": null, "nodes": [], "hooks": []}),
            suppressed_errors: &errors,
            retry_attempt: 0,
            written_at: "2026-01-02T03:04:05Z",
        });

        let error = validate_checkpoint_payload(&payload).unwrap_err();
        assert!(error.to_string().contains("JSON byte limit"));
    }

    fn recording_walker(
        bound: Option<u64>,
        checkpoint_dir: Option<&std::path::Path>,
    ) -> (
        crate::walker::Walker,
        std::sync::Arc<crate::walker::tests::RecordingMockClient>,
    ) {
        use crate::walker::tests::make_recording_callback;
        let definition = crate::model::GraphDefinition::from_yaml(
            "version: \"1\"\ncategory: test\nconfig:\n  start: done\n  nodes:\n    done:\n      node_type: return\n",
            Some("state.yaml"),
        )
        .unwrap();
        let (callback, recorder) = make_recording_callback(Vec::new());
        let mut walker = crate::walker::Walker::new(
            definition,
            "/tmp/test-project".to_string(),
            "thread-test".to_string(),
            callback,
            checkpoint_dir.map(ryeos_runtime::checkpoint::CheckpointWriter::new),
        );
        if let Some(bound) = bound {
            walker = walker.with_step_state_bound(bound);
        }
        (walker, recorder)
    }

    fn recorded_states(
        recorder: &crate::walker::tests::RecordingMockClient,
    ) -> Vec<serde_json::Value> {
        recorder
            .recorded_events()
            .into_iter()
            .filter(|(_, ty, _)| ty == "graph_state_recorded")
            .map(|(_, _, payload)| payload)
            .collect()
    }

    #[tokio::test]
    async fn a_state_at_the_bound_is_recorded_and_one_byte_over_is_omitted() {
        let at = json!({"k": "x".repeat(10)});
        let at_bytes = serde_json::to_vec(&at).unwrap().len() as u64;
        let dir = tempfile::tempdir().unwrap();
        let (walker, recorder) = recording_walker(Some(at_bytes), Some(dir.path()));
        walker
            .write_checkpoint("run-1", "next", 3, &at, &[], 0)
            .await
            .unwrap();
        let over = json!({"k": "x".repeat(11)});
        walker
            .write_checkpoint("run-1", "next", 4, &over, &[], 0)
            .await
            .unwrap();
        let events = recorded_states(&recorder);
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[0]["step"], 2);
        assert_eq!(events[0]["next_node"], "next");
        assert_eq!(events[0]["state"], at);
        assert!(events[0].get("state_omitted").is_none());
        assert_eq!(events[1]["step"], 3);
        assert!(events[1].get("state").is_none(), "{:?}", events[1]);
        assert_eq!(
            events[1]["state_omitted"],
            json!({"bytes": at_bytes + 1}),
            "an oversize state says it existed and how large it was"
        );
    }

    #[tokio::test]
    async fn a_retried_step_records_each_attempt_with_its_attempt_number() {
        let dir = tempfile::tempdir().unwrap();
        let (walker, recorder) = recording_walker(Some(1024), Some(dir.path()));
        for (attempt, value) in [(1, 1), (2, 2)] {
            walker
                .write_checkpoint("run-1", "flaky", 5, &json!({"v": value}), &[], attempt)
                .await
                .unwrap();
        }
        let events = recorded_states(&recorder);
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event["step"] == 4));
        assert_eq!(events[0]["retry_attempt"], 1);
        assert_eq!(events[1]["retry_attempt"], 2);
        assert_eq!(events[1]["state"], json!({"v": 2}));
    }

    #[tokio::test]
    async fn no_state_is_recorded_when_the_checkpoint_is_not_written() {
        // No checkpoint writer: nothing durable, so no recorded state.
        let (walker, recorder) = recording_walker(Some(1024), None);
        walker
            .write_checkpoint("run-1", "next", 2, &json!({}), &[], 0)
            .await
            .unwrap();
        assert!(recorded_states(&recorder).is_empty());
        // A walker built without a bound records none either.
        let dir = tempfile::tempdir().unwrap();
        let (walker, recorder) = recording_walker(None, Some(dir.path()));
        walker
            .write_checkpoint("run-1", "next", 2, &json!({}), &[], 0)
            .await
            .unwrap();
        assert!(recorded_states(&recorder).is_empty());
    }

    #[tokio::test]
    async fn a_follow_suspend_records_the_state_it_entered_with() {
        let dir = tempfile::tempdir().unwrap();
        let (walker, recorder) = recording_walker(Some(1024), Some(dir.path()));
        walker
            .write_follow_checkpoint(
                "run-1",
                "wait",
                3,
                &json!({"seen": true}),
                &[],
                FollowCheckpointChildren::single(&["directive:test/child".to_string()]),
            )
            .await
            .unwrap();
        let events = recorded_states(&recorder);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["step"], 2);
        assert_eq!(events[0]["next_node"], "wait");
        assert_eq!(events[0]["state"], json!({"seen": true}));
    }

    #[tokio::test]
    async fn a_checkpoint_of_another_era_is_refused_typed_before_anything_runs() {
        use crate::walker::tests::make_recording_callback;

        let definition = crate::model::GraphDefinition::from_yaml(
            r#"
version: "1"
category: test
config:
  start: done
  nodes:
    done:
      node_type: return
"#,
            Some("era.yaml"),
        )
        .unwrap();
        let state = json!({"answer": 42});
        let written = checkpoint_payload(CheckpointCursor {
            definition_ref: &definition.definition_ref,
            effective_definition_digest: &definition.effective_definition_digest,
            graph_run_id: "run-1",
            next_node: "done",
            next_step: 1,
            state: &state,
            accounting: json!({"total": null, "nodes": [], "hooks": []}),
            suppressed_errors: &[],
            retry_attempt: 0,
            written_at: "2026-01-02T03:04:05Z",
        });
        // Control: the payload as written resumes through the launch entry.
        crate::resume::resume_for_launch(true, Some(&written), &definition, "thread-test")
            .unwrap()
            .expect("the current era resumes");

        for found in [
            GRAPH_CHECKPOINT_SCHEMA_VERSION - 1,
            GRAPH_CHECKPOINT_SCHEMA_VERSION + 1,
        ] {
            let mut other = written.clone();
            other["schema_version"] = json!(found);
            // A field the current era does not know must not turn the
            // refusal into a malformed-payload one.
            other["field_from_another_era"] = json!(true);

            let (callback, recorder) = make_recording_callback(Vec::new());
            let error =
                crate::resume::resume_for_launch(true, Some(&other), &definition, "thread-test")
                    .unwrap_err();
            let answer = crate::resume::settle_other_era_refusal(&callback, "thread-test", &error)
                .await
                .unwrap()
                .expect("another era is settled typed");

            let typed = json!({
                "code": "resume_snapshot_other_era",
                "step": "resume",
                "found": found,
                "required": GRAPH_CHECKPOINT_SCHEMA_VERSION,
            });
            assert_eq!(
                recorder.recorded_finalized_errors(),
                vec![Some(typed.clone())]
            );
            assert_eq!(
                recorder.recorded_finalizations(),
                vec![(
                    "thread-test".to_string(),
                    ryeos_runtime::ThreadTerminalStatus::Failed
                )]
            );
            assert_eq!(answer.result, Some(typed));
            assert!(!answer.success);
            // The refusal came back from the entry that builds the resume
            // state: no walker was ever given one, so nothing ran and nothing
            // was dispatched or spawned.
            assert_eq!(recorder.dispatch_count(), 0);
            assert!(recorder.recorded_follow_requests().is_empty());
        }
    }
}
