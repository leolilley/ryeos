mod cache;
mod context;
mod dispatch;
mod edges;
mod env_preflight;
mod evaluation;
#[cfg(test)]
mod expression_inventory_tests;
mod foreach;
mod hooks;
mod model;
mod persistence;
mod resume;
mod walker;

use std::io::Read;
use std::path::PathBuf;

use clap::Parser;
use serde_json::{Value, json};

use ryeos_runtime::callback_client::CallbackClient;
use ryeos_runtime::checkpoint::CheckpointWriter;
use ryeos_runtime::envelope::{EnvelopeCallback, RuntimeResult, RuntimeResultStatus};

#[derive(Parser)]
#[command(name = "graph-runtime", about = "Native graph walker for Rye OS")]
struct Cli {
    #[arg(long)]
    graph_run_id: Option<String>,

    #[arg(long)]
    daemon_socket: Option<PathBuf>,

    #[arg(long, env = "RYEOS_THREAD_ID", default_value = "graph-default")]
    thread_id: String,

    #[arg(long)]
    pre_registered: bool,

    /// Accepted for spawn-contract parity with the daemon launcher. Ignored
    /// in favour of `envelope.roots` (which is the single source of truth
    /// per C1).
    #[arg(long)]
    project_path: Option<String>,
}

/// Normalized launch data from the envelope.
struct ResolvedLaunch {
    /// Process-visible workspace for runtime scratch/output. Durable project
    /// and callback authority stay sealed server-side and are never supplied
    /// as a host path to the runtime.
    workspace_root: std::path::PathBuf,
    /// Diagnostic source label only. Executable bytes come exclusively from
    /// the finalized composed resolution carried by the launch envelope.
    graph_source_label: String,
    thread_id: String,
    graph_run_id: Option<String>,
    inputs: Value,
    previous_thread_id: Option<String>,
    parent_thread_id: Option<String>,
    depth: u32,
    hard_limits: Value,
    /// The signed runtime item's bound on a recorded step state.
    step_state_max_bytes: u64,
    scheduled_fire: Option<ryeos_engine::contracts::ScheduledFireContext>,
    callback: Option<EnvelopeCallback>,
    target_digest: Option<String>,
    invocation_id: Option<String>,
    resolution: ryeos_engine::resolution::ResolutionOutput,
    effective_definition_digest: ryeos_engine::resolution::EffectiveDefinitionDigest,
}

fn main() -> anyhow::Result<()> {
    ryeos_tracing::init_subscriber(ryeos_tracing::SubscriberConfig::for_graph_runtime());

    let cli = Cli::parse();

    let mut stdin_data = Vec::new();
    std::io::stdin().read_to_end(&mut stdin_data)?;
    if stdin_data.is_empty() {
        anyhow::bail!("graph runtime requires LaunchEnvelope on stdin");
    }

    let resolved = resolve_from_envelope(&stdin_data, &cli)?;

    let graph = model::GraphDefinition::from_effective_resolution(
        &resolved.resolution,
        &resolved.effective_definition_digest,
        Some(&resolved.graph_source_label),
    )?;

    tracing::info!(
        thread_id = %resolved.thread_id,
        graph_run_id = ?resolved.graph_run_id,
        target_digest = ?resolved.target_digest,
        invocation_id = ?resolved.invocation_id,
        graph_id = %graph.graph_id,
        declared_permissions = ?graph.declared_permissions,
        runtime_capability_requirements = ?graph.runtime_capability_requirements,
        "launch resolved"
    );

    let rt = tokio::runtime::Runtime::new()?;

    let checkpoint = CheckpointWriter::from_env();

    // rye-expr/1 resume is local-checkpoint-only. The checkpoint pins the
    // effective definition digest and language; event replay cannot prove either or
    // reconstruct candidate state and is therefore not a resume source.
    let thread_auth_token = std::env::var("RYEOSD_THREAD_AUTH_TOKEN")
        .expect("RYEOSD_THREAD_AUTH_TOKEN must be set by daemon");
    let callback = match resolved.callback.as_ref() {
        Some(cb) => CallbackClient::new(cb, &resolved.thread_id, &thread_auth_token),
        None => {
            let cb_env = EnvelopeCallback {
                socket_path: ryeos_runtime::resolve_daemon_socket_path(
                    cli.daemon_socket.as_deref(),
                ),
                token: std::env::var("RYEOSD_CALLBACK_TOKEN")
                    .expect("RYEOSD_CALLBACK_TOKEN must be set by daemon"),
            };
            CallbackClient::new(&cb_env, &resolved.thread_id, &thread_auth_token)
        }
    };

    // Register this process's pgid BEFORE any durable callback — the
    // checkpoint read below, and `execute()` (which can `finalize_thread`
    // on an invalid graph) both happen after this. Without it the daemon
    // cannot tell a live graph from a crashed one on restart and would resume
    // a duplicate. Resume-critical: a graph that cannot register must not run.
    rt.block_on(callback.attach_current_process())?;

    // A resumed rye-expr/1 run requires its identity-bearing local checkpoint.
    // No event-replay fallback exists after the clean language cutover.
    let resume_requested = CheckpointWriter::is_resume();
    let local_checkpoint: Option<Value> = if resume_requested {
        checkpoint
            .as_ref()
            .and_then(|w| w.load_latest().transpose())
            .transpose()?
    } else {
        None
    };
    let resume_state = match resume::resume_for_launch(
        resume_requested,
        local_checkpoint.as_ref(),
        &graph,
        &resolved.thread_id,
    ) {
        Ok(state) => state,
        Err(error) => {
            // A checkpoint of another era is settled typed, before any walker
            // exists; every other refusal stays the process error it was.
            return match rt.block_on(resume::settle_other_era_refusal(
                &callback,
                &resolved.thread_id,
                &error,
            ))? {
                Some(runtime_result) => {
                    println!("{}", serde_json::to_string(&runtime_result)?);
                    Ok(())
                }
                None => Err(error),
            };
        }
    };

    // If we got a resume state, inject it so the walker picks up where it left off.
    if let Some(ref rs) = resume_state {
        tracing::info!(
            node = %rs.current_node,
            step = rs.step_count,
            "resuming graph"
        );
    }

    let mut params = json!({
        "inputs": resolved.inputs,
        "previous_thread_id": resolved.previous_thread_id,
        "parent_thread_id": resolved.parent_thread_id,
        "depth": resolved.depth,
        "hard_limits": resolved.hard_limits,
        "scheduled_fire": resolved.scheduled_fire,
    });

    // Inject the complete identity-bearing resume DTO. The walker parses this
    // exact shape again and verifies the signed definition/language identity;
    // do not project a weaker cursor-only object here.
    if let Some(ref rs) = resume_state {
        params["resume_state"] = serde_json::to_value(rs)?;
    }

    if let Some(ref schema) = graph.config.config_schema
        && let Err(err) = normalize_inputs_against_schema(&mut params, schema)
    {
        let runtime_result = make_error_runtime_result(
            &resolved.thread_id,
            &format!("input validation failed: {err}"),
        );
        println!("{}", serde_json::to_string(&runtime_result)?);
        std::process::exit(0);
    }

    // Cooperative cancel: SIGTERM sets a flag the walker checks at each node
    // boundary, finalizing `cancelled` cleanly — mirroring the directive
    // runtime's SIGTERM handling. Without this a daemon graceful-cancel SIGTERM
    // would kill the graph process mid-node. `signal_hook::flag::register` sets
    // the atomic at signal-delivery time (async-signal-safe) and replaces the
    // default terminate action; an uncatchable SIGKILL remains the hard-kill
    // backstop when the grace period expires.
    let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, cancel_flag.clone()).map_err(
        |e| anyhow::anyhow!("failed to install SIGTERM cooperative-cancel handler: {e}"),
    )?;

    let w = walker::Walker::new(
        graph,
        resolved.workspace_root.to_string_lossy().to_string(),
        resolved.thread_id.clone(),
        callback,
        checkpoint,
    )
    .with_cancel_flag(cancel_flag)
    .with_step_state_bound(resolved.step_state_max_bytes);

    let graph_result = match rt.block_on(w.execute_recoverable(params, resolved.graph_run_id)) {
        Ok(result) => result,
        Err(error) => {
            if let Some(recovery) =
                ryeos_runtime::process_outcome::recovery_required_in_chain(&error)
            {
                println!(
                    "{}",
                    serde_json::to_string(&recovery.control())
                        .expect("typed runtime process-control envelope serializes")
                );
                return Ok(());
            }
            return Err(error);
        }
    };
    // V5.5 P0 #3: pull non-fatal callback drift the walker
    // accumulated during the run. Empty on a clean run.
    let warnings = w.take_warnings();

    // D1 / B5: ship the structured GraphResult through verbatim.
    // Daemon parses RuntimeResult and forwards `result` into the
    // `/execute` response, so HTTP callers see the typed graph
    // result (success/status/state/path) without re-parsing JSON
    // out of a string.
    let status = runtime_status_for_graph(graph_result.status);
    let runtime_result = RuntimeResult {
        success: status.is_success(),
        status,
        thread_id: resolved.thread_id.clone(),
        result: Some(
            // A run that ended at a `fail` return node reports the author's
            // typed failure, as a directive does, so a follower reads the code.
            match graph_result
                .failure
                .as_ref()
                .and_then(|failure| graph_failure_value(failure, &resolved.thread_id))
            {
                Some(typed) => typed,
                None => serde_json::to_value(&graph_result)?,
            },
        ),
        outputs: serde_json::Value::Null,
        // Surface the graph's aggregate token/spend so the daemon's
        // `/execute` response carries non-null cost for a graph that
        // invoked cost-bearing children (directives/sub-graphs).
        cost: graph_result.cost.clone(),
        warnings,
    };

    println!("{}", serde_json::to_string(&runtime_result)?);

    Ok(())
}

/// The launch's runtime data is exactly the walker's own limits, with the
/// one required bound; anything else, or its absence, refuses the launch.
fn step_state_max_bytes_from(
    runtime_data: &std::collections::BTreeMap<String, Value>,
) -> anyhow::Result<u64> {
    let limits = runtime_data
        .get("walker_limits")
        .filter(|_| runtime_data.len() == 1)
        .and_then(Value::as_object)
        .filter(|limits| limits.len() == 1)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "graph launch runtime_data must be exactly `walker_limits.step_state_max_bytes`; received keys: {:?}",
                runtime_data.keys().collect::<Vec<_>>()
            )
        })?;
    let bound = limits
        .get("step_state_max_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow::anyhow!("walker_limits.step_state_max_bytes is required"))?;
    ryeos_runtime::validate_step_state_max_bytes(bound).map_err(anyhow::Error::msg)
}

fn resolve_from_envelope(stdin_data: &[u8], cli: &Cli) -> anyhow::Result<ResolvedLaunch> {
    let envelope: ryeos_runtime::envelope::LaunchEnvelope =
        serde_json::from_slice(stdin_data).map_err(|e| anyhow::anyhow!("invalid envelope: {e}"))?;
    envelope
        .validate_wire()
        .map_err(|reason| anyhow::anyhow!("{reason}"))?;
    let step_state_max_bytes = step_state_max_bytes_from(&envelope.runtime_data)?;

    let target_digest = envelope.resolution().root.raw_content_digest.clone();
    let resolution = envelope.resolution().clone();
    let effective_definition_digest = envelope.effective_definition_digest().clone();

    Ok(ResolvedLaunch {
        workspace_root: envelope.roots.project_root.clone(),
        graph_source_label: envelope
            .resolution()
            .root
            .source_path
            .to_string_lossy()
            .into_owned(),
        thread_id: envelope.thread_id.clone(),
        graph_run_id: cli.graph_run_id.clone(),
        inputs: envelope.request.inputs.clone(),
        previous_thread_id: envelope.request.previous_thread_id.clone(),
        parent_thread_id: envelope.request.parent_thread_id.clone(),
        depth: envelope.request.depth,
        hard_limits: serde_json::to_value(&envelope.policy.hard_limits).unwrap_or(json!({})),
        step_state_max_bytes,
        scheduled_fire: envelope.request.scheduled_fire.clone(),
        callback: Some(envelope.callback),
        target_digest: Some(target_digest),
        invocation_id: Some(envelope.invocation_id.clone()),
        resolution,
        effective_definition_digest,
    })
}

fn runtime_status_for_graph(
    status: ryeos_runtime::graph_result::GraphRunStatus,
) -> RuntimeResultStatus {
    match status {
        ryeos_runtime::graph_result::GraphRunStatus::Valid
        | ryeos_runtime::graph_result::GraphRunStatus::Completed
        | ryeos_runtime::graph_result::GraphRunStatus::CompletedWithErrors => {
            RuntimeResultStatus::Completed
        }
        ryeos_runtime::graph_result::GraphRunStatus::Invalid
        | ryeos_runtime::graph_result::GraphRunStatus::Error
        | ryeos_runtime::graph_result::GraphRunStatus::MaxStepsExceeded => {
            RuntimeResultStatus::Failed
        }
        ryeos_runtime::graph_result::GraphRunStatus::Continued => RuntimeResultStatus::Continued,
        ryeos_runtime::graph_result::GraphRunStatus::Cancelled => RuntimeResultStatus::Cancelled,
        ryeos_runtime::graph_result::GraphRunStatus::Killed => RuntimeResultStatus::Killed,
    }
}

/// The runtime failure a graph's own `fail` return node ends the run with:
/// the author's code and message, marked as chosen by an author.
fn graph_failure_value(
    failure: &ryeos_runtime::graph_result::GraphFailure,
    thread_id: &str,
) -> Option<serde_json::Value> {
    let record = failure.runtime_failure(thread_id);
    record.validate().ok()?;
    serde_json::to_value(record).ok()
}

fn make_error_runtime_result(thread_id: &str, error: &str) -> RuntimeResult {
    RuntimeResult {
        success: false,
        status: RuntimeResultStatus::Failed,
        thread_id: thread_id.to_string(),
        result: Some(json!(error)),
        outputs: serde_json::Value::Null,
        cost: None,
        warnings: Vec::new(),
    }
}

/// Normalize inputs against a shallow JSON Schema:
/// 1. Enforce `required` fields
/// 2. Type-check provided fields against `type`
/// 3. Apply `default` for absent non-required fields
fn normalize_inputs_against_schema(params: &mut Value, schema: &Value) -> anyhow::Result<()> {
    let mut input_obj = match params.get("inputs").cloned() {
        Some(Value::Object(obj)) => Value::Object(obj),
        Some(Value::Null) | None => json!({}),
        Some(other) => other,
    };

    // 1. Enforce required
    if let Some(required) = schema.get("required").and_then(|r| r.as_array()) {
        for field in required {
            if let Some(name) = field.as_str()
                && input_obj.get(name).is_none()
            {
                anyhow::bail!("missing required input: {name}");
            }
        }
    }

    // 2 & 3. Type-check provided, apply defaults for absent
    if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
        let inputs = match input_obj.as_object_mut() {
            Some(obj) => obj,
            None => {
                return Ok(());
            }
        };

        for (name, prop_schema) in props {
            if let Some(val) = inputs.get(name) {
                if let Some(expected_type) = prop_schema.get("type").and_then(|t| t.as_str()) {
                    let type_ok = match expected_type {
                        "string" => val.is_string(),
                        "number" => val.is_number(),
                        "integer" => val.is_i64() || val.is_u64(),
                        "boolean" => val.is_boolean(),
                        "array" => val.is_array(),
                        "object" => val.is_object(),
                        _ => true,
                    };
                    if !type_ok {
                        anyhow::bail!(
                            "input '{}' expected type '{}', got '{}'",
                            name,
                            expected_type,
                            match val {
                                Value::Null => "null",
                                Value::Bool(_) => "boolean",
                                Value::Number(_) => "number",
                                Value::String(_) => "string",
                                Value::Array(_) => "array",
                                Value::Object(_) => "object",
                            }
                        );
                    }
                }
            } else {
                if let Some(default) = prop_schema.get("default") {
                    inputs.insert(name.clone(), default.clone());
                }
            }
        }

        params["inputs"] = Value::Object(inputs.clone());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalize_inputs_enforces_required() {
        let schema = json!({
            "required": ["name", "email"],
            "properties": {
                "name": {"type": "string"},
                "email": {"type": "string"},
            }
        });

        let mut params = json!({"inputs": {"name": "test"}});
        let result = normalize_inputs_against_schema(&mut params, &schema);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("email"));

        let mut params = json!({"inputs": {"name": "test", "email": "a@b.com"}});
        assert!(normalize_inputs_against_schema(&mut params, &schema).is_ok());
    }

    #[test]
    fn normalize_inputs_applies_defaults() {
        let schema = json!({
            "properties": {
                "name": {"type": "string"},
                "verbose": {"type": "boolean", "default": false},
            }
        });

        let mut params = json!({"inputs": {"name": "test"}});
        normalize_inputs_against_schema(&mut params, &schema).unwrap();
        assert_eq!(params["inputs"]["verbose"], false);
    }

    #[test]
    fn normalize_inputs_applies_defaults_when_inputs_is_null() {
        let schema = json!({
            "properties": {
                "country": {"type": "string", "default": "US"},
                "max_pages": {"type": "integer", "default": 3},
            }
        });

        let mut params = json!({"inputs": null});
        normalize_inputs_against_schema(&mut params, &schema).unwrap();
        assert_eq!(params["inputs"]["country"], "US");
        assert_eq!(params["inputs"]["max_pages"], 3);
    }

    #[test]
    fn normalize_inputs_type_checks() {
        let schema = json!({
            "properties": {
                "count": {"type": "integer"},
            }
        });

        let mut params = json!({"inputs": {"count": "not a number"}});
        let result = normalize_inputs_against_schema(&mut params, &schema);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("expected type 'integer'")
        );
    }

    #[test]
    fn normalize_inputs_allows_absent_optional() {
        let schema = json!({
            "properties": {
                "name": {"type": "string"},
                "optional_field": {"type": "string"},
            }
        });

        let mut params = json!({"inputs": {"name": "test"}});
        assert!(normalize_inputs_against_schema(&mut params, &schema).is_ok());
        assert!(params["inputs"].get("optional_field").is_none());
    }

    #[test]
    fn a_fail_node_reports_an_author_failure_the_follow_code_can_read() {
        let failure = ryeos_runtime::graph_result::GraphFailure::author(
            "depth_limit_exceeded".to_string(),
            "the goal was not met".to_string(),
        );
        let value = graph_failure_value(&failure, "T-graph").expect("a valid failure");
        let parsed: ryeos_runtime::RuntimeFailure = serde_json::from_value(value).unwrap();
        assert!(parsed.validate().is_ok());
        assert_eq!(parsed.code, "depth_limit_exceeded");
        assert_eq!(parsed.origin, ryeos_runtime::FailureOrigin::Author);
        assert_eq!(parsed.summary, "the goal was not met");
        assert_eq!(parsed.diagnostic_locator.thread_id, "T-graph");
    }

    #[test]
    fn a_refused_handoff_reports_a_platform_failure_with_the_daemons_code() {
        let failure = ryeos_runtime::graph_result::GraphFailure::platform(
            "executor_identity_changed".to_string(),
            "the executable changed".to_string(),
            false,
        );
        let value = graph_failure_value(&failure, "T-graph").expect("a valid failure");
        let parsed: ryeos_runtime::RuntimeFailure = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.code, "executor_identity_changed");
        assert_eq!(parsed.origin, ryeos_runtime::FailureOrigin::Platform);
    }

    #[test]
    fn a_fail_node_failure_that_does_not_fit_the_contract_is_withheld_not_a_panic() {
        let failure = ryeos_runtime::graph_result::GraphFailure::author(
            "goal_not_met".to_string(),
            "x".to_string(),
        );
        assert!(graph_failure_value(&failure, "not-a-thread-id").is_none());
    }

    #[test]
    fn make_error_runtime_result_shapes_correctly() {
        let rr = make_error_runtime_result("T-1", "missing field");
        assert!(!rr.success);
        assert_eq!(rr.status, RuntimeResultStatus::Failed);
        assert_eq!(rr.thread_id, "T-1");
        // D1: result is `Option<Value>`; error string wraps as
        // `Value::String(...)`.
        assert_eq!(rr.result, Some(json!("missing field")));
        assert!(rr.warnings.is_empty());
    }

    #[test]
    fn graph_outcomes_map_to_closed_runtime_terminal_statuses() {
        use ryeos_runtime::graph_result::GraphRunStatus;

        let cases = [
            (GraphRunStatus::Valid, RuntimeResultStatus::Completed),
            (GraphRunStatus::Completed, RuntimeResultStatus::Completed),
            (
                GraphRunStatus::CompletedWithErrors,
                RuntimeResultStatus::Completed,
            ),
            (GraphRunStatus::Invalid, RuntimeResultStatus::Failed),
            (GraphRunStatus::Error, RuntimeResultStatus::Failed),
            (
                GraphRunStatus::MaxStepsExceeded,
                RuntimeResultStatus::Failed,
            ),
            (GraphRunStatus::Continued, RuntimeResultStatus::Continued),
            (GraphRunStatus::Cancelled, RuntimeResultStatus::Cancelled),
            (GraphRunStatus::Killed, RuntimeResultStatus::Killed),
        ];

        for (graph_status, runtime_status) in cases {
            assert_eq!(runtime_status_for_graph(graph_status), runtime_status);
        }
    }

    #[test]
    fn cli_accepts_project_path_without_error() {
        // F1 pin: the daemon passes --project-path to every native runtime.
        // The graph CLI MUST accept this flag (clap rejects unknown args
        // with a non-zero exit before main runs).
        let cli = Cli::try_parse_from([
            "graph-runtime",
            "--project-path",
            "/tmp/test-project",
            "--thread-id",
            "T-f1-test",
            "--pre-registered",
        ]);
        assert!(cli.is_ok(), "graph CLI must accept --project-path");
        let parsed = cli.unwrap();
        assert_eq!(parsed.project_path.as_deref(), Some("/tmp/test-project"));
    }

    #[test]
    fn cli_accepts_current_daemon_spawn_flags() {
        // F1 pin: the full set of flags the daemon passes must parse clean.
        // Graph bytes are carried only in the verified launch envelope.
        let cli = Cli::try_parse_from([
            "graph-runtime",
            "--project-path",
            "/tmp/project",
            "--thread-id",
            "T-full",
            "--pre-registered",
            "--graph-run-id",
            "GR-42",
            "--daemon-socket",
            "/tmp/daemon.sock",
        ]);
        assert!(cli.is_ok(), "graph CLI must accept all daemon flags");
        assert_eq!(
            cli.unwrap().daemon_socket.as_deref(),
            Some(std::path::Path::new("/tmp/daemon.sock"))
        );
    }

    #[test]
    fn stdout_contract_is_runtime_result_not_graph_result() {
        // Verify that a RuntimeResult round-trips through JSON correctly.
        // D1: `result` carries the typed `GraphResult` value, not a
        // stringified JSON blob. The daemon parses RuntimeResult, so
        // the structured payload survives the wire.
        let graph_result_value = json!({
            "success": true,
            "status": "completed",
        });
        let rr = RuntimeResult {
            success: true,
            status: RuntimeResultStatus::Completed,
            thread_id: "T-test".into(),
            result: Some(graph_result_value.clone()),
            outputs: Value::Null,
            cost: None,
            warnings: Vec::new(),
        };
        let json_str = serde_json::to_string(&rr).unwrap();
        let parsed: RuntimeResult = serde_json::from_str(&json_str).unwrap();
        assert!(parsed.success);
        assert_eq!(parsed.status, RuntimeResultStatus::Completed);
        assert_eq!(parsed.result, Some(graph_result_value));
        assert!(parsed.result.is_some());
    }
}
