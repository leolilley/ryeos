//! End-to-end: a graph follows a bounded worker turn and consumes its outcome.
//!
//! The `claude-code` bundle's adapter runs in stub mode: every behaviour comes
//! from the turn goal's `stub` object (`duration_ms`, `outcome`, `text`,
//! `structured_output`), so no model and no network are involved. The test
//! installs the prepared bundle (signed manifests, populated adapter binary) as
//! it ships, plants the two delivered secrets its environment names in a sealed
//! vault, creates a delivered-secret credential profile, and launches a graph
//! whose `follow: true` node runs `worker_execution:claude-code/bounded-turn`.
//!
//! Cases:
//!
//! 1. A completed turn. The followed value is
//!    `{child_thread_id, status, outcome_kind, result, cost}`. The graph assigns
//!    from the worker's structured output, branches on `outcome_kind`, and
//!    subtracts the reported token cost from a budget held in state. The parent
//!    thread carries exactly one `child_thread_settled` event whose
//!    `child_thread_id` equals the one in its `child_thread_spawned`.
//! 2. A stub `crash`. The adapter still ends the turn with a completion
//!    notification, carrying the worker's own status `crashed`. The signed
//!    profile declares `crashed` a failure value, so the turn settles with
//!    `outcome_kind: worker_failure`; the worker node fails, the graph's
//!    `on_error` redirect reads `state._outcome` with the partial result, and
//!    the settled event carries the same kind.
//! 3. A turn that outlives the graph's duration limit. The bounded controller
//!    ends it with `outcome_kind: deadline`; the worker node fails, the graph's
//!    `on_error` redirect reads `state._outcome`, and the settled event carries
//!    the same kind.
//!
//! 4. Continuation. A second turn runs `bounded-turn-continue` with
//!    `continue_from` naming the first turn's child thread. It resumes the
//!    same upstream session id (the stub answers `idle` for an id an earlier
//!    process minted), starts no session, and the successor carries one
//!    `worker_continuation_admitted` event. A second continuation of the same
//!    predecessor, and a continuation of an unknown thread, are refused with
//!    their stable codes. A predecessor whose session the upstream reports
//!    `lost` (stub knob `resume: lost` on session start) settles the
//!    continuation as `worker_failure` with `continuation_conversation_lost`.
//!    The owner, profile, generation and outcome refusals are judged by the
//!    daemon's unit tests: this node has one operator and one profile.
//!
//! Prerequisites beyond the ordinary daemon suite: the Core and `claude-code`
//! bundles must be prepared (published with their binaries), and the host must
//! qualify process scopes for a dedicated worker session. A host that cannot
//! qualify them skips the case rather than failing it.

#![cfg(unix)]
#![recursion_limit = "256"]

use ryeosd::test_support as common;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::runtime_db::NewCredentialProfile;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

const BUNDLE_NAME: &str = "claude-code";
const TURN_ITEM: &str = "worker_execution:claude-code/bounded-turn";
const CONTINUE_ITEM: &str = "worker_execution:claude-code/bounded-turn-continue";
/// A synthetic test bundle holding one item: the bundle's bounded turn with
/// an 8 second duration limit, so a long stub turn meets its deadline.
const SHORT_TURN_BUNDLE: &str = "claude-code-short-turn-fixture";
const SHORT_TURN_ITEM: &str = "worker_execution:claude-code-short-turn-fixture/bounded-turn";
const SHORT_TURN_SECONDS: u64 = 8;
/// A synthetic test bundle holding one item: the bundle's trusted-lane
/// environment without its pinned Claude Code tree. The shipped environment
/// needs that tree activated on the node, which the stub-driven turns never
/// run, so these tests name this copy instead; the shipped environments are
/// checked by the bundle contract test and the launch preparer's validator.
const ENVIRONMENT_BUNDLE: &str = "claude-code-stub-environment-fixture";
const ENVIRONMENT_REF: &str =
    "config:claude-code-stub-environment-fixture/environments/trusted-lane";
const CREDENTIAL_PROFILE_ID: &str = "credential:claude-code-follow-e2e";

/// The two host-provided names the bundle's environment delivers.
const KEY_NAME: &str = "ANTHROPIC_API_KEY";
const URL_NAME: &str = "ANTHROPIC_BASE_URL";
const KEY_VALUE: &str = "stub-key-follow-e2e-0123456789abcdef";
const URL_VALUE: &str = "http://127.0.0.1:9";

/// The turn prompt. The stub reports `prompt.len() / 4` input tokens and
/// `text.len() / 4` output tokens, which the cost assertions rely on.
const PROMPT: &str = "Summarise the project in one short line.";
const ANSWER_TEXT: &str = "answer text";

const STARTING_BUDGET: i64 = 1000;

fn principal_of_fingerprint(fingerprint: &str) -> String {
    format!("fp:{fingerprint}")
}

fn open_daemon_state(state_path: &Path) -> Result<TestStateStore> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = NodeIdentity::load(&identity_path)
        .with_context(|| format!("load daemon identity {}", identity_path.display()))?;
    let signer = std::sync::Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_owned(),
        identity.verifying_key().clone(),
    );
    TestStateStore::open(state_path, signer, std::sync::Arc::new(head_trust))
}

/// Replace the node-signed `sealed_vault_names` section so that `operator` is
/// the only recipient and writer of both delivered names.
fn write_sealed_vault_names(
    state_path: &Path,
    node: &Ed25519SigningKey,
    operator: &str,
) -> Result<()> {
    let list = json!({"principals": [operator], "capabilities": []});
    let entry = |name: &str| json!({"name": name, "recipients": list, "writers": list});
    let body = serde_yaml::to_string(&json!({
        "schema": 1,
        "names": [entry(KEY_NAME), entry(URL_NAME)],
    }))?;
    let signed = lillux::signature::sign_content(&body, node, "#", None);
    std::fs::write(
        state_path.join(".ryeos/node/policies/sealed_vault_names.yaml"),
        signed,
    )?;
    Ok(())
}

fn plant_sealed_vault_secrets(state_path: &Path, secrets: &HashMap<String, String>) -> Result<()> {
    let vault_dir = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault");
    let sk = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &sk)?;
    let pk = sk.public_key();
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &pk)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pk, secrets)?;
    Ok(())
}

/// Install the prepared `claude-code` bundle exactly as published, the sealed
/// vault holding its two delivered names, and an operator-owned credential
/// profile that activates from them.
fn plant_claude_code(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    common::require_bundles_prepared(&["core", BUNDLE_NAME])
        .context("the claude-code bundle must be prepared (populated and published) first")?;
    plant_sealed_vault_secrets(
        state_path,
        &HashMap::from([
            (KEY_NAME.to_owned(), KEY_VALUE.to_owned()),
            (URL_NAME.to_owned(), URL_VALUE.to_owned()),
        ]),
    )?;
    let operator = principal_of_fingerprint(&fixture.user_fp());
    write_sealed_vault_names(state_path, &fixture.node, &operator)?;

    ryeos_app::private_artifact_home::create(
        &state_path.join(ryeos_engine::AI_DIR).join("state"),
        BUNDLE_NAME,
        &BTreeMap::new(),
    )?;
    let store = open_daemon_state(state_path)?;
    store.create_credential_profile(NewCredentialProfile {
        activation: ryeos_app::runtime_db::CredentialActivation::delivered_secret([
            KEY_NAME, URL_NAME,
        ])?,
        profile_id: CREDENTIAL_PROFILE_ID,
        owner_principal: &operator,
        owner_identity: &ryeos_engine::trust::SuccessionGraph::default()
            .ownership_of(operator.strip_prefix("fp:").unwrap_or(&operator))
            .unwrap()
            .principal,
        home_id: BUNDLE_NAME,
    })?;
    Ok(())
}

/// The graph's declared authority: the turn item, its environment, and the
/// three dedicated-session operations the worker execution declares.
const GRAPH_REQUIRES: &str = r#"requires:
  capabilities:
    declared:
      - ryeos.execute.worker_execution.claude-code/bounded-turn
      - ryeos.execute.worker_execution.claude-code-short-turn-fixture/bounded-turn
      - ryeos.execute.config.claude-code-stub-environment-fixture/environments/trusted-lane
      - ryeos.runtime.dedicated_session.start
      - ryeos.runtime.dedicated_session.command
      - ryeos.runtime.dedicated_session.terminate
"#;

/// The follow node's action, with the stub goal substituted as flow-style JSON.
fn follow_action(stub: &Value) -> String {
    follow_action_of(TURN_ITEM, stub)
}

/// [`follow_action`] for a named worker execution item.
fn follow_action_of(item: &str, stub: &Value) -> String {
    format!(
        r#"      node_type: action
      follow: true
      action:
        item_id: "{item}"
        ref_bindings:
          environment: "{ENVIRONMENT_REF}"
        params:
          credential_profile_id: "{CREDENTIAL_PROFILE_ID}"
          goal:
            session_start_payload: {{stub: {{}}}}
            turn_start_payload:
              prompt: "{PROMPT}"
              stub: {stub}
"#
    )
}

/// Success-path graph. It assigns from the followed value, branches on the
/// outcome kind and subtracts the reported token cost from `state.budget`.
/// `state.probe` is returned so the test can read the final state from the
/// resumed thread's persisted result.
fn plant_outcome_graph(project: &Path, signer: &Ed25519SigningKey, stub: &Value) -> Result<()> {
    let body = format!(
        r#"category: test
version: "1.0.0"
{GRAPH_REQUIRES}config:
  start: turn
  state:
    budget: {STARTING_BUDGET}
  nodes:
    turn:
{action}      assign:
        child_thread_id: "${{result.child_thread_id}}"
        status: "${{result.status}}"
        outcome_kind: "${{result.outcome_kind}}"
        worker_status: "${{result.result.status}}"
        verdict: "${{result.result.result.structured_output.verdict}}"
        text: "${{result.result.result.text}}"
        cost_input_tokens: "${{result.cost.input_tokens}}"
        cost_output_tokens: "${{result.cost.output_tokens}}"
        budget: "${{state.budget - result.cost.input_tokens - result.cost.output_tokens}}"
      on_error: errored
      next:
        type: conditional
        branches:
          - when: 'result.outcome_kind == "completed"'
            to: completed
          - to: other
    completed:
      node_type: return
      output:
        probe:
          route: completed
          child_thread_id: "${{state.child_thread_id}}"
          status: "${{state.status}}"
          outcome_kind: "${{state.outcome_kind}}"
          worker_status: "${{state.worker_status}}"
          verdict: "${{state.verdict}}"
          text: "${{state.text}}"
          cost_input_tokens: "${{state.cost_input_tokens}}"
          cost_output_tokens: "${{state.cost_output_tokens}}"
          budget: "${{state.budget}}"
    other:
      node_type: return
      output:
        probe:
          route: other
    errored:
      node_type: return
      output:
        probe:
          route: errored
"#,
        action = follow_action(stub),
    );
    write_graph(project, signer, "outcome", &body)
}

/// Failure-path graph under an `on_error` redirect. It follows the short
/// fixture turn ([`SHORT_TURN_ITEM`]), whose duration limit is the child's
/// deadline, so a turn that outlives it ends as a `deadline` outcome.
fn plant_deadline_graph(project: &Path, signer: &Ed25519SigningKey, stub: &Value) -> Result<()> {
    let body = format!(
        r#"category: test
version: "1.0.0"
{GRAPH_REQUIRES}config:
  start: turn
  nodes:
    turn:
{action}      on_error: recover
      next:
        type: unconditional
        to: unreached
    recover:
      node_type: return
      output:
        probe:
          route: recovered
          outcome_kind: "${{state._outcome.outcome_kind}}"
          status: "${{state._outcome.status}}"
          child_thread_id: "${{state._outcome.child_thread_id}}"
          result: "${{state._outcome.result}}"
    unreached:
      node_type: return
      output:
        probe:
          route: unreached
"#,
        action = follow_action_of(SHORT_TURN_ITEM, stub),
    );
    write_graph(project, signer, "deadline", &body)
}

/// Failure-path graph for a turn the workload reports as crashed: the node's
/// `on_error` redirect reads the outcome and the partial result.
fn plant_crash_graph(project: &Path, signer: &Ed25519SigningKey, stub: &Value) -> Result<()> {
    let body = format!(
        r#"category: test
version: "1.0.0"
{GRAPH_REQUIRES}config:
  start: turn
  nodes:
    turn:
{action}      on_error: recover
      next:
        type: unconditional
        to: unreached
    recover:
      node_type: return
      output:
        probe:
          route: recovered
          outcome_kind: "${{state._outcome.outcome_kind}}"
          status: "${{state._outcome.status}}"
          worker_status: "${{state._outcome.result.status}}"
          text: "${{state._outcome.result.result.text}}"
    unreached:
      node_type: return
      output:
        probe:
          route: unreached
"#,
        action = follow_action(stub),
    );
    write_graph(project, signer, "crash", &body)
}

fn write_graph(project: &Path, signer: &Ed25519SigningKey, name: &str, body: &str) -> Result<()> {
    let graphs = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs)?;
    std::fs::write(
        graphs.join(format!("{name}.yaml")),
        lillux::signature::sign_content(body, signer, "#", None),
    )?;
    Ok(())
}

/// `text` without ANSI CSI sequences (`ESC [ ... final-byte`), such as the
/// colour codes on the daemon's log level column.
fn strip_ansi_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.next() == Some('[') {
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// The first value anywhere under `value` stored at key `name`.
fn find_key<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => map
            .get(name)
            .or_else(|| map.values().find_map(|inner| find_key(inner, name))),
        Value::Array(items) => items.iter().find_map(|inner| find_key(inner, name)),
        _ => None,
    }
}

/// What a finished run shows.
struct Finished {
    parent_thread_id: String,
    /// `(thread_id, event_type, payload)` of every chain the principal sees.
    events: Vec<(String, String, Value)>,
    /// The resumed graph thread's returned `probe` object.
    probe: Value,
}

enum Run {
    Finished(Finished),
    /// The host cannot qualify process scopes, so no worker session can start.
    HostUnqualified,
}

/// Start the graph pinned, wait for its resumed successor to complete, and
/// read the successor's returned `probe`.
async fn run_graph(
    daemon: &mut DaemonHarness,
    project: &Path,
    graph: &str,
    timeout: Duration,
) -> Result<Run> {
    // An earlier run on the same node left its own completed successor
    // behind; this run's successor is the one that was not there before.
    let already_completed: std::collections::BTreeSet<String> = daemon
        .principal_events()
        .await
        .into_iter()
        .filter(|(_, event, _)| event == "graph_completed")
        .map(|(thread, _, _)| thread)
        .collect();
    let (status, body) = daemon
        .post_json(
            "/execute",
            json!({
                "item_ref": format!("graph:{graph}"),
                "ref_bindings": {},
                "project_path": project,
                "parameters": {},
                // A followed worker turn keeps its private candidate, so the
                // graph asks for retained child results.
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                )
                .retain_child_results()?,
            }),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "graph launch returned {status}: {body:#}"
    );
    anyhow::ensure!(
        body.pointer("/result/status").and_then(Value::as_str) == Some("continued"),
        "the graph must suspend at its follow node: {body:#}"
    );
    let parent_thread_id = body
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .context("graph launch returned no parent thread id")?
        .to_owned();

    let deadline = Instant::now() + timeout;
    let (events, successor) = loop {
        let events = daemon.principal_events().await;
        let successor = events
            .iter()
            .find(|(thread, event, _)| {
                event == "graph_completed"
                    && *thread != parent_thread_id
                    && !already_completed.contains(thread)
            })
            .map(|(thread, _, _)| thread.clone());
        if let Some(successor) = successor {
            break (events, successor);
        }
        if Instant::now() >= deadline {
            let stderr = daemon.drain_stderr_nonblocking().await;
            if stderr.contains("qualified node process-scope support") {
                // Fails the test when the real process-scope mode is selected.
                common::process_scopes::skip_or_fail_unqualified(
                    "claude-code follow suite: no qualified node process-scope support",
                );
                return Ok(Run::HostUnqualified);
            }
            anyhow::bail!(
                "the resumed graph never completed.\nevents={events:#?}\n--- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    // `graph_completed` is authored by the graph runtime just before it calls
    // the daemon's finalize callback (accounting fence, sealing the retained
    // project generation, state-store writer lock), which on a loaded runner
    // lands seconds later. Reading the record on that event alone saw a
    // still-`running` thread with no result. The daemon's own `thread_*`
    // terminal event is committed with the terminal snapshot, so wait for it,
    // then keep a bounded poll for the record leaving `running` as the fallback.
    daemon
        .wait_for_thread_terminal_event(&successor, Duration::from_secs(60))
        .await;
    let settle_deadline = Instant::now() + Duration::from_secs(60);
    let thread = loop {
        let (status, thread) = daemon
            .post_execute(
                "service:threads/get",
                project.to_str().context("project path is not UTF-8")?,
                json!({ "thread_id": successor }),
            )
            .await?;
        anyhow::ensure!(
            status.is_success(),
            "threads/get failed: {status} {thread:#}"
        );
        let running = thread
            .pointer("/result/thread/status")
            .and_then(Value::as_str)
            == Some("running");
        if !running || Instant::now() >= settle_deadline {
            break thread;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    // Shown by the test runner only when the test fails: the settled child
    // threads' own records and the daemon's log, which carry the reason a
    // worker turn failed when the graph only reports the redirect.
    for (thread_id, event, payload) in &events {
        if *thread_id != parent_thread_id || event != "child_thread_settled" {
            continue;
        }
        let Some(child) = payload.get("child_thread_id").and_then(Value::as_str) else {
            continue;
        };
        let record = daemon
            .post_execute(
                "service:threads/get",
                project.to_str().context("project path is not UTF-8")?,
                json!({ "thread_id": child }),
            )
            .await;
        eprintln!("--- settled child {child} ---\n{record:#?}");
        let session = daemon
            .post_execute(
                "service:worker-executions/status",
                project.to_str().context("project path is not UTF-8")?,
                json!({ "chain_root_id": child }),
            )
            .await;
        eprintln!("--- worker execution {child} ---\n{session:#?}");
    }
    // The whole daemon log, filtered to the lines that explain a failed
    // worker: warnings, errors and dedicated-session activity. The daemon
    // colours its level column, so match on the text with the escapes removed.
    let log = strip_ansi_escapes(&daemon.stderr_so_far());
    let relevant = log
        .lines()
        .filter(|line| {
            line.contains(" WARN ")
                || line.contains(" ERROR ")
                || line.contains("dedicated")
                || line.contains("persistent_session")
                || line.contains("isolation")
        })
        .filter(|line| !line.contains("contention summary"))
        .collect::<Vec<_>>()
        .join("\n");
    eprintln!("--- daemon log (filtered) ---\n{relevant}");
    let probe = find_key(&thread, "probe")
        .cloned()
        .with_context(|| format!("the resumed thread returned no `probe`: {thread:#}"))?;
    Ok(Run::Finished(Finished {
        parent_thread_id,
        events,
        probe,
    }))
}

/// The parent thread's `child_thread_spawned` and `child_thread_settled`
/// events, each required exactly once, returned as their payloads.
fn parent_lineage_events(finished: &Finished) -> Result<(Value, Value)> {
    let on_parent = |event_type: &str| {
        finished
            .events
            .iter()
            .filter(|(thread, event, _)| {
                *thread == finished.parent_thread_id && event == event_type
            })
            .map(|(_, _, payload)| payload.clone())
            .collect::<Vec<_>>()
    };
    let spawned = on_parent("child_thread_spawned");
    let settled = on_parent("child_thread_settled");
    anyhow::ensure!(
        spawned.len() == 1,
        "the parent must have exactly one child_thread_spawned: {spawned:#?}"
    );
    anyhow::ensure!(
        settled.len() == 1,
        "the parent must have exactly one child_thread_settled: {settled:#?}"
    );
    Ok((spawned[0].clone(), settled[0].clone()))
}

/// Install [`SHORT_TURN_ITEM`]: the claude-code bundle's bounded turn with
/// its duration limit cut to [`SHORT_TURN_SECONDS`], in a synthetic bundle
/// signed by the fixture publisher.
fn plant_short_turn(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let source = common::workspace_root()
        .join("bundles")
        .join(BUNDLE_NAME)
        .join(".ryeos/worker-executions/claude-code/bounded-turn.yaml");
    let body = lillux::signature::strip_signature_lines(&std::fs::read_to_string(&source)?);
    let mut item: serde_yaml::Value = serde_yaml::from_str(&body)?;
    item["category"] = serde_yaml::Value::from(SHORT_TURN_BUNDLE);
    item["limits"]["duration_seconds"] = serde_yaml::Value::from(SHORT_TURN_SECONDS);
    let bundle_root = state_path.join(".ryeos/bundles").join(SHORT_TURN_BUNDLE);
    let path = bundle_root.join(format!(
        ".ryeos/worker-executions/{SHORT_TURN_BUNDLE}/bounded-turn.yaml"
    ));
    std::fs::create_dir_all(path.parent().context("item path has no parent")?)?;
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&item)?,
            &fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    common::fast_fixture::register_fixture_bundle(
        state_path,
        SHORT_TURN_BUNDLE,
        &bundle_root,
        fixture,
    )
}

/// Install [`ENVIRONMENT_REF`]: the bundle's trusted-lane environment with no
/// external content and a literal executable path, in a synthetic bundle
/// signed by the fixture publisher. The stub driver never runs the path.
fn plant_stub_environment(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let source = common::workspace_root()
        .join("bundles")
        .join(BUNDLE_NAME)
        .join(".ryeos/config/claude-code/environments/trusted-lane.yaml");
    let body = lillux::signature::strip_signature_lines(&std::fs::read_to_string(&source)?);
    let mut item: serde_yaml::Value = serde_yaml::from_str(&body)?;
    item["category"] = serde_yaml::Value::from(format!("{ENVIRONMENT_BUNDLE}/environments"));
    item["external_content"] = serde_yaml::Value::Sequence(Vec::new());
    let executable: serde_yaml::Value =
        serde_yaml::from_str("{kind: literal, value: /stub/claude-code/bin/claude}")?;
    item["configuration"]["process_environment"]["CLAUDE_CODE_EXECUTABLE"] = executable;
    let bundle_root = state_path.join(".ryeos/bundles").join(ENVIRONMENT_BUNDLE);
    let path = bundle_root.join(format!(
        ".ryeos/config/{ENVIRONMENT_BUNDLE}/environments/trusted-lane.yaml"
    ));
    std::fs::create_dir_all(path.parent().context("item path has no parent")?)?;
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&item)?,
            &fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    common::fast_fixture::register_fixture_bundle(
        state_path,
        ENVIRONMENT_BUNDLE,
        &bundle_root,
        fixture,
    )
}

async fn start_node() -> Result<(DaemonHarness, FastFixture)> {
    DaemonHarness::start_fast_development_hosted_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_claude_code(state_path, fixture)?;
            plant_stub_environment(state_path, fixture)
        },
        |_| {},
    )
    .await
}

/// [`start_node`] plus the short-turn fixture bundle.
async fn start_node_with_short_turn() -> Result<(DaemonHarness, FastFixture)> {
    DaemonHarness::start_fast_development_hosted_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_claude_code(state_path, fixture)?;
            plant_stub_environment(state_path, fixture)?;
            plant_short_turn(state_path, fixture)
        },
        |_| {},
    )
    .await
}

/// The token counts the stub reports for `PROMPT` and `text`.
fn stub_tokens(text: &str) -> (i64, i64) {
    (
        i64::try_from(PROMPT.len() / 4).expect("prompt length fits"),
        i64::try_from(text.len() / 4).expect("text length fits"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completed_turn_flows_result_outcome_and_cost_into_the_graph() -> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project = common::process_scopes::tempdir()?;
    let stub = json!({
        "outcome": "completed",
        "text": ANSWER_TEXT,
        "structured_output": {"verdict": "ok"},
    });
    plant_outcome_graph(project.path(), &fixture.publisher, &stub)?;

    let Run::Finished(finished) = run_graph(
        &mut daemon,
        project.path(),
        "outcome",
        Duration::from_secs(120),
    )
    .await?
    else {
        return Ok(());
    };

    // The graph took the `completed` branch and assigned from the worker's
    // own result: the structured output and the text sit two `result` levels
    // down (follow record, then the turn-completion payload, then the turn's
    // result object).
    let probe = &finished.probe;
    assert_eq!(probe["route"], json!("completed"), "{probe:#}");
    assert_eq!(probe["status"], json!("completed"), "{probe:#}");
    assert_eq!(probe["outcome_kind"], json!("completed"), "{probe:#}");
    assert_eq!(probe["worker_status"], json!("completed"), "{probe:#}");
    assert_eq!(probe["verdict"], json!("ok"), "{probe:#}");
    assert_eq!(probe["text"], json!(ANSWER_TEXT), "{probe:#}");

    // The reported cost is the stub's usage, mapped through the pointers the
    // profile declares, and the graph subtracted it from the budget.
    let (input, output) = stub_tokens(ANSWER_TEXT);
    assert_eq!(probe["cost_input_tokens"], json!(input), "{probe:#}");
    assert_eq!(probe["cost_output_tokens"], json!(output), "{probe:#}");
    assert_eq!(
        probe["budget"],
        json!(STARTING_BUDGET - input - output),
        "{probe:#}"
    );

    // The parent's lineage: one spawned, one settled, same child.
    let (spawned, settled) = parent_lineage_events(&finished)?;
    let spawned_child = spawned["child_thread_id"]
        .as_str()
        .context("child_thread_spawned names no child")?;
    assert_eq!(
        settled["child_thread_id"],
        json!(spawned_child),
        "settled must name the spawned child: {settled:#}"
    );
    assert_eq!(
        probe["child_thread_id"],
        json!(spawned_child),
        "the followed value must name the spawned child: {probe:#}"
    );
    assert_eq!(settled["status"], json!("completed"), "{settled:#}");
    assert_eq!(settled["outcome_kind"], json!("completed"), "{settled:#}");
    assert_eq!(settled["result_summary"], json!(ANSWER_TEXT), "{settled:#}");
    assert_eq!(settled["truncated"], json!(false), "{settled:#}");
    assert_eq!(settled["cost"]["input_tokens"], json!(input), "{settled:#}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stub_crash_fails_the_node_as_a_worker_failure() -> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project = common::process_scopes::tempdir()?;
    // No text: the stub then reports its default crash sentence.
    let stub = json!({"outcome": "crash", "structured_output": null});
    plant_crash_graph(project.path(), &fixture.publisher, &stub)?;

    let Run::Finished(finished) = run_graph(
        &mut daemon,
        project.path(),
        "crash",
        Duration::from_secs(120),
    )
    .await?
    else {
        return Ok(());
    };

    // The profile declares the worker's `crashed` status a failure value, so
    // the worker node fails and the `on_error` redirect reads the outcome with
    // the partial result still attached.
    let probe = &finished.probe;
    assert_eq!(probe["route"], json!("recovered"), "{probe:#}");
    assert_eq!(probe["outcome_kind"], json!("worker_failure"), "{probe:#}");
    assert_eq!(probe["status"], json!("failed"), "{probe:#}");
    assert_eq!(probe["worker_status"], json!("crashed"), "{probe:#}");
    assert_eq!(
        probe["text"],
        json!("stub: claude code crashed"),
        "{probe:#}"
    );

    let (spawned, settled) = parent_lineage_events(&finished)?;
    assert_eq!(
        settled["child_thread_id"], spawned["child_thread_id"],
        "settled must name the spawned child"
    );
    assert_eq!(
        settled["outcome_kind"],
        json!("worker_failure"),
        "{settled:#}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_that_outlives_the_duration_limit_fails_the_node_as_a_deadline() -> Result<()> {
    let (mut daemon, fixture) = start_node_with_short_turn().await?;
    let project = common::process_scopes::tempdir()?;
    // The short turn's 8 second duration limit is the child's deadline; the
    // stub turn would run for two minutes.
    let stub = json!({
        "outcome": "completed",
        "duration_ms": 120_000,
        "progress_events": 0,
        "text": "never reported",
    });
    plant_deadline_graph(project.path(), &fixture.publisher, &stub)?;

    let Run::Finished(finished) = run_graph(
        &mut daemon,
        project.path(),
        "deadline",
        Duration::from_secs(120),
    )
    .await?
    else {
        return Ok(());
    };

    let probe = &finished.probe;
    assert_eq!(probe["route"], json!("recovered"), "{probe:#}");
    assert_eq!(probe["outcome_kind"], json!("deadline"), "{probe:#}");
    // No turn completed, so there is no worker result.
    assert!(
        probe["result"].is_null() || probe["result"] == json!(""),
        "a deadline carries no worker result: {probe:#}"
    );

    let (spawned, settled) = parent_lineage_events(&finished)?;
    assert_eq!(
        settled["child_thread_id"], spawned["child_thread_id"],
        "settled must name the spawned child"
    );
    assert_eq!(settled["outcome_kind"], json!("deadline"), "{settled:#}");
    assert_eq!(
        probe["child_thread_id"], spawned["child_thread_id"],
        "{probe:#}"
    );
    Ok(())
}

/// A one-node graph that follows `item` once and returns a `probe`: the
/// followed value on success, the node's structured outcome on failure.
/// `session_start` is the sealed session-start payload (absent for a
/// continuation) and `continue_from` the predecessor a continuation names.
#[allow(clippy::too_many_arguments)]
fn plant_turn_graph(
    project: &Path,
    signer: &Ed25519SigningKey,
    name: &str,
    item: &str,
    session_start: Option<&Value>,
    continue_from: Option<&str>,
    stub: &Value,
) -> Result<()> {
    let capability = item
        .strip_prefix("worker_execution:")
        .context("turn item is not a worker execution")?;
    let continue_line = continue_from
        .map(|id| format!("          continue_from: \"{id}\"\n"))
        .unwrap_or_default();
    let session_start_line = session_start
        .map(|payload| format!("            session_start_payload: {payload}\n"))
        .unwrap_or_default();
    let body = format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.worker_execution.{capability}
      - ryeos.execute.config.claude-code-stub-environment-fixture/environments/trusted-lane
      - ryeos.runtime.dedicated_session.start
      - ryeos.runtime.dedicated_session.command
      - ryeos.runtime.dedicated_session.terminate
config:
  start: turn
  nodes:
    turn:
      node_type: action
      follow: true
      action:
        item_id: "{item}"
        ref_bindings:
          environment: "{ENVIRONMENT_REF}"
        params:
          credential_profile_id: "{CREDENTIAL_PROFILE_ID}"
{continue_line}          goal:
{session_start_line}            turn_start_payload:
              prompt: "{PROMPT}"
              stub: {stub}
      assign:
        child_thread_id: "${{result.child_thread_id}}"
        status: "${{result.status}}"
        outcome_kind: "${{result.outcome_kind}}"
        text: "${{result.result.result.text}}"
      on_error: recover
      next:
        type: unconditional
        to: done
    done:
      node_type: return
      output:
        probe:
          route: completed
          child_thread_id: "${{state.child_thread_id}}"
          status: "${{state.status}}"
          outcome_kind: "${{state.outcome_kind}}"
          text: "${{state.text}}"
    recover:
      node_type: return
      output:
        probe:
          route: recovered
          child_thread_id: "${{state._outcome.child_thread_id}}"
          status: "${{state._outcome.status}}"
          outcome_kind: "${{state._outcome.outcome_kind}}"
          outcome_dump: "${{state._outcome}}"
"#
    );
    write_graph(project, signer, name, &body)
}

/// Run one `plant_turn_graph` graph to its end. `None` means the host cannot
/// qualify process scopes and the case is skipped.
async fn run_turn(
    daemon: &mut DaemonHarness,
    project: &Path,
    name: &str,
) -> Result<Option<Finished>> {
    match run_graph(daemon, project, name, Duration::from_secs(120)).await? {
        Run::Finished(finished) => Ok(Some(finished)),
        Run::HostUnqualified => Ok(None),
    }
}

/// Every upstream session id the thread's own events carry.
fn upstream_session_ids(events: &[(String, String, Value)], thread_id: &str) -> Vec<String> {
    let mut ids: Vec<String> = events
        .iter()
        .filter(|(thread, _, _)| thread == thread_id)
        .filter_map(|(_, _, payload)| find_key(payload, "session_id"))
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// The thread's `worker_continuation_admitted` events, as payloads.
fn continuation_admissions(events: &[(String, String, Value)], thread_id: &str) -> Vec<Value> {
    events
        .iter()
        .filter(|(thread, event, _)| thread == thread_id && event == "worker_continuation_admitted")
        .map(|(_, _, payload)| payload.clone())
        .collect()
}

/// Whether `needle` appears in the failed turn's outcome or in its thread.
async fn failure_names(
    daemon: &mut DaemonHarness,
    project: &Path,
    probe: &Value,
    needle: &str,
) -> Result<bool> {
    if probe.to_string().contains(needle) {
        return Ok(true);
    }
    let child = probe["child_thread_id"]
        .as_str()
        .context("the failed turn names no child thread")?;
    let (status, thread) = daemon
        .post_execute(
            "service:threads/get",
            project.to_str().context("project path is not UTF-8")?,
            json!({ "thread_id": child }),
        )
        .await?;
    anyhow::ensure!(
        status.is_success(),
        "threads/get failed: {status} {thread:#}"
    );
    Ok(thread.to_string().contains(needle))
}

fn completed_stub() -> Value {
    json!({"outcome": "completed", "text": ANSWER_TEXT})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_turn_continues_the_first_turns_upstream_conversation() -> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project = common::process_scopes::tempdir()?;
    let publisher = &fixture.publisher;
    plant_turn_graph(
        project.path(),
        publisher,
        "first",
        TURN_ITEM,
        Some(&json!({"stub": {}})),
        None,
        &completed_stub(),
    )?;
    let Some(first) = run_turn(&mut daemon, project.path(), "first").await? else {
        return Ok(());
    };
    assert_eq!(
        first.probe["outcome_kind"],
        json!("completed"),
        "{:#}",
        first.probe
    );
    let first_child = first.probe["child_thread_id"]
        .as_str()
        .context("the first turn named no child")?
        .to_owned();
    let first_sessions = upstream_session_ids(&first.events, &first_child);
    assert_eq!(
        first_sessions.len(),
        1,
        "the first turn runs in exactly one upstream session: {first_sessions:?}"
    );
    assert!(
        continuation_admissions(&first.events, &first_child).is_empty(),
        "a fresh turn is not a continuation"
    );

    plant_turn_graph(
        project.path(),
        publisher,
        "second",
        CONTINUE_ITEM,
        None,
        Some(&first_child),
        &json!({"outcome": "completed", "text": "second answer"}),
    )?;
    let Some(second) = run_turn(&mut daemon, project.path(), "second").await? else {
        return Ok(());
    };
    let probe = &second.probe;
    assert_eq!(probe["route"], json!("completed"), "{probe:#}");
    assert_eq!(probe["outcome_kind"], json!("completed"), "{probe:#}");
    assert_eq!(probe["text"], json!("second answer"), "{probe:#}");
    let second_child = probe["child_thread_id"]
        .as_str()
        .context("the second turn named no child")?;
    assert_ne!(
        second_child, first_child,
        "a continuation is its own thread"
    );

    // The same upstream session carried both turns, and the successor says so
    // durably, once, naming its predecessor.
    assert_eq!(
        upstream_session_ids(&second.events, second_child),
        first_sessions,
        "the continuation must resume the predecessor's upstream session"
    );
    let admitted = continuation_admissions(&second.events, second_child);
    assert_eq!(admitted.len(), 1, "{admitted:#?}");
    assert_eq!(admitted[0]["predecessor_thread_id"], json!(first_child));
    assert_eq!(admitted[0]["upstream_session_id"], json!(first_sessions[0]));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_predecessor_is_continued_at_most_once_and_must_exist() -> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project = common::process_scopes::tempdir()?;
    let publisher = &fixture.publisher;
    plant_turn_graph(
        project.path(),
        publisher,
        "first",
        TURN_ITEM,
        Some(&json!({"stub": {}})),
        None,
        &completed_stub(),
    )?;
    let Some(first) = run_turn(&mut daemon, project.path(), "first").await? else {
        return Ok(());
    };
    let first_child = first.probe["child_thread_id"]
        .as_str()
        .context("the first turn named no child")?
        .to_owned();

    plant_turn_graph(
        project.path(),
        publisher,
        "second",
        CONTINUE_ITEM,
        None,
        Some(&first_child),
        &completed_stub(),
    )?;
    let Some(second) = run_turn(&mut daemon, project.path(), "second").await? else {
        return Ok(());
    };
    assert_eq!(
        second.probe["route"],
        json!("completed"),
        "{:#}",
        second.probe
    );

    // A second continuation of the same predecessor is refused before any
    // worker exists.
    plant_turn_graph(
        project.path(),
        publisher,
        "again",
        CONTINUE_ITEM,
        None,
        Some(&first_child),
        &completed_stub(),
    )?;
    let Some(again) = run_turn(&mut daemon, project.path(), "again").await? else {
        return Ok(());
    };
    assert_eq!(
        again.probe["route"],
        json!("recovered"),
        "{:#}",
        again.probe
    );
    assert_ne!(again.probe["outcome_kind"], json!("completed"));
    assert!(
        failure_names(
            &mut daemon,
            project.path(),
            &again.probe,
            "continuation_predecessor_already_continued"
        )
        .await?,
        "the refusal must name its code: {:#}",
        again.probe
    );

    // A predecessor that never existed is refused too.
    plant_turn_graph(
        project.path(),
        publisher,
        "unknown",
        CONTINUE_ITEM,
        None,
        Some("T-no-such-predecessor"),
        &completed_stub(),
    )?;
    let Some(unknown) = run_turn(&mut daemon, project.path(), "unknown").await? else {
        return Ok(());
    };
    assert_eq!(
        unknown.probe["route"],
        json!("recovered"),
        "{:#}",
        unknown.probe
    );
    assert!(
        failure_names(
            &mut daemon,
            project.path(),
            &unknown.probe,
            "continuation_predecessor_unknown"
        )
        .await?,
        "the refusal must name its code: {:#}",
        unknown.probe
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_conversation_settles_the_continuation_as_a_worker_failure() -> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project = common::process_scopes::tempdir()?;
    let publisher = &fixture.publisher;
    // The first turn completes normally, but its upstream session can never
    // be resumed by a later process.
    plant_turn_graph(
        project.path(),
        publisher,
        "first",
        TURN_ITEM,
        Some(&json!({"stub": {"resume": "lost"}})),
        None,
        &completed_stub(),
    )?;
    let Some(first) = run_turn(&mut daemon, project.path(), "first").await? else {
        return Ok(());
    };
    assert_eq!(
        first.probe["outcome_kind"],
        json!("completed"),
        "{:#}",
        first.probe
    );
    let first_child = first.probe["child_thread_id"]
        .as_str()
        .context("the first turn named no child")?
        .to_owned();

    plant_turn_graph(
        project.path(),
        publisher,
        "second",
        CONTINUE_ITEM,
        None,
        Some(&first_child),
        &completed_stub(),
    )?;
    let Some(second) = run_turn(&mut daemon, project.path(), "second").await? else {
        return Ok(());
    };
    let probe = &second.probe;
    assert_eq!(probe["route"], json!("recovered"), "{probe:#}");
    assert_eq!(probe["outcome_kind"], json!("worker_failure"), "{probe:#}");
    // No turn ran, and no fresh session stood in for the lost one.
    let second_child = probe["child_thread_id"]
        .as_str()
        .context("the failed continuation named no child")?;
    assert_eq!(
        upstream_session_ids(&second.events, second_child)
            .into_iter()
            .filter(|id| !upstream_session_ids(&first.events, &first_child).contains(id))
            .count(),
        0,
        "the continuation must not have started another session"
    );
    assert!(
        failure_names(
            &mut daemon,
            project.path(),
            probe,
            "continuation_conversation_lost"
        )
        .await?,
        "the failure must name its reason: {probe:#}"
    );
    Ok(())
}

/// Qualification negative: a daemon killed while a bounded turn is in
/// flight. The stub holds the turn after `turn.start`; once the worker chain
/// records its contacting fact, the daemon gets a real SIGKILL and a restart,
/// so the start's recovery decides the command. What this shows is the
/// recovery path's verdict after a real daemon kill with a stub worker, not a
/// real model turn: the session is closed without process scopes and held
/// open under enforced isolation, in both cases as an unknown outcome with no
/// fence and no candidate; an evaluation of it is refused, and the contact
/// fact the killed daemon wrote is still readable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_killed_mid_turn_recovers_the_turn_as_not_completed() -> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project_dir = common::process_scopes::tempdir()?;
    let project = project_dir.path().to_path_buf();
    plant_turn_graph(
        &project,
        &fixture.publisher,
        "killed",
        TURN_ITEM,
        Some(&json!({"stub": {}})),
        None,
        &json!({"duration_ms": 60000, "outcome": "completed", "text": ANSWER_TEXT}),
    )?;
    let (status, body) = daemon
        .post_json(
            "/execute",
            json!({
                "item_ref": "graph:killed",
                "ref_bindings": {},
                "project_path": project,
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                )
                .retain_child_results()?,
            }),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "graph launch returned {status}: {body:#}"
    );

    // Wait for the worker chain's contacting fact: the turn is now in
    // flight and the stub is holding it.
    let deadline = Instant::now() + Duration::from_secs(90);
    let (worker_chain, contacting) = loop {
        let events = daemon.principal_events().await;
        // The session start contacts first and the turn start second; the
        // stub holds only the turn, so the kill waits for the second fact on
        // one chain. A kill before it would find the turn uncontacted, which
        // recovery rightly retries and completes.
        let mut per_chain: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
        for (thread, event, payload) in &events {
            if event == "hosted_command.contacting" {
                per_chain.entry(thread.as_str()).or_default().push(payload);
            }
        }
        let found = per_chain
            .into_iter()
            .find(|(_, facts)| facts.len() >= 2)
            .map(|(thread, facts)| (thread.to_owned(), facts[1].clone()));
        if let Some(found) = found {
            break found;
        }
        if Instant::now() >= deadline {
            let stderr = daemon.drain_stderr_nonblocking().await;
            if stderr.contains("qualified node process-scope support") {
                common::process_scopes::skip_or_fail_unqualified(
                    "claude-code follow suite: no qualified node process-scope support",
                );
                return Ok(());
            }
            anyhow::bail!(
                "no contacting fact appeared.\nevents={events:#?}\n--- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    // The enclosure's pid namespace and the first worker, read before the kill.
    let old_enclosure = enclosure_namespace(&daemon);
    let first_worker =
        worker_session_status(&mut daemon, &project, &worker_chain).await?["worker_instance_id"]
            .as_str()
            .map(str::to_owned);
    daemon.kill_daemon().await?;
    daemon.respawn_with(|_| {}).await?;
    let new_enclosure = enclosure_namespace(&daemon);
    eprintln!(
        "enclosure pid namespace before the kill: {old_enclosure:?}, after the respawn: {new_enclosure:?}"
    );

    // The recovered session, read through the owner's status service.
    let deadline = Instant::now() + Duration::from_secs(60);
    let session = loop {
        let (status, session) = daemon
            .post_execute(
                "service:worker-executions/status",
                project.to_str().context("project path is not UTF-8")?,
                json!({ "chain_root_id": worker_chain }),
            )
            .await?;
        if status.is_success() {
            let state = session
                .pointer("/result/state")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if state != "turn_running" || Instant::now() >= deadline {
                break session;
            }
        } else if Instant::now() >= deadline {
            anyhow::bail!("worker-executions/status failed: {status} {session:#}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    eprintln!("recovered session: {session:#}");
    // The session may still be recovering; follow it to wherever recovery
    // settles it, printing each distinct state.
    let mut session = session;
    let mut seen = vec![
        session
            .pointer("/result/state")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    ];
    let settle_deadline = Instant::now() + Duration::from_secs(150);
    let mut state_since = Instant::now();
    while seen.last().map(String::as_str) != Some("terminal")
        && Instant::now() < settle_deadline
        // An unknown outcome that has held for 30 s without moving is the
        // verdict recovery gives when it cannot prove the worker is gone.
        && !(seen.last().map(String::as_str) == Some("outcome_unknown")
            && state_since.elapsed() >= Duration::from_secs(30))
    {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (status, next) = daemon
            .post_execute(
                "service:worker-executions/status",
                project.to_str().context("project path is not UTF-8")?,
                json!({ "chain_root_id": worker_chain }),
            )
            .await?;
        if !status.is_success() {
            continue;
        }
        let state = next
            .pointer("/result/state")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if seen.last() != Some(&state) {
            eprintln!("session state moved to {state}: {next:#}");
            seen.push(state);
            state_since = Instant::now();
        }
        session = next;
    }
    eprintln!("session states seen after the kill: {seen:?}");
    eprintln!("final recovered session: {session:#}");
    // Recovery settles a killed turn as an unknown outcome, never as a
    // completed one: no fence, no captured candidate, so nothing is left
    // that evaluation or qualification could accept.
    let result = session.pointer("/result").context("status has no result")?;
    // Two verdicts, both unknown and neither completed. Without process
    // scopes, recovery closes the session: terminal, outcome `outcome_unknown`.
    // Under enforced isolation it cannot prove the scoped worker is gone, so
    // the session stays `outcome_unknown` and open, with no outcome recorded;
    // the node keeps its credential lock and refuses an unattached settlement
    // while cleanup is unproved.
    let closed = seen.last().map(String::as_str) == Some("terminal")
        && result
            .pointer("/bounded_outcome/kind")
            .and_then(Value::as_str)
            == Some("outcome_unknown");
    let held = seen.last().map(String::as_str) == Some("outcome_unknown")
        && result["send_boundary"] == json!("outcome_unknown")
        && result["bounded_outcome"].is_null()
        && result["terminal_reason"].is_null();
    // Each verdict is asserted for its own cause. Without process scopes the
    // worker is provable gone and the session closes. Under enforced isolation
    // the respawned daemon runs in a fresh pid-namespace enclosure: when the
    // kernel hands it the dead one's namespace inode, the worker is provable
    // gone by identity and the session closes; when the inode differs the
    // worker's death cannot be read and the session is held. A regression that
    // closed the isolated session across different namespaces, or held it in
    // the same one, fails here. Namespaces that cannot be read from the test
    // fail it, with what was read.
    let (want_closed, want_held, cause) = if common::process_scopes::required() {
        match (&old_enclosure, &new_enclosure) {
            (Some(old), Some(new)) if old == new => (
                true,
                false,
                "the respawned enclosure reuses the dead one's pid namespace",
            ),
            (Some(_), Some(_)) => (
                false,
                true,
                "the respawned enclosure has another pid namespace",
            ),
            // A pass must mean the cause-based check ran: if the namespaces
            // cannot be read from the test here, say so and fail, so the
            // fallback to either verdict is a decision made with that evidence,
            // never a silent weaker test.
            _ => anyhow::bail!(
                "the enclosure pid namespaces are not readable from the test (before the kill {old_enclosure:?}, after the respawn {new_enclosure:?}), so the isolated verdict cannot be asserted for its cause"
            ),
        }
    } else {
        (true, false, "no process scopes are enforced")
    };
    anyhow::ensure!(
        (closed && want_closed) || (held && want_held),
        "a killed turn ({cause}) must be closed={want_closed} held={want_held} as an unknown outcome, never completed: {seen:?} {result:#}"
    );

    anyhow::ensure!(
        result["completion_fence"].is_null()
            && result["candidate_snapshot_hash"].is_null()
            && result["candidate_validation_hash"].is_null()
            && result["candidate_evaluation_hash"].is_null()
            && result["candidate_qualification"].is_null()
            && result["publication_result"].is_null(),
        "a killed turn must leave no fence, candidate, evaluation, qualification or publication: {result:#}"
    );
    // An evaluation naming any candidate of that session is refused.
    let (status, refusal) = daemon
        .post_execute(
            "service:worker-executions/start-candidate-evaluation",
            project.to_str().context("project path is not UTF-8")?,
            json!({
                "chain_root_id": worker_chain,
                "candidate_snapshot_hash": "a".repeat(64),
                "candidate_validation_hash": "b".repeat(64),
                "evaluator_item_ref": "tool:ryeos/core/identity/public_key",
                "launch_id": "L-0123456789abcdef0123456789abcdef",
            }),
        )
        .await?;
    anyhow::ensure!(
        !status.is_success(),
        "an evaluation of a killed turn's session must be refused: {status} {refusal:#}"
    );
    eprintln!("evaluation of the killed turn's session refused: {status} {refusal:#}");
    anyhow::ensure!(
        session
            .pointer("/result/terminal_reason")
            .and_then(Value::as_str)
            != Some("completed"),
        "a turn killed mid-flight must never recover as completed: {session:#}"
    );

    // The contact fact the killed daemon wrote is still readable.
    let events = daemon.principal_events().await;
    anyhow::ensure!(
        events
            .iter()
            .any(|(thread, event, payload)| thread == &worker_chain
                && event == "hosted_command.contacting"
                && payload == &contacting),
        "the recovered chain lost its contacting fact"
    );
    // Under enforced isolation the held session cannot be settled by the
    // operator either: terminate refuses with the typed code, naming the
    // proof it lacks, and writes nothing (the session, its bounded outcome,
    // the worker row's fence and the credential lock are as they were).
    let terminate_refusal = if common::process_scopes::required() && held {
        let before = worker_session_status(&mut daemon, &project, &worker_chain).await?;
        let (http, refusal) = daemon
            .post_execute(
                "service:worker-executions/terminate",
                project.to_str().context("project path is not UTF-8")?,
                json!({ "chain_root_id": worker_chain, "reason": "cancelled" }),
            )
            .await?;
        anyhow::ensure!(
            http == reqwest::StatusCode::CONFLICT
                && refusal["code"] == json!("worker_cleanup_unproved"),
            "a held session's terminate must refuse with `worker_cleanup_unproved`: {http} {refusal:#}"
        );
        anyhow::ensure!(
            refusal["worker_instance_id"].is_string() && refusal["missing_proof"].is_string(),
            "the refusal must name the worker and the proof it lacks: {refusal:#}"
        );
        let after = worker_session_status(&mut daemon, &project, &worker_chain).await?;
        for field in [
            "state",
            "bounded_outcome",
            "terminal_reason",
            "send_boundary",
        ] {
            anyhow::ensure!(
                before[field] == after[field],
                "a refused terminate changed `{field}`: {} -> {}",
                before[field],
                after[field]
            );
        }
        Some((
            before["worker_instance_id"].as_str().map(str::to_owned),
            before["credential_profile_id"].as_str().map(str::to_owned),
        ))
    } else {
        None
    };
    if let Some((Some(worker), Some(profile))) = terminate_refusal {
        // The worker row stays fenced `dead` with its cleanup `unproved`, and
        // the credential profile's lock stays with that worker.
        daemon.kill_daemon().await?;
        let store = open_daemon_state(&daemon.state_path)?;
        let row = store
            .worker_process(&worker)?
            .context("the held session's worker row disappeared")?;
        anyhow::ensure!(
            format!("{:?}", row.state) == "Dead" && row.cleanup_state == "unproved",
            "a refused terminate changed the worker row: {:?} {}",
            row.state,
            row.cleanup_state
        );
        let lock = store
            .credential_profile(&profile)?
            .context("the credential profile disappeared")?
            .lock_owner;
        anyhow::ensure!(
            lock.as_deref() == Some(worker.as_str()),
            "a refused terminate changed the credential lock: {lock:?}"
        );
    }
    if common::process_scopes::required() && closed {
        // The closed verdict under isolation is only sound if boot proved the
        // first worker gone: its row says so.
        let worker = first_worker.context("the session named no first worker before the kill")?;
        daemon.kill_daemon().await?;
        let store = open_daemon_state(&daemon.state_path)?;
        let row = store
            .worker_process(&worker)?
            .context("the first worker's row disappeared")?;
        anyhow::ensure!(
            row.cleanup_state == "reaped",
            "the session closed but boot did not prove the first worker reaped: {:?} {}",
            row.state,
            row.cleanup_state
        );
    }
    Ok(())
}

/// Qualification negative: a session already past its terminal takes no
/// further contacting command. A completed stub turn leaves its completion
/// fence; a new route command to that session is refused, and no contacting
/// fact is written for it, so no provider-contact claim was admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_past_its_completed_turn_refuses_a_new_contacting_command() -> Result<()> {
    let (mut daemon, fixture) = start_node().await?;
    let project = common::process_scopes::tempdir()?;
    plant_turn_graph(
        project.path(),
        &fixture.publisher,
        "done",
        TURN_ITEM,
        Some(&json!({"stub": {}})),
        None,
        &completed_stub(),
    )?;
    let Some(finished) = run_turn(&mut daemon, project.path(), "done").await? else {
        return Ok(());
    };
    anyhow::ensure!(
        finished.probe["outcome_kind"] == json!("completed"),
        "the first turn must complete: {:#}",
        finished.probe
    );
    let worker_chain = finished.probe["child_thread_id"]
        .as_str()
        .context("the completed turn names no child thread")?
        .to_owned();
    let project_path = project
        .path()
        .to_str()
        .context("project path is not UTF-8")?;
    let (status, session) = daemon
        .post_execute(
            "service:worker-executions/status",
            project_path,
            json!({ "chain_root_id": worker_chain }),
        )
        .await?;
    anyhow::ensure!(status.is_success(), "status failed: {status} {session:#}");
    anyhow::ensure!(
        !session
            .pointer("/result/completion_fence")
            .is_none_or(Value::is_null),
        "a completed turn must leave its completion fence: {session:#}"
    );
    let contacting_before = daemon
        .principal_events()
        .await
        .iter()
        .filter(|(_, event, _)| event == "hosted_command.contacting")
        .count();

    let (status, refusal) = daemon
        .post_execute(
            "service:worker-executions/command",
            project_path,
            json!({
                "chain_root_id": worker_chain,
                "idempotency_key": "w34-after-terminal",
                "route_id": "turn.start",
                "payload": {"prompt": "again", "stub": {}},
            }),
        )
        .await?;
    eprintln!("new command after the terminal: {status} {refusal:#}");
    anyhow::ensure!(
        !status.is_success(),
        "a session past its terminal must refuse a new contacting command: {status} {refusal:#}"
    );
    // A finished session's root no longer takes appends, and that check
    // comes before the bounded-route not-idle refusal (which covers a busy
    // session whose root is still appendable).
    anyhow::ensure!(
        refusal["code"] == json!("method_invalid_arg")
            && refusal["error"]
                .as_str()
                .is_some_and(|text| text.contains("not durably appendable")),
        "the refusal that fires for a finished session changed: {status} {refusal:#}"
    );
    let contacting_after = daemon
        .principal_events()
        .await
        .iter()
        .filter(|(_, event, _)| event == "hosted_command.contacting")
        .count();
    anyhow::ensure!(
        contacting_after == contacting_before,
        "the refused command wrote a contacting fact ({contacting_before} -> {contacting_after})"
    );
    Ok(())
}

// ---- A substituted executable never runs, never contacts, never leaves a candidate ----

/// The stable code a launch is refused with when a worker executable's bytes
/// or its signed item-source sidecar no longer match what the bundle declared.
const EXECUTOR_IDENTITY_CHANGED: &str = "executor_identity_changed";

fn copy_bundle_tree(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_bundle_tree(&entry.path(), &target)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &target)?;
        } else {
            anyhow::bail!(
                "unsupported entry {} in the bundle tree",
                entry.path().display()
            );
        }
    }
    Ok(())
}

fn candidate_facts(events: &[(String, String, Value)]) -> usize {
    events
        .iter()
        .filter(|(_, kind, _)| kind.contains("candidate"))
        .count()
}

fn contacting_facts(events: &[(String, String, Value)]) -> usize {
    events
        .iter()
        .filter(|(_, kind, _)| kind.contains("contacting"))
        .count()
}

/// Alter a private COPY of the prepared claude-code bundle after the node has
/// started: the adapter's bytes alone (the signed sidecar intact, so the
/// change cannot be re-signed), or the signed sidecar. With `continuation`, a
/// first turn completes before the change and a second turn continues it.
/// The turn is refused with the stable code, no worker is contacted by the
/// refused turn, and no candidate comes into being.
async fn a_changed_executable_is_refused_typed(sidecar: bool, continuation: bool) -> Result<()> {
    let copies = common::process_scopes::tempdir()?;
    let copy = copies.path().join(BUNDLE_NAME);
    copy_bundle_tree(
        &common::workspace_root().join("bundles").join(BUNDLE_NAME),
        &copy,
    )?;
    let (mut daemon, fixture) = DaemonHarness::start_fast_development_hosted_with_bundle_root(
        BUNDLE_NAME,
        &copy,
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_claude_code(state_path, fixture)?;
            plant_stub_environment(state_path, fixture)
        },
        |_| {},
    )
    .await?;
    let project_dir = common::process_scopes::tempdir()?;
    let project = project_dir.path().to_path_buf();
    let first_stub = json!({"stub": {}});
    let mut first_child = None;
    if continuation {
        plant_turn_graph(
            &project,
            &fixture.publisher,
            "first",
            TURN_ITEM,
            Some(&first_stub),
            None,
            &completed_stub(),
        )?;
        let Some(first) = run_turn(&mut daemon, &project, "first").await? else {
            return Ok(());
        };
        anyhow::ensure!(
            first.probe["outcome_kind"] == json!("completed"),
            "the first turn must complete before the change: {:#}",
            first.probe
        );
        first_child = first.probe["child_thread_id"].as_str().map(str::to_owned);
    }
    let events_before = daemon.principal_events().await;
    let contacting_before = contacting_facts(&events_before);
    let candidates_before = candidate_facts(&events_before);
    anyhow::ensure!(
        contacting_before == if continuation { 2 } else { 0 },
        "unexpected contacting facts before the change: {contacting_before}"
    );

    let mut altered = 0;
    for triple in std::fs::read_dir(copy.join(".ryeos/bin"))? {
        let triple = triple?.path();
        let adapter = triple.join("claude-code-adapter");
        if !adapter.is_file() {
            continue;
        }
        let target = if sidecar {
            triple.join("claude-code-adapter.item_source.json")
        } else {
            adapter
        };
        let mut bytes = std::fs::read(&target)?;
        bytes.extend_from_slice(b"\n# substituted\n");
        std::fs::write(&target, bytes)?;
        altered += 1;
    }
    anyhow::ensure!(
        altered == 1,
        "expected one adapter to alter, altered {altered}"
    );

    plant_turn_graph(
        &project,
        &fixture.publisher,
        "substituted",
        if continuation {
            CONTINUE_ITEM
        } else {
            TURN_ITEM
        },
        if continuation {
            None
        } else {
            Some(&first_stub)
        },
        first_child.as_deref(),
        &json!({"duration_ms": 200, "outcome": "completed", "text": ANSWER_TEXT}),
    )?;
    let (status, body) = daemon
        .post_json(
            "/execute",
            json!({
                "item_ref": "graph:substituted",
                "ref_bindings": {},
                "project_path": project,
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                )
                .retain_child_results()?,
            }),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "graph run {status}: {body:#}"
    );
    let result = &body["result"];
    if sidecar {
        // A changed sidecar is refused when the follow is admitted, before the
        // parent suspends, so the refusal is the follow step's failure: the
        // graph's `on_error` branch runs and reads the daemon's own code, as
        // the platform's, from `state._outcome` (the graph here names one).
        let probe = &result["result"]["result"]["probe"];
        anyhow::ensure!(
            probe["route"] == json!("recovered")
                && probe["outcome_dump"]["failure_code"] == json!(EXECUTOR_IDENTITY_CHANGED)
                && probe["outcome_dump"]["failure_origin"] == json!("platform"),
            "a changed sidecar must reach `on_error` with its typed code: {body:#}"
        );
        let events = daemon.principal_events().await;
        anyhow::ensure!(
            contacting_facts(&events) == contacting_before,
            "the refused turn wrote a contacting fact"
        );
        anyhow::ensure!(
            candidate_facts(&events) == candidates_before,
            "the refused turn left candidate facts"
        );
        return Ok(());
    }
    {
        let probe_events = daemon.principal_events().await;
        eprintln!(
            "PAYLOAD-PROBE continuation={continuation} body={body:#}\nEVENTS={:#?}",
            probe_events
                .iter()
                .map(|(thread, kind, payload)| format!(
                    "{thread} {kind} {}",
                    payload.to_string().chars().take(160).collect::<String>()
                ))
                .collect::<Vec<_>>()
        );
    }
    anyhow::ensure!(
        result["status"] == json!("failed") && result["success"] == json!(false),
        "a substituted executable must fail the turn: {body:#}"
    );
    // The follow node ends the graph with a typed failure: the daemon's own
    // code, marked as the platform's, read from the field and never from text.
    let failure = &result["result"];
    anyhow::ensure!(
        failure["origin"] == json!("platform"),
        "the refusal must be a platform failure: {body:#}"
    );
    let code = failure["code"]
        .as_str()
        .with_context(|| format!("the failed graph carries no typed failure code: {body:#}"))?;
    anyhow::ensure!(
        code == EXECUTOR_IDENTITY_CHANGED,
        "expected `{EXECUTOR_IDENTITY_CHANGED}`, got `{code}`: {body:#}"
    );
    let events = daemon.principal_events().await;
    anyhow::ensure!(
        contacting_facts(&events) == contacting_before,
        "the refused turn wrote a contacting fact"
    );
    // A completed first turn legitimately captured its own candidate; the
    // refused turn adds none.
    anyhow::ensure!(
        candidate_facts(&events) == candidates_before,
        "the refused turn left candidate facts: {:?}",
        events
            .iter()
            .map(|(_, kind, _)| kind.as_str())
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_adapter_payload_is_refused_typed_at_start() -> Result<()> {
    a_changed_executable_is_refused_typed(false, false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_adapter_payload_is_refused_typed_at_continuation() -> Result<()> {
    a_changed_executable_is_refused_typed(false, true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_adapter_sidecar_is_refused_typed_at_start() -> Result<()> {
    a_changed_executable_is_refused_typed(true, false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_adapter_sidecar_is_refused_typed_at_continuation() -> Result<()> {
    a_changed_executable_is_refused_typed(true, true).await
}

/// The owner's status projection of one worker session.
async fn worker_session_status(
    daemon: &mut DaemonHarness,
    project: &Path,
    chain_root_id: &str,
) -> Result<Value> {
    let (_, body) = daemon
        .post_execute(
            "service:worker-executions/status",
            project.to_str().context("project path is not UTF-8")?,
            json!({ "chain_root_id": chain_root_id }),
        )
        .await?;
    Ok(body["result"].clone())
}

/// The pid namespace of the enclosure the daemon harness started: the
/// `pid_for_children` link of the `unshare` wrapper, which names the namespace
/// its child (the enclosure's init) runs in. `None` when the wrapper's pid or
/// its namespace link cannot be read from the test.
fn enclosure_namespace(daemon: &DaemonHarness) -> Option<String> {
    let pid = daemon.child.id()?;
    std::fs::read_link(format!("/proc/{pid}/ns/pid_for_children"))
        .ok()
        .map(|link| link.to_string_lossy().into_owned())
}
