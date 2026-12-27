//! A node stopped between a child's admission and its lineage event, end to
//! end: the daemon is parked at the child-admission cut, killed, started again
//! without the cut, and `threads/run_chains` is read for the parent. A follow
//! child, admitted in one hold, is never listed with a link and no event; a
//! dispatched child, born by two chain commits, is listed as `link_only` and
//! is reported by the restart, not given an event.
//!
//! They need a daemon built with `crash-qualification-test-support` and
//! populated bundles; the crash qualification runs them as their own phase.
#![cfg(all(unix, feature = "crash-qualification-test-support"))]

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::MockProvider;
use lillux::crypto::Ed25519SigningKey;
use serde_json::Value;

fn plant_vault_with_zen_key(state_path: &Path) -> anyhow::Result<()> {
    use std::collections::HashMap;
    let pub_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("public_key.pem");
    let pub_key = lillux::vault::read_public_key(&pub_path)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    let secrets = HashMap::from([(
        "ZEN_API_KEY".to_string(),
        "test-zen-api-key-value".to_string(),
    )]);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pub_key, &secrets)?;
    Ok(())
}

fn plant_mock_provider(
    root: &Path,
    base_url: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"family: chat_completions
capabilities: {{seed: true, temperature: true}}
reviewed: unreviewed
transport:
  kind: remote_http
  base_url: "{base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth: {{}}
headers: {{}}
schemas:
  accounting:
    require_usage: true
  streaming:
    mode: delta_merge
  output_limit:
    path: max_tokens
    semantics: provider_native_output_tokens
pricing:
  input_per_million: "0.0"
  output_per_million: "0.0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

fn plant_routing(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = "tiers:\n  general:\n    provider: mock\n    model: mock-model\n    context_window: 200000\n";
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

fn plant_directive(project: &Path, signer: &Ed25519SigningKey) {
    let dir = project.join(".ryeos/directives");
    std::fs::create_dir_all(&dir).expect("directives dir");
    let body = "---\nname: refused\ncategory: \"\"\ndescription: \"declares a hard spend limit\"\nmodel:\n  tier: general\nlimits:\n  spend_usd: \"1\"\n---\nSay hello.\n";
    let signed = lillux::signature::sign_content(body, signer, "<!--", Some("-->"));
    std::fs::write(dir.join("refused.md"), signed).expect("write directive");
}

fn plant_graph(project: &Path, signer: &Ed25519SigningKey, name: &str, body: &str) {
    let dir = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&dir).expect("graphs dir");
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join(format!("{name}.yaml")), signed).expect("write graph");
}

/// Follows the refused directive; a failed child routes to `recover`, which
/// returns what the follower read.
const FOLLOW_PARENT: &str = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.directive.refused
config:
  start: fetch
  nodes:
    fetch:
      node_type: action
      follow: true
      action:
        item_id: "directive:refused"
        ref_bindings:
          model: "directive:refused"
        params: {}
      on_error: recover
      next: {type: unconditional, to: unreached}
    recover:
      node_type: return
      output:
        code: "${state._outcome.failure_code}"
        origin: "${state._outcome.failure_origin}"
    unreached:
      node_type: return
      output: {reached: "the success branch"}
"#;

/// Launches the same directive detached and returns at once.
const DETACH_PARENT: &str = r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.directive.refused
config:
  start: launch
  nodes:
    launch:
      node_type: action
      detach: true
      action:
        item_id: "directive:refused"
        ref_bindings:
          model: "directive:refused"
        params: {}
      next: {type: unconditional, to: done}
    done:
      node_type: return
      output: {launched: true}
"#;

struct Run {
    h: DaemonHarness,
    project: tempfile::TempDir,
    _mock: MockProvider,
}

async fn start_with(tweak: impl FnOnce(&mut tokio::process::Command)) -> Run {
    let mock = MockProvider::start(Vec::new()).await;
    let url = mock.base_url.clone();
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_config_fixture_bundle(
            state_path,
            "fixture-refusal-model-config",
            fixture,
            |root| plant_mock_provider(root, &url, &fixture.publisher),
        )?;
        plant_vault_with_zen_key(state_path)?;
        Ok(())
    };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, tweak)
        .await
        .expect("start daemon");
    let project = tempfile::tempdir().expect("project tempdir");
    plant_routing(project.path(), &fixture.publisher).expect("routing");
    plant_directive(project.path(), &fixture.publisher);
    plant_graph(
        project.path(),
        &fixture.publisher,
        "follow_parent",
        FOLLOW_PARENT,
    );
    plant_graph(
        project.path(),
        &fixture.publisher,
        "detach_parent",
        DETACH_PARENT,
    );
    Run {
        h,
        project,
        _mock: mock,
    }
}

/// Every chain `threads/run_chains` lists for the run `thread` belongs to.
async fn run_chains(run: &Run, thread: &str) -> Vec<Value> {
    let (status, body) = run
        .h
        .post_execute(
            "service:threads/run_chains",
            run.project.path().to_str().unwrap(),
            serde_json::json!({ "thread_id": thread }),
        )
        .await
        .expect("threads/run_chains");
    assert!(status.is_success(), "{body:#}");
    body.pointer("/result/chains")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("no chains in {body:#}"))
        .clone()
}

const CUT: &str = "linked_unrecorded";

/// The execute request for `graph`, sent on its own task: the parent is
/// parked at the cut and never answers.
async fn start_execute_request(
    run: &Run,
    graph: &str,
) -> tokio::task::JoinHandle<Result<(u16, String), String>> {
    let url = format!("http://{}/execute", run.h.bind);
    let body = serde_json::json!({
        "item_ref": format!("graph:{graph}"),
        "ref_bindings": {},
        "project_path": run.project.path().to_str().expect("UTF-8 project path"),
        "parameters": {},
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let body_bytes = serde_json::to_vec(&body).expect("serialize execute request");
    let headers = ryeosd::test_support::build_signed_headers_for_bytes(
        run.h.user_key.as_ref().expect("operator key"),
        run.h.node_key.as_ref().expect("node key"),
        "POST",
        "/execute",
        &body_bytes,
    );
    tokio::spawn(async move {
        let mut request = reqwest::Client::new()
            .post(url)
            .header("content-type", "application/json")
            .body(body_bytes);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        Ok((status, response.text().await.unwrap_or_default()))
    })
}

async fn wait_for_cut(
    run: &mut Run,
    request: &mut tokio::task::JoinHandle<Result<(u16, String), String>>,
) {
    let marker = format!(
        "{}child_lineage:{CUT}",
        ryeos_app::env_contract::TEST_CRASH_CUT_REACHED_PREFIX
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut seen = String::new();
    loop {
        let stderr = run.h.drain_stderr_nonblocking().await;
        seen.push_str(&stderr);
        if seen.lines().any(|line| line.ends_with(&marker)) {
            return;
        }
        if Instant::now() >= deadline {
            let events = run.h.principal_events().await;
            let answer = if request.is_finished() {
                format!("{:?}", request.await)
            } else {
                "still waiting".to_owned()
            };
            panic!(
                "daemon did not reach the child lineage cut within 120s; the request: {answer}; events={events:#?}\nstderr:\n{seen}"
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Stop the parent after the child's row and link are committed and
/// before its lineage event, start the node again, and list the run's
/// chains.
async fn chains_after_a_stop_at_the_cut(graph: &str) -> (String, Vec<Value>) {
    let mut run = start_with(|command| {
        command.env(ryeos_app::env_contract::CHILD_LINEAGE_TEST_CUT_ENV, CUT);
    })
    .await;
    let mut request = start_execute_request(&run, graph).await;
    wait_for_cut(&mut run, &mut request).await;
    run.h.kill_daemon().await.expect("kill the node at the cut");
    request.abort();
    run.h
        .respawn_with(|command| {
            command.env_remove(ryeos_app::env_contract::CHILD_LINEAGE_TEST_CUT_ENV);
        })
        .await
        .expect("respawn the node without the cut");
    let parent = run
        .h
        .principal_events()
        .await
        .into_iter()
        .find(|(_, ty, payload)| {
            ty == "thread_created" && payload["item_ref"] == format!("graph:{graph}")
        })
        .map(|(tid, _, _)| tid)
        .expect("the parent was created");
    // Startup recovery settles the parent the stop left running; once it
    // is terminal the restart pass has run over the parent's children.
    assert!(
        run.h
            .wait_for_thread_terminal_event(&parent, Duration::from_secs(120))
            .await,
        "the parent is settled by the restart"
    );
    let chains = run_chains(&run, &parent).await;
    (parent, chains)
}

/// A follow child is admitted in one hold, so a stop at the cut leaves
/// either no child of the parent or a child listed with its event: never a
/// child with a link and no event.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_between_a_follow_childs_admission_and_its_lineage_event_lists_no_link_only_child() {
    let (parent, chains) = chains_after_a_stop_at_the_cut("follow_parent").await;
    assert!(
        chains.iter().all(|entry| entry["lineage"] != "link_only"),
        "a child has a link and no lineage event: {chains:#?}"
    );
    let children: Vec<&Value> = chains
        .iter()
        .filter(|entry| entry["parent_thread_id"] == parent)
        .collect();
    assert!(
        children
            .iter()
            .all(|entry| entry["lineage"] == "signed" && !entry["spawned_event"].is_null()),
        "every child of the parent is listed with its event: {chains:#?}"
    );
}

/// A dispatched child is born by two chain commits, its row and link and
/// then its lineage event. A stop between them leaves a member the
/// restart reports as `link_only` and does not give an event: the one
/// entry is listed with no spawned event, and its parent chain is not.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_between_a_dispatched_childs_link_and_its_lineage_event_is_reported_not_upgraded() {
    let (parent, chains) = chains_after_a_stop_at_the_cut("detach_parent").await;
    let link_only: Vec<&Value> = chains
        .iter()
        .filter(|entry| entry["lineage"] == "link_only")
        .collect();
    assert_eq!(link_only.len(), 1, "one reported child: {chains:#?}");
    assert!(link_only[0]["spawned_event"].is_null(), "{chains:#?}");
    assert_eq!(link_only[0]["parent_thread_id"], parent, "{chains:#?}");
    assert_eq!(link_only[0]["relation"], "dispatch", "{chains:#?}");
}
