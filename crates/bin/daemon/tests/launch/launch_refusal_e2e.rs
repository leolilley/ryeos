//! A child refused at launch records its typed code, end to end.
//!
//! The mock route is priced at zero, so its sealed financial authority is
//! `advisory_only`, and a directive that declares a hard `spend_usd` limit is
//! refused at launch with `hard_spend_bound_ineligible`. The child thread must
//! end failed with that code (origin platform) on its terminal event, and a
//! graph that follows it must read the code in `state._outcome`. A detached
//! child goes through the same launch, so it must end the same way. Each
//! refused child is also recorded once on the project's admission chain, as
//! `admission_refused` with its code and its own thread id.
//!
//! Mechanism only. These need the bundle bins, so run them with a bundle state
//! that matches the branch.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::MockProvider;
use lillux::crypto::SigningKey;
use serde_json::Value;

const REFUSAL: &str = "hard_spend_bound_ineligible";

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

fn plant_mock_provider(root: &Path, base_url: &str, signer: &SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"family: chat_completions
capabilities: {{seed: true, temperature: true}}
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

fn plant_routing(root: &Path, signer: &SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = "tiers:\n  general:\n    provider: mock\n    model: mock-model\n    context_window: 200000\n";
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

fn plant_directive(project: &Path, signer: &SigningKey) {
    let dir = project.join(".ryeos/directives");
    std::fs::create_dir_all(&dir).expect("directives dir");
    let body = "---\nname: refused\ncategory: \"\"\ndescription: \"declares a hard spend limit\"\nmodel:\n  tier: general\nlimits:\n  spend_usd: \"1\"\n---\nSay hello.\n";
    let signed = lillux::signature::sign_content(body, signer, "<!--", Some("-->"));
    std::fs::write(dir.join("refused.md"), signed).expect("write directive");
}

fn plant_graph(project: &Path, signer: &SigningKey, name: &str, body: &str) {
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

async fn start() -> Run {
    start_with(|_| {}).await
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

async fn execute(run: &Run, graph: &str) -> String {
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(60),
        run.h.post_execute(
            graph,
            run.project.path().to_str().unwrap(),
            serde_json::json!({}),
        ),
    )
    .await
    .expect("execute timed out")
    .expect("post /execute");
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    body["thread"]["thread_id"]
        .as_str()
        .expect("thread id")
        .to_string()
}

/// The terminal event of the refused child: its thread id and payload.
async fn refused_child_terminal(run: &mut Run, not_thread: &str) -> (String, String, Value) {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let events = run.h.principal_events().await;
        let found = events.iter().find(|(tid, ty, _)| {
            tid != not_thread
                && (ty == "thread_failed" || ty == "thread_killed")
                && events.iter().any(|(t2, ty2, p2)| {
                    t2 == tid && ty2 == "thread_created" && p2["item_ref"] == "directive:refused"
                })
        });
        if let Some((tid, ty, payload)) = found {
            return (tid.clone(), ty.clone(), payload.clone());
        }
        if Instant::now() >= deadline {
            let stderr = run.h.drain_stderr_nonblocking().await;
            panic!(
                "the refused child never settled.\nevents={events:#?}\n--- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn assert_typed_refusal(event_type: &str, payload: &Value) {
    assert_eq!(
        event_type, "thread_failed",
        "a refused launch ends failed, not killed; payload={payload:#}"
    );
    let error = payload["error"].to_string();
    assert!(
        error.contains(REFUSAL),
        "the code is on the terminal: {payload:#}"
    );
    assert!(
        error.contains("platform"),
        "the failure says the platform chose the code: {payload:#}"
    );
    assert!(
        !error.contains("durable_stop_intent"),
        "no kill intent stands in for the code: {payload:#}"
    );
}

/// Stop the node and read the project's admission chain as the child's own
/// principal: the `admission_refused` payloads that name `child`.
async fn child_refusals_on_the_admission_chain(run: &mut Run, child: &str) -> Vec<Value> {
    run.h.kill_daemon().await.expect("stop the node");
    let store = common::open_stopped_node_store(&run.h.state_path).expect("open stopped store");
    let principal = store
        .get_thread(child)
        .expect("read the child row")
        .expect("the child row exists")
        .requested_by
        .expect("the child names its principal");
    let project = run.project.path().canonicalize().expect("project path");
    let read = ryeos_app::admission_events::read_admission_events_for_principal(
        &store, &project, &principal, 50,
    )
    .expect("read the project's admission chain");
    read.records
        .iter()
        .filter(|record| {
            record.event.event_type == ryeos_app::admission_events::ADMISSION_REFUSED_EVENT_TYPE
                && record.event.payload["thread_id"] == child
        })
        .map(|record| record.event.payload.clone())
        .collect()
}

fn assert_one_chain_refusal(child: &str, refusals: &[Value]) {
    assert_eq!(
        refusals.len(),
        1,
        "one admission_refused for child {child}: {refusals:#?}"
    );
    let refusal = &refusals[0];
    assert_eq!(refusal["reason_code"], REFUSAL, "{refusal:#}");
    assert_eq!(refusal["canonical_ref"], "directive:refused", "{refusal:#}");
    assert!(
        refusal["stage"]
            .as_str()
            .is_some_and(|stage| !stage.is_empty()),
        "{refusal:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_refused_at_launch_ends_failed_with_its_code_and_the_parent_reads_it() {
    let mut run = start().await;
    let parent = execute(&run, "graph:follow_parent").await;
    let (child, event_type, payload) = refused_child_terminal(&mut run, &parent).await;
    assert_typed_refusal(&event_type, &payload);

    let deadline = Instant::now() + Duration::from_secs(120);
    let successor = loop {
        let events = run.h.principal_events().await;
        if let Some((tid, _, _)) = events
            .iter()
            .find(|(tid, ty, _)| ty == "graph_completed" && *tid != parent)
        {
            break tid.clone();
        }
        assert!(Instant::now() < deadline, "the parent never completed");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(
        run.h
            .wait_for_thread_terminal_event(&successor, Duration::from_secs(60))
            .await
    );
    let (status, body) = run
        .h
        .post_execute(
            "service:threads/get",
            run.project.path().to_str().unwrap(),
            serde_json::json!({ "thread_id": successor }),
        )
        .await
        .expect("threads/get");
    assert!(status.is_success(), "{body:#}");
    let text = body.to_string();
    assert!(text.contains(REFUSAL), "the follower read the code: {text}");
    assert!(text.contains("platform"), "and its origin: {text}");
    assert!(!text.contains("the success branch"), "{text}");

    let refusals = child_refusals_on_the_admission_chain(&mut run, &child).await;
    assert_one_chain_refusal(&child, &refusals);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_detached_child_refused_at_launch_ends_failed_with_its_code() {
    let mut run = start().await;
    let parent = execute(&run, "graph:detach_parent").await;
    let (child, event_type, payload) = refused_child_terminal(&mut run, &parent).await;
    assert_typed_refusal(&event_type, &payload);

    let refusals = child_refusals_on_the_admission_chain(&mut run, &child).await;
    assert_one_chain_refusal(&child, &refusals);
}

/// The refused child's thread ids among `directive:refused` launches, from
/// the principal's events.
async fn refused_child_launches(run: &Run) -> Vec<String> {
    run.h
        .principal_events()
        .await
        .into_iter()
        .filter(|(_, ty, payload)| {
            ty == "thread_created" && payload["item_ref"] == "directive:refused"
        })
        .map(|(tid, _, _)| tid)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_after_a_refused_child_adds_no_second_record() {
    let mut run = start().await;
    let parent = execute(&run, "graph:detach_parent").await;
    let (child, event_type, payload) = refused_child_terminal(&mut run, &parent).await;
    assert_typed_refusal(&event_type, &payload);

    // Kill the node and start it again: startup recovery and the window pass
    // run over the refused child's row a second time.
    run.h.restart().await.expect("kill and restart the node");
    assert!(
        run.h
            .wait_for_thread_terminal_event(&child, Duration::from_secs(60))
            .await,
        "the refused child is still terminal after the restart"
    );
    assert_eq!(
        refused_child_launches(&run).await,
        vec![child.clone()],
        "the restart launched no second refused child"
    );

    let refusals = child_refusals_on_the_admission_chain(&mut run, &child).await;
    assert_one_chain_refusal(&child, &refusals);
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

/// No listed child chain has a link and no signed `child_thread_spawned` event,
/// and `child` is listed with its event.
fn assert_children_have_their_event(chains: &[Value], child: &str) {
    assert!(
        chains.iter().all(|entry| entry["lineage"] != "link_only"),
        "a child has a link and no lineage event: {chains:#?}"
    );
    let entry = chains
        .iter()
        .find(|entry| entry["chain_root_id"] == child)
        .unwrap_or_else(|| panic!("{child} is not listed: {chains:#?}"));
    assert_eq!(entry["lineage"], "signed", "{entry:#}");
    assert!(!entry["spawned_event"].is_null(), "{entry:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dispatched_child_has_its_lineage_event_before_and_after_a_restart() {
    let mut run = start().await;
    let parent = execute(&run, "graph:detach_parent").await;
    let (child, _, _) = refused_child_terminal(&mut run, &parent).await;
    assert_children_have_their_event(&run_chains(&run, &parent).await, &child);

    // Kill the node and start it again: startup recovery and the window pass
    // run over the child's row a second time and add no link-only child.
    run.h.restart().await.expect("kill and restart the node");
    assert!(
        run.h
            .wait_for_thread_terminal_event(&child, Duration::from_secs(60))
            .await
    );
    assert_children_have_their_event(&run_chains(&run, &parent).await, &child);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_child_has_its_lineage_event_before_and_after_a_restart() {
    let mut run = start().await;
    let parent = execute(&run, "graph:follow_parent").await;
    let (child, _, _) = refused_child_terminal(&mut run, &parent).await;
    assert_children_have_their_event(&run_chains(&run, &parent).await, &child);

    run.h.restart().await.expect("kill and restart the node");
    assert!(
        run.h
            .wait_for_thread_terminal_event(&child, Duration::from_secs(60))
            .await
    );
    assert_children_have_their_event(&run_chains(&run, &parent).await, &child);
}

/// Stop the node and read every `admission_refused` payload on the project's
/// admission chain, as the principal that requested `child`.
async fn refusals_on_the_admission_chain(run: &mut Run, child: &str) -> Vec<Value> {
    run.h.kill_daemon().await.expect("stop the node");
    let store = common::open_stopped_node_store(&run.h.state_path).expect("open stopped store");
    let principal = store
        .get_thread(child)
        .expect("read the child row")
        .expect("the child row exists")
        .requested_by
        .expect("the child names its principal");
    let project = run.project.path().canonicalize().expect("project path");
    let read = ryeos_app::admission_events::read_admission_events_for_principal(
        &store, &project, &principal, 50,
    )
    .expect("read the project's admission chain");
    read.records
        .iter()
        .filter(|record| {
            record.event.event_type == ryeos_app::admission_events::ADMISSION_REFUSED_EVENT_TYPE
        })
        .map(|record| record.event.payload.clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ordinary_refused_launch_records_its_own_refusal_without_a_thread() {
    let mut run = start().await;
    let parent = execute(&run, "graph:detach_parent").await;
    let (child, event_type, payload) = refused_child_terminal(&mut run, &parent).await;
    assert_typed_refusal(&event_type, &payload);

    // The same principal launches the refused directive itself: an ordinary
    // launch, refused before any child exists.
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(60),
        run.h.post_execute(
            "directive:refused",
            run.project.path().to_str().unwrap(),
            serde_json::json!({}),
        ),
    )
    .await
    .expect("execute timed out")
    .expect("post /execute");
    assert!(
        !status.is_success(),
        "the direct launch is refused: {status} {body:#}"
    );
    assert!(body.to_string().contains(REFUSAL), "{body:#}");

    let refusals = refusals_on_the_admission_chain(&mut run, &child).await;
    let (with_thread, ordinary): (Vec<&Value>, Vec<&Value>) = refusals
        .iter()
        .partition(|refusal| refusal.get("thread_id").is_some());
    assert_eq!(
        with_thread.len(),
        1,
        "one record names the refused child: {refusals:#?}"
    );
    assert_eq!(with_thread[0]["thread_id"], child.as_str(), "{refusals:#?}");
    assert_eq!(
        ordinary.len(),
        1,
        "the ordinary launch records its own refusal, with no thread: {refusals:#?}"
    );
    let ordinary = ordinary[0];
    assert_eq!(ordinary["reason_code"], REFUSAL, "{ordinary:#}");
    assert_eq!(
        ordinary["canonical_ref"], "directive:refused",
        "{ordinary:#}"
    );
    assert!(
        ordinary["stage"]
            .as_str()
            .is_some_and(|stage| !stage.is_empty()),
        "{ordinary:#}"
    );
}

#[cfg(all(unix, feature = "crash-qualification-test-support"))]
mod admitted_unrecorded {
    use super::*;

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
    async fn a_stop_between_a_follow_childs_admission_and_its_lineage_event_lists_no_link_only_child()
     {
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
    async fn a_stop_between_a_dispatched_childs_link_and_its_lineage_event_is_reported_not_upgraded()
     {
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
}
