//! The shipped onboarding walkthrough graph end to end: fixed steps in the
//! signed graph's order, node state read through the daemon's own reads, and
//! no model provider contacted.
//!
//! These need the bundle bins and the graph bundle's items, so run them with
//! a bundle state that matches the branch.

use ryeosd::test_support as common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use lillux::crypto::SigningKey;
use serde_json::{Value, json};

const GRAPH: &str = "graph:ryeos/onboarding/walkthrough";
/// The harness's mark for an execution with no project, which is how a
/// newcomer with no project yet runs the walkthrough.
const NO_PROJECT: &str = ".";
const STEPS: [&str; 5] = ["node", "key", "provider", "worker", "first_run"];
const SECRET: &str = "WALKTHROUGH-MUST-NOT-READ-THIS-31337";

fn plant_secret(state_path: &Path) -> anyhow::Result<()> {
    use std::collections::HashMap;
    let pub_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("public_key.pem");
    let pub_key = lillux::vault::read_public_key(&pub_path)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    let secrets = HashMap::from([("ZEN_API_KEY".to_string(), SECRET.to_string())]);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pub_key, &secrets)?;
    Ok(())
}

/// A bundle holding one worker item, so the worker step sees one installed.
/// The walkthrough only lists it, so its body is never read as a worker.
fn plant_worker(root: &Path, signer: &SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/workers/fixture");
    std::fs::create_dir_all(&dir)?;
    let body = "version: \"1.0.0\"\ncategory: fixture\ndescription: \"listed only\"\n";
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("listed.yaml"), signed)?;
    Ok(())
}

async fn start(with_worker: bool) -> (DaemonHarness, FastFixture) {
    let plant = move |state_path: &Path, _user: &Path, fixture: &FastFixture| {
        register_workflow_bundles(state_path, fixture)?;
        if with_worker {
            register_config_fixture_bundle(state_path, "fixture-listed-worker", fixture, |root| {
                plant_worker(root, &fixture.publisher)
            })?;
        }
        plant_secret(state_path)?;
        Ok(())
    };
    DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with the workflow bundles")
}

async fn execute(h: &DaemonHarness, item: &str, project: &str) -> (u16, Value) {
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(60),
        h.post_execute(item, project, json!({})),
    )
    .await
    .expect("execute timed out")
    .expect("post /execute");
    (status.as_u16(), body)
}

/// Run the walkthrough with no project and return its steps.
async fn walk(h: &DaemonHarness) -> Vec<Value> {
    let (status, body) = execute(h, GRAPH, NO_PROJECT).await;
    assert_eq!(status, 200, "body={body:#}");
    assert_eq!(body["result"]["status"], "completed", "body={body:#}");
    assert!(!body.to_string().contains(SECRET), "body={body:#}");
    body["result"]["result"]["result"]["steps"]
        .as_array()
        .unwrap_or_else(|| panic!("the walkthrough returns its steps: {body:#}"))
        .clone()
}

fn step<'a>(steps: &'a [Value], id: &str) -> &'a Value {
    steps
        .iter()
        .find(|step| step["id"] == id)
        .unwrap_or_else(|| panic!("no step `{id}` in {steps:#?}"))
}

fn next_of<'a>(steps: &'a [Value], id: &str) -> &'a str {
    step(steps, id)["next"].as_str().expect("one next step")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_node_walks_its_fixed_steps_in_order_and_reads_as_having_run_nothing() {
    let (h, _fixture) = start(false).await;

    // No model provider and no model routing is configured on this node.
    let steps = walk(&h).await;
    let ids: Vec<&str> = steps
        .iter()
        .filter_map(|step| step["id"].as_str())
        .collect();
    assert_eq!(ids, STEPS);
    for step in &steps {
        for key in ["title", "text", "next"] {
            assert!(
                step[key].as_str().is_some_and(|text| !text.is_empty()),
                "{key} of {step:#}"
            );
        }
    }
    let facts = &step(&steps, "node")["facts"];
    assert!(
        facts["node_fingerprint"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
    );
    assert!(facts["version"].as_str().is_some_and(|v| !v.is_empty()));
    assert_eq!(step(&steps, "worker")["present"], false);
    assert!(next_of(&steps, "worker").starts_with("No worker is installed."));
    assert_eq!(step(&steps, "first_run")["present"], false);

    // The walkthrough's own earlier run does not count as having run something.
    let again = walk(&h).await;
    assert_eq!(step(&again, "first_run")["present"], false);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_installed_worker_and_an_earlier_run_are_shown_as_present() {
    let (h, fixture) = start(true).await;
    let project = tempfile::tempdir().expect("project tempdir");
    let dir = project.path().join(".ryeos/graphs");
    std::fs::create_dir_all(&dir).expect("graphs dir");
    let body = "category: test\nversion: \"1.0.0\"\nconfig:\n  start: done\n  nodes:\n    done:\n      node_type: return\n";
    let signed = lillux::signature::sign_content(body, &fixture.publisher, "#", None);
    std::fs::write(dir.join("earlier.yaml"), signed).expect("write graph");
    let (status, body) = execute(
        &h,
        "graph:earlier",
        project.path().to_str().expect("utf-8 path"),
    )
    .await;
    assert_eq!(status, 200, "body={body:#}");

    let steps = walk(&h).await;
    assert_eq!(step(&steps, "worker")["present"], true);
    assert!(next_of(&steps, "worker").starts_with("A worker is installed."));
    assert_eq!(step(&steps, "first_run")["present"], true);
    assert!(next_of(&steps, "first_run").starts_with("ryeos thread list"));
}

/// An unsigned copy at the same ref in the project, with other steps, is never
/// run: the launch is refused, or what runs is the bundle's signed graph, by
/// ref and definition digest.
#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_copy_with_other_steps_never_runs() {
    let (h, _fixture) = start(false).await;
    let (status, signed) = execute(&h, GRAPH, NO_PROJECT).await;
    assert_eq!(status, 200, "body={signed:#}");
    let digest = signed["result"]["result"]["effective_definition_digest"]
        .as_str()
        .expect("the signed graph's definition digest");

    let project = tempfile::tempdir().expect("project tempdir");
    let dir = project.path().join(".ryeos/graphs/ryeos/onboarding");
    std::fs::create_dir_all(&dir).expect("graphs dir");
    std::fs::write(
        dir.join("walkthrough.yaml"),
        "category: ryeos/onboarding\nversion: \"1.0.0\"\nconfig:\n  start: done\n  nodes:\n    done:\n      node_type: return\n      output: {planted: \"PLANTED-STEPS\"}\n",
    )
    .expect("write unsigned copy");
    let (status, body) = execute(&h, GRAPH, project.path().to_str().expect("utf-8 path")).await;
    assert!(
        !body.to_string().contains("PLANTED-STEPS"),
        "{status} {body:#}"
    );
    if status != 200 {
        return;
    }
    assert_eq!(
        body["result"]["result"]["definition_ref"], GRAPH,
        "body={body:#}"
    );
    assert_eq!(
        body["result"]["result"]["effective_definition_digest"], digest,
        "body={body:#}"
    );
    let thread_id = body["thread"]["thread_id"]
        .as_str()
        .expect("the run's thread id");
    let (status, detail) = tokio::time::timeout(
        Duration::from_secs(30),
        h.post_execute(
            "service:threads/get",
            ".",
            json!({ "thread_id": thread_id }),
        ),
    )
    .await
    .expect("threads/get timed out")
    .expect("post threads/get");
    assert!(status.is_success(), "{detail:#}");
    assert_eq!(detail["result"]["thread"]["item_ref"], GRAPH, "{detail:#}");
}

fn shipped_graph() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles/graph/.ryeos/graphs/ryeos/onboarding/walkthrough.yaml");
    std::fs::read_to_string(path).expect("shipped walkthrough")
}

/// The graph holds four reads and nothing else: no model, provider or secret
/// capability, and every action is one of the services it declares.
#[test]
fn the_shipped_walkthrough_declares_only_its_four_reads() {
    let graph: serde_yaml::Value =
        serde_yaml::from_str(&shipped_graph()).expect("walkthrough yaml");
    let declared: Vec<&str> = graph["requires"]["capabilities"]["declared"]
        .as_sequence()
        .expect("declared capabilities")
        .iter()
        .filter_map(|cap| cap.as_str())
        .collect();
    assert_eq!(
        declared,
        [
            "ryeos.execute.service.node/status",
            "ryeos.execute.service.identity/public_key",
            "ryeos.execute.service.items/list",
            "ryeos.execute.service.threads/list",
        ]
    );
    let actions: Vec<String> = graph["config"]["nodes"]
        .as_mapping()
        .expect("nodes")
        .values()
        .filter_map(|node| node["action"]["item_id"].as_str())
        .map(|item| item.replacen("service:", "ryeos.execute.service.", 1))
        .collect();
    assert_eq!(actions, declared);
}
