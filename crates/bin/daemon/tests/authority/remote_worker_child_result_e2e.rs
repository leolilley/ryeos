//! The remote worker workflow's worker child is launched with its result
//! retained. A worker refuses to start under a discarded result, so the
//! workflow's graph pins its children at spawn; this reads the sealed project
//! authority of the graph and of its worker child on the target after a real
//! start, with the stub worker and no model turn.

use ryeosd::test_support as common;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use super::remote_delegation_e2e::{HostedExtra, start_pair_with_hosted_extra};
use super::remote_worker_run_refusals_e2e::{NODE_STATUS, start_workflow_with};
use super::remote_worker_stub::{self, hosted_status, plant_project};

/// The start capability, the vault capability, and exactly what the workflow's
/// graph declares, plus the reads and the snapshot transfer a start makes.
const GRANT: &[&str] = &[
    NODE_STATUS,
    "ryeos.execute.service.project/status",
    "ryeos.execute.service.objects/put",
    "ryeos.execute.service.objects/has",
    "ryeos.execute.service.objects/get",
    "ryeos.execute.service.system/push-head",
    "ryeos.execute.service.launch/status",
    "ryeos.execute.service.threads/get",
    "ryeos.execute.graph.ryeos/development/remote-worker",
    "ryeos.use.vault.operator",
    "ryeos.execute.config.claude-code-stub-environment-fixture/environments/trusted-lane",
    "ryeos.execute.worker_execution.claude-code/bounded-turn",
    "ryeos.runtime.dedicated_session.start",
    "ryeos.runtime.dedicated_session.command",
    "ryeos.runtime.dedicated_session.terminate",
];

const RETAIN_RESULT: &str = "retain_result";

fn realization_kind(thread: &Value) -> (Option<&str>, Option<&str>) {
    let authority = thread.pointer("/result/thread/project_authority");
    (
        authority
            .and_then(|a| a.pointer("/realization/kind"))
            .and_then(Value::as_str),
        authority
            .and_then(|a| a.pointer("/realization/terminal_publication/kind"))
            .and_then(Value::as_str),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn the_workflows_worker_child_is_sealed_to_keep_its_result() -> Result<()> {
    let project = tempfile::tempdir()?;
    std::fs::create_dir_all(project.path().join(".ryeos"))?;
    std::fs::write(
        project.path().join(".ryeos/manifest.yaml"),
        "name: remote-worker-run\n",
    )?;
    let target = tempfile::tempdir()?;
    std::fs::write(
        target.path().join(".ryeos-fixture"),
        "remote project directory\n",
    )?;
    let plant_stub = |state_path: &std::path::Path, fixture: &common::fast_fixture::FastFixture| {
        remote_worker_stub::plant(state_path, fixture)
    };
    let pair = start_pair_with_hosted_extra(
        project.path(),
        GRANT,
        target.path(),
        &HostedExtra { plant: &plant_stub },
    )
    .await?;
    let status = hosted_status(&pair).await?;
    let isolation = status
        .pointer("/result/isolation")
        .with_context(|| format!("no isolation in hosted status: {status}"))?;
    plant_project(
        project.path(),
        &isolation["filesystem_mode"],
        &isolation["network_mode"],
    )?;
    let u1 = common::fast_fixture::user_signing_key();
    pair.delegate(&u1, GRANT).await?;

    let (code, body) = start_workflow_with(
        &pair,
        project.path(),
        true,
        remote_worker_stub::CREDENTIAL_PROFILE_ID,
        json!({
            "session_start_payload": {"stub": {}},
            "turn_start_payload": {
                "prompt": "Summarise the project in one short line.",
                "stub": {"outcome": "completed", "text": "answer text"}
            }
        }),
    )
    .await?;
    ensure!(code.is_success(), "start refused: {code} {body:#}");

    // The target's threads, read as the target's own operator.
    std::fs::create_dir_all(target.path().join(".ryeos"))?;
    let target_path = target.path().to_str().context("target path is Unicode")?;
    let mut graph_thread = None;
    let mut worker_thread = None;
    for _ in 0..90 {
        let (_, list) = pair
            .hosted
            .post_execute("service:threads/list", target_path, json!({"limit": 50}))
            .await?;
        for row in list
            .pointer("/result/rows")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (Some(item), Some(id)) = (
                row.get("item_ref").and_then(Value::as_str),
                row.get("thread_id").and_then(Value::as_str),
            ) else {
                continue;
            };
            if item == "graph:ryeos/development/remote-worker" && graph_thread.is_none() {
                graph_thread = Some(id.to_owned());
            }
            if item == remote_worker_stub::TURN_ITEM && worker_thread.is_none() {
                worker_thread = Some(id.to_owned());
            }
        }
        if graph_thread.is_some() && worker_thread.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    let graph_thread = graph_thread.context("the target never ran the workflow's graph")?;
    let worker_thread = worker_thread.context("the target never launched the worker child")?;

    let read = |id: String| {
        let pair = &pair;
        async move {
            let (code, body) = pair
                .hosted
                .post_execute("service:threads/get", target_path, json!({"thread_id": id}))
                .await?;
            ensure!(code.is_success(), "threads/get {id}: {code} {body:#}");
            Ok::<Value, anyhow::Error>(body)
        }
    };
    let graph = read(graph_thread).await?;
    let worker = read(worker_thread).await?;

    // The graph pins its children at spawn, result kept.
    assert_eq!(
        graph.pointer("/result/thread/project_authority/child_policy"),
        Some(&json!({"kind": "pin_at_spawn", "realization": "cow_retain_result"})),
        "the workflow's graph does not pin its children with their result kept: {graph:#}"
    );
    // The worker child's own sealed authority keeps its result.
    assert_eq!(
        realization_kind(&worker),
        (Some("cow"), Some(RETAIN_RESULT)),
        "the worker child does not keep its result: {worker:#}"
    );
    Ok(())
}
