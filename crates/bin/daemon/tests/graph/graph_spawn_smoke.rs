//! F1 pin test — graph runtime spawn smoke.
//!
//! Verifies that the daemon can launch the graph runtime via the
//! spawn contract and the runtime exits 0 with a valid `RuntimeResult`.
//! This catches regressions in the `--project-path` arg mismatch
//! (F1 from 04b-phase4-graph-remaining.md).
//!
//! The graph is a trivial return-only node — no action dispatches,
//! so callback cap enforcement is irrelevant.

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{FastFixture, register_workflow_bundles};
use lillux::crypto::Ed25519SigningKey;

/// Plant ZEN_API_KEY in the sealed vault so the preflight passes.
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

/// Plant a trivial return-only graph in the project's `.ryeos/graphs/`
/// directory. No action nodes, so no callback cap enforcement needed.
fn plant_smoke_graph(project_dir: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let graphs_dir = project_dir.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs_dir)?;
    let body = r#"category: test
version: "1.0.0"
config:
  start: done
  nodes:
    done:
      node_type: return
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(graphs_dir.join("smoke.yaml"), signed)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn graph_spawn_smoke_returns_valid_result() {
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        plant_vault_with_zen_key(state_path)?;
        Ok(())
    };

    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeosd=debug,ryeos_graph_runtime=debug".into()),
        );
    })
    .await
    .expect("start daemon with the workflow bundles");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_smoke_graph(project.path(), &fixture.publisher).expect("plant smoke graph");

    let post_fut = h.post_execute(
        "graph:smoke",
        project.path().to_str().unwrap(),
        serde_json::json!({}),
    );
    let (status, body) =
        match tokio::time::timeout(std::time::Duration::from_secs(30), post_fut).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => panic!("post /execute failed: {e}"),
            Err(_) => {
                let stderr = h.drain_stderr_nonblocking().await;
                panic!(
                    "POST /execute timed out after 30s — graph runtime hung.\n\
                 --- daemon stderr ---\n{stderr}\n\
                 state_path={}",
                    h.state_path.display()
                );
            }
        };

    if status != reqwest::StatusCode::OK {
        let stderr = h.drain_stderr_nonblocking().await;
        panic!(
            "expected 200 OK from graph spawn smoke; got {status}\nbody={body:#}\n--- daemon stderr ---\n{stderr}"
        );
    }

    // The response must carry a `result` envelope with `success: true`.
    let result = match body.get("result") {
        Some(r) => r,
        None => {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!(
                "response missing `result` envelope\nbody={body:#}\n--- daemon stderr ---\n{stderr}"
            );
        }
    };
    assert_eq!(
        result.get("success").and_then(|v| v.as_bool()),
        Some(true),
        "graph smoke must succeed; body={body:#}"
    );
    assert_eq!(
        result.get("status").and_then(|v| v.as_str()),
        Some("completed"),
        "graph smoke must complete; body={body:#}"
    );
}
