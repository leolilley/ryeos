//! Shared fixtures for daemon e2e tests that drive a hard-budget fan-out: a
//! graph whose one node follows a directive child per item through a bounded
//! launch window, every child paid on a mock provider route that carries a
//! signed spend authority.
//!
//! Include with `#[path = "common/fanout_budget.rs"] mod fanout_budget;`.
//! `launch_fanout_at_limit` boots a fast-fixture node on that route and
//! launches the fan-out under a $1 shared limit; the planting helpers build
//! other shapes of the same cohort; `wait_for_fanout_children`,
//! `read_fanout_ledger` and `fanout_receipt_after_one_resume` read back how it
//! settled. Individual tests use a subset of these helpers.

#![allow(dead_code)]

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::SigningKey;

/// Plant `model_routing` mapping `tier: general` to provider `mock`.
pub fn plant_model_routing(root: &Path, signer: &SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = r#"tiers:
  general:
    provider: mock
    model: mock-model
    context_window: 200000
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

/// Mock provider carrying a signed spend authority: a
/// `DerivedWorstCaseCharge` tariff at $2/$10 per million plus the
/// output-limit contract the derived certificate requires. Worst case at
/// context 200_000 and the default output ceiling 32_768:
/// `0.4 + 0.32768 = $0.72768` reserved per attempt.
pub fn plant_hard_budget_mock_provider(
    root: &Path,
    mock_base_url: &str,
    signer: &SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"category: "ryeos-runtime/model-providers"
family: chat_completions
transport:
  kind: remote_http
  base_url: "{mock_base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth: {{}}
headers: {{}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
pricing:
  input_per_million: "2"
  output_per_million: "10"
spend_authority:
  billing_principal: e2e-mock
  credential_authority_generation: gen-1
  pricing_contract_subject: e2e-mock-2026-07
  tariff:
    schema_version: 1
    currency: usd
    pricing_generation: e2e-2026-07
    input_per_million: "2"
    output_per_million: "10"
    covered_dimensions: [input_tokens, output_tokens]
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

/// A directive with no limits of its own and no inputs: whatever allowance it
/// has comes from the run that launched it.
pub fn plant_fanout_child_directive(
    root: &Path,
    name: &str,
    signer: &SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/directives");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"---
name: {name}
category: ""
description: "fan-out budget e2e child"
model:
  tier: general
---
Do the work.
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "<!--", Some("-->"));
    std::fs::write(dir.join(format!("{name}.md")), signed)?;
    Ok(())
}

/// A graph whose one node follows a directive child per item, at most
/// `max_concurrency` launched at a time (the cohort's launch-window width),
/// under an optional authored hard spend limit. The graph runtime does not pay
/// providers itself; its paid descendants charge the graph run's budget.
pub fn plant_fanout_graph(
    root: &Path,
    graph: &str,
    child: &str,
    spend_usd: Option<&str>,
    max_concurrency: u32,
    extra_caps: &[&str],
    signer: &SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/graphs");
    std::fs::create_dir_all(&dir)?;
    let extra_caps = extra_caps
        .iter()
        .map(|cap| format!("      - \"{cap}\"\n"))
        .collect::<String>();
    let limits = spend_usd
        .map(|spend_usd| format!("limits:\n  spend_usd: \"{spend_usd}\"\n"))
        .unwrap_or_default();
    let body = format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.directive.{child}
{extra_caps}{limits}config:
  start: fan
  max_steps: 100
  on_error: continue
  config_schema:
    type: object
    required: [items]
    properties:
      items: {{type: array}}
  nodes:
    fan:
      node_type: action
      over: "${{inputs.items}}"
      as: item
      parallel: true
      max_concurrency: {max_concurrency}
      follow: true
      action:
        item_id: "directive:{child}"
        ref_bindings:
          model: "directive:{child}"
        params: {{}}
      collect: results
      collect_threads: result_threads
      next:
        type: unconditional
        to: done
    done:
      node_type: return
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join(format!("{graph}.yaml")), signed)?;
    Ok(())
}

/// The fan-out's child threads, as the daemon lists them.
pub async fn fanout_children(h: &DaemonHarness) -> Vec<common::ListedThread> {
    h.list_threads(200)
        .await
        .expect("list threads")
        .into_iter()
        .filter(|thread| thread.item_ref.contains("fanout_child"))
        .collect()
}

/// One provider attempt in the accounting ledger.
#[derive(Debug, Clone)]
pub struct LedgerAttempt {
    pub thread_id: String,
    pub execution_budget_id: String,
    pub state: String,
    pub reserved_nanos: i64,
    pub charge_nanos: Option<i64>,
}

/// One budget account row: `(account_kind, execution_budget_id, limit, committed, held)`.
pub type LedgerAccount = (String, String, Option<i64>, i64, i64);

pub fn read_fanout_ledger(h: &DaemonHarness) -> (Vec<LedgerAttempt>, Vec<LedgerAccount>) {
    let db = h
        .state_path
        .join(ryeos_engine::AI_DIR)
        .join("state")
        .join(ryeos_app::accounting_db::ACCOUNTING_DB_FILENAME);
    ryeos_app::test_support::read_existing_accounting(&db, |connection| {
        let mut attempts = connection.prepare(
            "SELECT thread_id, execution_budget_id, state, reserved_usd_nanos, \
             budget_charge_usd_nanos FROM provider_attempt_reservation \
             ORDER BY created_at_ms",
        )?;
        let attempts = attempts
            .query_map([], |row| {
                Ok(LedgerAttempt {
                    thread_id: row.get(0)?,
                    execution_budget_id: row.get(1)?,
                    state: row.get(2)?,
                    reserved_nanos: row.get(3)?,
                    charge_nanos: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut accounts = connection.prepare(
            "SELECT account_kind, execution_budget_id, limit_usd_nanos, \
             committed_usd_nanos, held_usd_nanos FROM budget_account",
        )?;
        let accounts = accounts
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok((attempts, accounts))
    })
}

pub fn is_terminal_status(status: &str) -> bool {
    matches!(
        status,
        "completed" | "failed" | "cancelled" | "killed" | "timed_out"
    )
}

/// The fan-out root graph's threads (the suspended root and its follow-resume
/// successors), as the daemon lists them.
pub async fn fanout_graph_threads(h: &DaemonHarness) -> Vec<common::ListedThread> {
    h.list_threads(200)
        .await
        .expect("list threads")
        .into_iter()
        .filter(|thread| thread.item_ref.contains("fanout_root"))
        .collect()
}

/// Poll until the fan-out lists `children` children and `ready` holds for
/// them, or fail with the daemon's stderr.
pub async fn wait_for_fanout_children(
    h: &mut DaemonHarness,
    children: usize,
    what: &str,
    ready: impl Fn(&[common::ListedThread]) -> bool,
) -> Vec<common::ListedThread> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    loop {
        let listed = fanout_children(h).await;
        if listed.len() == children && ready(&listed) {
            return listed;
        }
        if std::time::Instant::now() >= deadline {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!("{what}: {listed:#?}\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Wait until the fan-out graph has resumed exactly once from its follow
/// (one `continued` segment and one settled successor) and return its one
/// fan-out receipt.
pub async fn fanout_receipt_after_one_resume(h: &mut DaemonHarness) -> serde_json::Value {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let graph_threads = loop {
        let graph_threads = fanout_graph_threads(h).await;
        let resumed = graph_threads
            .iter()
            .filter(|t| t.status != "continued")
            .all(|t| is_terminal_status(&t.status));
        if graph_threads.len() >= 2 && resumed {
            break graph_threads;
        }
        if std::time::Instant::now() >= deadline {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!("the graph never resumed: {graph_threads:#?}\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    assert_eq!(
        graph_threads.len(),
        2,
        "the graph resumes exactly once: {graph_threads:#?}"
    );
    assert_eq!(
        graph_threads
            .iter()
            .filter(|t| t.status == "continued")
            .count(),
        1,
        "{graph_threads:#?}"
    );
    let mut fan_receipts = Vec::new();
    for thread in &graph_threads {
        let (status, body) = h
            .post_execute(
                "service:threads/receipts",
                ".",
                serde_json::json!({ "thread_id": thread.thread_id }),
            )
            .await
            .expect("receipts service reachable");
        assert_eq!(status, reqwest::StatusCode::OK, "receipts: {body:#}");
        let receipts = body
            .pointer("/result/receipts")
            .and_then(|r| r.as_array())
            .cloned()
            .unwrap_or_default();
        fan_receipts.extend(
            receipts
                .into_iter()
                .filter(|r| r.get("node").and_then(|n| n.as_str()) == Some("fan"))
                .filter_map(|r| r.get("fanout").cloned()),
        );
    }
    assert_eq!(
        fan_receipts.len(),
        1,
        "one fan-out receipt: {fan_receipts:#?}"
    );
    fan_receipts.remove(0)
}

/// Start a daemon on the hard-budget mock provider, whose answers are held
/// until the test releases them, and launch a fan-out of `children` sharing a
/// $1 limit that holds one worst-case reservation ($0.72768) through a launch
/// window of `width`. `tweak` adjusts the daemon command. Returns the
/// harness, the mock and the project directory.
pub async fn launch_fanout_at_limit(
    children: usize,
    width: u32,
    tweak: impl FnOnce(&mut tokio::process::Command),
) -> (DaemonHarness, MockProvider, tempfile::TempDir) {
    let mock = MockProvider::start_blocked(
        (0..children + 1)
            .map(|index| MockResponse::Text(format!("child answer {index}")))
            .collect(),
    )
    .await;
    let mock_url = mock.base_url.clone();
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_config_fixture_bundle(
            state_path,
            "fixture-fanout-halt-model-config",
            fixture,
            |bundle_root| {
                plant_hard_budget_mock_provider(bundle_root, &mock_url, &fixture.publisher)
            },
        )
    };
    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,ryeosd=debug".into()),
        );
        tweak(cmd);
    })
    .await
    .expect("start daemon with hard-budget mock provider");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_fanout_child_directive(project.path(), "fanout_child", &fixture.publisher)
        .expect("plant child directive");
    plant_fanout_graph(
        project.path(),
        "fanout_root",
        "fanout_child",
        Some("1"),
        width,
        &[],
        &fixture.publisher,
    )
    .expect("plant fan-out graph");

    let items: Vec<String> = (0..children).map(|index| format!("item-{index}")).collect();
    let post_fut = h.post_execute(
        "graph:fanout_root",
        project.path().to_str().unwrap(),
        serde_json::json!({ "items": items }),
    );
    let (status, body) =
        match tokio::time::timeout(std::time::Duration::from_secs(60), post_fut).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => panic!("post /execute failed: {e}"),
            Err(_) => {
                let stderr = h.drain_stderr_nonblocking().await;
                panic!("fan-out graph launch timed out\n--- daemon stderr ---\n{stderr}");
            }
        };
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    (h, mock, project)
}
