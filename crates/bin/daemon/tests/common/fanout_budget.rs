//! Shared fixtures for daemon e2e tests that drive a fan-out: a graph whose
//! one node follows a directive child per item through a bounded launch
//! window, every child on a mock provider route — either a paid route that
//! carries a signed spend authority, or an explicitly free one.
//!
//! Include with `#[path = "common/fanout_budget.rs"] mod fanout_budget;`.
//! `launch_fanout_at_limit` boots a fast-fixture node on the paid route and
//! launches the fan-out under a $1 shared limit; `launch_free_fanout` boots
//! one on the free route with a metered mock and planted child failures; the
//! planting helpers build other shapes of the same cohort;
//! `wait_for_fanout_children`, `read_fanout_ledger` and
//! `fanout_receipt_after_one_resume` read back how it settled. Individual
//! tests use a subset of these helpers.

#![allow(dead_code)]

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::Ed25519SigningKey;

/// How long a fan-out may take to launch, progress or resume before the test
/// gives up. A cohort of 32 spawns its members one by one in a single request,
/// which takes most of a minute on a loaded runner.
const FANOUT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(240);

/// Plant `model_routing` mapping `tier: general` to provider `mock`.
pub fn plant_model_routing(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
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

/// Write the signed `model-providers/mock` entry for `mock_base_url`, with
/// `pricing_block` (YAML at top level) as its pricing.
fn plant_mock_provider_entry(
    root: &Path,
    mock_base_url: &str,
    pricing_block: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let body = format!(
        r#"category: "ryeos-runtime/model-providers"
family: chat_completions
capabilities: {{seed: true, temperature: true}}
reviewed: unreviewed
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
{pricing_block}"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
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
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_mock_provider_entry(
        root,
        mock_base_url,
        r#"pricing:
  input_per_million: "2"
  output_per_million: "10"
spend_authority:
  billing_principal: e2e-mock
  credential_authority_generation: gen-1
  pricing_contract_subject: e2e-mock-2026-07
  tariff:
    schema_version: 2
    unit: usd
    pricing_generation: e2e-2026-07
    input_per_million: "2"
    output_per_million: "10"
    covered_dimensions: [input_tokens, output_tokens]
"#,
        signer,
    )
}

/// Mock provider on an explicitly free route: no tariff and no spend
/// authority, so a cohort on it needs no spend limit.
pub fn plant_free_mock_provider(
    root: &Path,
    mock_base_url: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_mock_provider_entry(
        root,
        mock_base_url,
        r#"pricing:
  explicitly_free: true
  input_per_million: "0"
  output_per_million: "0"
"#,
        signer,
    )
}

/// A directive with no limits of its own and no inputs: whatever allowance it
/// has comes from the run that launched it.
pub fn plant_fanout_child_directive(
    root: &Path,
    name: &str,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_child_directive(root, name, false, signer)
}

/// The fan-out child directive. With `item_input` it takes one required
/// string input `item` and puts it in its prompt, so every provider request a
/// child sends names the item it was launched for; pair that with a graph
/// planted with [`ITEM_PARAMS`].
fn plant_child_directive(
    root: &Path,
    name: &str,
    item_input: bool,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/directives");
    std::fs::create_dir_all(&dir)?;
    let (inputs, prompt) = if item_input {
        (
            "inputs:\n  - name: item\n    type: string\n    required: true\n",
            "Do the work for ${inputs.item}.",
        )
    } else {
        ("", "Do the work.")
    };
    let body = format!(
        r#"---
name: {name}
category: ""
description: "fan-out budget e2e child"
{inputs}model:
  tier: general
---
{prompt}
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "<!--", Some("-->"));
    std::fs::write(dir.join(format!("{name}.md")), signed)?;
    Ok(())
}

/// Action params that hand each child its own item as input `item`.
pub const ITEM_PARAMS: &str = r#"{item: "${item}"}"#;

/// A graph whose one node follows a directive child per item, at most
/// `max_concurrency` launched at a time (the cohort's launch-window width),
/// under an optional authored hard spend limit. The graph runtime does not pay
/// providers itself; its paid descendants charge the graph run's budget.
/// Children are launched with no params.
pub fn plant_fanout_graph(
    root: &Path,
    graph: &str,
    child: &str,
    spend_usd: Option<&str>,
    max_concurrency: u32,
    extra_caps: &[&str],
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    plant_fanout_graph_with_params(
        root,
        graph,
        child,
        spend_usd,
        max_concurrency,
        extra_caps,
        "{}",
        signer,
    )
}

/// [`plant_fanout_graph`] with `params` (a YAML flow mapping, rendered per
/// item, e.g. [`ITEM_PARAMS`]) as every child's launch params.
#[allow(clippy::too_many_arguments)]
pub fn plant_fanout_graph_with_params(
    root: &Path,
    graph: &str,
    child: &str,
    spend_usd: Option<&str>,
    max_concurrency: u32,
    extra_caps: &[&str],
    params: &str,
    signer: &Ed25519SigningKey,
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
        params: {params}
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
    let deadline = std::time::Instant::now() + FANOUT_DEADLINE;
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

/// Poll until the metered `mock` has captured exactly `requests` provider
/// requests and exactly `settled` of the fan-out's `children` children are
/// terminal, and return the children as listed then. Overshooting either count
/// fails at once: that is a child launched, or a request sent, beyond what the
/// test released.
pub async fn wait_for_fanout_progress(
    h: &mut DaemonHarness,
    mock: &MockProvider,
    children: usize,
    requests: usize,
    settled: usize,
    what: &str,
) -> Vec<common::ListedThread> {
    let deadline = std::time::Instant::now() + FANOUT_DEADLINE;
    loop {
        let listed = fanout_children(h).await;
        let captured = mock.captured_bodies().await.len();
        let terminal = listed
            .iter()
            .filter(|t| is_terminal_status(&t.status))
            .count();
        if captured > requests || terminal > settled {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!(
                "{what}: {captured} provider requests (expected {requests}) and {terminal} \
                 settled children (expected {settled}): {listed:#?}\n--- daemon stderr ---\n{stderr}"
            );
        }
        if listed.len() == children && captured == requests && terminal == settled {
            return listed;
        }
        if std::time::Instant::now() >= deadline {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!(
                "{what}: {captured} provider requests (expected {requests}) and {terminal} \
                 settled children (expected {settled}): {listed:#?}\n--- daemon stderr ---\n{stderr}"
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Wait until the fan-out graph has resumed exactly once from its follow
/// (one `continued` segment and one settled successor) and return its one
/// fan-out receipt.
pub async fn fanout_receipt_after_one_resume(h: &mut DaemonHarness) -> serde_json::Value {
    let deadline = std::time::Instant::now() + FANOUT_DEADLINE;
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
    let items: Vec<String> = (0..children).map(|index| format!("item-{index}")).collect();
    let (h, project) = launch_fanout(
        &mock,
        FanoutRoute {
            bundle: "fixture-fanout-halt-model-config",
            plant_provider: plant_hard_budget_mock_provider,
            spend_usd: Some("1"),
            item_input: false,
        },
        width,
        items,
        tweak,
    )
    .await;
    (h, mock, project)
}

/// Marker every planted-to-fail item label starts with. The metered mock
/// answers any request whose body carries it with a non-retryable provider
/// refusal (HTTP 400), so which child fails depends only on the item it was
/// launched for, never on the order concurrent children reach the provider.
pub const PLANTED_FAILURE_MARKER: &str = "planted-failure-";

/// The item label for fan-out index `index`: `planted-failure-NN` when the
/// index is planted to fail, `item-NN` otherwise. Two digits keep every label
/// from being a prefix of another.
pub fn fanout_item_label(index: usize, planted_failures: &[usize]) -> String {
    if planted_failures.contains(&index) {
        format!("{PLANTED_FAILURE_MARKER}{index:02}")
    } else {
        format!("item-{index:02}")
    }
}

/// The fan-out index a label from [`fanout_item_label`] was made for.
pub fn fanout_label_index(label: &str) -> usize {
    label
        .rsplit('-')
        .next()
        .and_then(|digits| digits.parse().ok())
        .unwrap_or_else(|| panic!("not a fan-out item label: {label}"))
}

/// Labels from `labels` that the provider request `body` names.
pub fn labels_in_request<'a>(body: &serde_json::Value, labels: &'a [String]) -> Vec<&'a str> {
    let messages = body["messages"].to_string();
    labels
        .iter()
        .filter(|label| messages.contains(label.as_str()))
        .map(String::as_str)
        .collect()
}

/// How many of `bodies` name each label, every label present (zero when no
/// request named it). A request that names no label, or more than one, fails
/// the test.
pub fn requests_per_label(
    bodies: &[serde_json::Value],
    labels: &[String],
) -> std::collections::BTreeMap<String, usize> {
    let mut counts: std::collections::BTreeMap<String, usize> =
        labels.iter().map(|label| (label.clone(), 0)).collect();
    for body in bodies {
        let named = labels_in_request(body, labels);
        assert_eq!(
            named.len(),
            1,
            "every provider request names exactly one fan-out item: {named:?}; {body:#}"
        );
        *counts.get_mut(named[0]).expect("label counted") += 1;
    }
    counts
}

/// Children launched and not yet settled: neither still `created` (queued
/// behind the window) nor terminal.
pub fn live_fanout_children(listed: &[common::ListedThread]) -> usize {
    listed
        .iter()
        .filter(|t| t.status != "created" && !is_terminal_status(&t.status))
        .count()
}

/// Start a daemon on the free mock route and launch a fan-out of `children`
/// item-taking children through a launch window of `width`, with no spend
/// limit. The mock is metered: every response is held until the test grants
/// it a permit. Items whose index is in `planted_failures` are labelled with
/// [`PLANTED_FAILURE_MARKER`] and refused by the provider; every other
/// request is answered with text, from `children - planted_failures.len()`
/// answers plus `spare_answers` more. Returns the harness, the mock, the
/// project directory and the item labels in index order.
pub async fn launch_free_fanout(
    children: usize,
    width: u32,
    planted_failures: &[usize],
    spare_answers: usize,
    tweak: impl FnOnce(&mut tokio::process::Command),
) -> (DaemonHarness, MockProvider, tempfile::TempDir, Vec<String>) {
    let answers = children - planted_failures.len() + spare_answers;
    let mock = MockProvider::start_metered(
        (0..answers)
            .map(|index| MockResponse::Text(format!("child answer {index}")))
            .collect(),
        vec![(
            PLANTED_FAILURE_MARKER.to_string(),
            MockResponse::HttpError {
                status: 400,
                body: "planted fan-out child failure".to_string(),
            },
        )],
    )
    .await;
    let labels: Vec<String> = (0..children)
        .map(|index| fanout_item_label(index, planted_failures))
        .collect();
    let (h, project) = launch_fanout(
        &mock,
        FanoutRoute {
            bundle: "fixture-fanout-free-model-config",
            plant_provider: plant_free_mock_provider,
            spend_usd: None,
            item_input: true,
        },
        width,
        labels.clone(),
        tweak,
    )
    .await;
    (h, mock, project, labels)
}

/// The provider route and child shape a fan-out launch plants.
struct FanoutRoute {
    /// Name of the config fixture bundle that carries the provider entry.
    bundle: &'static str,
    plant_provider: fn(&Path, &str, &Ed25519SigningKey) -> anyhow::Result<()>,
    /// The graph's authored hard spend limit, if any.
    spend_usd: Option<&'static str>,
    /// Whether each child takes its item as input `item`.
    item_input: bool,
}

/// Boot a fast-fixture daemon on `route` against `mock`, plant the child
/// directive and the fan-out graph in a fresh project, and launch the graph
/// over `items` through a window of `width`.
async fn launch_fanout(
    mock: &MockProvider,
    route: FanoutRoute,
    width: u32,
    items: Vec<String>,
    tweak: impl FnOnce(&mut tokio::process::Command),
) -> (DaemonHarness, tempfile::TempDir) {
    let mock_url = mock.base_url.clone();
    let plant_provider = route.plant_provider;
    let bundle = route.bundle;
    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_config_fixture_bundle(state_path, bundle, fixture, |bundle_root| {
            plant_provider(bundle_root, &mock_url, &fixture.publisher)
        })
    };
    let (mut h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,ryeosd=debug".into()),
        );
        tweak(cmd);
    })
    .await
    .expect("start daemon with mock provider");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_child_directive(
        project.path(),
        "fanout_child",
        route.item_input,
        &fixture.publisher,
    )
    .expect("plant child directive");
    plant_fanout_graph_with_params(
        project.path(),
        "fanout_root",
        "fanout_child",
        route.spend_usd,
        width,
        &[],
        if route.item_input { ITEM_PARAMS } else { "{}" },
        &fixture.publisher,
    )
    .expect("plant fan-out graph");

    let post_fut = h.post_execute(
        "graph:fanout_root",
        project.path().to_str().unwrap(),
        serde_json::json!({ "items": items }),
    );
    let (status, body) = match tokio::time::timeout(FANOUT_DEADLINE, post_fut).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => panic!("post /execute failed: {e}"),
        Err(_) => {
            let stderr = h.drain_stderr_nonblocking().await;
            panic!("fan-out graph launch timed out\n--- daemon stderr ---\n{stderr}");
        }
    };
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    (h, project)
}
