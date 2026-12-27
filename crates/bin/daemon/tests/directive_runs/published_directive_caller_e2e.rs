//! A published directive run by another principal (a signed-in member): whose
//! thread it is, whose spend it draws on, and whose authority it holds.
//!
//! `ryeos/standard/examples/goal-work` and `ryeos/ops/base` ship in an
//! installed, signed bundle. Another principal, a key that is not the
//! operator, runs them on the mock priced route (the run's cost is accounting
//! only: who pays is IH-61's and D-38's):
//!
//! - the thread is the launcher's, whoever authored the directive;
//! - the spend is the run's own execution account, limited by the node's
//!   ceiling ($1) even though the maker declares no spend limit at all, and
//!   never the maker's money;
//! - a launcher whose grant does not cover the capabilities the maker
//!   declared is refused before any thread or reservation exists: the run
//!   never holds more than its launcher could directly.

use crate::fanout_budget::{plant_hard_budget_mock_provider, read_fanout_ledger};

use ryeosd::test_support as common;

use std::path::Path;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
    write_authorized_key_with_own_scopes,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

/// The published directive that runs: it declares no capability and no spend
/// limit, so the node's ceiling is the only bound on its spend.
const PUBLISHED: &str = "directive:ryeos/standard/examples/goal-work";
const PUBLISHED_CAP: &str = "ryeos.execute.directive.ryeos/standard/examples/goal-work";
/// The published directive whose declared capabilities one launcher lacks.
const DECLARING: &str = "directive:ryeos/ops/base";
const DECLARING_CAP: &str = "ryeos.execute.directive.ryeos/ops/base";
/// One capability `ryeos/ops/base` declares, named by the refusal.
const DECLARED_CAP: &str = "ryeos.execute.tool.ryeos/core/fetch";
/// What each launcher also holds: to read its own thread list.
const LIST_CAP: &str = "ryeos.execute.service.threads/list";
/// The node's ceiling on a run's hard spend: above one reservation on the mock
/// route ($0.72768), and the bound a maker's silence does not lift.
const NODE_CEILING_NANOS: i64 = 1_000_000_000;

fn fingerprint_hex(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
        .trim_start_matches("fp:")
        .to_owned()
}

/// The node's own config: the route the mock provider answers, and the ceiling
/// no directive's declared limit may pass.
fn plant_node_config(state_path: &Path, node: &Ed25519SigningKey) -> anyhow::Result<()> {
    let runtime = state_path.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&runtime)?;
    let routing = "tiers:\n  general:\n    provider: mock\n    model: mock-model\n    context_window: 200000\n";
    std::fs::write(
        runtime.join("model_routing.yaml"),
        lillux::signature::sign_content(routing, node, "#", None),
    )?;
    let limits = state_path.join(".ryeos/config/directive-runtime");
    std::fs::create_dir_all(&limits)?;
    let caps = "category: \"directive-runtime\"\ncaps:\n  spend_usd: \"1\"\n";
    std::fs::write(
        limits.join("limits.yaml"),
        lillux::signature::sign_content(caps, node, "#", None),
    )?;
    Ok(())
}

/// A request signed by `key` instead of the harness's own client key.
async fn post_json_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    route: &str,
    body: &Value,
) -> (reqwest::StatusCode, Value) {
    let bytes = serde_json::to_vec(body).expect("encode request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{}", h.bind, route))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", route, &bytes)
    {
        request = request.header(name, value);
    }
    let response = request.send().await.expect("send request");
    let status = response.status();
    (status, response.json().await.unwrap_or_else(|_| json!({})))
}

/// The threads `key` may read: its own. A principal does not list another's.
async fn threads_listed_to(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
) -> Vec<common::ListedThread> {
    let (status, body) = post_json_as(
        h,
        key,
        "/execute",
        &launch_body("service:threads/list", json!({ "limit": 200 })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    serde_json::from_value(
        body.pointer("/result/rows")
            .cloned()
            .unwrap_or_else(|| panic!("threads/list returned no rows: {body:#}")),
    )
    .expect("decode listed threads")
}

fn launch_body(item_ref: &str, parameters: Value) -> Value {
    json!({
        "item_ref": item_ref,
        "ref_bindings": {},
        "project_path": null,
        "parameters": parameters,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn another_principal_runs_a_published_directive_as_their_own_thread_on_a_clamped_account() {
    let covered = Ed25519SigningKey::from_seed(&[0x37u8; 32]);
    let uncovered = Ed25519SigningKey::from_seed(&[0x38u8; 32]);
    let mock = MockProvider::start(vec![MockResponse::ToolCall {
        id: "w".to_string(),
        name: "directive_return".to_string(),
        arguments: json!({ "deliverable": "hello" }).to_string(),
    }])
    .await;
    let mock_url = mock.base_url.clone();

    let (covered_plant, uncovered_plant) = (covered.clone(), uncovered.clone());
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_config_fixture_bundle(
                state_path,
                "fixture-published-directive-model-config",
                fixture,
                |bundle_root| {
                    plant_hard_budget_mock_provider(bundle_root, &mock_url, &fixture.publisher)
                },
            )?;
            plant_node_config(state_path, &fixture.node)?;
            write_authorized_key_with_own_scopes(
                state_path,
                &covered_plant,
                &fixture.node,
                &[PUBLISHED_CAP, LIST_CAP],
            )?;
            write_authorized_key_with_own_scopes(
                state_path,
                &uncovered_plant,
                &fixture.node,
                &[DECLARING_CAP, LIST_CAP],
            )
        };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with two launchers");

    // A launcher whose grant covers what the maker declared runs it.
    let (status, body) = post_json_as(
        &h,
        &covered,
        "/execute",
        &launch_body(PUBLISHED, json!({ "goal": "say hello", "round": 1 })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
    assert_eq!(
        body.pointer("/result/success").and_then(Value::as_bool),
        Some(true),
        "the published directive runs for the launcher: {body:#}"
    );

    // The thread is the launcher's.
    let threads = threads_listed_to(&h, &covered).await;
    let run: Vec<_> = threads
        .iter()
        .filter(|thread| thread.item_ref == PUBLISHED)
        .collect();
    assert_eq!(run.len(), 1, "{threads:#?}");
    assert_eq!(
        run[0]
            .requested_by
            .as_deref()
            .map(|by| by.trim_start_matches("fp:")),
        Some(fingerprint_hex(&covered).as_str()),
        "the run belongs to its launcher, not to the directive's maker or the operator: {:#?}",
        run[0]
    );

    // The spend is the run's own account; the maker declared no limit and the
    // node's ceiling still binds; every reservation fits under it.
    let (attempts, accounts) = read_fanout_ledger(&h);
    assert!(!attempts.is_empty(), "the run reserved against a provider");
    let budgets: std::collections::BTreeSet<&str> = attempts
        .iter()
        .map(|attempt| attempt.execution_budget_id.as_str())
        .collect();
    assert_eq!(budgets.len(), 1, "one execution account: {attempts:#?}");
    let execution: Vec<_> = accounts
        .iter()
        .filter(|(kind, _, _, _, _)| kind == "execution")
        .collect();
    assert_eq!(execution.len(), 1, "{accounts:#?}");
    assert_eq!(
        execution[0].2,
        Some(NODE_CEILING_NANOS),
        "the maker's silence is clamped to the node's ceiling: {accounts:#?}"
    );
    assert!(
        execution[0].3 + execution[0].4 <= NODE_CEILING_NANOS,
        "settled plus held stays within the ceiling: {accounts:#?}"
    );
    let attempts_before = attempts.len();

    // A launcher who does not hold what the maker declared is refused before
    // any thread or reservation exists.
    let (status, body) = post_json_as(
        &h,
        &uncovered,
        "/execute",
        &launch_body(DECLARING, json!({ "input": "hello" })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "body={body:#}");
    assert_eq!(
        body.get("code").and_then(Value::as_str),
        Some("caller_capability_not_covered"),
        "body={body:#}"
    );
    assert!(
        body.get("error")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .contains(DECLARED_CAP),
        "the refusal names the capability the launcher lacks: {body:#}"
    );
    let threads = threads_listed_to(&h, &uncovered).await;
    assert!(
        threads
            .iter()
            .all(|thread| thread.item_ref != PUBLISHED && thread.item_ref != DECLARING),
        "the refused launcher has no run: {threads:#?}"
    );
    let threads = threads_listed_to(&h, &covered).await;
    assert_eq!(
        threads
            .iter()
            .filter(|thread| thread.item_ref == PUBLISHED)
            .count(),
        1,
        "the refused launch added no thread: {threads:#?}"
    );
    let (attempts, _) = read_fanout_ledger(&h);
    assert_eq!(attempts.len(), attempts_before, "and no reservation");

    drop(mock);
}

/// A second identity reruns the same directive by holding its execute
/// capability and nothing else; an identity without it is refused typed,
/// naming the capability, before any thread or reservation exists. No
/// publication item is involved in any of the three calls.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_identity_reruns_a_directive_by_its_execute_capability_alone() {
    let first = Ed25519SigningKey::from_seed(&[0x39u8; 32]);
    let second = Ed25519SigningKey::from_seed(&[0x3au8; 32]);
    let without = Ed25519SigningKey::from_seed(&[0x3bu8; 32]);
    let answer = || MockResponse::ToolCall {
        id: "w".to_string(),
        name: "directive_return".to_string(),
        arguments: json!({ "deliverable": "hello" }).to_string(),
    };
    let mock = MockProvider::start(vec![answer(), answer()]).await;
    let mock_url = mock.base_url.clone();

    let (first_plant, second_plant, without_plant) =
        (first.clone(), second.clone(), without.clone());
    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_config_fixture_bundle(
                state_path,
                "fixture-published-directive-model-config",
                fixture,
                |bundle_root| {
                    plant_hard_budget_mock_provider(bundle_root, &mock_url, &fixture.publisher)
                },
            )?;
            plant_node_config(state_path, &fixture.node)?;
            for (key, scopes) in [
                (&first_plant, vec![PUBLISHED_CAP, LIST_CAP]),
                (&second_plant, vec![PUBLISHED_CAP, LIST_CAP]),
                (&without_plant, vec![LIST_CAP]),
            ] {
                write_authorized_key_with_own_scopes(state_path, key, &fixture.node, &scopes)?;
            }
            Ok(())
        };
    let (h, _fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with three launchers");

    for launcher in [&first, &second] {
        let (status, body) = post_json_as(
            &h,
            launcher,
            "/execute",
            &launch_body(PUBLISHED, json!({ "goal": "say hello", "round": 1 })),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK, "body={body:#}");
        assert_eq!(
            body.pointer("/result/success").and_then(Value::as_bool),
            Some(true),
            "the directive runs for a holder of its execute capability: {body:#}"
        );
    }

    // Each run is its launcher's own thread: the second identity's rerun does
    // not join or reuse the first's.
    let mut run_threads = Vec::new();
    for launcher in [&first, &second] {
        let threads = threads_listed_to(&h, launcher).await;
        let runs: Vec<_> = threads
            .iter()
            .filter(|thread| thread.item_ref == PUBLISHED)
            .collect();
        assert_eq!(runs.len(), 1, "{threads:#?}");
        run_threads.push(runs[0].thread_id.clone());
        assert_eq!(
            runs[0]
                .requested_by
                .as_deref()
                .map(|by| by.trim_start_matches("fp:")),
            Some(fingerprint_hex(launcher).as_str()),
            "the run belongs to its launcher: {:#?}",
            runs[0]
        );
    }
    let (attempts_before, _) = read_fanout_ledger(&h);
    // Each run holds its own reservation: the ledger attributes one attempt to
    // each run's thread, on two different execution accounts, and the two
    // threads are different.
    assert_ne!(run_threads[0], run_threads[1], "{run_threads:?}");
    for thread_id in &run_threads {
        let own: Vec<_> = attempts_before
            .iter()
            .filter(|attempt| &attempt.thread_id == thread_id)
            .collect();
        assert!(
            !own.is_empty(),
            "the run {thread_id} reserved against the provider: {attempts_before:#?}"
        );
    }
    let accounts: std::collections::BTreeSet<&str> = attempts_before
        .iter()
        .map(|attempt| attempt.execution_budget_id.as_str())
        .collect();
    assert_eq!(
        accounts.len(),
        2,
        "each run draws on its own execution account: {attempts_before:#?}"
    );

    // Without the execute capability the launch is refused, typed, naming it.
    let (status, body) = post_json_as(
        &h,
        &without,
        "/execute",
        &launch_body(PUBLISHED, json!({ "goal": "say hello", "round": 1 })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "body={body:#}");
    assert_eq!(
        body.get("error_code").and_then(Value::as_str),
        Some("missing_required_capability"),
        "body={body:#}"
    );
    assert_eq!(
        body.get("required_capability").and_then(Value::as_str),
        Some(PUBLISHED_CAP),
        "body={body:#}"
    );
    let threads = threads_listed_to(&h, &without).await;
    assert!(
        threads.iter().all(|thread| thread.item_ref != PUBLISHED),
        "the refused launcher has no run: {threads:#?}"
    );
    let (attempts_after, _) = read_fanout_ledger(&h);
    assert_eq!(
        attempts_after.len(),
        attempts_before.len(),
        "the refused launch reserved nothing"
    );

    drop(mock);
}
