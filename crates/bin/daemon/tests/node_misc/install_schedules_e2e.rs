//! A bundle install registers the schedules its request carries under the
//! installer, in the same act as the bundle's admission, and each fire is
//! judged under the installer's grant as it stands at fire time.
//!
//! One stopped node, one publisher pinned for a synthetic bundle. The
//! operator's grant is rewritten between steps: without the schedule's
//! capability the install is refused, typed, and neither the bundle nor the
//! schedule is laid down; with it the install registers the schedule, its
//! signed source written by the `bundle_install` act that lists it; a retry of
//! the same install leaves the schedule as it is. The grant is then narrowed
//! before the node starts, and the first fire is refused by the grant as it
//! then stands. Each install is the built `ryeosd run-service` on the stopped
//! node.

use ryeosd::test_support as common;

use std::path::Path;
use std::process::Output;
use std::time::Duration;

use common::DaemonHarness;
use ryeos_node_runtime::bundle_admission::{
    BUNDLE_INSTALL_KIND, SCHEDULES_FIELD, schedule_source_relative_path,
};
use ryeos_node_runtime::grant_body::GrantCapability;
use serde_json::{Value, json};

const BUNDLE: &str = "schedule-demo";
const SCHEDULE: &str = "schedule-demo-hello";
const FIRES_WITH: &str = "ryeos.execute.directive.test/*";

fn printed(output: &Output) -> String {
    format!(
        "exit={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn registration() -> Value {
    json!({
        "schedule_id": SCHEDULE,
        "item_ref": "directive:test/hello",
        "ref_bindings": {"model": "directive:test/hello"},
        "schedule_type": "interval",
        "expression": "2",
        "params": {},
        "timezone": "UTC",
        "misfire_policy": "skip",
        "overlap_policy": "allow",
        "lateness_grace_secs": 60,
        "enabled": true,
        "capabilities": [FIRES_WITH],
        "execution_policy": {
            "schema_version": 2,
            "ownership": "daemon_owned",
            "recovery": "restart_recoverable",
            "response": "accepted",
            "target": {"kind": "here"},
            "environment": {"kind": "none"},
            "project": {"kind": "projectless"}
        },
    })
}

/// A source tree of the bundle, its manifest signed by `publisher`.
fn source(publisher: &lillux::crypto::Ed25519SigningKey) -> tempfile::TempDir {
    let source = tempfile::tempdir().expect("source tree");
    let ai = source.path().join(".ryeos");
    std::fs::create_dir_all(&ai).unwrap();
    let manifest = format!(
        "name: {BUNDLE}\nversion: 1.0.0\ndescription: synthetic\nprovides_kinds: []\n\
         requires_kinds: []\nuses_kinds: []\n"
    );
    std::fs::write(
        ai.join("manifest.yaml"),
        lillux::signature::sign_content(&manifest, publisher, "#", None),
    )
    .unwrap();
    source
}

fn install(node: &DaemonHarness, source: &Path, replace: bool) -> Output {
    install_with(node, source, replace, registration())
}

fn install_with(node: &DaemonHarness, source: &Path, replace: bool, schedule: Value) -> Output {
    let params = json!({
        "name": BUNDLE,
        "source_path": source,
        "replace": replace,
        "schedules": [schedule],
    });
    std::process::Command::new(common::ryeosd_binary())
        .arg("--app-root")
        .arg(&node.state_path)
        .arg("--uds-path")
        .arg(&node.uds_path)
        .arg("run-service")
        .arg("service:bundle/install")
        .arg("--params")
        .arg(params.to_string())
        .env(
            "RUST_MIN_STACK",
            std::env::var_os("RUST_MIN_STACK").unwrap_or_else(|| "4194304".into()),
        )
        .env("HOSTNAME", "testhost")
        .env("RYEOS_APP_ROOT", &node.state_path)
        .env("HOME", node.user_space.path())
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ryeosd run-service")
}

/// The schedule lists of the node's `bundle_install` acts for the bundle, in
/// log order.
fn logged_schedules(
    node: &DaemonHarness,
    node_key: &lillux::crypto::Ed25519SigningKey,
) -> Vec<Value> {
    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        &node.state_path,
        &node_key.public_key(),
    )
    .expect("read the authority log");
    log.entries()
        .iter()
        .filter(|entry| entry.envelope.kind == BUNDLE_INSTALL_KIND)
        .filter_map(|entry| entry.body.as_ref())
        .filter(|body| body.act["bundle"] == BUNDLE)
        .map(|body| {
            body.act
                .get(SCHEDULES_FIELD)
                .cloned()
                .unwrap_or(Value::Null)
        })
        .collect()
}

/// Wait until the schedule's fire journal records one of `outcomes`.
async fn journal_records_one_of(node: &DaemonHarness, outcomes: &[&str]) -> String {
    let journal = node
        .state_path
        .join(".ryeos/state/schedules")
        .join(SCHEDULE)
        .join("fires.jsonl");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        let text = std::fs::read_to_string(&journal).unwrap_or_default();
        if let Some(outcome) = outcomes
            .iter()
            .find(|outcome| text.contains(&format!("\"outcome\":\"{outcome}\"")))
        {
            return (*outcome).to_owned();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "schedule {SCHEDULE} never recorded a fire with outcome {outcomes:?}; journal:\n{text}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_install_registers_its_schedules_under_the_installer_in_its_own_act() {
    common::require_bundles_prepared(&["core"]).expect("bundles prepared");
    let (mut node, _fixture) = DaemonHarness::start_fast()
        .await
        .expect("start the node once");
    node.stop_gracefully().await.expect("stop it");
    let operator = node.user_key.clone().expect("the operator key");
    let node_key = node.node_key.clone().expect("the node key");
    let publisher = lillux::crypto::Ed25519SigningKey::from_seed(&[0x64; 32]);
    common::pin_signer(
        &node.state_path,
        &publisher.public_key(),
        ryeos_engine::trust::SignerRole::Publisher,
        ryeos_engine::trust::SignerScope::everywhere(),
    );
    let grant = |fires: bool| {
        let mut capabilities = vec![
            GrantCapability::any("ryeos.execute.service.bundle/install"),
            common::fast_fixture::stopped_node_install_seal_capability(),
        ];
        if fires {
            capabilities.push(GrantCapability::any(FIRES_WITH));
        }
        common::fast_fixture::write_authorized_key_with_capabilities(
            &node.state_path,
            &operator,
            &node_key,
            &capabilities,
        )
        .expect("rewrite the operator's grant");
        common::fast_fixture::log_grant_as_it_stands(&node.state_path, &operator, &node_key)
            .expect("log the operator's grant");
    };
    let installed = node.state_path.join(".ryeos/bundles").join(BUNDLE);
    let schedule_source = node
        .state_path
        .join(schedule_source_relative_path(SCHEDULE));
    let tree = source(&publisher);

    // A schedule over the installer's grant refuses the whole install.
    grant(false);
    let refused = install(&node, tree.path(), false);
    let said = printed(&refused);
    assert!(!refused.status.success(), "{said}");
    assert!(said.contains("scheduler_capability_not_covered"), "{said}");
    assert!(
        !installed.exists(),
        "a refused install lays nothing down: {said}"
    );
    assert!(
        !schedule_source.exists(),
        "a refused install registers nothing"
    );
    assert!(logged_schedules(&node, &node_key).is_empty());

    // With the capability the install registers the schedule in its own act,
    // but never one that runs in a project path.
    grant(true);
    let mut in_project = registration();
    in_project["project_root"] = json!(tree.path());
    let refused = install_with(&node, tree.path(), false, in_project);
    let said = printed(&refused);
    assert!(!refused.status.success(), "{said}");
    assert!(
        said.contains("install_schedule_project_path_refused"),
        "{said}"
    );
    assert!(!installed.exists() && !schedule_source.exists(), "{said}");
    let admitted = install(&node, tree.path(), false);
    let said = printed(&admitted);
    assert!(admitted.status.success(), "{said}");
    assert!(installed.is_dir(), "{said}");
    let written = std::fs::read(&schedule_source).expect("the schedule's signed source");
    assert_eq!(
        logged_schedules(&node, &node_key),
        vec![json!([SCHEDULE])],
        "the install's act lists the schedule it wrote"
    );
    let owner = String::from_utf8_lossy(&written).to_string();
    assert!(owner.contains("owner:"), "{owner}");

    // A retry of the same install leaves the registered schedule as it is.
    let again = install(&node, tree.path(), true);
    let said = printed(&again);
    assert!(again.status.success(), "{said}");
    assert_eq!(
        std::fs::read(&schedule_source).unwrap(),
        written,
        "a retry does not rewrite a schedule it registered already"
    );

    // The grant is narrowed before the first fire: the fire is judged by the
    // grant as it then stands and refused.
    grant(false);
    node.restart().await.expect("start the node");
    let refusals = [
        "authority_revoked",
        "authority_changed",
        "authority_narrowed",
    ];
    journal_records_one_of(&node, &refusals).await;
    let fires = std::fs::read_to_string(
        node.state_path
            .join(".ryeos/state/schedules")
            .join(SCHEDULE)
            .join("fires.jsonl"),
    )
    .expect("the fire journal");
    // Boundaries passed while the node was stopped are skipped as misfires;
    // the first fire the node makes is judged by the narrowed grant.
    let records: Vec<Value> = fires
        .lines()
        .map(|line| serde_json::from_str(line).expect("a fire record"))
        .collect();
    let first = records
        .iter()
        .find(|record| record["trigger_reason"] == "normal" && !record["outcome"].is_null())
        .expect("a fire the node made");
    assert!(
        refusals.iter().any(|refusal| first["outcome"] == *refusal),
        "the first fire is judged by the narrowed grant and refused: {fires}"
    );
    assert!(
        records
            .iter()
            .all(|record| record["dispatched_at"].is_null()),
        "no fire ran under the narrowed grant: {fires}"
    );
}
