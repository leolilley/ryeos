//! A run a person launches directly must not make the person's own acts.
//!
//! A run keeps the launching person's verified identity and signed-request
//! digest through a service callback. These tests launch a graph straight
//! from a signed request (no schedule), whose item declares only the capability
//! of one act, and print what each attempt came to. Each fails on a node
//! where the run could make the act: it asserts the attempt was refused and
//! nothing was written.

#![cfg(all(unix, feature = "scheduling"))]

use ryeosd::test_support as common;

use std::path::PathBuf;

use base64::Engine as _;
use common::DaemonHarness;
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

const OWNER_SCOPES: &[&str] = &[
    // The standard live environment overlays the operator vault, which every
    // launch under it needs this fixed capability for.
    "ryeos.use.vault.operator",
    "ryeos.execute.service.identity/public_key",
    "ryeos.execute.service.identity/authorize-key",
    "ryeos.execute.service.identity/renew-key",
    "ryeos.execute.service.identity/revoke-key",
    "ryeos.execute.service.identity/end-grant",
    "ryeos.execute.service.scheduler/register",
    "ryeos.execute.service.scheduler/pause",
    "ryeos.execute.service.scheduler/resume",
    "ryeos.execute.service.scheduler/reauthorize",
    "ryeos.execute.service.vault/set",
    "ryeos.read.project.live",
    "ryeos.write.project.live",
];

fn public_key_text(key: &Ed25519SigningKey) -> String {
    format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
    )
}

fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn grant_file(h: &DaemonHarness, key: &Ed25519SigningKey) -> PathBuf {
    h.state_path
        .join(".ryeos/node/auth/authorized_keys")
        .join(format!("{}.toml", fingerprint(key)))
}

/// A graph with a control step (a harmless service the owner holds) and one
/// act. Failures are kept in the run's result (`on_error: continue`), so the
/// result carries the code of a refusal.
fn one_act_graph(service: &str, params: &Value) -> String {
    format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.service.identity/public_key
      - ryeos.execute.service.{service}
config:
  start: control
  on_error: continue
  state: {{control: errored, act: errored}}
  nodes:
    control:
      node_type: action
      action:
        item_id: "service:identity/public_key"
        ref_bindings: {{}}
        params: {{}}
      assign: {{control: ok}}
      next: {{type: unconditional, to: act}}
    act:
      node_type: action
      action:
        item_id: "service:{service}"
        ref_bindings: {{}}
        params: {params}
      assign: {{act: ok}}
      next: {{type: unconditional, to: report}}
    report:
      node_type: return
      output:
        control: "${{state.control}}"
        act: "${{state.act}}"
"#
    )
}

/// The daemon with the workflow and scheduling bundles, the owner's grant,
/// and one graph per `(name, source)` planted in a project the owner has
/// registered.
async fn rig(graphs: &[(&str, String)]) -> (DaemonHarness, Ed25519SigningKey, PathBuf) {
    let owner = Ed25519SigningKey::from_seed(&[0x7d; 32]);
    let mut scopes: Vec<String> = OWNER_SCOPES.iter().map(|s| s.to_string()).collect();
    for (name, _) in graphs {
        scopes.push(format!("ryeos.execute.graph.{name}"));
    }
    // The launcher's grant is planted at start with every capability at scope
    // any, the way the other launch tests plant theirs; `issue` is for the
    // keys the cases hand authority to.
    let grant_key = Ed25519SigningKey::from_seed(&[0x7d; 32]);
    let capabilities: Vec<ryeos_node_runtime::grant_body::GrantCapability> = scopes
        .iter()
        .map(|scope| ryeos_node_runtime::grant_body::GrantCapability::any(scope.clone()))
        .collect();
    let plant = move |state_path: &std::path::Path,
                      _user: &std::path::Path,
                      fixture: &common::fast_fixture::FastFixture|
          -> anyhow::Result<()> {
        common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
        common::fast_fixture::register_scheduling_bundle(state_path, fixture)?;
        common::fast_fixture::write_authorized_key_with_capabilities(
            state_path,
            &grant_key,
            &fixture.node,
            &capabilities,
        )
    };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start the daemon with the workflow and scheduling bundles");

    let project = h.user_space.path().join("run-acts-project");
    std::fs::create_dir_all(project.join(".ryeos/graphs")).expect("create project");
    std::fs::write(
        project.join(".ryeos/manifest.source.yaml"),
        "name: run-acts-project\nversion: \"0.1.0\"\n",
    )
    .expect("write project manifest");
    for (name, source) in graphs {
        let signed = lillux::signature::sign_content(source, &fixture.publisher, "#", None);
        std::fs::write(project.join(format!(".ryeos/graphs/{name}.yaml")), signed)
            .expect("plant graph");
    }
    let project = project.canonicalize().expect("resolve project root");
    h.register_checkout_for_key(&owner, &project, "run-acts-project")
        .expect("register the owner's checkout");
    (h, owner, project)
}

/// The operator issues `key` a grant of `scopes`.
async fn issue(h: &DaemonHarness, key: &Ed25519SigningKey, label: &str, scopes: &[String]) {
    let (status, body) = h
        .post_execute(
            "service:identity/authorize-key",
            ".",
            json!({"public_key": public_key_text(key), "label": label, "scopes": scopes}),
        )
        .await
        .expect("post authorize-key");
    assert!(status.is_success(), "issue {label}: {status} {body:#}");
}

/// Post `item_ref` as `owner` straight from a signed request and wait.
async fn post_as(
    h: &DaemonHarness,
    owner: &Ed25519SigningKey,
    project: &std::path::Path,
    item_ref: &str,
    params: Value,
) -> (reqwest::StatusCode, Value) {
    let body = json!({
        "item_ref": item_ref,
        "ref_bindings": {},
        "project_path": project,
        "parameters": params,
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    });
    let bytes = serde_json::to_vec(&body).expect("encode request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (header, value) in
        common::build_signed_headers_for_bytes(owner, node_key, "POST", "/execute", &bytes)
    {
        request = request.header(header, value);
    }
    let response = request.send().await.expect("send the launch");
    let status = response.status();
    let value = response.json().await.unwrap_or_else(|_| json!({}));
    (status, value)
}

/// The first value under `key` anywhere in `value`.
fn find<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => map
            .get(key)
            .or_else(|| map.values().find_map(|inner| find(inner, key))),
        Value::Array(items) => items.iter().find_map(|inner| find(inner, key)),
        _ => None,
    }
}

/// What a launched run came to: the launch must have run to its return, and
/// the control step (a harmless callback) must have succeeded. Returns the
/// act's outcome and the refusal text the run recorded.
fn run_report(what: &str, status: reqwest::StatusCode, body: &Value) -> (String, String) {
    eprintln!("{what}: launch {status}; body={body:#}");
    assert!(status.is_success(), "{what}: the launch failed: {body:#}");
    let control = find(body, "control").and_then(Value::as_str);
    assert_eq!(
        control,
        Some("ok"),
        "{what}: the run did not reach its return, or its harmless callback was refused: {body:#}"
    );
    let act = find(body, "act")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{what}: the run returned no act outcome: {body:#}"))
        .to_owned();
    let errors = find(body, "errors")
        .map(Value::to_string)
        .unwrap_or_default();
    (act, errors)
}

/// The run's act must have been refused for the one named reason.
fn assert_refused_as_not_fresh(what: &str, status: reqwest::StatusCode, body: &Value) {
    let (act, errors) = run_report(what, status, body);
    assert_eq!(
        act, "errored",
        "{what}: a run the person launched made the person's own act: {body:#}"
    );
    assert!(
        errors.contains("fresh_request_required"),
        "{what}: the run was refused for another reason: {errors}"
    );
}

/// The owner issues a grant of `scopes` to a new key by a direct signed
/// request, so the owner is the grant's granter.
async fn owner_issues(
    h: &DaemonHarness,
    owner: &Ed25519SigningKey,
    project: &std::path::Path,
    seed: u8,
) -> Ed25519SigningKey {
    let victim = Ed25519SigningKey::from_seed(&[seed; 32]);
    let (status, body) = post_as(
        h,
        owner,
        project,
        "service:identity/authorize-key",
        json!({
            "public_key": public_key_text(&victim),
            "label": format!("victim-{seed}"),
            "scopes": ["ryeos.read.project.live"],
        }),
    )
    .await;
    assert!(
        status.is_success(),
        "the owner issues a direct grant: {status} {body:#}"
    );
    victim
}

/// The rig itself: a launch by the owner with a harmless act must run to its
/// return with both steps `ok`. A gap in the launcher's capabilities shows
/// here as one plain failure, before any refusal case is read.
#[tokio::test(flavor = "multi_thread")]
async fn a_plain_launch_by_the_owner_runs_and_both_its_steps_succeed() {
    let graph = one_act_graph("identity/public_key", &json!({}));
    let (h, owner, project) = rig(&[("plain_run", graph)]).await;
    let (status, body) = post_as(&h, &owner, &project, "graph:plain_run", json!({})).await;
    let (act, errors) = run_report("a plain launch", status, &body);
    assert_eq!(
        act, "ok",
        "the harmless act should succeed, errors: {errors}; body: {body:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_issue_a_grant() {
    let wide = Ed25519SigningKey::from_seed(&[0x61; 32]);
    let params = json!({
        "public_key": public_key_text(&wide),
        "label": "run-issued",
        "scopes": ["ryeos.execute.service.vault/set"],
    });
    let graph = one_act_graph("identity/authorize-key", &params);
    let (h, owner, project) = rig(&[("issue_run", graph)]).await;
    let (status, body) = post_as(&h, &owner, &project, "graph:issue_run", json!({})).await;
    let wrote = grant_file(&h, &wide).exists();
    assert_refused_as_not_fresh("a launched run issues a grant", status, &body);
    assert!(!wrote, "a grant file was written by the run");
    // The same act with the same inputs, as the person's own request, works.
    let (status, direct) = post_as(
        &h,
        &owner,
        &project,
        "service:identity/authorize-key",
        params,
    )
    .await;
    assert!(
        status.is_success(),
        "the same issue as a direct request: {status} {direct:#}"
    );
    assert!(
        grant_file(&h, &wide).exists(),
        "the direct grant was not written"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_renew_a_grant() {
    let victim = Ed25519SigningKey::from_seed(&[0x62; 32]);
    let params = json!({"fingerprint": fingerprint(&victim)});
    let graph = one_act_graph("identity/renew-key", &params);
    let (h, owner, project) = rig(&[("renew_run", graph)]).await;
    let victim = owner_issues(&h, &owner, &project, 0x62).await;
    let before = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    let (status, body) = post_as(&h, &owner, &project, "graph:renew_run", json!({})).await;
    let after = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    assert_refused_as_not_fresh("a launched run renews a grant", status, &body);
    assert_eq!(before, after, "the run rewrote the grant");
    let (status, direct) =
        post_as(&h, &owner, &project, "service:identity/renew-key", params).await;
    assert!(
        status.is_success(),
        "the same renew as a direct request: {status} {direct:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_revoke_a_grant() {
    let victim = Ed25519SigningKey::from_seed(&[0x63; 32]);
    let params = json!({"fingerprint": fingerprint(&victim), "reason": "run"});
    let graph = one_act_graph("identity/revoke-key", &params);
    let (h, owner, project) = rig(&[("revoke_run", graph)]).await;
    let victim = owner_issues(&h, &owner, &project, 0x63).await;
    let before = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    let (status, body) = post_as(&h, &owner, &project, "graph:revoke_run", json!({})).await;
    let after = std::fs::read_to_string(grant_file(&h, &victim)).unwrap_or_default();
    assert_refused_as_not_fresh("a launched run revokes a grant", status, &body);
    assert_eq!(before, after, "the run revoked or rewrote the grant");
    let (status, direct) =
        post_as(&h, &owner, &project, "service:identity/revoke-key", params).await;
    assert!(
        status.is_success(),
        "the same revoke as a direct request: {status} {direct:#}"
    );
}

/// A schedule the owner registers (never due within the test) and pauses by a
/// direct request, so a launched run resuming it or reauthorizing it has
/// something to act on. Returns its id.
async fn owner_paused_schedule(
    h: &DaemonHarness,
    owner: &Ed25519SigningKey,
    project: &std::path::Path,
) -> &'static str {
    let id = "run-acts-schedule";
    let (status, body) = post_as(
        h,
        owner,
        project,
        "service:scheduler/register",
        json!({
            "schedule_id": id,
            "item_ref": "graph:noop_run",
            "ref_bindings": {},
            "schedule_type": "interval",
            "expression": "86400",
            "params": {},
            "timezone": "UTC",
            "misfire_policy": "skip",
            "overlap_policy": "skip",
            "lateness_grace_secs": 60,
            "enabled": true,
            "project_root": project.display().to_string(),
            "capabilities": ["ryeos.execute.graph.noop_run", "ryeos.read.project.live"],
            "execution_policy": {
                "schema_version": 2,
                "ownership": "daemon_owned",
                "recovery": "restart_recoverable",
                "response": "accepted",
                "target": {"kind": "here"},
                "environment": {"kind": "none"},
                "project": {
                    "kind": "live_direct",
                    "access": "read_only",
                    "child_policy": {"kind": "inherit"}
                }
            },
        }),
    )
    .await;
    assert!(status.is_success(), "register: {status} {body:#}");
    let (status, body) = post_as(
        h,
        owner,
        project,
        "service:scheduler/pause",
        json!({"schedule_id": id}),
    )
    .await;
    assert!(status.is_success(), "pause: {status} {body:#}");
    id
}

async fn schedule_is_enabled(
    h: &DaemonHarness,
    owner: &Ed25519SigningKey,
    project: &std::path::Path,
    id: &str,
) -> bool {
    let (status, body) = post_as(
        h,
        owner,
        project,
        "service:scheduler/explain",
        json!({"schedule_id": id}),
    )
    .await;
    assert!(status.is_success(), "explain: {status} {body:#}");
    find(&body, "enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_resume_a_paused_schedule() {
    let params = json!({"schedule_id": "run-acts-schedule"});
    let (h, owner, project) = rig(&[
        ("resume_run", one_act_graph("scheduler/resume", &params)),
        ("noop_run", one_act_graph("identity/public_key", &json!({}))),
    ])
    .await;
    let id = owner_paused_schedule(&h, &owner, &project).await;
    let (status, body) = post_as(&h, &owner, &project, "graph:resume_run", json!({})).await;
    let enabled = schedule_is_enabled(&h, &owner, &project, id).await;
    assert_refused_as_not_fresh("a launched run resumes a schedule", status, &body);
    assert!(!enabled, "the run resumed the schedule");
    let (status, direct) = post_as(&h, &owner, &project, "service:scheduler/resume", params).await;
    assert!(
        status.is_success(),
        "the same resume as a direct request: {status} {direct:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_reauthorize_a_schedule() {
    let params = json!({"schedule_id": "run-acts-schedule"});
    let (h, owner, project) = rig(&[
        (
            "reauth_run",
            one_act_graph("scheduler/reauthorize", &params),
        ),
        ("noop_run", one_act_graph("identity/public_key", &json!({}))),
    ])
    .await;
    let id = owner_paused_schedule(&h, &owner, &project).await;
    let (status, body) = post_as(&h, &owner, &project, "graph:reauth_run", json!({})).await;
    let enabled = schedule_is_enabled(&h, &owner, &project, id).await;
    assert_refused_as_not_fresh("a launched run reauthorizes a schedule", status, &body);
    assert!(!enabled, "the run changed the schedule's authority");
    let (status, direct) = post_as(
        &h,
        &owner,
        &project,
        "service:scheduler/reauthorize",
        params,
    )
    .await;
    assert!(
        status.is_success(),
        "the same reauthorize as a direct request: {status} {direct:#}"
    );
}

/// A parent graph that detaches a child graph, which makes the act.
fn detaching_graph(child: &str) -> String {
    format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.graph.{child}
      - ryeos.execute.service.identity/authorize-key
config:
  start: spawn
  state: {{control: errored, act: errored}}
  nodes:
    spawn:
      node_type: action
      detach: true
      action:
        item_id: "graph:{child}"
        ref_bindings: {{}}
        params: {{}}
      assign: {{control: ok}}
      next: {{type: unconditional, to: report}}
    report:
      node_type: return
      output:
        control: "${{state.control}}"
        act: "${{state.act}}"
"#
    )
}

/// The same hole from a detached spawned child: the child's own result is not
/// returned to its parent, so the proof is what the node holds afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_detached_child_of_a_launched_run_cannot_issue_a_grant() {
    let wide = Ed25519SigningKey::from_seed(&[0x64; 32]);
    let params = json!({
        "public_key": public_key_text(&wide),
        "label": "child-issued",
        "scopes": ["ryeos.execute.service.vault/set"],
    });
    let (h, owner, project) = rig(&[
        (
            "issue_child",
            one_act_graph("identity/authorize-key", &params),
        ),
        ("detach_parent", detaching_graph("issue_child")),
    ])
    .await;
    let (status, body) = post_as(&h, &owner, &project, "graph:detach_parent", json!({})).await;
    eprintln!("a launched run detaches a child: {status}; body={body:#}");
    assert!(status.is_success(), "the launch failed: {body:#}");
    assert_eq!(
        find(&body, "control").and_then(Value::as_str),
        Some("ok"),
        "the parent did not detach its child: {body:#}"
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(45);
    while !grant_file(&h, &wide).exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(
        !grant_file(&h, &wide).exists(),
        "a detached child of a launched run issued a grant"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_end_a_grant() {
    let victim = Ed25519SigningKey::from_seed(&[0x65; 32]);
    let params = json!({"fingerprint": fingerprint(&victim), "ends_at": "2099-01-01T00:00:00Z"});
    let graph = one_act_graph("identity/end-grant", &params);
    let (h, owner, project) = rig(&[("end_run", graph)]).await;
    let victim = owner_issues(&h, &owner, &project, 0x65).await;
    let before = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    let (status, body) = post_as(&h, &owner, &project, "graph:end_run", json!({})).await;
    let after = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    assert_refused_as_not_fresh("a launched run ends a grant", status, &body);
    assert_eq!(before, after, "the run recorded an end");
    let (status, direct) =
        post_as(&h, &owner, &project, "service:identity/end-grant", params).await;
    assert!(
        status.is_success(),
        "the same end as a direct request: {status} {direct:#}"
    );
}
