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
    "ryeos.execute.service.threads/get",
    "ryeos.execute.service.identity/authorize-key",
    "ryeos.execute.service.identity/renew-key",
    "ryeos.execute.service.identity/revoke-key",
    "ryeos.execute.service.identity/end-grant",
    "ryeos.execute.service.scheduler/register",
    "ryeos.execute.service.scheduler/pause",
    "ryeos.execute.service.scheduler/resume",
    "ryeos.execute.service.scheduler/reauthorize",
    "ryeos.execute.service.vault/set",
    "ryeos.execute.service.remote/delegate",
    "ryeos.execute.service.identity/revoke-delegation",
    "ryeos.execute.service.endorsements/record",
    "ryeos.execute.service.scheduler/explain",
    "ryeos.execute.service.ui/launch/mint",
    "ryeos.execute.service.ui/invocations/dispatch",
    "ryeos.execute.service.commands/dispatch",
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
    one_act_graph_declaring(service, &[], params)
}

/// [`one_act_graph`] whose item also declares the capabilities of the
/// `declared` services (a capability named in full is declared as it is), for
/// an act that dispatches onward or passes on what the run holds.
fn one_act_graph_declaring(service: &str, declared: &[&str], params: &Value) -> String {
    let declared: String = declared
        .iter()
        .map(|entry| match entry.starts_with("ryeos.") {
            true => format!("      - {entry}\n"),
            false => format!("      - ryeos.execute.service.{entry}\n"),
        })
        .collect();
    format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.service.identity/public_key
      - ryeos.execute.service.{service}
{declared}config:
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
    let (h, fixture, owner, project) = rig_without_graphs(graphs.iter().map(|(n, _)| *n)).await;
    for (name, source) in graphs {
        plant_graph(&project, &fixture, name, source);
    }
    (h, owner, project)
}

/// [`rig`] with the owner's grant covering a graph per `names`, planted
/// afterwards by [`plant_graph`] once the graph's inputs are known.
async fn rig_without_graphs<'a>(
    names: impl Iterator<Item = &'a str>,
) -> (
    DaemonHarness,
    common::fast_fixture::FastFixture,
    Ed25519SigningKey,
    PathBuf,
) {
    let owner = Ed25519SigningKey::from_seed(&[0x7d; 32]);
    let mut scopes: Vec<String> = OWNER_SCOPES.iter().map(|s| s.to_string()).collect();
    for name in names {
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
        common::fast_fixture::register_ryeos_ui_bundle(state_path, fixture)?;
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
    let project = project.canonicalize().expect("resolve project root");
    h.register_checkout_for_key(&owner, &project, "run-acts-project")
        .expect("register the owner's checkout");
    (h, fixture, owner, project)
}

fn plant_graph(
    project: &std::path::Path,
    fixture: &common::fast_fixture::FastFixture,
    name: &str,
    source: &str,
) {
    let signed = lillux::signature::sign_content(source, &fixture.publisher, "#", None);
    std::fs::write(project.join(format!(".ryeos/graphs/{name}.yaml")), signed)
        .expect("plant graph");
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

/// The run's act must have been refused for the one named reason. When it
/// failed for another, the act's own thread is read so the failure says why.
async fn assert_refused_as_not_fresh(
    h: &DaemonHarness,
    owner: &Ed25519SigningKey,
    project: &std::path::Path,
    what: &str,
    status: reqwest::StatusCode,
    body: &Value,
) {
    let (act, errors) = run_report(what, status, body);
    assert_eq!(
        act, "errored",
        "{what}: a run the person launched made the person's own act: {body:#}"
    );
    if !errors.contains("fresh_request_required") {
        let mut diagnostic = String::new();
        for id in errors.split("child_thread_id=").skip(1) {
            let id: String = id
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            let (status, thread) = post_as(
                h,
                owner,
                project,
                "service:threads/get",
                json!({"thread_id": id}),
            )
            .await;
            let text = thread.to_string();
            diagnostic.push_str(&format!(
                "\nthread {id} ({status}): {}",
                &text[..text.len().min(4000)]
            ));
        }
        panic!(
            "{what}: the run was refused for another reason: {errors}{diagnostic}\ndaemon log tail:\n{}",
            h.stderr_tail(150)
        );
    }
}

/// A run's act that reaches a service through the dispatch is refused at that
/// service, but the dispatch answers the run's act with a failed outcome and
/// keeps the service's own refusal out of it (a non-operator caller is not
/// told why a service failed). So the refusal is read from the node's log,
/// which names the service and the rule.
fn assert_relayed_act_refused_as_not_fresh(
    h: &DaemonHarness,
    what: &str,
    status: reqwest::StatusCode,
    body: &Value,
    service: &str,
) {
    let (act, _errors) = run_report(what, status, body);
    assert_eq!(
        act, "errored",
        "{what}: a run the person launched made the person's own act: {body:#}"
    );
    let log = h.stderr_tail(2000);
    let refusal = log.lines().find(|line| {
        line.contains("fresh_request_required")
            && line.contains(&format!("refusing to run `{service}`"))
    });
    assert!(
        refusal.is_some(),
        "{what}: the node did not refuse {service} as not the person's own request\ndaemon log tail:\n{log}"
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
    owner_issues_scope(h, owner, project, seed, "ryeos.read.project.live").await
}

/// [`owner_issues`] with the one capability the new grant holds named. A
/// renewal is judged against the renewer's own capabilities too, so a case
/// that renews from a run gives the grant one the run declares.
async fn owner_issues_scope(
    h: &DaemonHarness,
    owner: &Ed25519SigningKey,
    project: &std::path::Path,
    seed: u8,
    scope: &str,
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
            "scopes": [scope],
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

/// Issue inside the run's own capabilities: the passed-on capability is one
/// the run's item declares too, so the handler's own scope check lets it
/// through and only the launcher's holdings are left to judge.
#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_issue_a_grant_inside_its_own_capabilities() {
    let inside = Ed25519SigningKey::from_seed(&[0x61; 32]);
    let params = json!({
        "public_key": public_key_text(&inside),
        "label": "run-issued",
        "scopes": ["ryeos.execute.service.identity/authorize-key"],
    });
    let graph = one_act_graph("identity/authorize-key", &params);
    let (h, owner, project) = rig(&[("issue_run", graph)]).await;
    let (status, body) = post_as(&h, &owner, &project, "graph:issue_run", json!({})).await;
    let wrote = grant_file(&h, &inside).exists();
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run issues a grant",
        status,
        &body,
    )
    .await;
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
        grant_file(&h, &inside).exists(),
        "the direct grant was not written"
    );
}

/// Issue wider than the run's own capabilities: the handler's own scope check
/// refuses it today, so this records that code and that nothing was written.
#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_issuing_wider_than_its_capabilities_is_refused_and_writes_nothing() {
    let wide = Ed25519SigningKey::from_seed(&[0x66; 32]);
    let params = json!({
        "public_key": public_key_text(&wide),
        "label": "run-wider",
        "scopes": ["ryeos.execute.service.vault/set"],
    });
    let graph = one_act_graph("identity/authorize-key", &params);
    let (h, owner, project) = rig(&[("wider_run", graph)]).await;
    let (status, body) = post_as(&h, &owner, &project, "graph:wider_run", json!({})).await;
    let (act, errors) = run_report("a launched run issues wider", status, &body);
    eprintln!("the refusal recorded for the wider issue: {errors}");
    assert_eq!(act, "errored", "the wider grant was issued: {body:#}");
    assert!(!grant_file(&h, &wide).exists(), "a grant file was written");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_renew_a_grant() {
    let victim = Ed25519SigningKey::from_seed(&[0x62; 32]);
    let params = json!({"fingerprint": fingerprint(&victim)});
    let graph = one_act_graph("identity/renew-key", &params);
    let (h, owner, project) = rig(&[("renew_run", graph)]).await;
    let victim = owner_issues_scope(
        &h,
        &owner,
        &project,
        0x62,
        "ryeos.execute.service.identity/public_key",
    )
    .await;
    let before = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    let (status, body) = post_as(&h, &owner, &project, "graph:renew_run", json!({})).await;
    let after = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run renews a grant",
        status,
        &body,
    )
    .await;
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
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run revokes a grant",
        status,
        &body,
    )
    .await;
    assert_eq!(before, after, "the run revoked or rewrote the grant");
    let (status, direct) =
        post_as(&h, &owner, &project, "service:identity/revoke-key", params).await;
    assert!(
        status.is_success(),
        "the same revoke as a direct request: {status} {direct:#}"
    );
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// A remote the node pins as outbound, whose node key is `seed`'s.
fn pin_remote(h: &DaemonHarness, seed: u8) -> (String, String) {
    let remote = Ed25519SigningKey::from_seed(&[seed; 32]);
    let principal = format!("fp:{}", fingerprint(&remote));
    let site = format!("site:{}", fingerprint(&remote));
    ryeos_api::remote::config::write_remote_pin(
        &h.state_path,
        h.node_key.as_ref().expect("fast fixture node key"),
        &ryeos_api::remote::config::RemoteConfig {
            name: "hosted".to_owned(),
            url: Some("http://127.0.0.1:9".to_owned()),
            reachability: ryeos_api::remote::config::Reachability::Outbound,
            principal_id: principal.clone(),
            signing_key: public_key_text(&remote),
            site_id: site.clone(),
            vault_fingerprint: "sha256:run-acts-vault".to_owned(),
            ingest_ignore: None,
            project_bindings: std::collections::HashMap::new(),
        },
        ryeos_api::remote::config::PinSource::DescriptorWithoutContact,
        None,
    )
    .expect("pin the remote");
    (principal, site)
}

/// The delegations this node holds.
fn stored_delegations(h: &DaemonHarness) -> usize {
    let dir = ryeos_engine::roots::RuntimeRoot::new(h.state_path.clone()).delegations_dir();
    walk_files(&dir)
}

fn walk_files(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| {
            let path = entry.path();
            if path.is_dir() { walk_files(&path) } else { 1 }
        })
        .sum()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_issue_a_remote_delegation() {
    let (h, fixture, owner, project) = rig_without_graphs(["delegate_run"].into_iter()).await;
    let (audience_node, audience_site) = pin_remote(&h, 0x44);
    let delegation = ryeos_node_runtime::remote_delegation::SignedDelegation::sign(
        ryeos_node_runtime::remote_delegation::DelegationBody::new(
            &format!("fp:{}", fingerprint(&owner)),
            ryeos_node_runtime::remote_delegation::DelegationParties {
                delegate_site: &fixture.site_id(),
                delegate_node: &format!("fp:{}", fingerprint(h.node_key.as_ref().unwrap())),
                audience_site: &audience_site,
                audience_node: &audience_node,
            },
            &["ryeos.execute.service.vault/set".to_owned()],
            now() + 600,
        ),
        &owner,
    )
    .expect("sign the delegation");
    let params = json!({"remote": "hosted", "delegation": delegation});
    let graph = one_act_graph("remote/delegate", &params);
    plant_graph(&project, &fixture, "delegate_run", &graph);
    let (status, body) = post_as(&h, &owner, &project, "graph:delegate_run", json!({})).await;
    let stored = stored_delegations(&h);
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run issues a delegation",
        status,
        &body,
    )
    .await;
    assert_eq!(stored, 0, "the run stored a delegation");
    // The same act with the same inputs, as the person's own request, works.
    let (status, direct) = post_as(&h, &owner, &project, "service:remote/delegate", params).await;
    assert!(
        status.is_success(),
        "the same delegation as a direct request: {status} {direct:#}"
    );
    assert_eq!(
        stored_delegations(&h),
        1,
        "the direct delegation was not stored"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_revoke_a_delegation() {
    let digest = lillux::sha256_hex(b"a delegation the run revokes");
    let params = json!({"delegator": format!("fp:{}", fingerprint(&Ed25519SigningKey::from_seed(&[0x7d; 32]))), "delegation_digest": digest});
    let graph = one_act_graph("identity/revoke-delegation", &params);
    let (h, owner, project) = rig(&[("revoke_delegation_run", graph)]).await;
    let tombstone = ryeos_engine::roots::RuntimeRoot::new(h.state_path.clone())
        .delegation_revocations_dir()
        .join(format!("{digest}.toml"));
    let (status, body) = post_as(
        &h,
        &owner,
        &project,
        "graph:revoke_delegation_run",
        json!({}),
    )
    .await;
    let wrote = tombstone.exists();
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run revokes a delegation",
        status,
        &body,
    )
    .await;
    assert!(!wrote, "the run wrote a tombstone");
    let (status, direct) = post_as(
        &h,
        &owner,
        &project,
        "service:identity/revoke-delegation",
        params,
    )
    .await;
    assert!(
        status.is_success(),
        "the same revoke as a direct request: {status} {direct:#}"
    );
    assert!(tombstone.exists(), "the direct tombstone was not written");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_record_an_endorsement() {
    use ryeos_engine::trust::{
        EndorsedItem, EndorsementBody, SignedEndorsement, compute_fingerprint,
    };
    let (h, fixture, owner, project) = rig_without_graphs(["endorse_run"].into_iter()).await;
    // The operator's endorsement, signed with the operator's own key against
    // the ledger head the node reports.
    let (status, facts) = h
        .post_execute("service:endorsements/record", ".", json!({}))
        .await
        .expect("read the ledger head");
    assert!(status.is_success(), "ledger head: {status} {facts:#}");
    let head = facts["result"]["ledger_head"].as_str().expect("head");
    let operator = &fixture.user;
    let operator_principal = ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(&compute_fingerprint(&operator.public_key()))
        .expect("the operator key owns a principal")
        .principal;
    let identity = ryeos_state::project_identity::ProjectIdentity::new(
        operator_principal,
        ryeos_state::project_identity::ProjectName::new("run-acts-endorsed").expect("project name"),
    );
    let body = EndorsementBody::for_items(
        &identity,
        &format!("fp:{}", compute_fingerprint(&operator.public_key())),
        vec![EndorsedItem {
            item_ref: "knowledge:acme/note".to_owned(),
            kind: "knowledge".to_owned(),
            digest: lillux::sha256_hex(b"an item the run endorses"),
        }],
        &lillux::time::iso8601_now(),
        &lillux::sha256_hex(b"run-acts nonce")[..32],
        head,
    );
    let signed = SignedEndorsement::sign(body, operator).expect("sign the endorsement");
    let params = json!({"endorsement": signed});
    let graph = one_act_graph("endorsements/record", &params);
    plant_graph(&project, &fixture, "endorse_run", &graph);
    let (status, body) = post_as(&h, &owner, &project, "graph:endorse_run", json!({})).await;
    let (_, after_run) = h
        .post_execute("service:endorsements/record", ".", json!({}))
        .await
        .expect("read the ledger head");
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run records an endorsement",
        status,
        &body,
    )
    .await;
    assert_eq!(
        after_run["result"]["ledger_head"], facts["result"]["ledger_head"],
        "the run advanced the endorsement ledger"
    );
    let (status, direct) =
        post_as(&h, &owner, &project, "service:endorsements/record", params).await;
    assert!(
        status.is_success(),
        "the same endorsement as a direct request: {status} {direct:#}"
    );
    assert_eq!(direct["result"]["newly_recorded"], true, "{direct:#}");
}

/// Sign and post `body` as `key` to the route at `path`.
async fn post_route_as(
    h: &DaemonHarness,
    key: &Ed25519SigningKey,
    path: &str,
    body: Value,
) -> (reqwest::StatusCode, Value) {
    let bytes = serde_json::to_vec(&body).expect("encode request");
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}{}", h.bind, path))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (header, value) in
        common::build_signed_headers_for_bytes(key, node_key, "POST", path, &bytes)
    {
        request = request.header(header, value);
    }
    let response = request.send().await.expect("send the request");
    let status = response.status();
    (status, response.json().await.unwrap_or_else(|_| json!({})))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_register_a_schedule() {
    let (h, fixture, owner, project) =
        rig_without_graphs(["register_run", "noop_run"].into_iter()).await;
    let registration = json!({
        "schedule_id": "run-registered",
        "item_ref": "graph:noop_run",
        "ref_bindings": {},
        "schedule_type": "interval",
        "expression": "86400",
        "params": {},
        "timezone": "UTC",
        "misfire_policy": "skip",
        "overlap_policy": "skip",
        "lateness_grace_secs": 60,
        "enabled": false,
        "project_root": project.display().to_string(),
        "capabilities": [
            "ryeos.execute.graph.noop_run",
            "ryeos.execute.service.identity/public_key",
            "ryeos.read.project.live"
        ],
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
    });
    plant_graph(
        &project,
        &fixture,
        "register_run",
        // The schedule's capabilities are judged against the run's own.
        &one_act_graph_declaring(
            "scheduler/register",
            &["ryeos.execute.graph.noop_run", "ryeos.read.project.live"],
            &registration,
        ),
    );
    plant_graph(
        &project,
        &fixture,
        "noop_run",
        &one_act_graph("identity/public_key", &json!({})),
    );
    let explain = || {
        post_as(
            &h,
            &owner,
            &project,
            "service:scheduler/explain",
            json!({"schedule_id": "run-registered"}),
        )
    };
    let (status, body) = post_as(&h, &owner, &project, "graph:register_run", json!({})).await;
    let (explained, _) = explain().await;
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run registers a schedule",
        status,
        &body,
    )
    .await;
    assert!(
        !explained.is_success(),
        "the run's schedule exists after its refusal"
    );
    let (status, direct) = post_as(
        &h,
        &owner,
        &project,
        "service:scheduler/register",
        registration,
    )
    .await;
    assert!(
        status.is_success(),
        "the same registration as a direct request: {status} {direct:#}"
    );
    let (explained, body) = explain().await;
    assert!(explained.is_success(), "the direct schedule: {body:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_mint_a_launch_token() {
    let params = json!({
        "ui_binding_contract_revision": ryeos_ui::UI_BINDING_CONTRACT_REVISION,
        "root_ref": "config:ryeos/ui/presentation",
    });
    // A mint is the configured local operator's act, so the person here is the
    // operator: the run is launched by the operator's key, from a checkout the
    // operator has registered.
    let (h, fixture, _owner, _project) = rig_without_graphs(std::iter::empty()).await;
    let owner = fixture.user.clone();
    let project = h.user_space.path().join("run-acts-operator-project");
    std::fs::create_dir_all(project.join(".ryeos/graphs")).expect("create project");
    std::fs::write(
        project.join(".ryeos/manifest.source.yaml"),
        "name: run-acts-operator-project\nversion: \"0.1.0\"\n",
    )
    .expect("write project manifest");
    let project = project.canonicalize().expect("resolve project root");
    h.register_checkout_for_key(&owner, &project, "run-acts-operator-project")
        .expect("register the operator's checkout");
    plant_graph(
        &project,
        &fixture,
        "mint_run",
        // The mint intersects the run's own capabilities with the node's
        // browser-session ceiling, so the run declares one inside it.
        &one_act_graph_declaring("ui/launch/mint", &["node/status"], &params),
    );
    let (status, body) = post_as(&h, &owner, &project, "graph:mint_run", json!({})).await;
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run mints a launch token",
        status,
        &body,
    )
    .await;
    assert!(
        find(&body, "token").is_none(),
        "the run's result carries a launch token: {body:#}"
    );
    let (status, minted) = post_route_as(&h, &owner, "/ui/api/launch/mint", params).await;
    assert!(
        status.is_success() && minted["token"].is_string(),
        "the same mint as the person's own request: {status} {minted:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_launched_run_cannot_relay_a_protected_act_through_command_dispatch() {
    let victim = Ed25519SigningKey::from_seed(&[0x64; 32]);
    let params = json!({
        "tokens": ["renew-key"],
        "ref_bindings": {},
        "arguments": {"fingerprint": fingerprint(&victim)},
    });
    let graph = one_act_graph_declaring("commands/dispatch", &["identity/renew-key"], &params);
    let (h, owner, project) = rig(&[("relay_run", graph)]).await;
    let victim = owner_issues_scope(
        &h,
        &owner,
        &project,
        0x64,
        "ryeos.execute.service.identity/public_key",
    )
    .await;
    let before = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    let (status, body) = post_as(&h, &owner, &project, "graph:relay_run", json!({})).await;
    let after = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    assert_relayed_act_refused_as_not_fresh(
        &h,
        "a launched run relays a renew through dispatch",
        status,
        &body,
        "service:identity/renew-key",
    );
    assert_eq!(before, after, "the run renewed the grant through dispatch");
    let (status, direct) = post_as(&h, &owner, &project, "service:commands/dispatch", params).await;
    assert!(
        status.is_success(),
        "the same dispatch as a direct request: {status} {direct:#}"
    );
    let renewed = std::fs::read_to_string(grant_file(&h, &victim)).expect("read the grant");
    assert_ne!(
        before, renewed,
        "the direct dispatch did not renew the grant"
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
            "capabilities": [
                "ryeos.execute.graph.noop_run",
                "ryeos.execute.service.identity/public_key",
                "ryeos.read.project.live"
            ],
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
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run resumes a schedule",
        status,
        &body,
    )
    .await;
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
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run reauthorizes a schedule",
        status,
        &body,
    )
    .await;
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
      - ryeos.execute.service.identity/public_key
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
        "scopes": ["ryeos.execute.service.identity/authorize-key"],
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
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(45);
    while !grant_file(&h, &wide).exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    assert!(
        !grant_file(&h, &wide).exists(),
        "a detached child of a launched run issued a grant"
    );
}

/// A run whose item declares the UI dispatch capability must not be able to use
/// the dispatch as a relay: the dispatch itself requires a fresh act, so the
/// gate refuses a run's callback before the handler looks at the request. The
/// run here is launched straight from a signed request (it holds no seat), so
/// the proof is the gate's precedence, not the handler's session check; the
/// direct-request control is the browser click on `resolve-approval`, which the
/// seat e2e tests drive.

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
    assert_refused_as_not_fresh(
        &h,
        &owner,
        &project,
        "a launched run ends a grant",
        status,
        &body,
    )
    .await;
    assert_eq!(before, after, "the run recorded an end");
    let (status, direct) =
        post_as(&h, &owner, &project, "service:identity/end-grant", params).await;
    assert!(
        status.is_success(),
        "the same end as a direct request: {status} {direct:#}"
    );
}
