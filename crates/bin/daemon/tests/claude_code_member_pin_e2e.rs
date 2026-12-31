//! End-to-end: the adapter starts Claude Code from the exact bytes the node
//! admitted, and bytes planted afterwards never run.
//!
//! The node activates a one-file tree from an offline archive (`bin/claude`, a
//! shell script), admits a worker turn whose environment names that file as
//! `CLAUDE_CODE_EXECUTABLE`, and the shipped adapter (built with the stub
//! driver, started without a `stub` object so it runs the configured
//! executable) opens it, checks the digest the node delivered as
//! `CLAUDE_CODE_EXECUTABLE_SHA256`, and starts it from the checked descriptor.
//!
//! 1. The first turn completes and reports the original script's answer.
//! 2. The node's delivered copy of the script (its external-content cache
//!    entry; the object store's own copy stays intact) is overwritten with
//!    another script that answers differently. The second turn never reports
//!    the planted answer: the node re-materializes the file from the admitted
//!    manifest before the adapter opens it, or refuses the launch.
//!
//! Which of the two the node does is recorded in the test's output; neither
//! lets the planted bytes run. The adapter's own refusal of a mismatching
//! digest (`program_digest_mismatch`) is covered by its unit tests and by
//! `lillux::program_pin`'s: a launch that reaches the adapter has already
//! been re-verified against the manifest.
//!
//! Prerequisites beyond the ordinary daemon suite: the Core and `claude-code`
//! bundles must be prepared, and the host must qualify process scopes for a
//! dedicated worker session. A host that cannot qualify them skips the case.

#![cfg(unix)]
#![recursion_limit = "256"]

use ryeosd::test_support as common;

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use lillux::crypto::Ed25519SigningKey;
use ryeos_app::runtime_db::NewCredentialProfile;
use ryeos_app::state_store::NodeIdentitySigner;
use ryeos_app::test_support::TestStateStore;
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

const BUNDLE_NAME: &str = "claude-code";
const TURN_ITEM: &str = "worker_execution:claude-code/bounded-turn";
const FIXTURE_BUNDLE: &str = "claude-code-member-pin-fixture";
const ENVIRONMENT_REF: &str = "config:claude-code-member-pin-fixture/environments/trusted-lane";
const ACTIVATION_REF: &str = "config:claude-code-member-pin-fixture/activation/pinned";
const CREDENTIAL_PROFILE_ID: &str = "credential:claude-code-member-pin-e2e";
const KEY_NAME: &str = "ANTHROPIC_API_KEY";
const URL_NAME: &str = "ANTHROPIC_BASE_URL";
const KEY_VALUE: &str = "stub-key-member-pin-0123456789abcdef";
const URL_VALUE: &str = "http://127.0.0.1:9";
const PROMPT: &str = "Say which script you are.";
const ORIGINAL_ANSWER: &str = "original-script-answer";
const PLANTED_ANSWER: &str = "planted-script-answer";
const ARCHIVE_URL: &str =
    "https://registry.npmjs.org/member-pin-fixture/-/member-pin-fixture-1.0.0.tgz";

/// A `claude` that answers with one `stream-json` result line.
fn script(answer: &str) -> Vec<u8> {
    format!(
        "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"{answer}\",\"session_id\":\"member-pin\",\"total_cost_usd\":0,\"modelUsage\":{{}}}}'\n"
    )
    .into_bytes()
}

/// What the fixture's items name: the archive, the member inside it, and the
/// manifest digest of the activated tree.
struct Pinned {
    archive: Vec<u8>,
    archive_sha256: String,
    member_sha256: String,
    tree_digest: String,
}

fn build_pinned() -> Result<Pinned> {
    let work = tempfile::tempdir()?;
    let member = script(ORIGINAL_ANSWER);
    let package = work.path().join("src/package");
    std::fs::create_dir_all(&package)?;
    std::fs::write(package.join("claude"), &member)?;
    std::fs::set_permissions(
        package.join("claude"),
        std::fs::Permissions::from_mode(0o755),
    )?;
    let archive_path = work.path().join("fixture.tgz");
    let status = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&archive_path)
        .arg("-C")
        .arg(work.path().join("src"))
        .arg("package/claude")
        .status()
        .context("run tar")?;
    anyhow::ensure!(status.success(), "tar failed");
    let archive = std::fs::read(&archive_path)?;

    // The tree the activation stages: `bin/claude`, executable.
    let staged = work.path().join("tree");
    std::fs::create_dir_all(staged.join("bin"))?;
    std::fs::write(staged.join("bin/claude"), &member)?;
    std::fs::set_permissions(
        staged.join("bin/claude"),
        std::fs::Permissions::from_mode(0o755),
    )?;
    let pinned = lillux::PinnedDirectory::open(&staged)?.context("staged tree is absent")?;
    let manifest = ryeos_state::observe_external_content_tree_exact(&pinned)?;
    let tree_digest =
        lillux::sha256_hex(lillux::canonical_json(&serde_json::to_value(&manifest)?)?.as_bytes());
    Ok(Pinned {
        archive_sha256: lillux::sha256_hex(&archive),
        member_sha256: lillux::sha256_hex(&member),
        archive,
        tree_digest,
    })
}

fn principal_of_fingerprint(fingerprint: &str) -> String {
    format!("fp:{fingerprint}")
}

fn open_daemon_state(state_path: &Path) -> Result<TestStateStore> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = NodeIdentity::load(&identity_path)
        .with_context(|| format!("load daemon identity {}", identity_path.display()))?;
    let signer = std::sync::Arc::new(NodeIdentitySigner::from_identity(&identity));
    let mut head_trust = ryeos_state::refs::TrustStore::new();
    head_trust.insert(
        identity.fingerprint().to_owned(),
        identity.verifying_key().clone(),
    );
    TestStateStore::open(state_path, signer, std::sync::Arc::new(head_trust))
}

fn write_sealed_vault_names(
    state_path: &Path,
    node: &Ed25519SigningKey,
    operator: &str,
) -> Result<()> {
    let list = json!({"principals": [operator], "capabilities": []});
    let entry = |name: &str| json!({"name": name, "recipients": list, "writers": list});
    let body = serde_yaml::to_string(&json!({
        "schema": 1,
        "names": [entry(KEY_NAME), entry(URL_NAME)],
    }))?;
    let signed = lillux::signature::sign_content(&body, node, "#", None);
    std::fs::write(
        state_path.join(".ryeos/node/policies/sealed_vault_names.yaml"),
        signed,
    )?;
    Ok(())
}

fn plant_sealed_vault_secrets(state_path: &Path, secrets: &HashMap<String, String>) -> Result<()> {
    let vault_dir = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault");
    let sk = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &sk)?;
    let pk = sk.public_key();
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &pk)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pk, secrets)?;
    Ok(())
}

/// The prepared `claude-code` bundle as published, the sealed vault holding
/// its two delivered names, and an operator-owned credential profile.
fn plant_claude_code(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    common::require_bundles_prepared(&["core", BUNDLE_NAME])
        .context("the claude-code bundle must be prepared (populated and published) first")?;
    plant_sealed_vault_secrets(
        state_path,
        &HashMap::from([
            (KEY_NAME.to_owned(), KEY_VALUE.to_owned()),
            (URL_NAME.to_owned(), URL_VALUE.to_owned()),
        ]),
    )?;
    let operator = principal_of_fingerprint(&fixture.user_fp());
    write_sealed_vault_names(state_path, &fixture.node, &operator)?;
    ryeos_app::private_artifact_home::create(
        &state_path.join(ryeos_engine::AI_DIR).join("state"),
        BUNDLE_NAME,
        &BTreeMap::new(),
    )?;
    let store = open_daemon_state(state_path)?;
    store.create_credential_profile(NewCredentialProfile {
        activation: ryeos_app::runtime_db::CredentialActivation::delivered_secret([
            KEY_NAME, URL_NAME,
        ])?,
        profile_id: CREDENTIAL_PROFILE_ID,
        owner_principal: &operator,
        owner_identity: &ryeos_engine::trust::SuccessionGraph::default()
            .ownership_of(operator.strip_prefix("fp:").unwrap_or(&operator))
            .unwrap()
            .principal,
        home_id: BUNDLE_NAME,
    })?;
    Ok(())
}

fn sign(fixture: &FastFixture, body: &str) -> String {
    lillux::signature::sign_content_at(
        body,
        &fixture.publisher,
        "#",
        None,
        common::fast_fixture::FAST_FIXTURE_TIME,
    )
}

/// The fixture bundle: the shipped trusted-lane environment pinned to the
/// fixture tree, and the offline activation that produces it.
fn plant_fixture_bundle(state_path: &Path, fixture: &FastFixture, pinned: &Pinned) -> Result<()> {
    let source = common::workspace_root()
        .join("bundles")
        .join(BUNDLE_NAME)
        .join(".ryeos/config/claude-code/environments/trusted-lane.yaml");
    let body = lillux::signature::strip_signature_lines(&std::fs::read_to_string(&source)?);
    let mut environment: serde_yaml::Value = serde_yaml::from_str(&body)?;
    environment["category"] = serde_yaml::Value::from(format!("{FIXTURE_BUNDLE}/environments"));
    environment["external_content"][0]["digest"] =
        serde_yaml::Value::from(pinned.tree_digest.clone());

    let activation = format!(
        r#"category: {FIXTURE_BUNDLE}/activation
schema: ryeos.external_content_activation.v3
consumer_ref: {ENVIRONMENT_REF}
sources:
  - id: claude-code-package
    url: {ARCHIVE_URL}
    archive_format: tar_gzip
    sha256: {archive_sha}
    maximum_compressed_bytes: 1048576
    maximum_expanded_bytes: 1048576
    maximum_entries: 4
    members:
      - path: package/claude
        disposition: import
        sha256: {member_sha}
        maximum_bytes: 65536
        executable: true
components:
  - id: claude-code
    storage: content
    shape:
      kind: mapped
      members:
        - source: claude-code-package
          member: package/claude
          target: bin/claude
"#,
        archive_sha = pinned.archive_sha256,
        member_sha = pinned.member_sha256,
    );
    let bundle_root = state_path.join(".ryeos/bundles").join(FIXTURE_BUNDLE);
    let config = bundle_root.join(format!(".ryeos/config/{FIXTURE_BUNDLE}"));
    std::fs::create_dir_all(config.join("environments"))?;
    std::fs::create_dir_all(config.join("activation"))?;
    std::fs::write(
        config.join("environments/trusted-lane.yaml"),
        sign(fixture, &serde_yaml::to_string(&environment)?),
    )?;
    std::fs::write(
        config.join("activation/pinned.yaml"),
        sign(fixture, &activation),
    )?;
    common::fast_fixture::register_fixture_bundle(state_path, FIXTURE_BUNDLE, &bundle_root, fixture)
}

/// Put the archive where an offline activation reads it: the node's
/// digest-named archive cache.
fn plant_archive(state_path: &Path, pinned: &Pinned) -> Result<()> {
    let cache = ryeos_engine::roots::RuntimeRoot::new(state_path.to_path_buf())
        .managed_external_content_cache();
    std::fs::create_dir_all(&cache)?;
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700))?;
    let path = cache.join(&pinned.archive_sha256);
    std::fs::write(&path, &pinned.archive)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn write_graph(project: &Path, signer: &Ed25519SigningKey, name: &str, body: &str) -> Result<()> {
    let graphs = project.join(".ryeos/graphs");
    std::fs::create_dir_all(&graphs)?;
    std::fs::write(
        graphs.join(format!("{name}.yaml")),
        lillux::signature::sign_content(body, signer, "#", None),
    )?;
    Ok(())
}

/// A graph that runs one real-driver turn and returns the turn's outcome and
/// answer text, or the failure it redirected to.
fn plant_turn_graph(project: &Path, signer: &Ed25519SigningKey, name: &str) -> Result<()> {
    let body = format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.worker_execution.claude-code/bounded-turn
      - ryeos.execute.config.claude-code-member-pin-fixture/environments/trusted-lane
      - ryeos.runtime.dedicated_session.start
      - ryeos.runtime.dedicated_session.command
      - ryeos.runtime.dedicated_session.terminate
config:
  start: turn
  nodes:
    turn:
      node_type: action
      follow: true
      action:
        item_id: "{TURN_ITEM}"
        ref_bindings:
          environment: "{ENVIRONMENT_REF}"
        params:
          credential_profile_id: "{CREDENTIAL_PROFILE_ID}"
          goal:
            session_start_payload: {{}}
            turn_start_payload:
              prompt: "{PROMPT}"
      assign:
        outcome_kind: "${{result.outcome_kind}}"
        text: "${{result.result.result.text}}"
      on_error: recover
      next:
        type: unconditional
        to: done
    done:
      node_type: return
      output:
        probe:
          route: completed
          outcome_kind: "${{state.outcome_kind}}"
          text: "${{state.text}}"
    recover:
      node_type: return
      output:
        probe:
          route: recovered
          outcome_dump: "${{state._outcome}}"
"#
    );
    write_graph(project, signer, name, &body)
}

/// Run one turn graph to its end and return its `probe`. `None` means the
/// host cannot qualify process scopes and the case is skipped.
async fn run_turn(
    daemon: &mut DaemonHarness,
    project: &Path,
    graph: &str,
) -> Result<Option<Value>> {
    let already_completed: std::collections::BTreeSet<String> = daemon
        .principal_events()
        .await
        .into_iter()
        .filter(|(_, event, _)| event == "graph_completed")
        .map(|(thread, _, _)| thread)
        .collect();
    let (status, body) = daemon
        .post_json(
            "/execute",
            json!({
                "item_ref": format!("graph:{graph}"),
                "ref_bindings": {},
                "project_path": project,
                "parameters": {},
                "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_pinned_capture(
                    ryeos_app::execution_policy::ExecutionResponse::Wait,
                )
                .retain_child_results()?,
            }),
        )
        .await?;
    anyhow::ensure!(
        status == reqwest::StatusCode::OK,
        "graph launch returned {status}: {body:#}"
    );
    let parent = body
        .pointer("/thread/thread_id")
        .and_then(Value::as_str)
        .context("graph launch returned no parent thread id")?
        .to_owned();
    let deadline = Instant::now() + Duration::from_secs(120);
    let successor = loop {
        let events = daemon.principal_events().await;
        if let Some((thread, _, _)) = events.iter().find(|(thread, event, _)| {
            event == "graph_completed" && *thread != parent && !already_completed.contains(thread)
        }) {
            break thread.clone();
        }
        if Instant::now() >= deadline {
            let stderr = daemon.drain_stderr_nonblocking().await;
            if stderr.contains("qualified node process-scope support") {
                common::process_scopes::skip_or_fail_unqualified(
                    "claude-code member pin suite: no qualified node process-scope support",
                );
                return Ok(None);
            }
            anyhow::bail!("the resumed graph never completed.\n--- daemon stderr ---\n{stderr}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    daemon
        .wait_for_thread_terminal_event(&successor, Duration::from_secs(60))
        .await;
    let (status, thread) = daemon
        .post_execute(
            "service:threads/get",
            project.to_str().context("project path is not UTF-8")?,
            json!({ "thread_id": successor }),
        )
        .await?;
    anyhow::ensure!(
        status.is_success(),
        "threads/get failed: {status} {thread:#}"
    );
    Ok(Some(find_key(&thread, "probe").cloned().with_context(
        || format!("the resumed thread returned no `probe`: {thread:#}"),
    )?))
}

fn find_key<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => map
            .get(name)
            .or_else(|| map.values().find_map(|inner| find_key(inner, name))),
        Value::Array(items) => items.iter().find_map(|inner| find_key(inner, name)),
        _ => None,
    }
}

/// Every regular file under `root` whose bytes are exactly `bytes`.
fn files_holding(root: &Path, bytes: &[u8], found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_dir() {
            files_holding(&path, bytes, found);
        } else if kind.is_file()
            && entry.metadata().map(|meta| meta.len()).ok() == Some(bytes.len() as u64)
            && std::fs::read(&path).ok().as_deref() == Some(bytes)
        {
            found.push(path);
        }
    }
}

fn overwrite(path: &Path, bytes: &[u8]) -> Result<()> {
    let mode = std::fs::metadata(path)?.permissions().mode();
    let mut permissions = std::fs::metadata(path)?.permissions();
    permissions.set_mode(mode | 0o200);
    std::fs::set_permissions(path, permissions)?;
    std::fs::write(path, bytes)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_adapter_runs_the_admitted_bytes_and_planted_bytes_never_run() -> Result<()> {
    let pinned = build_pinned()?;
    let (mut daemon, fixture) = DaemonHarness::start_fast_development_hosted_with(
        |state_path: &Path, _user: &Path, fixture: &FastFixture| {
            plant_claude_code(state_path, fixture)?;
            plant_fixture_bundle(state_path, fixture, &pinned)?;
            plant_archive(state_path, &pinned)
        },
        |_| {},
    )
    .await?;
    let project = common::process_scopes::tempdir()?;
    std::fs::create_dir_all(project.path().join(".ryeos"))?;
    let project_path = project
        .path()
        .to_str()
        .context("project path is not UTF-8")?;

    let (status, activated) = daemon
        .post_execute(
            "service:external-content/activate",
            project_path,
            json!({ "activation_ref": ACTIVATION_REF, "mode": "offline" }),
        )
        .await?;
    anyhow::ensure!(
        status.is_success(),
        "activation failed: {status} {activated:#}"
    );
    // Read by job: until the activation has a receipt, an activation id alone
    // names nothing on this node, and the job is what shows it is under way.
    let job_id = activated
        .pointer("/result/job_id")
        .and_then(Value::as_str)
        .context("activation named no job")?
        .to_owned();
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (status, view) = daemon
            .post_execute(
                "service:external-content/activation",
                project_path,
                json!({ "job_id": job_id }),
            )
            .await?;
        anyhow::ensure!(
            status.is_success(),
            "activation read failed: {status} {view:#}"
        );
        if view
            .pointer("/result/receipt")
            .is_some_and(|receipt| !receipt.is_null())
        {
            eprintln!("--- activation ---\n{view:#}");
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "the activation did not finish: {view:#}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    plant_turn_graph(project.path(), &fixture.publisher, "first")?;
    let Some(first) = run_turn(&mut daemon, project.path(), "first").await? else {
        return Ok(());
    };
    if first["route"] != json!("completed") {
        let child = first
            .pointer("/outcome_dump/child_thread_id")
            .and_then(Value::as_str)
            .context("the failed turn named no child")?;
        let record = daemon
            .post_execute(
                "service:threads/get",
                project_path,
                json!({ "thread_id": child }),
            )
            .await?;
        let log = daemon.stderr_so_far();
        let relevant = log
            .lines()
            .filter(|line| line.contains("WARN") || line.contains("ERROR"))
            .collect::<Vec<_>>()
            .join("\n");
        panic!("the first turn failed: {first:#}\n{record:#?}\n--- daemon log ---\n{relevant}");
    }
    assert_eq!(first["text"], json!(ORIGINAL_ANSWER), "{first:#}");

    // Plant another script over the node's delivered copy.
    let original = script(ORIGINAL_ANSWER);
    let planted = script(PLANTED_ANSWER);
    let mut copies = Vec::new();
    files_holding(&daemon.state_path, &original, &mut copies);
    assert!(!copies.is_empty(), "the node holds no copy of the script");
    eprintln!("--- copies of the script: {copies:#?}");
    let delivered: Vec<&PathBuf> = copies
        .iter()
        .filter(|copy| {
            copy.components()
                .any(|part| part.as_os_str() == "external-content-cache")
        })
        .collect();
    assert!(!delivered.is_empty(), "no delivered copy among {copies:#?}");
    for copy in delivered {
        overwrite(copy, &planted).with_context(|| format!("plant over {}", copy.display()))?;
    }

    plant_turn_graph(project.path(), &fixture.publisher, "second")?;
    let Some(second) = run_turn(&mut daemon, project.path(), "second").await? else {
        return Ok(());
    };
    eprintln!("--- second turn ---\n{second:#}");
    assert!(
        !second.to_string().contains(PLANTED_ANSWER),
        "the planted script ran: {second:#}"
    );
    if second["route"] == json!("completed") {
        assert_eq!(second["text"], json!(ORIGINAL_ANSWER), "{second:#}");
    }
    Ok(())
}
