//! Two-daemon refusals of `remote worker run`'s start, as the delegator's
//! caller sees them.
//!
//! ORIGIN is the delegator: its operator (U1) holds a stored delegation for
//! the remote `hosted`, a `full_project` binding for a local project that
//! declares a name, and a signed, trusted workflow Config with its graph
//! driver in that project. HOSTED is the target; it admits ORIGIN's node key
//! and then differs per test in what it grants U1. The service is called
//! through ORIGIN's `/execute` with a pinned `capture_live` project, the
//! shape the CLI verb sends.
//!
//! A refusal by the target must reach the caller as the stable
//! `remote_http_error` code with the target's HTTP status, and with the
//! target's own status and body as structured fields under `remote`, never
//! only inside the message text.
//!
//! The accepted case is not here: it needs the target to report process
//! control the fast-fixture host does not have (its process scopes are
//! `unconfigured`) or a workflow that asks for less, and a target launch
//! whose capsule the source then verifies.

use ryeosd::test_support as common;

use std::path::Path;

use anyhow::{Context, Result};
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

use super::remote_delegation_e2e::{HOSTED_REMOTE, Pair, fingerprint, start_pair_with};

pub(super) const NODE_STATUS: &str = "ryeos.execute.service.node/status";
pub(super) const OBJECTS_HAS: &str = "ryeos.execute.service.objects/has";
pub(super) const WORKFLOW_REF: &str = "config:development/ryeos/remote-worker";

const WORKFLOW_CONFIG: &str = r#"category: development/ryeos
schema: ryeos.remote_worker_workflow.v3
driver: graph:ryeos/development/remote-worker
target_requirements:
  process_control: exclusive_session
  cleanup_authority: local_process_scope
  filesystem_mode: enforce
  network_mode: host
ref_bindings: {}
parameters:
  goal: "${inputs.task}"
  credential_profile_id: "${inputs.credential_profile_id}"
  target_product_selections: "${inputs.target_product_selections}"
"#;

/// A driver the source can resolve and trust; nothing launches it in the
/// refusal cases, which end at the first contact with the target.
pub(super) const WORKFLOW_GRAPH: &str = r#"version: "1.0.0"
category: ryeos/development
description: refusal fixture driver
config:
  start: done
  nodes:
    done:
      node_type: return
"#;

pub(super) fn write_signed(path: &Path, body: &str, signer: &Ed25519SigningKey) -> Result<()> {
    std::fs::create_dir_all(path.parent().context("signed file has a parent")?)?;
    std::fs::write(
        path,
        lillux::signature::sign_content(body, signer, "#", None),
    )?;
    Ok(())
}

/// Plant the project START needs before it contacts the target: a declared
/// project name, the signed workflow Config and the signed graph driver.
fn plant_workflow_project(project: &Path, publisher: &Ed25519SigningKey) -> Result<()> {
    let ai = project.join(".ryeos");
    std::fs::create_dir_all(&ai)?;
    std::fs::write(ai.join("manifest.yaml"), "name: remote-worker-refusals\n")?;
    write_signed(
        &ai.join("config/development/ryeos/remote-worker.yaml"),
        WORKFLOW_CONFIG,
        publisher,
    )?;
    write_signed(
        &ai.join("graphs/ryeos/development/remote-worker.yaml"),
        WORKFLOW_GRAPH,
        publisher,
    )?;
    Ok(())
}

/// Call `service:remote-worker-workflows/start` on ORIGIN as U1 with the
/// pinned `capture_live` project policy the CLI verb sends.
pub(super) async fn start_workflow(
    pair: &Pair,
    project: &Path,
) -> Result<(reqwest::StatusCode, Value)> {
    start_workflow_with(
        pair,
        project,
        true,
        "credential:e1-refusal",
        json!({"goal": "refusal fixture"}),
    )
    .await
}

/// As [`start_workflow`], with the launch's environment exposing the operator
/// vault or not.
pub(super) async fn start_workflow_with(
    pair: &Pair,
    project: &Path,
    include_operator_vault: bool,
    credential_profile_id: &str,
    task: Value,
) -> Result<(reqwest::StatusCode, Value)> {
    let key = common::fast_fixture::user_signing_key();
    let body = json!({
        "item_ref": "service:remote-worker-workflows/start",
        "ref_bindings": {},
        "project_path": project.to_str().context("project path is Unicode")?,
        "parameters": {
            "remote": HOSTED_REMOTE,
            "workflow_ref": WORKFLOW_REF,
            "credential_profile_id": credential_profile_id,
            "task": task,
            "target_product_selections": [],
        },
        "execution_policy": {
            "schema_version": 2,
            "ownership": "daemon_owned",
            "recovery": "restart_recoverable",
            "response": "wait",
            "target": { "kind": "here" },
            "environment": {
                "kind": "project_overlay",
                "include_operator_vault": include_operator_vault,
                "name_policy": { "kind": "declared_required" }
            },
            "project": {
                "kind": "pinned",
                "source": { "kind": "capture_live", "scope": "full_project" },
                "realization": { "kind": "read_only" },
                "child_policy": { "kind": "inherit" }
            }
        }
    });
    let bytes = serde_json::to_vec(&body)?;
    let mut request = pair
        .http
        .post(format!("http://{}/execute", pair.origin.bind))
        .header("content-type", "application/json")
        .body(bytes.clone());
    for (name, value) in common::build_signed_headers_for_bytes(
        &key,
        &pair.origin_fixture.node,
        "POST",
        "/execute",
        &bytes,
    ) {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status();
    let text = response.text().await?;
    let value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"unparsed": text}));
    Ok((status, value))
}

/// The refusal ORIGIN returns must be the stable code with the target's
/// status, carrying the target's status and body as structured fields.
pub(super) fn assert_typed_remote_refusal(status: reqwest::StatusCode, body: &Value) -> u64 {
    assert_eq!(body["code"], "remote_http_error", "response: {body}");
    let remote_status = body["remote"]["status"]
        .as_u64()
        .unwrap_or_else(|| panic!("remote.status is a structured number; response: {body}"));
    assert_eq!(
        u64::from(status.as_u16()),
        remote_status,
        "the delegator answers with the target's status; response: {body}"
    );
    assert!(
        remote_status == 401 || remote_status == 403,
        "an authority refusal is 401 or 403, got {remote_status}; response: {body}"
    );
    assert!(
        body["remote"]
            .get("body")
            .is_some_and(|value| !value.is_null()),
        "the target's own body is carried as remote.body; response: {body}"
    );
    assert!(
        body["remote"]["method"].is_string() && body["remote"]["url"].is_string(),
        "the contact that was refused is named structurally; response: {body}"
    );
    assert_eq!(body["retryable"], false, "response: {body}");
    remote_status
}

async fn pair_with_project(
    project: &Path,
    u1_hosted_scopes: &[&str],
    delegated_scopes: &[&str],
) -> Result<Pair> {
    let pair = start_pair_with(Some(project), u1_hosted_scopes).await?;
    let u1 = common::fast_fixture::user_signing_key();
    pair.delegate(&u1, delegated_scopes).await?;
    Ok(pair)
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_worker_start_is_refused_without_a_grant() -> Result<()> {
    let project = tempfile::tempdir()?;
    plant_workflow_project(
        project.path(),
        &common::fast_fixture::publisher_signing_key(),
    )?;
    // HOSTED admits ORIGIN's node but holds no grant for U1 at all.
    let pair = pair_with_project(project.path(), &[], &[NODE_STATUS]).await?;
    let u1 = common::fast_fixture::user_signing_key();
    assert!(
        !pair
            .hosted
            .state_path
            .join(ryeos_engine::AI_DIR)
            .join("node/auth/authorized_keys")
            .join(format!("{}.toml", fingerprint(&u1)))
            .exists(),
        "the target holds no grant for the delegator's principal"
    );

    let (status, body) = start_workflow(&pair, project.path()).await?;
    assert_typed_remote_refusal(status, &body);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_worker_start_is_refused_with_a_scope_missing_and_names_it() -> Result<()> {
    let project = tempfile::tempdir()?;
    plant_workflow_project(
        project.path(),
        &common::fast_fixture::publisher_signing_key(),
    )?;
    // The delegation covers what START calls first and next; the target's
    // grant for U1 holds only the second, so the first contact is refused.
    let pair =
        pair_with_project(project.path(), &[OBJECTS_HAS], &[NODE_STATUS, OBJECTS_HAS]).await?;

    let (status, body) = start_workflow(&pair, project.path()).await?;
    let remote_status = assert_typed_remote_refusal(status, &body);
    assert_eq!(remote_status, 403, "response: {body}");
    // The target's refusal names its own stable code and the refused
    // capability as structured fields; those, not the message, are what the
    // delegator's caller branches on.
    let remote_body = &body["remote"]["body"];
    assert_eq!(
        remote_body["error_code"].as_str(),
        Some("missing_required_capability"),
        "response: {body}"
    );
    let required = remote_body["required_capability"]
        .as_str()
        .unwrap_or_else(|| panic!("required_capability is a structured string; response: {body}"));
    assert!(required.contains(NODE_STATUS), "response: {body}");
    Ok(())
}
