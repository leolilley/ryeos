//! A run forwarded to another node keeps the project binding made there.
//!
//! ORIGIN holds a project whose signed Tool declares a retained product.
//! HOSTED retained that product and bound it to the project's identity (owner
//! and name) once. ORIGIN then forwards the run twice through
//! `service:remote/execute` as a delegated principal, with the Tool edited
//! between the two. Each forward pushes a new snapshot to HOSTED, and each run
//! finds the one binding: no bind and no rebind happens between them, and the
//! binding's listing is the same before and after.

use ryeosd::test_support as common;

use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use ryeos_app::execution_policy::{ExecutionEnvironmentPolicy, ExecutionPolicy, ExecutionResponse};
use serde_json::{Value, json};

use crate::external_content_project_binding::{
    PRODUCT_BYTES, PRODUCT_NAME, TOOL_REF, admit_import_root, completed, import_file,
    manifest_hash, service, write_consumer_tool,
};
use crate::remote_pair::{HOSTED_REMOTE, HostedExtra, Pair, start_pair_with_hosted_extra};

const PROJECT_NAME: &str = "forwarded-binding-project";

/// What U1 needs on HOSTED: the Tool, and the snapshot transfer and reads a
/// forwarded run makes.
const GRANT: &[&str] = &[
    "ryeos.execute.tool.test/product-reader",
    "ryeos.execute.service.project/status",
    "ryeos.execute.service.objects/put",
    "ryeos.execute.service.objects/has",
    "ryeos.execute.service.objects/get",
    "ryeos.execute.service.system/push-head",
    "ryeos.execute.service.launch/status",
    "ryeos.execute.service.threads/get",
];

/// The policy ORIGIN forwards: the live checkout captured and pinned on HOSTED.
fn forwarded_policy() -> Result<ExecutionPolicy> {
    let mut policy = ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait);
    policy.environment = ExecutionEnvironmentPolicy::None;
    policy.validate()?;
    Ok(policy)
}

/// Forward one run of the Tool from ORIGIN as U1 and return what HOSTED ran.
async fn forward(pair: &Pair, project: &str) -> Result<Value> {
    let u1 = common::fast_fixture::user_signing_key();
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(180),
        pair.origin_service(
            &u1,
            "service:remote/execute",
            json!({
                "remote": HOSTED_REMOTE,
                "item_ref": TOOL_REF,
                "ref_bindings": {},
                "project": project,
                "parameters": {},
                "execution_policy": forwarded_policy()?,
            }),
        ),
    )
    .await
    .context("forwarded run timed out")??;
    ensure!(
        status.is_success(),
        "forwarded run refused: {status}: {body}\nerrors on ORIGIN:\n{}\nerrors on HOSTED:\n{}",
        errors(&pair.origin),
        errors(&pair.hosted)
    );
    let remote = body
        .pointer("/result/remote/result")
        .cloned()
        .with_context(|| format!("the forward returned no remote result: {body}"))?;
    ensure!(
        completed(&remote),
        "HOSTED did not complete the forwarded run: {remote}"
    );
    Ok(remote)
}

/// The error lines of a node's recent log.
fn errors(node: &common::DaemonHarness) -> String {
    node.stderr_tail(3000)
        .lines()
        .filter(|line| !line.contains(" INFO "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Require that the forwarded run ran `revision` and read the retained product.
fn require_ran(remote: &Value, revision: u32, what: &str) -> Result<()> {
    let result = remote
        .pointer("/result/result/stdout")
        .or_else(|| remote.pointer("/result/result"))
        .cloned()
        .unwrap_or(Value::Null);
    ensure!(
        result.get("revision") == Some(&json!(revision)),
        "{what}: expected revision {revision}: {remote}"
    );
    ensure!(
        result.get("sha256").and_then(Value::as_str)
            == Some(lillux::sha256_hex(PRODUCT_BYTES).as_str()),
        "{what}: the run did not read the retained product: {remote}"
    );
    Ok(())
}

async fn bindings(pair: &Pair, project_identity: &str) -> Result<Value> {
    service(
        &pair.hosted,
        "service:external-content/bindings",
        json!({
            "consumer_kind": "project_product",
            "project_identity": project_identity,
        }),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_run_finds_the_binding_hosted_made_once() -> Result<()> {
    let inputs = tempfile::tempdir()?;
    std::fs::write(inputs.path().join(PRODUCT_NAME), PRODUCT_BYTES)?;
    let input_root = inputs.path().to_path_buf();
    let manifest = format!("name: {PROJECT_NAME}\n");
    let project = tempfile::tempdir()?;
    std::fs::create_dir_all(project.path().join(".ryeos"))?;
    std::fs::write(project.path().join(".ryeos/manifest.yaml"), &manifest)?;
    let target = tempfile::tempdir()?;
    std::fs::write(
        target.path().join(".ryeos-fixture"),
        "remote project directory\n",
    )?;
    let plant = move |state: &std::path::Path, fixture: &common::fast_fixture::FastFixture| {
        admit_import_root(state, fixture, &input_root)
    };
    let pair = start_pair_with_hosted_extra(
        project.path(),
        GRANT,
        target.path(),
        &HostedExtra { plant: &plant },
    )
    .await?;
    let u1 = common::fast_fixture::user_signing_key();
    pair.delegate(&u1, GRANT).await?;

    // HOSTED retains the product and binds it to the project's identity once,
    // the owner being the principal HOSTED resolves for U1.
    let imported = import_file(&pair.hosted, PRODUCT_NAME).await?;
    let manifest_hash = manifest_hash(&imported)?;
    let owner = ryeos_engine::trust::principal_pin_for_tests(&u1, &[]).principal;
    let project_identity = format!("{owner}/{PROJECT_NAME}");
    service(
        &pair.hosted,
        "service:external-content/bind-project-product",
        json!({
            "staging_id": imported["staging_id"], "request_digest": imported["request_digest"],
            "manifest_hash": manifest_hash, "project_identity": project_identity,
        }),
    )
    .await?;
    let before = bindings(&pair, &project_identity).await?;
    ensure!(
        before["bindings"].as_array().map(Vec::len) == Some(1),
        "HOSTED holds exactly the one binding before any run: {before}"
    );

    let checkout = project
        .path()
        .canonicalize()?
        .to_str()
        .context("utf-8 checkout")?
        .to_owned();
    let signer = &pair.hosted_fixture.publisher;
    write_consumer_tool(project.path(), signer, &manifest_hash, 1)?;
    require_ran(&forward(&pair, &checkout).await?, 1, "first forward")?;

    // A new revision is a new snapshot pushed to HOSTED; it runs on the same
    // binding with nothing bound or rebound between the two.
    write_consumer_tool(project.path(), signer, &manifest_hash, 2)?;
    require_ran(&forward(&pair, &checkout).await?, 2, "second forward")?;

    let after = bindings(&pair, &project_identity).await?;
    ensure!(
        before["bindings"][0]["binding_hash"] == after["bindings"][0]["binding_hash"]
            && after["bindings"].as_array().map(Vec::len) == Some(1),
        "the forwards wrote no binding: before {before}, after {after}"
    );
    Ok(())
}
