//! A project tool bound through a product slot runs at the snapshot it was
//! bound at; its next revision is refused until it is rebound.
//!
//! The product is the qualified guest product of the fixture in the parent
//! module; nothing about the binding is written by hand.

use super::*;
use crate::project_push;

use std::time::Duration;

use anyhow::Context as _;
use ryeos_app::execution_policy::{
    ChildProjectPolicy, ExecutionEnvironmentPolicy, ExecutionPolicy, ExecutionResponse,
    PinnedRealization, PinnedSource, ProjectExecutionPolicy,
};
use serde_json::Value;

const PROJECT_NAME: &str = "slot-project";
const TOOL_REF: &str = runtime_qualification::GUEST_RUNTIME_PROJECT_SLOT_CONSUMER;
/// What the node answers when a revision has no binding for the product it
/// selects: a 404 with this code, naming the rebind step.
const REFUSAL: &str = "external_content_binding_unavailable";
const REFUSAL_STATUS: u16 = 404;

/// One revision of the project tool: it declares the slot the guest product
/// is bound to. `revision` changes its signed bytes without changing what it
/// declares.
fn tool_source(revision: u32) -> String {
    format!(
        r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "test"
#   version: "1.0.{revision}"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/opaque"
#   description: "Reads the guest product bound to its slot, revision {revision}"
#   external_product_slots:
#     - id: {slot}
#       relationship_ref: "config:fixtures/guest_runtime_recipe"
#       relationship: {relationship}
#       kind: tree
#       mount_root: execution_runtime
#       mount: slot-reader/guest

import json

print(json.dumps({{"revision": {revision}}}))
"#,
        slot = runtime_qualification::GUEST_RUNTIME_SLOT_ID,
        relationship = runtime_qualification::GUEST_RUNTIME_PROJECT_SLOT_RELATIONSHIP,
    )
}

fn write_tool(
    source: &std::path::Path,
    signer: &lillux::crypto::Ed25519SigningKey,
    revision: u32,
) -> Result<()> {
    let path = source.join(".ryeos/tools/test/project-slot-reader.py");
    std::fs::create_dir_all(path.parent().context("tool parent")?)?;
    std::fs::write(
        path,
        lillux::signature::sign_content(&tool_source(revision), signer, "#", None),
    )?;
    Ok(())
}

fn snapshot_policy(snapshot_hash: &str) -> Result<ExecutionPolicy> {
    let mut policy = ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait);
    policy.environment = ExecutionEnvironmentPolicy::None;
    policy.project = ProjectExecutionPolicy::Pinned {
        source: PinnedSource::Snapshot {
            hash: snapshot_hash.to_owned(),
        },
        realization: PinnedRealization::ReadOnly,
        child_policy: ChildProjectPolicy::Inherit,
    };
    policy.validate()?;
    Ok(policy)
}

fn refusal_code(body: &Value) -> Option<String> {
    match body {
        Value::Object(map) => map
            .get("code")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| map.values().find_map(refusal_code)),
        Value::Array(items) => items.iter().find_map(refusal_code),
        _ => None,
    }
}

/// The invocation-time selector a launch carries for the tool's root slot:
/// the same selection the binding was written with.
fn root_selection(selection: &Value) -> Value {
    json!([{ "target": { "kind": "root" }, "selection": selection }])
}

async fn launch(
    harness: &DaemonHarness,
    live_path: &str,
    snapshot_hash: &str,
    selection: &Value,
) -> Result<(u16, Value)> {
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(120),
        harness.post_json(
            "/execute",
            json!({
                "item_ref": TOOL_REF, "project_path": live_path, "ref_bindings": {},
                "parameters": {}, "execution_policy": snapshot_policy(snapshot_hash)?,
                "product_selections": root_selection(selection),
            }),
        ),
    )
    .await
    .context("slot tool launch timed out")??;
    Ok((status.as_u16(), body))
}

/// A launch that completed and ran `revision`.
async fn require_runs(
    harness: &DaemonHarness,
    live_path: &str,
    snapshot_hash: &str,
    selection: &Value,
    revision: u32,
    what: &str,
) -> Result<()> {
    let (status, body) = launch(harness, live_path, snapshot_hash, selection).await?;
    ensure!(
        (200..300).contains(&status) && body.pointer("/thread/status") == Some(&json!("completed")),
        "{what}: the tool did not complete: {status}: {body}\nnode log tail:\n{}",
        harness.stderr_tail(40)
    );
    let seen = body
        .pointer("/result/result/stdout")
        .or_else(|| body.pointer("/result/result"))
        .cloned()
        .unwrap_or(Value::Null);
    ensure!(
        seen.get("revision") == Some(&json!(revision)),
        "{what}: expected revision {revision}, the tool answered {seen}: {body}"
    );
    Ok(())
}

#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn product_slot_tool_still_needs_rebind_per_revision() -> Result<()> {
    let started = std::time::Instant::now();
    let (harness, fixture, flow, qualified, _bundle_attestation) = qualified_node().await?;
    let (attestation, _) = flow
        .qualify_for_slot_tool(
            &harness,
            &qualified,
            runtime_qualification::GUEST_RUNTIME_PROJECT_SLOT_RELATIONSHIP,
        )
        .await?;
    eprintln!("fixture ready after {:?}", started.elapsed());

    // The project: a manifest naming it and the first revision of the tool,
    // pushed as the caller's first head.
    let manifest = format!("name: {PROJECT_NAME}\n");
    let source = tempfile::tempdir()?;
    std::fs::create_dir_all(source.path().join(".ryeos"))?;
    std::fs::write(source.path().join(".ryeos/manifest.yaml"), &manifest)?;
    write_tool(source.path(), &fixture.publisher, 1)?;
    let live = tempfile::tempdir()?;
    std::fs::create_dir_all(live.path().join(".ryeos"))?;
    std::fs::write(live.path().join(".ryeos/manifest.yaml"), &manifest)?;
    let live_path = live
        .path()
        .canonicalize()?
        .to_str()
        .context("utf-8 live checkout")?
        .to_owned();
    let captured = project_push::capture_ai_only_snapshot(source.path(), None)?;
    let head1 = project_push::push_snapshot(&harness, &live_path, &captured)
        .await?
        .snapshot_hash;

    // Bind the project tool's own tree, with the guest product selected for
    // its slot, at the first head.
    let selection = json!({
        "declaration_id": runtime_qualification::GUEST_RUNTIME_SLOT_ID,
        "witness_hash": qualified.witness_hash,
        "witness_source": { "kind": "local_capture" },
        "qualification_hash": attestation,
        "remote_testimony": null,
    });
    let selections = json!([selection]);
    // The selected product is what the binding retains: stage the captured
    // product's own tree through the retained-product import.
    let staged = public_qualification::production_service(
        &harness,
        "service:external-content/import-retained-product",
        json!({
            "witness_hash": qualified.witness_hash,
            "witness_source": { "kind": "local_capture" },
            "maximum_bytes": 4 * 1024 * 1024,
        }),
    )
    .await?;
    eprintln!("staged product manifest {}", staged["manifest_hash"]);
    let bound = public_qualification::production_service(
        &harness,
        "service:external-content/bind-selected",
        json!({
            "staging_id": staged["staging_id"],
            "request_digest": staged["request_digest"],
            "manifest_hash": staged["manifest_hash"],
            "consumer_ref": TOOL_REF,
            "consumer_kind": "pinned_project",
            "project_snapshot_hash": head1,
            "project_path": live_path,
            "product_selections": selections,
            "product_owner_principal": qualified.owner_principal,
        }),
    )
    .await?;
    eprintln!("bind-selected answered {bound}");
    let binding_hash = bound["binding_hash"]
        .as_str()
        .with_context(|| format!("bind-selected returned no binding hash: {bound}"))?
        .to_owned();

    // Revision 1 runs at the bound snapshot, on the stored binding.
    require_runs(&harness, &live_path, &head1, &selection, 1, "revision 1").await?;

    // Revision 2 is a new snapshot of the same tool: refused until rebound.
    write_tool(source.path(), &fixture.publisher, 2)?;
    let captured = project_push::capture_ai_only_snapshot(source.path(), Some(&head1))?;
    let head2 = project_push::push_snapshot(&harness, &live_path, &captured)
        .await?
        .snapshot_hash;
    ensure!(head2 != head1, "the second revision is a new head");
    let (status, body) = launch(&harness, &live_path, &head2, &selection).await?;
    ensure!(
        status == REFUSAL_STATUS && refusal_code(&body).as_deref() == Some(REFUSAL),
        "revision 2 before a rebind: expected {REFUSAL_STATUS} {REFUSAL}, got {status}: {body}"
    );
    ensure!(
        body.to_string().contains("rebind"),
        "the refusal does not name the rebind step: {body}"
    );

    // The real rebind service carries the binding to the new snapshot.
    let rebound = public_qualification::production_service(
        &harness,
        "service:external-content/rebind",
        json!({
            "prior_binding_hash": binding_hash,
            "project_snapshot_hash": head2,
            "project_path": live_path,
            "product_selections": selections,
            "product_owner_principal": qualified.owner_principal,
        }),
    )
    .await?;
    eprintln!("rebind answered {rebound}");
    require_runs(
        &harness,
        &live_path,
        &head2,
        &selection,
        2,
        "revision 2 after the rebind",
    )
    .await?;
    eprintln!("slot test finished after {:?}", started.elapsed());
    Ok(())
}
