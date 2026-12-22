//! The public-services qualification sequence against a running daemon:
//! import a tree, bind it to the verifier tool that consumes it, launch the
//! verifier on a captured product, then publish the qualification from its
//! settled root. Every value comes from the daemon's answers to those
//! services; nothing here signs or hashes on the test's behalf.

use anyhow::{Context as _, Result, ensure};
use serde_json::{Value, json};

use crate::host_backed_qualification::QualificationEndpoint;

/// One public service call, its result body returned.
pub async fn production_service(
    harness: &impl QualificationEndpoint,
    item_ref: &str,
    parameters: Value,
) -> Result<Value> {
    let (status, response) = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        harness.post_execute(item_ref, parameters),
    )
    .await
    .with_context(|| {
        format!("{item_ref} observation timed out; retain state, do not relaunch")
    })??;
    ensure!(
        status.is_success(),
        "{item_ref} failed: {status}: {response}"
    );
    response
        .get("result")
        .cloned()
        .context("public service result")
}

/// Import one tree member of a signed import root through the public service.
pub async fn import_tree(
    harness: &impl QualificationEndpoint,
    root: &str,
    member: &str,
    storage: &str,
    maximum_bytes: u64,
) -> Result<Value> {
    ensure!(
        matches!(storage, "content" | "large_content") && maximum_bytes > 0,
        "unknown tree import request"
    );
    let imported = production_service(
        harness,
        "service:external-content/import",
        json!({
            "source":"filesystem", "root":root,
            "path":member, "shape":"tree", "storage":storage,
            "maximum_bytes":maximum_bytes,
        }),
    )
    .await?;
    let manifest = imported["manifest_hash"]
        .as_str()
        .context("tree import has no manifest hash")?;
    ensure!(
        lillux::valid_hash(manifest)
            && imported["entry_count"].as_u64().is_some_and(|n| n > 0)
            && imported["total_bytes"]
                .as_u64()
                .is_some_and(|n| n <= maximum_bytes),
        "tree import returned an invalid exact tree"
    );
    Ok(imported)
}

/// Bind an imported tree to the installed tool that consumes it.
pub async fn bind_tree(
    harness: &impl QualificationEndpoint,
    imported: &Value,
    consumer_ref: &str,
    expected_publisher: &str,
) -> Result<Value> {
    let bound = production_service(
        harness,
        "service:external-content/bind",
        json!({
            "staging_id":imported["staging_id"],
            "request_digest":imported["request_digest"],
            "manifest_hash":imported["manifest_hash"],
            "consumer_ref":consumer_ref,
            "consumer_kind":"installed_bundle",
        }),
    )
    .await?;
    ensure!(
        bound["manifest_hash"] == imported["manifest_hash"]
            && bound["consumer_ref"] == consumer_ref
            && bound["publisher_fingerprint"] == expected_publisher,
        "tree binding changed its signed consumer or manifest"
    );
    Ok(bound)
}

/// A verifier root the daemon accepted and ran to a settled outcome.
pub struct LaunchedVerifier {
    pub launch_id: String,
    pub root: String,
    pub terminal: Value,
}

/// Launch the product-qualification verifier for a captured product and wait
/// for its root to settle completed with exit 0. A launch is never retried
/// on uncertainty: the accepted coordinate is the only handle.
pub async fn launch_verifier(
    harness: &impl QualificationEndpoint,
    witness_hash: &Value,
    relationship_name: &str,
) -> Result<LaunchedVerifier> {
    let launch_id = format!("L-{:032x}", rand::random::<u128>());
    eprintln!("qualification launch_id={launch_id}; do not relaunch on uncertainty");
    let accepted = production_service(
        harness,
        "service:external-content/launch-product-qualification",
        json!({
            "launch_id":launch_id,
            "witness_hash":witness_hash,
            "witness_source":{"kind":"local_capture"},
            "relationship_name":relationship_name,
            "project_context":null,
        }),
    )
    .await?;
    ensure!(
        accepted["status"] == "accepted" && accepted["launch_id"] == launch_id,
        "qualification launch did not return an exact accepted coordinate: {accepted}"
    );
    let root = accepted["thread_id"]
        .as_str()
        .context("accepted verifier root absent")?
        .to_owned();
    let terminal = tokio::time::timeout(std::time::Duration::from_secs(330), async {
        loop {
            let detail =
                production_service(harness, "service:threads/get", json!({"thread_id":root}))
                    .await?;
            ensure!(
                detail.pointer("/thread/thread_id") == Some(&json!(root)),
                "qualification point read changed root identity"
            );
            let status = detail
                .pointer("/thread/status")
                .and_then(Value::as_str)
                .context("qualification root status absent")?;
            if ryeos_state::objects::ThreadStatus::from_str_lossy(status)
                .is_some_and(|status| status.is_terminal())
            {
                return Ok::<_, anyhow::Error>(detail);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .context("accepted qualification observation timed out; do not relaunch")??;
    ensure!(
        terminal.pointer("/thread/status") == Some(&json!("completed"))
            && terminal.pointer("/result/outcome_code") == Some(&json!("exit:0"))
            && terminal.pointer("/result/error") == Some(&Value::Null),
        "verifier did not complete successfully: {terminal}"
    );
    Ok(LaunchedVerifier {
        launch_id,
        root,
        terminal,
    })
}

/// The verifier's proposed result, read from its settled root.
pub fn proposed_result(
    verifier: &LaunchedVerifier,
) -> Result<ryeos_state::external_content::products::qualification::ProductQualificationResult> {
    ryeos_state::external_content::products::qualification::ProductQualificationResult::from_value(
        verifier
            .terminal
            .pointer("/result/result")
            .with_context(|| {
                format!(
                    "verifier has no qualification result: {}",
                    verifier.terminal
                )
            })?,
    )
}

/// Publish the qualification from a settled verifier root, and read the
/// attestation the daemon stored for it.
pub async fn publish_qualification(
    harness: &impl QualificationEndpoint,
    witness_hash: &Value,
    relationship_name: &str,
    verifier: &LaunchedVerifier,
) -> Result<(
    String,
    ryeos_state::external_content::products::qualification::ProductQualificationEvidence,
)> {
    let published = production_service(
        harness,
        "service:external-content/qualify-product",
        json!({
            "witness_hash":witness_hash,
            "witness_source":{"kind":"local_capture"},
            "relationship_name":relationship_name,
            "verifier_chain_root_id":verifier.root,
            "verifier_thread_id":verifier.root,
        }),
    )
    .await?;
    let qualification_hash = published["qualification_hash"]
        .as_str()
        .filter(|hash| lillux::valid_hash(hash))
        .context("qualification was not published")?
        .to_owned();
    let cas = lillux::CasStore::new(harness.state_path().join(".ryeos/state/objects"));
    let attestation: ryeos_state::objects::Attestation = serde_json::from_value(
        cas.get_object(&qualification_hash)?
            .context("published attestation is missing from CAS")?,
    )?;
    let evidence = ryeos_state::external_content::products::qualification::ProductQualificationEvidence::from_attestation(&attestation)?;
    Ok((qualification_hash, evidence))
}
