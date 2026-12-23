//! The public-services qualification sequence against a running daemon:
//! import a tree, bind it to the verifier tool that consumes it, launch the
//! verifier on a captured product, then publish the qualification from its
//! settled root. Every value comes from the daemon's answers to those
//! services; nothing here signs or hashes on the test's behalf.

// Only the ordinary lane's `production_service` is used without the handoff
// test support; the rest serves the lanes that build with it.
#![cfg_attr(
    not(all(unix, feature = "handoff-test-support")),
    allow(dead_code, unused_imports)
)]

use anyhow::{Context as _, Result, ensure};
use serde_json::{Value, json};

use crate::common::{self, fast_fixture::FastFixture};
use crate::host_backed_qualification::QualificationEndpoint;
use std::path::Path;

/// Admit one more import root in the node's signed external-content import
/// policy, before the daemon starts. `known_roots` are the roots the fixture
/// already carries; any other ambient root is refused.
pub fn admit_import_root(
    state: &Path,
    keys: &FastFixture,
    root_id: &str,
    input_root: &Path,
    known_roots: &[&str],
) -> Result<()> {
    use ryeos_node_runtime::node_policy::sections::external_content::{
        ExternalContentImportPolicyRecord, ExternalContentImportRoot,
    };

    ensure!(input_root.is_absolute(), "import root must be absolute");
    let root =
        lillux::PinnedDirectory::open(input_root)?.context("exact import input root absent")?;
    let root_identity = root.identity()?;
    let path = state.join(".ryeos/node/policies/external_content.yaml");
    let source = std::fs::read_to_string(&path)?;
    let mut policy: ExternalContentImportPolicyRecord =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&source))?;
    ensure!(
        policy
            .roots
            .keys()
            .all(|id| known_roots.contains(&id.as_str())),
        "fixture has unrelated ambient import roots"
    );
    ensure!(
        policy.limits.max_file_bytes >= 268_435_456 && policy.limits.max_total_bytes >= 268_435_456,
        "current import policy cannot admit the bounded input"
    );
    policy.roots.insert(
        root_id.into(),
        ExternalContentImportRoot {
            path: input_root.to_path_buf(),
            root_identity,
            in_place: None,
        },
    );
    policy.validate()?;
    std::fs::write(
        path,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&policy)?,
            &keys.node,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    Ok(())
}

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

#[cfg(all(unix, feature = "handoff-test-support"))]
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
