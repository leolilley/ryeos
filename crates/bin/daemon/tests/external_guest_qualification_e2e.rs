#![recursion_limit = "512"]
#![allow(dead_code, unused_imports)]
//! A synthetic guest runtime qualified through the daemon's public services
//! and selected by a signed placement binding.
//!
//! The verifier runtime tree, the guest owner tree and the authored sources
//! are fixture setup before the daemon starts; every identity the binding
//! carries afterwards comes from the daemon's answers to the public services.

use ryeosd::test_support as common;

mod host_backed_qualification;

#[path = "../../../../tests/e2e/external-execution/support/guest_runtime_producer.rs"]
mod guest_runtime_producer;
#[path = "../../../../tests/e2e/external-execution/support/public_qualification.rs"]
mod public_qualification;

#[path = "../../../../tests/e2e/external-execution/support/candidate_authoring.rs"]
mod candidate_authoring;
#[path = "../../../../tests/e2e/external-execution/support/candidate_requirement.rs"]
mod candidate_requirement;
#[path = "../../../../tests/e2e/external-execution/support/qualification_fixture_node.rs"]
mod qualification_fixture_node;
#[path = "../../../../tests/e2e/external-execution/support/qualification_node.rs"]
mod qualification_node;
#[path = "../../../../tests/e2e/external-execution/support/runtime_qualification.rs"]
mod runtime_qualification;

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use common::DaemonHarness;
use qualification_fixture_node::{RuntimeBinaries, install_runtime_files};
use runtime_qualification::{
    GUEST_RUNTIME_PRODUCT, GUEST_RUNTIME_RELATIONSHIP, GUEST_RUNTIME_REQUIRED_CLAIMS,
    GUEST_RUNTIME_VERIFIER_REF, GuestProductStorage,
};
use serde_json::json;

const OWNER_MEMBER: &str = "bin/ryeos-external-guest-occurrence-owner";
/// The bytes the guest owner executable carries; the capture's member digest
/// must equal this file's digest for the qualified tree to be the one staged.
const OWNER_MARKER: &[u8] = b"#!/bin/sh\n# synthetic guest occurrence owner marker\nexit 0\n";

fn synthetic(name: &str) -> Result<PathBuf> {
    let directory = PathBuf::from(
        std::env::var_os("RYEOS_TEST_SYNTHETIC_BIN_DIR")
            .context("set RYEOS_TEST_SYNTHETIC_BIN_DIR to exact built fixture binaries")?,
    );
    let path = directory.join(name);
    ensure!(
        path.is_file(),
        "missing built fixture binary {}",
        path.display()
    );
    Ok(path)
}

/// The three-member guest owner tree the daemon reads the delivery account
/// from: the owner executable and its profile, nothing else.
fn guest_owner_members() -> Result<Vec<(&'static str, Vec<u8>, u32)>> {
    let profile = ryeos_external_execution_contract::canonical_json(&json!({
        "schema": 2,
        "account": lillux::GuestRuntimeAccount::Unix { uid: 65534, gid: 65534 },
        "private_source_max_bytes": 32 * 1024 * 1024,
        "private_source_max_inodes": 1024,
        "owner_timeout_seconds": 600,
    }))?;
    Ok(vec![
        (OWNER_MEMBER, OWNER_MARKER.to_vec(), 0o755),
        ("guest-owner-profile.json", profile, 0o644),
    ])
}

fn stage_tree(root: &Path, members: &[(&str, &[u8], u32)]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    for (relative, bytes, mode) in members {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().context("member parent")?)?;
        std::fs::write(&path, bytes)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(*mode))?;
    }
    Ok(())
}

fn predicted_manifest_hash(root: &Path) -> Result<String> {
    let pinned = lillux::PinnedDirectory::open(root)?.context("tree root is absent")?;
    let manifest = ryeos_state::observe_external_content_tree_exact(&pinned)?;
    Ok(lillux::sha256_hex(
        lillux::canonical_json(&serde_json::to_value(&manifest)?)?.as_bytes(),
    ))
}

#[cfg(all(unix, feature = "handoff-test-support"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_published_guest_qualification_is_selected_by_the_signed_binding() -> Result<()> {
    let inputs = tempfile::tempdir()?;
    let project = tempfile::tempdir()?;
    let candidate = synthetic("ryeos-synthetic-external-candidate-runtime")?;
    let provider = synthetic("ryeos-synthetic-external-provider-runtime")?;
    let binaries = RuntimeBinaries {
        candidate: &candidate,
        provider: &provider,
    };

    // Verifier runtime tree, imported through the public service later.
    let verifier_tree = inputs.path().join("verifier");
    install_runtime_files(&verifier_tree, &binaries, None);
    let verifier_hash = predicted_manifest_hash(&verifier_tree)?;

    // Guest owner tree, staged where the producer retains it.
    let members = guest_owner_members()?;
    let borrowed: Vec<(&str, &[u8], u32)> = members
        .iter()
        .map(|(p, b, m)| (*p, b.as_slice(), *m))
        .collect();
    let guest_stage = tempfile::tempdir()?;
    stage_tree(guest_stage.path(), &borrowed)?;
    let guest_hash = predicted_manifest_hash(guest_stage.path())?;
    ensure!(
        guest_hash != verifier_hash,
        "the trees must have distinct identities"
    );

    let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .context("repository root")?;
    let bundles = tempfile::tempdir()?;
    let product = GuestProductStorage {
        storage: "content",
        maximum_file_bytes: 1024 * 1024,
        maximum_total_bytes: 4 * 1024 * 1024,
    };
    // The node account reads these trees in the real-isolation mode.
    common::process_scopes::hand_over(inputs.path())?;
    common::process_scopes::hand_over(guest_stage.path())?;
    let (mut harness, fixture) = DaemonHarness::start_fast_standard_local_with(
        |state, _user, fixture| {
            common::fast_fixture::register_workflow_bundles(state, fixture)?;
            let identity = ryeos_node_runtime::identity::NodeIdentity::from_signing_key(
                fixture.publisher.clone(),
            )?;
            let (bundle, _) = candidate_authoring::write_candidate_authoring_bundle(
                repository,
                bundles.path(),
                &identity,
                &verifier_hash,
                &verifier_hash,
                false,
                false,
                None,
                None,
                None,
            );
            common::process_scopes::hand_over(bundles.path())?;
            runtime_qualification::write_guest_runtime_sources_for(
                &bundle.root,
                &identity,
                &guest_hash,
                &verifier_hash,
                &GUEST_RUNTIME_REQUIRED_CLAIMS,
                &product,
                &runtime_qualification::ordinary_launch_shape(),
            );
            common::fast_fixture::register_presigned_fixture_bundle(
                state,
                "external-candidate-authoring",
                &bundle.root,
                fixture,
            )?;
            public_qualification::admit_import_root(
                state,
                fixture,
                "guest-inputs",
                inputs.path(),
                &[],
            )
        },
        |command| {
            command.env(
                "RUST_LOG",
                "info,ryeos_executor=debug,ryeos_app::thread_lifecycle=debug,ryeos_engine=debug",
            );
        },
    )
    .await?;
    harness.retain_evidence_on_drop(true);

    let imported = public_qualification::import_tree(
        &harness,
        "guest-inputs",
        "verifier",
        "content",
        64 * 1024 * 1024,
    )
    .await?;
    ensure!(
        imported["manifest_hash"] == verifier_hash.as_str(),
        "the daemon imported a different verifier tree"
    );
    public_qualification::bind_tree(
        &harness,
        &imported,
        GUEST_RUNTIME_VERIFIER_REF,
        &fixture.publisher_fp(),
    )
    .await?;

    let recipe = runtime_qualification::guest_runtime_recipe_source(
        &guest_hash,
        &GUEST_RUNTIME_REQUIRED_CLAIMS,
        &product,
    );
    guest_runtime_producer::write_guest_runtime_producer(
        project.path(),
        &fixture.publisher,
        &recipe,
        &borrowed,
    )?;
    common::process_scopes::hand_over(project.path())?;
    let producer = public_service_execute_producer(&harness, project.path()).await?;
    let captured = public_qualification::production_service(
        &harness,
        "service:external-content/capture-product",
        json!({
            "chain_root_id": producer, "thread_id": producer,
            "recipe_binding": guest_runtime_producer::RECIPE_BINDING,
            "product_name": guest_runtime_producer::PRODUCT_NAME,
        }),
    )
    .await?;
    ensure!(
        captured["evidence"]["manifest_hash"] == guest_hash.as_str(),
        "capture changed the guest tree"
    );

    assert_captured_owner_is_the_staged_marker(&harness, &captured, &guest_hash)?;
    refuse_a_digest_no_record_holds(&harness).await?;

    let subject = public_qualification::production_service(
        &harness,
        "service:external-content/import",
        json!({
            "source":"retained_product",
            "witness_hash":captured["witness_hash"],
            "witness_source":{"kind":"local_capture"},
            "maximum_bytes":4 * 1024 * 1024,
        }),
    )
    .await?;
    public_qualification::bind_tree(
        &harness,
        &subject,
        GUEST_RUNTIME_VERIFIER_REF,
        &fixture.publisher_fp(),
    )
    .await?;
    let launched = match public_qualification::launch_verifier(
        &harness,
        &captured["witness_hash"],
        GUEST_RUNTIME_RELATIONSHIP,
    )
    .await
    {
        Ok(launched) => launched,
        Err(error) => {
            print_failure(&harness).await;
            return Err(error);
        }
    };
    let (qualification_hash, evidence) = public_qualification::publish_qualification(
        &harness,
        &captured["witness_hash"],
        GUEST_RUNTIME_RELATIONSHIP,
        &launched,
    )
    .await?;
    eprintln!("guest qualification {qualification_hash} product {GUEST_RUNTIME_PRODUCT}");
    // Unproven until the real-isolation job runs this: the qualification names
    // the witness the capture returned and nothing else.
    ensure!(
        evidence.product_witness_hash
            == captured["witness_hash"].as_str().context("witness hash")?,
        "the qualification names a different product witness than the capture"
    );
    let _ = OWNER_MARKER;
    Ok(())
}

async fn public_service_execute_producer(
    harness: &DaemonHarness,
    project: &Path,
) -> Result<String> {
    use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
    let (status, response) = harness
        .post_json(
            "/execute",
            json!({
                "item_ref": guest_runtime_producer::PRODUCER_REF,
                "ref_bindings": {},
                "project_path": project,
                "parameters": {},
                "execution_policy": ExecutionPolicy::local_pinned_capture(ExecutionResponse::Wait)
                    .exclude_operator_vault(),
            }),
        )
        .await?;
    ensure!(
        status.is_success() && response.pointer("/thread/status") == Some(&json!("completed")),
        "producer failed: {status}: {response}"
    );
    Ok(response["thread"]["thread_id"]
        .as_str()
        .context("producer thread id")?
        .to_owned())
}

/// The launch answer only points at the failed thread's diagnostics, so read
/// them through the public services, with the daemon's own stderr.
async fn print_failure(harness: &DaemonHarness) {
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    eprintln!(
        "daemon stderr:\n{}",
        common::stderr_digest(&harness.stderr_so_far(), 400)
    );
    let Ok(threads) = harness.list_threads(20).await else {
        return;
    };
    for thread in threads {
        let diagnostics = public_qualification::production_service(
            harness,
            "service:threads/diagnostics",
            json!({"thread_id": thread.thread_id}),
        )
        .await;
        eprintln!("thread {} diagnostics: {diagnostics:?}", thread.thread_id);
        if thread.item_ref.contains("verify-guest-runtime") {
            let detail = public_qualification::production_service(
                harness,
                "service:threads/get",
                json!({"thread_id": thread.thread_id}),
            )
            .await;
            eprintln!("verifier thread {}: {detail:?}", thread.thread_id);
            let replay = public_qualification::production_service(
                harness,
                "service:events/chain_replay",
                json!({"chain_root_id": thread.chain_root_id}),
            )
            .await;
            eprintln!("verifier chain {}: {replay:?}", thread.chain_root_id);
        }
    }
}

/// The captured guest tree holds, as its owner executable, exactly the bytes
/// this fixture staged: the member's blob digest in the stored manifest is the
/// marker's own digest, so the qualified identity is the staged one.
fn assert_captured_owner_is_the_staged_marker(
    harness: &DaemonHarness,
    captured: &serde_json::Value,
    guest_hash: &str,
) -> Result<()> {
    ensure!(
        captured["evidence"]["manifest_hash"] == guest_hash,
        "capture changed the guest tree"
    );
    let cas = lillux::CasStore::new(harness.state_path.join(".ryeos/state/objects"));
    let manifest = cas
        .get_object(guest_hash)?
        .context("the guest tree's manifest is not in the node's store")?;
    let owner = manifest["entries"]
        .as_array()
        .context("manifest entries")?
        .iter()
        .find(|entry| entry["path"] == OWNER_MEMBER)
        .context("the captured tree has no owner executable")?;
    ensure!(
        owner["blob_hash"] == lillux::sha256_hex(OWNER_MARKER).as_str(),
        "the captured owner executable is not the staged marker"
    );
    Ok(())
}

/// A qualification request naming a witness no record holds is refused; no
/// verifier root is consulted for it.
async fn refuse_a_digest_no_record_holds(harness: &DaemonHarness) -> Result<()> {
    let unheld = "0".repeat(64);
    let (status, response) = harness
        .post_execute(
            "service:external-content/qualify-product",
            ".",
            json!({
                "witness_hash": unheld,
                "witness_source": {"kind": "local_capture"},
                "relationship_name": GUEST_RUNTIME_RELATIONSHIP,
                "verifier_chain_root_id": "T-00000000-0000-0000-0000-000000000000",
                "verifier_thread_id": "T-00000000-0000-0000-0000-000000000000",
            }),
        )
        .await?;
    ensure!(
        !status.is_success(),
        "a witness no record holds was qualified: {response}"
    );
    Ok(())
}
